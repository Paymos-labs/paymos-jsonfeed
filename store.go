package paymosjsonfeed

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultFeedStoreCapacity is the default bounded ring size per environment partition.
	DefaultFeedStoreCapacity = 200

	// DefaultMaxInvoicesPerPartition bounds per-partition reconciled invoice map size.
	DefaultMaxInvoicesPerPartition = 2000

	// MaxInvoicesPerPartitionLimit caps per-partition reconciled invoice map size.
	MaxInvoicesPerPartitionLimit = 20000

	sandboxTitleSuffix = " (Sandbox)"
)

// FeedStoreConfig configures a thread-safe, environment-isolated PaymosFeedStore.
type FeedStoreConfig struct {
	Title                   string
	Description             string
	HomePageURL             string
	FeedURL                 string
	Language                string
	ProjectID               string
	MaxItemsPerPartition    int
	MaxInvoicesPerPartition int
	ExtraSecrets            []string
}

// FeedIngestResult summarizes the result of ingesting a verified Paymos event or snapshot.
type FeedIngestResult struct {
	Accepted    bool
	Reason      string
	Environment string
	ItemID      string
}

type feedPartition struct {
	items        []Item
	invoices     map[string]InvoiceState
	invoiceOrder []string // FIFO/LRU eviction queue keeping invoices bounded deterministically
}

// PaymosFeedStore is a thread-safe, bounded ring store converting verified Paymos
// webhook events and polled Merchant API snapshots into live, strictly isolated
// JSON Feed 1.1 documents ("live" vs "sandbox").
type PaymosFeedStore struct {
	mu          sync.RWMutex
	cfg         FeedStoreConfig
	maxItems    int
	maxInvoices int
	live        feedPartition
	sandbox     feedPartition
	extraSecret []string
}

// NewPaymosFeedStore constructs a validated PaymosFeedStore.
func NewPaymosFeedStore(cfg FeedStoreConfig) (*PaymosFeedStore, error) {
	if strings.TrimSpace(cfg.Title) == "" {
		cfg.Title = "Paymos Payment Activity Feed"
	}
	// [M5]: Reserve room for " (Sandbox)" suffix so RenderFeed("sandbox") never exceeds MaxFeedTitleLength.
	if err := validateFeedTextField(cfg.Title, "title", MaxFeedTitleLength-len(sandboxTitleSuffix), false); err != nil {
		return nil, err
	}
	if cfg.Description == "" {
		cfg.Description = "Verified Paymos crypto payment, withdrawal, refund, and Payment Channel activity."
	}
	if err := validateFeedTextField(cfg.Description, "description", MaxFeedTextLength, true); err != nil {
		return nil, err
	}
	if cfg.HomePageURL == "" {
		cfg.HomePageURL = HomepageURL
	}
	if err := ValidateFeedURL(cfg.HomePageURL); err != nil {
		return nil, fmt.Errorf("home_page_url: %w", err)
	}
	if cfg.FeedURL != "" {
		if err := ValidateFeedURL(cfg.FeedURL); err != nil {
			return nil, fmt.Errorf("feed_url: %w", err)
		}
	}
	if cfg.Language == "" {
		cfg.Language = "en"
	}
	if err := ValidateLanguageTag(cfg.Language); err != nil {
		return nil, err
	}
	if cfg.ProjectID != "" {
		prj, err := ValidateProjectID(cfg.ProjectID)
		if err != nil {
			return nil, err
		}
		cfg.ProjectID = prj
	}

	maxItems := cfg.MaxItemsPerPartition
	if maxItems <= 0 {
		maxItems = DefaultFeedStoreCapacity
	}
	if maxItems > MaxFeedItems {
		maxItems = MaxFeedItems
	}

	maxInvoices := cfg.MaxInvoicesPerPartition
	if maxInvoices <= 0 {
		maxInvoices = DefaultMaxInvoicesPerPartition
		if maxItems*4 > maxInvoices {
			maxInvoices = maxItems * 4
		}
	}
	if maxInvoices > MaxInvoicesPerPartitionLimit {
		maxInvoices = MaxInvoicesPerPartitionLimit
	}

	secretsCopy := make([]string, len(cfg.ExtraSecrets))
	copy(secretsCopy, cfg.ExtraSecrets)

	return &PaymosFeedStore{
		cfg:         cfg,
		maxItems:    maxItems,
		maxInvoices: maxInvoices,
		extraSecret: secretsCopy,
		live: feedPartition{
			items:        make([]Item, 0),
			invoices:     make(map[string]InvoiceState),
			invoiceOrder: make([]string, 0),
		},
		sandbox: feedPartition{
			items:        make([]Item, 0),
			invoices:     make(map[string]InvoiceState),
			invoiceOrder: make([]string, 0),
		},
	}, nil
}

func (s *PaymosFeedStore) putInvoiceBoundedLocked(part *feedPartition, key string, st InvoiceState) {
	_, existed := part.invoices[key]
	part.invoices[key] = st
	if !existed {
		part.invoiceOrder = append(part.invoiceOrder, key)
		for len(part.invoices) > s.maxInvoices && len(part.invoiceOrder) > 0 {
			oldest := part.invoiceOrder[0]
			part.invoiceOrder = part.invoiceOrder[1:]
			delete(part.invoices, oldest)
		}
	}
}

func (s *PaymosFeedStore) validateItemBeforeInsertLocked(item Item) error {
	if err := validateFeedTextField(item.ID, "item.id", 256, false); err != nil {
		return err
	}
	if item.Title != "" {
		if err := validateFeedTextField(item.Title, "item.title", MaxFeedTitleLength, false); err != nil {
			return err
		}
	}
	if item.ContentText == "" && item.ContentHTML == "" {
		return errors.New("feed item requires content_text or content_html")
	}
	if item.ContentText != "" {
		if err := validateFeedTextField(item.ContentText, "item.content_text", MaxFeedTextLength, true); err != nil {
			return err
		}
	}
	if item.ContentHTML != "" {
		if err := validateFeedTextField(item.ContentHTML, "item.content_html", MaxFeedTextLength, true); err != nil {
			return err
		}
	}
	if item.URL != "" {
		if err := ValidateFeedURL(item.URL); err != nil {
			return err
		}
	}
	if item.DatePublished != "" {
		if _, err := ParseStrictRFC3339(item.DatePublished); err != nil {
			return err
		}
	}
	if err := validatePaymosItemExtension(item.Paymos); err != nil {
		return err
	}
	return nil
}

func (s *PaymosFeedStore) partitionLocked(isTest bool) (*feedPartition, string) {
	if isTest {
		return &s.sandbox, "sandbox"
	}
	return &s.live, "live"
}

func (s *PaymosFeedStore) upsertItemLocked(part *feedPartition, item Item) {
	// Deduplicate by item.ID (newest first).
	filtered := make([]Item, 0, len(part.items)+1)
	filtered = append(filtered, item)
	for _, existing := range part.items {
		if existing.ID == item.ID {
			continue
		}
		if len(filtered) >= s.maxItems {
			break
		}
		filtered = append(filtered, existing)
	}
	part.items = filtered
}

// IngestWebhookEvent reconciles (for invoice events) and appends a verified Paymos
// webhook event to the matching live or sandbox JSON Feed 1.1 partition.
func (s *PaymosFeedStore) IngestWebhookEvent(ev WebhookEvent) (FeedIngestResult, error) {
	isTest := ev.IsTest != nil && *ev.IsTest

	s.mu.Lock()
	defer s.mu.Unlock()

	part, envName := s.partitionLocked(isTest)

	if ev.ResourceType == "invoice" {
		key, err := PartitionKey(isTest, ev.ResourceID)
		if err != nil {
			return FeedIngestResult{}, err
		}
		var existingPtr *InvoiceState
		if cur, ok := part.invoices[key]; ok {
			cp := cur.Clone()
			existingPtr = &cp
		}
		rec, err := ReconcileInvoiceEvent(existingPtr, ev)
		if err != nil {
			return FeedIngestResult{}, err
		}
		if !rec.Applied {
			return FeedIngestResult{
				Accepted:    false,
				Reason:      rec.Reason,
				Environment: envName,
			}, nil
		}
		item, err := s.buildItemFromInvoiceStateLocked(rec.Current, ev.EventID, ev.EventType)
		if err != nil {
			return FeedIngestResult{}, err
		}
		if err := s.validateItemBeforeInsertLocked(item); err != nil {
			return FeedIngestResult{}, err
		}
		s.putInvoiceBoundedLocked(part, key, rec.Current.Clone())
		s.upsertItemLocked(part, item)
		return FeedIngestResult{
			Accepted:    true,
			Reason:      rec.Reason,
			Environment: envName,
			ItemID:      item.ID,
		}, nil
	}

	item, err := s.buildItemFromNonInvoiceEventLocked(ev)
	if err != nil {
		return FeedIngestResult{}, err
	}
	if err := s.validateItemBeforeInsertLocked(item); err != nil {
		return FeedIngestResult{}, err
	}
	s.upsertItemLocked(part, item)
	return FeedIngestResult{
		Accepted:    true,
		Reason:      "applied",
		Environment: envName,
		ItemID:      item.ID,
	}, nil
}

// IngestInvoiceSnapshot reconciles and ingests a polled GET /v1/invoices/{id} or
// list item snapshot into the corresponding live or sandbox JSON Feed 1.1 partition.
func (s *PaymosFeedStore) IngestInvoiceSnapshot(snapshot map[string]any) (FeedIngestResult, error) {
	if snapshot == nil {
		return FeedIngestResult{}, errors.New("invoice snapshot must not be nil")
	}
	if err := AssertNoNumericFinancialFields(snapshot); err != nil {
		return FeedIngestResult{}, err
	}
	if err := AssertNoCredentialLeak(snapshot); err != nil {
		return FeedIngestResult{}, err
	}

	rawID, ok := snapshot["invoice_id"].(string)
	if !ok {
		return FeedIngestResult{}, errors.New("invoice snapshot requires invoice_id")
	}
	rawStatus, ok := snapshot["status"].(string)
	if !ok {
		return FeedIngestResult{}, errors.New("invoice snapshot requires status")
	}
	rawIsTest, hasIsTest := snapshot["is_test"]
	if !hasIsTest || rawIsTest == nil {
		return FeedIngestResult{}, errors.New("invoice snapshot requires boolean is_test")
	}
	isTest, ok := rawIsTest.(bool)
	if !ok {
		return FeedIngestResult{}, errors.New("invoice snapshot is_test must be a boolean")
	}
	var isFinal bool
	if rawIsFinal, hasFinal := snapshot["is_final"]; hasFinal && rawIsFinal != nil {
		fb, ok := rawIsFinal.(bool)
		if !ok {
			return FeedIngestResult{}, errors.New("invoice snapshot is_final must be a boolean")
		}
		isFinal = fb
	}

	var updatedAt int64
	if ts, ok := StrictJSONInt64(snapshot["updated_at"]); ok && ts > 0 {
		updatedAt = ts
	} else if ts, ok := StrictJSONInt64(snapshot["created_at"]); ok && ts > 0 {
		updatedAt = ts
	}

	state := InvoiceState{
		InvoiceID:      rawID,
		IsTest:         isTest,
		Status:         InvoiceStatus(rawStatus),
		IsFinal:        isFinal,
		LastOccurredAt: updatedAt,
	}
	if prj, ok := snapshot["project_id"].(string); ok {
		state.ProjectID = prj
	}
	if u, ok := snapshot["payment_url"].(string); ok && u != "" {
		state.PaymentURL = u
	} else if u, ok := snapshot["hosted_checkout_url"].(string); ok && u != "" {
		state.PaymentURL = u
	}
	if exp, ok := StrictJSONInt64(snapshot["expires_at"]); ok {
		state.ExpiresAt = exp
	}
	if pl, ok := StrictJSONInt64(snapshot["paid_late_at"]); ok {
		state.PaidLateAt = pl
	}
	if cid, ok := StrictJSONSignedInt64(snapshot["chain_id"]); ok {
		state.ChainID = &cid
	}
	if orderObj, ok := snapshot["order"].(map[string]any); ok {
		if ext, ok := orderObj["external_id"].(string); ok {
			state.ExternalOrderID = ext
		}
		amt, ok1 := orderObj["amount"].(string)
		cur, ok2 := orderObj["currency"].(string)
		if ok1 && ok2 && amt != "" && cur != "" {
			ord, err := NewOrderAmount(amt, cur)
			if err != nil {
				return FeedIngestResult{}, err
			}
			state.Order = &ord
		}
	}
	if payObj, ok := snapshot["payment"].(map[string]any); ok {
		if netCode, ok := payObj["network"].(string); ok {
			state.Network = netCode
		}
		if cid, ok := StrictJSONSignedInt64(payObj["chain_id"]); ok {
			state.ChainID = &cid
		}
		if cur, ok := payObj["currency"].(string); ok && cur != "" {
			for _, k := range []string{"received", "paid", "credited", "expected"} {
				if amt, ok := payObj[k].(string); ok && amt != "" {
					stl, err := NewSettlementAmount(amt, cur)
					if err != nil {
						return FeedIngestResult{}, err
					}
					state.Settlement = &stl
					break
				}
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	part, envName := s.partitionLocked(isTest)
	key, err := PartitionKey(isTest, rawID)
	if err != nil {
		return FeedIngestResult{}, err
	}
	var existingPtr *InvoiceState
	if cur, ok := part.invoices[key]; ok {
		cp := cur.Clone()
		existingPtr = &cp
	}
	rec, err := ReconcileInvoiceState(existingPtr, state)
	if err != nil {
		return FeedIngestResult{}, err
	}
	if !rec.Applied {
		return FeedIngestResult{
			Accepted:    false,
			Reason:      rec.Reason,
			Environment: envName,
		}, nil
	}
	item, err := s.buildItemFromInvoiceStateLocked(rec.Current, "", "")
	if err != nil {
		return FeedIngestResult{}, err
	}
	if err := s.validateItemBeforeInsertLocked(item); err != nil {
		return FeedIngestResult{}, err
	}
	s.putInvoiceBoundedLocked(part, key, rec.Current.Clone())
	s.upsertItemLocked(part, item)
	return FeedIngestResult{
		Accepted:    true,
		Reason:      rec.Reason,
		Environment: envName,
		ItemID:      item.ID,
	}, nil
}

// GetInvoiceState returns a defensive copy of the reconciled InvoiceState for
// the given environment and invoice ID.
func (s *PaymosFeedStore) GetInvoiceState(isTest bool, invoiceID string) (InvoiceState, bool) {
	key, err := PartitionKey(isTest, invoiceID)
	if err != nil {
		return InvoiceState{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	part, _ := s.partitionLocked(isTest)
	st, ok := part.invoices[key]
	if !ok {
		return InvoiceState{}, false
	}
	return st.Clone(), true
}

// RenderFeed builds and serializes a strictly validated JSON Feed 1.1 document
// for the requested environment ("live" or "sandbox"), returning the Feed,
// canonical UTF-8 JSON bytes, and strong SHA-256 ETag.
func (s *PaymosFeedStore) RenderFeed(environment string) (*Feed, []byte, string, error) {
	var isTest bool
	switch environment {
	case "live":
		isTest = false
	case "sandbox":
		isTest = true
	default:
		return nil, nil, "", errors.New(`environment must be "live" or "sandbox"`)
	}

	s.mu.RLock()
	part, envName := s.partitionLocked(isTest)
	itemsCopy := make([]Item, len(part.items))
	copy(itemsCopy, part.items)
	cfg := s.cfg
	s.mu.RUnlock()

	title := cfg.Title
	if isTest {
		title = cfg.Title + sandboxTitleSuffix
	}

	feed := &Feed{
		Version:     FeedVersion11,
		Title:       title,
		HomePageURL: cfg.HomePageURL,
		FeedURL:     cfg.FeedURL,
		Description: cfg.Description,
		Language:    cfg.Language,
		Authors: []Author{
			{
				Name: "Paymos",
				URL:  HomepageURL,
			},
		},
		Items: itemsCopy,
		Paymos: &PaymosFeedExtension{
			SchemaVersion: 1,
			Environment:   envName,
			Generator:     UserAgent,
			ProjectID:     cfg.ProjectID,
			DocsURL:       DocsOverviewURL,
		},
	}

	raw, err := MarshalFeed(feed)
	if err != nil {
		return nil, nil, "", err
	}
	return feed, raw, ComputeFeedETag(raw), nil
}

func (s *PaymosFeedStore) buildItemFromInvoiceStateLocked(st InvoiceState, eventID, eventType string) (Item, error) {
	envTag := "live"
	if st.IsTest {
		envTag = "sandbox"
	}

	itemID := fmt.Sprintf("paymos:%s:invoice:%s:rev:%d", envTag, st.InvoiceID, st.Revision)
	if eventID != "" {
		itemID = fmt.Sprintf("paymos:%s:event:%s", envTag, eventID)
	}

	title := fmt.Sprintf("Invoice %s: %s", st.InvoiceID, string(st.Status))
	if eventType == "invoice.paid_late" {
		title = fmt.Sprintf("Invoice %s: %s (paid late)", st.InvoiceID, string(st.Status))
	}

	var textParts []string
	var htmlParts []string

	textParts = append(textParts, fmt.Sprintf("Invoice %s status is %s (%s).", st.InvoiceID, st.Status, envTag))
	htmlParts = append(htmlParts, fmt.Sprintf("<p><strong>Invoice %s</strong> status: <code>%s</code> (%s)</p>",
		EscapeFeedHTML(st.InvoiceID, s.extraSecret...),
		EscapeFeedHTML(string(st.Status), s.extraSecret...),
		EscapeFeedHTML(envTag, s.extraSecret...),
	))

	if st.ExternalOrderID != "" {
		cleanExt := SanitizeForDisplay(st.ExternalOrderID, s.extraSecret...)
		textParts = append(textParts, "Order: "+cleanExt)
		htmlParts = append(htmlParts, "<p>Order: <code>"+EscapeFeedHTML(st.ExternalOrderID, s.extraSecret...)+"</code></p>")
	}
	if st.Order != nil {
		textParts = append(textParts, fmt.Sprintf("Invoice amount: %s %s", st.Order.Amount, st.Order.Currency))
		htmlParts = append(htmlParts, fmt.Sprintf("<p>Invoice amount: %s %s</p>",
			EscapeFeedHTML(st.Order.Amount, s.extraSecret...),
			EscapeFeedHTML(st.Order.Currency, s.extraSecret...),
		))
	}
	if st.Settlement != nil {
		netSuffix := ""
		if st.Network != "" {
			netSuffix = " on " + st.Network
		}
		textParts = append(textParts, fmt.Sprintf("Crypto settlement: %s %s%s", st.Settlement.Amount, st.Settlement.Currency, netSuffix))
		htmlParts = append(htmlParts, fmt.Sprintf("<p>Crypto settlement: %s %s%s</p>",
			EscapeFeedHTML(st.Settlement.Amount, s.extraSecret...),
			EscapeFeedHTML(st.Settlement.Currency, s.extraSecret...),
			EscapeFeedHTML(netSuffix, s.extraSecret...),
		))
	}
	if st.PaidLateAt > 0 {
		lateISO := time.Unix(st.PaidLateAt, 0).UTC().Format(time.RFC3339)
		textParts = append(textParts, "Paid late at: "+lateISO)
		htmlParts = append(htmlParts, "<p>Paid late at: "+EscapeFeedHTML(lateISO, s.extraSecret...)+"</p>")
	}

	var datePub string
	if st.LastOccurredAt > 0 {
		datePub = time.Unix(st.LastOccurredAt, 0).UTC().Format(time.RFC3339)
	}

	tags := []string{"paymos", envTag, "invoice", string(st.Status)}
	if st.Network != "" {
		tags = append(tags, st.Network)
	}
	if eventType == "invoice.paid_late" {
		tags = append(tags, "paid_late")
	}

	ext := &PaymosItemExtension{
		EventID:         eventID,
		EventType:       eventType,
		ResourceType:    "invoice",
		ResourceID:      st.InvoiceID,
		ProjectID:       st.ProjectID,
		ExternalOrderID: SanitizeForDisplay(st.ExternalOrderID, s.extraSecret...),
		Status:          string(st.Status),
		IsTest:          st.IsTest,
		IsFinal:         st.IsFinal,
		Order:           st.Order,
		Settlement:      st.Settlement,
		Network:         st.Network,
		ChainID:         st.ChainID,
		PaymentURL:      st.PaymentURL,
		OccurredAt:      st.LastOccurredAt,
		ExpiresAt:       st.ExpiresAt,
		PaidLateAt:      st.PaidLateAt,
	}

	item := Item{
		ID:            itemID,
		URL:           st.PaymentURL,
		Title:         SanitizeForDisplay(title, s.extraSecret...),
		ContentText:   SanitizeForDisplay(strings.Join(textParts, " "), s.extraSecret...),
		ContentHTML:   strings.Join(htmlParts, ""),
		DatePublished: datePub,
		Tags:          tags,
		Paymos:        ext,
	}
	return item, nil
}

func (s *PaymosFeedStore) buildItemFromNonInvoiceEventLocked(ev WebhookEvent) (Item, error) {
	isTest := ev.IsTest != nil && *ev.IsTest
	isFinal := ev.IsFinal != nil && *ev.IsFinal
	envTag := "live"
	if isTest {
		envTag = "sandbox"
	}

	itemID := fmt.Sprintf("paymos:%s:event:%s", envTag, ev.EventID)

	var (
		projectID  string
		extOrderID string
		network    string
		chainID    *int64
		settlement *MoneyAmount
	)
	if prj, ok := ev.Data["project_id"].(string); ok && prj != "" {
		cleanPrj, err := ValidateProjectID(prj)
		if err != nil {
			return Item{}, err
		}
		projectID = cleanPrj
	}
	if ext, ok := ev.Data["external_order_id"].(string); ok && ext != "" {
		cleanExt, err := validateExternalOrderIDImpl(ext, 200, false)
		if err != nil {
			return Item{}, err
		}
		extOrderID = SanitizeForDisplay(cleanExt, s.extraSecret...)
	}
	if netCode, ok := ev.Data["network"].(string); ok && netCode != "" {
		wire, err := ValidateWithdrawalNetwork(netCode)
		if err != nil {
			return Item{}, err
		}
		network = wire
	}
	if cid, ok := StrictJSONSignedInt64(ev.Data["chain_id"]); ok {
		chainID = &cid
	}
	if cur, ok := ev.Data["currency"].(string); ok && cur != "" {
		var amt string
		for _, k := range []string{"amount", "gross", "net"} {
			if v, ok := ev.Data[k].(string); ok && v != "" {
				amt = v
				break
			}
		}
		if amt != "" {
			if stl, err := NewSettlementAmount(amt, cur); err == nil {
				settlement = &stl
			}
		}
	}

	label := "Withdrawal"
	switch ev.ResourceType {
	case "refund":
		label = "Refund"
	case "payment_channel_deposit":
		label = "Payment Channel Deposit"
	}

	title := fmt.Sprintf("%s %s: %s", label, ev.ResourceID, ev.Status)
	var textParts []string
	var htmlParts []string
	textParts = append(textParts, fmt.Sprintf("%s %s status is %s (%s).", label, ev.ResourceID, ev.Status, envTag))
	htmlParts = append(htmlParts, fmt.Sprintf("<p><strong>%s %s</strong> status: <code>%s</code> (%s)</p>",
		EscapeFeedHTML(label, s.extraSecret...),
		EscapeFeedHTML(ev.ResourceID, s.extraSecret...),
		EscapeFeedHTML(ev.Status, s.extraSecret...),
		EscapeFeedHTML(envTag, s.extraSecret...),
	))

	if settlement != nil {
		netSuffix := ""
		if network != "" {
			netSuffix = " on " + network
		}
		textParts = append(textParts, fmt.Sprintf("Amount: %s %s%s", settlement.Amount, settlement.Currency, netSuffix))
		htmlParts = append(htmlParts, fmt.Sprintf("<p>Amount: %s %s%s</p>",
			EscapeFeedHTML(settlement.Amount, s.extraSecret...),
			EscapeFeedHTML(settlement.Currency, s.extraSecret...),
			EscapeFeedHTML(netSuffix, s.extraSecret...),
		))
	}
	if extOrderID != "" {
		textParts = append(textParts, "Order: "+extOrderID)
		htmlParts = append(htmlParts, "<p>Order: <code>"+EscapeFeedHTML(extOrderID, s.extraSecret...)+"</code></p>")
	}

	tags := []string{"paymos", envTag, ev.ResourceType, ev.Status}
	if network != "" {
		tags = append(tags, network)
	}

	return Item{
		ID:            itemID,
		Title:         SanitizeForDisplay(title, s.extraSecret...),
		ContentText:   SanitizeForDisplay(strings.Join(textParts, " "), s.extraSecret...),
		ContentHTML:   strings.Join(htmlParts, ""),
		DatePublished: time.Unix(ev.OccurredAt, 0).UTC().Format(time.RFC3339),
		Tags:          tags,
		Paymos: &PaymosItemExtension{
			EventID:         ev.EventID,
			EventType:       ev.EventType,
			ResourceType:    ev.ResourceType,
			ResourceID:      ev.ResourceID,
			ProjectID:       projectID,
			ExternalOrderID: extOrderID,
			Status:          ev.Status,
			IsTest:          isTest,
			IsFinal:         isFinal,
			Settlement:      settlement,
			Network:         network,
			ChainID:         chainID,
			OccurredAt:      ev.OccurredAt,
		},
	}, nil
}
