// Command paymos-jsonfeed provides a zero-dependency CLI for validating JSON Feed 1.1
// documents, verifying Paymos X-Webhook-Signature payloads, and serving a hardened
// Paymos Webhook -> JSON Feed 1.1 bridge.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	paymosjsonfeed "github.com/Paymos-labs/paymos-jsonfeed"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "validate-feed":
		return runValidateFeed(args[1:], stdin, stdout, stderr)
	case "verify-webhook":
		return runVerifyWebhook(args[1:], stdin, stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		_, _ = fmt.Fprintf(stdout, "paymos-jsonfeed %s\n", paymosjsonfeed.Version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand: %s\n", paymosjsonfeed.SanitizeForDisplay(args[0]))
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: paymos-jsonfeed <subcommand> [flags]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Subcommands:")
	_, _ = fmt.Fprintln(w, "  serve            Start hardened Paymos webhook receiver & JSON Feed 1.1 HTTP server")
	_, _ = fmt.Fprintln(w, "  validate-feed    Strictly validate a JSON Feed 1.1 document from file or stdin")
	_, _ = fmt.Fprintln(w, "  verify-webhook   Verify a Paymos X-Webhook-Signature against exact raw body bytes")
	_, _ = fmt.Fprintln(w, "  version          Print paymos-jsonfeed version")
}

func runValidateFeed(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate-feed", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Path to JSON Feed 1.1 file (omit or '-' for stdin)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	raw, err := readInputFileOrStdin(*filePath, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "read error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 1
	}

	feed, err := paymosjsonfeed.ParseFeed(raw)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid feed: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 1
	}

	summary, _ := json.Marshal(struct {
		Valid   bool   `json:"valid"`
		Version string `json:"version"`
		Title   string `json:"title"`
		Items   int    `json:"items"`
	}{
		Valid:   true,
		Version: feed.Version,
		Title:   feed.Title,
		Items:   len(feed.Items),
	})
	_, _ = fmt.Fprintln(stdout, string(summary))
	return 0
}

func runVerifyWebhook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-webhook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "Path to exact raw webhook JSON body (omit or '-' for stdin)")
	sigHeader := fs.String("signature", "", "Exact X-Webhook-Signature header value")
	secretEnv := fs.String("secret-env", "PAYMOS_WEBHOOK_SECRET", "Environment variable holding primary whsec_* secret")
	secondaryEnv := fs.String("secondary-secret-env", "PAYMOS_WEBHOOK_SECONDARY_SECRET", "Optional environment variable holding secondary whsec_* secret")
	nowUnix := fs.Int64("now", 0, "Optional Unix timestamp override for deterministic verification")
	tolerance := fs.Int64("tolerance", paymosjsonfeed.DefaultWebhookToleranceSeconds, "Timestamp skew tolerance in seconds (0..86400)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	secret := []byte(os.Getenv(*secretEnv))
	defer paymosjsonfeed.ZeroBytes(secret)
	secondary := []byte(os.Getenv(*secondaryEnv))
	defer paymosjsonfeed.ZeroBytes(secondary)

	if len(secret) == 0 {
		_, _ = fmt.Fprintf(stderr, "missing webhook secret in environment variable %s\n", paymosjsonfeed.SanitizeForDisplay(*secretEnv))
		return 2
	}

	raw, err := readInputFileOrStdin(*filePath, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "read error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 1
	}

	tol := *tolerance
	ev, vr, err := paymosjsonfeed.ConstructWebhookEventBytes(raw, *sigHeader, paymosjsonfeed.VerifyWebhookOptions{
		Secret:           secret,
		SecondarySecret:  secondary,
		NowUnix:          *nowUnix,
		ToleranceSeconds: &tol,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "verification failed (%s): %s\n", vr.Reason, paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 1
	}

	out, _ := json.Marshal(struct {
		Valid         bool   `json:"valid"`
		MatchedSecret string `json:"matched_secret"`
		EventID       string `json:"event_id"`
		EventType     string `json:"event_type"`
		ResourceType  string `json:"resource_type"`
		ResourceID    string `json:"resource_id"`
		Status        string `json:"status"`
		Environment   string `json:"environment"`
	}{
		Valid:         true,
		MatchedSecret: vr.MatchedSecret,
		EventID:       ev.EventID,
		EventType:     ev.EventType,
		ResourceType:  ev.ResourceType,
		ResourceID:    ev.ResourceID,
		Status:        ev.Status,
		Environment:   ev.Environment(),
	})
	_, _ = fmt.Fprintln(stdout, string(out))
	return 0
}

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8080", "Listen address")
	title := fs.String("title", "Paymos Payment Activity Feed", "JSON Feed 1.1 title")
	homeURL := fs.String("home-url", paymosjsonfeed.HomepageURL, "JSON Feed home_page_url")
	feedURL := fs.String("feed-url", "", "Optional canonical JSON Feed feed_url")
	envMode := fs.String("env", "live", "Partition to lock webhook intake and primary /feed.json to (live or sandbox)")
	maxItems := fs.Int("max-items", paymosjsonfeed.DefaultFeedStoreCapacity, "Maximum feed items per partition")
	secretEnv := fs.String("secret-env", "PAYMOS_WEBHOOK_SECRET", "Environment variable holding primary whsec_* secret")
	secondaryEnv := fs.String("secondary-secret-env", "PAYMOS_WEBHOOK_SECONDARY_SECRET", "Optional environment variable holding secondary whsec_* secret")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode := strings.ToLower(strings.TrimSpace(*envMode))
	if mode != "live" && mode != "sandbox" {
		_, _ = fmt.Fprintln(stderr, `invalid -env: must be "live" or "sandbox"`)
		return 2
	}
	expectedTest := mode == "sandbox"

	secret := []byte(os.Getenv(*secretEnv))
	defer paymosjsonfeed.ZeroBytes(secret)
	secondary := []byte(os.Getenv(*secondaryEnv))
	defer paymosjsonfeed.ZeroBytes(secondary)

	if err := paymosjsonfeed.ValidateWebhookSecretBytes(secret); err != nil {
		_, _ = fmt.Fprintf(stderr, "invalid primary webhook secret in %s\n", paymosjsonfeed.SanitizeForDisplay(*secretEnv))
		return 2
	}

	store, err := paymosjsonfeed.NewPaymosFeedStore(paymosjsonfeed.FeedStoreConfig{
		Title:                *title,
		HomePageURL:          *homeURL,
		FeedURL:              *feedURL,
		MaxItemsPerPartition: *maxItems,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "store configuration error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 2
	}

	whHandler, err := paymosjsonfeed.NewWebhookHandler(paymosjsonfeed.WebhookHandlerConfig{
		Secret:          secret,
		SecondarySecret: secondary,
		FeedStore:       store,
		ExpectedIsTest:  &expectedTest,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "webhook handler error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 2
	}
	defer whHandler.Close()

	feedHandler, err := paymosjsonfeed.NewFeedHandler(paymosjsonfeed.FeedHandlerConfig{
		Store:       store,
		Environment: mode,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "feed handler error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 2
	}

	mux := http.NewServeMux()
	mux.Handle("/webhooks/paymos", whHandler)
	mux.Handle("/feed.json", feedHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			paymosjsonfeed.WriteProblemDetails(w,
				paymosjsonfeed.NewProblemDetails(http.StatusMethodNotAllowed, "method_not_allowed", "Method Not Allowed", "Only GET and HEAD are allowed."),
				map[string]string{"Allow": "GET, HEAD"},
			)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		}
	})

	srv := paymosjsonfeed.NewHardenedHTTPServer(*addr, mux)
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-sigCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	_, _ = fmt.Fprintf(stdout, "paymos-jsonfeed %s listening on %s (env=%s)\n", paymosjsonfeed.Version, *addr, mode)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		_, _ = fmt.Fprintf(stderr, "server error: %s\n", paymosjsonfeed.SanitizeForDisplay(err.Error()))
		return 1
	}
	return 0
}

func readInputFileOrStdin(path string, stdin io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return paymosjsonfeed.ReadBoundedBody(stdin, paymosjsonfeed.MaxPayloadBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return paymosjsonfeed.ReadBoundedBody(f, paymosjsonfeed.MaxPayloadBytes)
}
