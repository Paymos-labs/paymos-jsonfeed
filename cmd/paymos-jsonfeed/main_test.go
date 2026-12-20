package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	paymosjsonfeed "github.com/Paymos-labs/paymos-jsonfeed"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), paymosjsonfeed.Version) {
		t.Fatalf("version output missing %s: %q", paymosjsonfeed.Version, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "validate-feed") || !strings.Contains(out.String(), "verify-webhook") {
		t.Fatalf("help output incomplete: %s", out.String())
	}
}

func TestCLIValidateFeed(t *testing.T) {
	validJSON := `{"version":"https://jsonfeed.org/version/1.1","title":"CLI Test Feed","items":[{"id":"1","content_text":"hello"}]}`
	var out, errBuf bytes.Buffer
	code := run([]string{"validate-feed"}, strings.NewReader(validJSON), &out, &errBuf)
	if code != 0 {
		t.Fatalf("validate-feed valid failed: code=%d stderr=%s", code, errBuf.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res["valid"] != true {
		t.Fatalf("unexpected validate-feed output: %s", out.String())
	}

	// Invalid feed (javascript: URL) MUST fail with exit 1.
	badJSON := `{"version":"https://jsonfeed.org/version/1.1","title":"Bad","home_page_url":"javascript:alert(1)","items":[]}`
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate-feed"}, strings.NewReader(badJSON), &out, &errBuf); code != 1 {
		t.Fatalf("validate-feed bad URL expected exit 1, got %d", code)
	}
}

func TestCLIVerifyWebhookPrimaryAndSecondary(t *testing.T) {
	t.Setenv("TEST_CLI_WH_SECRET", "whsec_cli1")
	t.Setenv("TEST_CLI_WH_SEC2", "whsec_cli2")

	rawBody := `{"event_id":"evt_cli1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_cli1","status":"paid","is_test":false}}`
	sig, err := paymosjsonfeed.BuildWebhookSignatureHeader("whsec_cli2", 1700000000, []byte(rawBody))
	if err != nil {
		t.Fatalf("BuildWebhookSignatureHeader: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := run(
		[]string{
			"verify-webhook",
			"-signature", sig,
			"-secret-env", "TEST_CLI_WH_SECRET",
			"-secondary-secret-env", "TEST_CLI_WH_SEC2",
			"-now", "1700000000",
		},
		strings.NewReader(rawBody),
		&out,
		&errBuf,
	)
	if code != 0 {
		t.Fatalf("verify-webhook failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"matched_secret":"secondary"`) || !strings.Contains(out.String(), `"inv_cli1"`) {
		t.Fatalf("unexpected verify-webhook output: %s", out.String())
	}

	// Tampered signature MUST exit 1.
	out.Reset()
	errBuf.Reset()
	badCode := run(
		[]string{
			"verify-webhook",
			"-signature", "t=1700000000,v1=" + strings.Repeat("0", 64),
			"-secret-env", "TEST_CLI_WH_SECRET",
			"-now", "1700000000",
		},
		strings.NewReader(rawBody),
		&out,
		&errBuf,
	)
	if badCode != 1 {
		t.Fatalf("expected exit 1 on bad signature, got %d", badCode)
	}
}

func TestCLIServeRejectsInvalidEnvAndMissingSecret(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"serve", "-env", "invalid"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid -env, got %d", code)
	}
	t.Setenv("TEST_EMPTY_WH", "")
	if code := run([]string{"serve", "-secret-env", "TEST_EMPTY_WH"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing webhook secret, got %d", code)
	}
}
