package telemetry

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestRenderForensicHTML_XSSEscaping(t *testing.T) {
	payload := `<script>alert(1)</script>`
	imgPayload := `"><img src=x onerror=alert(2)>`
	in := ForensicReportInput{
		Title:          payload + " report",
		RunID:          "run-" + imgPayload,
		PointA:         "pt_a_" + payload,
		PointB:         "pt_b_" + imgPayload,
		FailurePointID: "pt_fail_" + payload,
		AttachCmd:      `kiln attach pt_fail ` + imgPayload,
		KernelRelease:  "7.0.0-" + payload,
		GeneratedAt:    "2026-12-25T11:20:00Z",
		EBPFActive:     true,
		BPFProgIDs:     []uint32{11, 22},
		EBPFError:      "warn: " + payload,
		TotalEvents:    2,
		Events: []ForensicEvent{
			{
				Seq:         1,
				TimestampNS: 1_000_000,
				PID:         123,
				TGID:        123,
				Kind:        "EXECVE",
				Comm:        payload,
				Target:      "/bin/sh " + imgPayload,
				Port:        0,
				ReturnCode:  0,
			},
			{
				Seq:         2,
				TimestampNS: 2_000_000,
				PID:         124,
				TGID:        123,
				Kind:        "CONNECT_RESULT",
				Comm:        `ordersvc' onclick='alert(4)`,
				Target:      "169.254.169.254 " + payload,
				Port:        443,
				ReturnCode:  -111,
			},
		},
		FileChanges: []ForensicFileChange{
			{
				Status: "MODIFIED",
				Path:   "/etc/app/" + payload,
				HashA:  "aaaa" + imgPayload,
				HashB:  "bbbb" + payload,
			},
		},
		HealthA: "ok " + payload,
		HealthB: "fail " + imgPayload,
		Notes:   []string{"note " + payload},
	}

	out, err := RenderForensicHTML(in)
	if err != nil {
		t.Fatalf("RenderForensicHTML failed: %v", err)
	}

	forbiddenRaw := []string{
		`<script>alert(1)</script>`,
		`<img src=x`,
		`ZgotmplZ`,
	}
	for _, bad := range forbiddenRaw {
		if strings.Contains(out, bad) {
			t.Errorf("rendered HTML contains unescaped/unsafe substring %q", bad)
		}
	}

	// Strip quoted attribute values before checking for injected inline event handler attributes.
	tagRe := regexp.MustCompile(`(?is)<[a-z][^>]*>`)
	quotedValRe := regexp.MustCompile(`"[^"]*"|'[^']*'`)
	handlerAttrRe := regexp.MustCompile(`(?i)\bon(?:error|click)\s*=`)
	for _, tag := range tagRe.FindAllString(out, -1) {
		stripped := quotedValRe.ReplaceAllString(tag, `""`)
		if handlerAttrRe.MatchString(stripped) {
			t.Errorf("found injected inline event handler attribute in HTML tag: %q", tag)
		}
	}

	if !strings.Contains(out, `&lt;script&gt;alert(1)&lt;/script&gt;`) {
		t.Errorf("expected HTML-escaped script payload to be preserved in output")
	}
	if !strings.Contains(out, `&lt;img src=x onerror=alert(2)&gt;`) {
		t.Errorf("expected HTML-escaped img payload to be preserved in output")
	}
	if !strings.Contains(out, `&#34;&gt;&lt;img src=x onerror=alert(2)&gt;`) {
		t.Errorf("expected quote-escaped img payload in attribute context")
	}

	// Ensure inline script avoids dangerous DOM sinks.
	scriptRe := regexp.MustCompile(`(?s)<script\b[^>]*>(.*?)</script>`)
	scripts := scriptRe.FindAllStringSubmatch(out, -1)
	if len(scripts) != 1 {
		t.Fatalf("expected exactly 1 inline <script> block, got %d", len(scripts))
	}
	for _, sink := range []string{"innerHTML", "outerHTML", "document.write", "eval("} {
		if strings.Contains(scripts[0][1], sink) {
			t.Errorf("inline script contains forbidden sink %q", sink)
		}
	}
}

func TestRenderForensicHTML_RequiredSectionsAndNoExternalAssets(t *testing.T) {
	in := ForensicReportInput{
		Title:          "Order Service Checkout Failure",
		RunID:          "run_20261225_01",
		PointA:         "pt_base_abc123",
		PointB:         "pt_fail_def456",
		FailurePointID: "pt_fail_def456",
		AttachCmd:      "kiln attach pt_fail_def456",
		KernelRelease:  "7.0.0-1024-azure",
		GeneratedAt:    "2026-12-25T11:20:00Z",
		EBPFActive:     true,
		BPFProgIDs:     []uint32{42, 87},
		TotalEvents:    4,
		DroppedEvents:  1,
		CoWSummary: &CoWSummary{
			ShardCount: 4,
			TotalRSSKB: 181248, // 177.0 MiB
			TotalPSSKB: 57344,  // 56.0 MiB
			SavedKB:    123904, // 121.0 MiB
			DedupRatio: 3.16,
		},
		FileChanges: []ForensicFileChange{
			{Status: "ADDED", Path: "/var/lib/ordersvc/crash.dump", HashA: "", HashB: "11112222333344445555"},
			{Status: "MODIFIED", Path: "/etc/ordersvc/config.toml", HashA: "aaaabbbbccccddddeeee", HashB: "99998888777766665555"},
			{Status: "REMOVED", Path: "/var/run/ordersvc.lock", HashA: "deadbeefcafebabe0001", HashB: ""},
		},
		Events: []ForensicEvent{
			{Seq: 1, TimestampNS: 100_000_000, PID: 501, TGID: 501, Kind: "EXECVE", Comm: "ordersvc", Target: "/usr/local/bin/ordersvc", ReturnCode: 0},
			{Seq: 2, TimestampNS: 101_500_000, PID: 501, TGID: 501, Kind: "FILE_WRITE", Comm: "ordersvc", Target: "/etc/ordersvc/config.toml", ReturnCode: 128},
			{Seq: 3, TimestampNS: 103_200_000, PID: 501, TGID: 501, Kind: "CONNECT_RESULT", Comm: "ordersvc", Target: "169.254.169.254", Port: 443, ReturnCode: -111},
			{Seq: 4, TimestampNS: 104_900_000, PID: 501, TGID: 501, Kind: "SIGNAL", Comm: "ordersvc", Target: "self", Signal: 6},
		},
		HealthA: "200 OK (pg=ready valkey=ready)",
		HealthB: "503 FAIL (ordersvc aborted)",
		Notes:   []string{"Blocked egress triggered retry storm prior to abort."},
	}

	out, err := RenderForensicHTML(in)
	if err != nil {
		t.Fatalf("RenderForensicHTML failed: %v", err)
	}

	required := []string{
		"kiln attach pt_fail_def456",
		"pt_fail_def456",
		"#42",
		"#87",
		"7.0.0-1024-azure",
		"CONNECT_RESULT",
		"-111",
		"ECONNREFUSED",
		"SIGABRT",
		"ADDED",
		"MODIFIED",
		"REMOVED",
		`data-filter="ALL"`,
		`data-filter="EXECVE"`,
		`data-filter="FILE_WRITE"`,
		`data-filter="CONNECT"`,
		`data-filter="SIGNAL"`,
		"177.0 MiB",
		"56.0 MiB",
		"3.16x",
		"200 OK (pg=ready valkey=ready)",
		"503 FAIL (ordersvc aborted)",
		"Blocked egress triggered retry storm prior to abort.",
	}
	for _, want := range required {
		if !strings.Contains(out, want) {
			t.Errorf("expected rendered HTML to contain %q", want)
		}
	}

	// Verify zero external CDN/assets in <link>, <script>, <img>, <iframe>, <source>, or CSS url().
	externalTagRe := regexp.MustCompile(`(?is)<(?:link|script|img|iframe|source)\b[^>]*\b(?:src|href)\s*=\s*["']?(?:https?:)?//`)
	if loc := externalTagRe.FindString(out); loc != "" {
		t.Errorf("found external asset URL in HTML tag: %q", loc)
	}
	if strings.Contains(out, "http://") || strings.Contains(out, "https://") {
		t.Errorf("expected zero http:// or https:// references in self-contained forensic HTML")
	}
	cssURLRe := regexp.MustCompile(`(?i)url\(`)
	if cssURLRe.MatchString(out) {
		t.Errorf("expected zero CSS url() references in self-contained forensic HTML")
	}
	if strings.Contains(out, "ZgotmplZ") {
		t.Errorf("html/template emitted ZgotmplZ sentinel indicating broken dynamic style/attribute")
	}
}

func TestRenderForensicHTML_EmptyAndInactiveEBPF(t *testing.T) {
	out, err := RenderForensicHTML(ForensicReportInput{
		EBPFActive: false,
		EBPFError:  "CAP_BPF unavailable in nested container",
	})
	if err != nil {
		t.Fatalf("RenderForensicHTML failed: %v", err)
	}
	for _, want := range []string{
		"INACTIVE",
		"CAP_BPF unavailable in nested container",
		"No file differences recorded",
		"No eBPF events captured",
		"Top Kernel Anomalies",
		"No blocked connects, fatal signals, or file diffs detected.",
		"CLEAN",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in empty/inactive report", want)
		}
	}
	if strings.Contains(out, "Health Comparison · Point A vs Point B") {
		t.Errorf("empty health boxes should be replaced by Top Kernel Anomalies card")
	}
	if strings.Contains(out, "ZgotmplZ") {
		t.Errorf("unexpected ZgotmplZ in output")
	}
}

func TestRenderForensicHTML_EmptyHealthShowsTopAnomaliesAndEscapes(t *testing.T) {
	xss := `<script>alert("anom")</script>`
	out, err := RenderForensicHTML(ForensicReportInput{
		Title:         "Empty Health Fallback",
		PointA:        "pnt_a",
		PointB:        "pnt_b",
		EBPFActive:    true,
		BPFProgIDs:    []uint32{2, 3, 4},
		KernelRelease: "6.18.66",
		Events: []ForensicEvent{
			{Seq: 10, TimestampNS: 1_000_000, PID: 65, TGID: 63, Kind: "KILL", Comm: "kiln-guest", Signal: 23},
			{Seq: 11, TimestampNS: 2_000_000, PID: 0, TGID: 0, Kind: "SIGNAL", Comm: "swapper/0", Signal: 14},
			{Seq: 12, TimestampNS: 3_000_000, PID: 78, TGID: 78, Kind: "CONNECT_RESULT", Comm: "wget", Target: "1.1.1.1", Port: 80, ReturnCode: -512},
			{Seq: 15, TimestampNS: 4_000_000, PID: 81, TGID: 81, Kind: "KILL", Comm: "sh-" + xss, Signal: 6},
			{Seq: 16, TimestampNS: 5_000_000, PID: 81, TGID: 81, Kind: "SIGNAL", Comm: "sh", Signal: 6},
		},
		FileChanges: []ForensicFileChange{
			{Status: "ADDED", Path: "/workspace/corrupt.dat", HashB: "a42f7603516be1198a23a82cb8448bb13559703525e218155c72f09bd81a237f"},
		},
	})
	if err != nil {
		t.Fatalf("RenderForensicHTML failed: %v", err)
	}

	if strings.Contains(out, "Health Comparison · Point A vs Point B") {
		t.Errorf("expected Health Comparison to be hidden when HealthA and HealthB are empty")
	}
	if strings.Contains(out, xss) {
		t.Errorf("unescaped XSS payload leaked into anomaly card")
	}
	for _, want := range []string{
		"Top Kernel Anomalies",
		"BLOCKED",
		"1.1.1.1:80",
		"-512 (ERESTARTSYS)",
		"SIGABRT",
		"/workspace/corrupt.dat",
		"a42f7603516b",
		"of 4 SIG/KILL",
		"SIGURG/SIGALRM",
		"&lt;script&gt;alert(&#34;anom&#34;)&lt;/script&gt;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in rendered empty-health forensic HTML", want)
		}
	}
	if strings.Contains(out, "http://") || strings.Contains(out, "https://") {
		t.Errorf("unexpected external URL in rendered HTML")
	}
}

func TestRenderForensicPRComment(t *testing.T) {
	events := make([]ForensicEvent, 0, 15)
	for i := 1; i <= 15; i++ {
		events = append(events, ForensicEvent{
			Seq:         uint64(i),
			TimestampNS: uint64(i) * 1_000_000,
			PID:         uint32(100 + i),
			TGID:        100,
			Kind:        "CONNECT_RESULT",
			Comm:        "bad|comm`name",
			Target:      fmt.Sprintf("10.0.0.%d|x`y", i),
			Port:        443,
			ReturnCode:  -111,
		})
	}
	events = append(events, ForensicEvent{
		Seq:         99,
		TimestampNS: 20_000_000,
		PID:         200,
		TGID:        200,
		Kind:        "SIGNAL",
		Comm:        "ordersvc",
		Target:      "self",
		Signal:      6,
	})

	md := RenderForensicPRComment(ForensicReportInput{
		Title:          "Checkout regression | PR #42 `wip`",
		RunID:          "run_pr42",
		PointA:         "pt_a",
		PointB:         "pt_b",
		FailurePointID: "pt_fail_99",
		AttachCmd:      "kiln attach pt_fail_99",
		KernelRelease:  "7.0.0-1024-azure",
		EBPFActive:     true,
		BPFProgIDs:     []uint32{12, 34},
		TotalEvents:    uint64(len(events)),
		DroppedEvents:  0,
		Events:         events,
		FileChanges: []ForensicFileChange{
			{Status: "ADDED", Path: "/tmp/a"},
			{Status: "MODIFIED", Path: "/etc/b"},
		},
		HealthA: "ok|ready",
		HealthB: "fail`503",
	})

	for _, want := range []string{
		"FROZEN · FAILURE POINT",
		"pt_fail_99",
		"```bash\nkiln attach pt_fail_99\n```",
		"| File changes | 2 total (1 added, 1 modified, 0 removed) |",
		"progs: 12, 34",
		"| Blocked connects | 15 |",
		"| Fatal signals | 1 |",
		`bad\|comm\` + "`name",
		`ok\|ready`,
		"fail\\`503",
		"SIGABRT",
		"kiln-forensic-report.html",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("expected PR comment to contain %q\n--- got ---\n%s", want, md)
		}
	}

	// Ensure anomaly list is capped at exactly 10 bullet lines.
	anomalySection := strings.Split(md, "**Top anomalies:**\n\n")
	if len(anomalySection) != 2 {
		t.Fatalf("missing top anomalies section")
	}
	bullets := 0
	for _, line := range strings.Split(anomalySection[1], "\n") {
		if strings.HasPrefix(line, "- ") {
			bullets++
		} else if strings.HasPrefix(line, "> ") {
			break
		}
	}
	if bullets != 10 {
		t.Errorf("expected top anomalies capped at 10, got %d", bullets)
	}

	// Verify table row pipe count consistency (ignore escaped \|).
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		unescaped := strings.ReplaceAll(line, `\|`, "")
		if count := strings.Count(unescaped, "|"); count != 3 {
			t.Errorf("table row has %d unescaped pipes (want 3): %q", count, line)
		}
	}
}
