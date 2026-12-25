package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	"github.com/kabirrajsingh/kiln/internal/pipeline"
)

func TestEvaluateFlightLogBaselineSubtraction(t *testing.T) {
	cfg := pipeline.PolicyConfig{
		Enabled:               true,
		AllowedExecPrefixes:   []string{"/usr/local/bin/app"},
		AllowedWritePrefixes:  []string{"/workspace/"},
		DenyUnexpectedConnect: true,
		AllowedConnectCIDRs:   []string{"127.0.0.0/8"},
		DenyFatalSignals:      true,
	}

	baseline := []*guestv1.FlightEvent{
		{Seq: 1, Kind: "execve", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Seq: 2, Kind: "FILE_WRITE", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Seq: 3, Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Seq: 4, Kind: "SIGNAL", Comm: "kiln-guest", Signal: 15},
	}

	// Exact boot noise repeated should pass with zero net-new events.
	cleanAfter := []*guestv1.FlightEvent{
		{Seq: 10, Kind: "EXECVE", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Seq: 11, Kind: "file_write", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Seq: 12, Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Seq: 13, Kind: "KILL", Comm: "kiln-guest", Signal: 15},
	}
	// Note KILL != SIGNAL in kind key, so replace #13 with SIGNAL first for clean check.
	cleanAfter[3].Kind = "SIGNAL"

	verdict := EvaluateFlightLog(cfg, baseline, cleanAfter)
	if !verdict.Passed {
		t.Fatalf("expected clean post log to pass, got violations: %+v", verdict.Violations)
	}
	if verdict.BaselineCount != 4 || verdict.PostCount != 4 || verdict.NetNewCount != 0 {
		t.Fatalf("unexpected counts: %+v", verdict)
	}

	// A second occurrence beyond baseline count MUST be treated as net-new and flagged.
	withExtra := append([]*guestv1.FlightEvent(nil), cleanAfter...)
	withExtra = append(withExtra, &guestv1.FlightEvent{
		Seq: 14, Kind: "EXECVE", Comm: "sh", PathOrAddr: "/sbin/virtax-init",
	})
	verdict2 := EvaluateFlightLog(cfg, baseline, withExtra)
	if verdict2.Passed {
		t.Fatalf("expected extra EXECVE beyond baseline multiset to fail")
	}
	if verdict2.NetNewCount != 1 || len(verdict2.Violations) != 1 {
		t.Fatalf("expected 1 net-new violation, got %+v", verdict2)
	}
	if verdict2.Violations[0].Rule != "unexpected_exec" || verdict2.Violations[0].Severity != "high" {
		t.Fatalf("unexpected violation: %+v", verdict2.Violations[0])
	}
}

func TestEvaluateFlightLogAllRules(t *testing.T) {
	cfg := pipeline.PolicyConfig{
		Enabled:               true,
		AllowedExecPrefixes:   []string{"/usr/bin/", "/workspace/bin/"},
		AllowedWritePrefixes:  []string{"/workspace/", "/tmp/"},
		DenyUnexpectedConnect: true,
		AllowedConnectCIDRs:   []string{"127.0.0.0/8", "10.0.0.0/8", "2001:db8::/32"},
		DenyFatalSignals:      true,
	}

	after := []*guestv1.FlightEvent{
		// Allowed events.
		{Seq: 1, Kind: "EXECVE", Comm: "go", PathOrAddr: "/usr/bin/go"},
		{Seq: 2, Kind: "FILE_WRITE", Comm: "go", PathOrAddr: "/workspace/out.bin"},
		{Seq: 3, Kind: "CONNECT_ATTEMPT", Comm: "app", PathOrAddr: "127.0.0.1", Port: 8080},
		{Seq: 4, Kind: "CONNECT_RESULT", Comm: "app", PathOrAddr: "10.42.0.5", Port: 443},
		{Seq: 5, Kind: "CONNECT_RESULT", Comm: "app", PathOrAddr: "2001:db8::1", Port: 443},
		{Seq: 6, Kind: "CONNECT_ATTEMPT", Comm: "app", PathOrAddr: "::ffff:127.0.0.1", Port: 8080},
		{Seq: 7, Kind: "CONNECT_ATTEMPT", Comm: "app", PathOrAddr: "not-an-ip", Port: 80},
		{Seq: 8, Kind: "CONNECT_ATTEMPT", Comm: "app", PathOrAddr: "", Port: 80},
		{Seq: 9, Kind: "SIGNAL", Comm: "go", Signal: 23}, // SIGURG noise must be ignored
		{Seq: 10, Kind: "KILL", Comm: "go", Signal: 0},   // signal 0 probe must be ignored
		{Seq: 11, Kind: "EXECVE", Comm: "empty", PathOrAddr: ""},
		{Seq: 12, Kind: "FILE_WRITE", Comm: "empty", PathOrAddr: ""},

		// Violations.
		{Seq: 20, Kind: "EXECVE", Comm: "sh", PathOrAddr: "/bin/curl"},
		{Seq: 21, Kind: "FILE_WRITE", Comm: "sh", PathOrAddr: "/etc/passwd"},
		{Seq: 22, Kind: "CONNECT_ATTEMPT", Comm: "curl", PathOrAddr: "93.184.216.34", Port: 443},
		{Seq: 23, Kind: "CONNECT_RESULT", Comm: "curl", PathOrAddr: "2606:2800:220:1:248:1893:25c8:1946", Port: 443},
		{Seq: 24, Kind: "SIGNAL", Comm: "app", Signal: 6}, // SIGABRT
		{Seq: 25, Kind: "KILL", Comm: "app", Signal: 11},  // SIGSEGV
	}

	verdict := EvaluateFlightLog(cfg, nil, after)
	if verdict.Passed {
		t.Fatalf("expected verdict to fail")
	}
	if verdict.NetNewCount != len(after) {
		t.Fatalf("NetNewCount = %d, want %d", verdict.NetNewCount, len(after))
	}

	want := []struct {
		seq      uint64
		rule     string
		severity string
	}{
		{20, "unexpected_exec", "high"},
		{21, "unauthorized_write", "high"},
		{22, "unauthorized_connect", "critical"},
		{23, "unauthorized_connect", "critical"},
		{24, "fatal_signal", "high"},
		{25, "fatal_signal", "high"},
	}
	if len(verdict.Violations) != len(want) {
		t.Fatalf("got %d violations (%+v), want %d", len(verdict.Violations), verdict.Violations, len(want))
	}
	for i, w := range want {
		got := verdict.Violations[i]
		if got.EventSeq != w.seq || got.Rule != w.rule || got.Severity != w.severity {
			t.Errorf("violation[%d] = %+v, want seq=%d rule=%s severity=%s", i, got, w.seq, w.rule, w.severity)
		}
	}
}

func TestCheckReproducibleArtifacts(t *testing.T) {
	// Empty input.
	ok, shared, divs := CheckReproducibleArtifacts(nil)
	if !ok || shared != nil || divs != nil {
		t.Fatalf("empty input: got ok=%v shared=%v divs=%v", ok, shared, divs)
	}

	// Identical across 4 shards.
	four := map[int]map[string]string{
		3: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		1: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		0: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		2: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
	}
	ok, shared, divs = CheckReproducibleArtifacts(four)
	if !ok || len(divs) != 0 {
		t.Fatalf("expected reproducible 4-shard artifacts, got ok=%v divs=%v", ok, divs)
	}
	wantShared := map[string]string{"bin/app": "aaa", "dist/pkg.tar": "bbb"}
	if !reflect.DeepEqual(shared, wantShared) {
		t.Fatalf("shared = %v, want %v", shared, wantShared)
	}

	// Single hash mismatch on shard 2.
	mismatch := map[int]map[string]string{
		0: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		1: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		2: {"bin/app": "aac", "dist/pkg.tar": "bbb"},
	}
	ok, shared, divs = CheckReproducibleArtifacts(mismatch)
	if ok {
		t.Fatalf("expected hash mismatch to fail reproducibility")
	}
	if len(divs) != 1 || !strings.Contains(divs[0], "bin/app") || !strings.Contains(divs[0], "shard 2") {
		t.Fatalf("unexpected divergences: %v", divs)
	}
	if !reflect.DeepEqual(shared, map[string]string{"dist/pkg.tar": "bbb"}) {
		t.Fatalf("expected matching artifact in shared, got %v", shared)
	}

	// Missing path on shard 1 and extra path on shard 2.
	missing := map[int]map[string]string{
		0: {"bin/app": "aaa", "dist/pkg.tar": "bbb"},
		1: {"bin/app": "aaa"},
		2: {"bin/app": "aaa", "dist/pkg.tar": "bbb", "extra.log": "ccc"},
	}
	ok, shared, divs = CheckReproducibleArtifacts(missing)
	if ok {
		t.Fatalf("expected missing/extra paths to fail reproducibility")
	}
	if len(divs) != 2 {
		t.Fatalf("expected 2 divergences, got %v", divs)
	}
	if !reflect.DeepEqual(shared, map[string]string{"bin/app": "aaa"}) {
		t.Fatalf("expected only bin/app in shared, got %v", shared)
	}
}

func TestBuildAndVerifyAttestation(t *testing.T) {
	key := []byte("super-secret-kiln-signing-key")
	wrongKey := []byte("different-signing-key")

	base := SupplyChainAttestation{
		RunID:                 "run-123",
		Project:               "demo",
		StageMerkleKeys:       map[string]string{"deps": "abc", "build": "def"},
		BasePointID:           "pt-001",
		KernelRelease:         "6.12.0-virtax",
		BPFProgIDs:            []uint32{11, 22},
		PolicyEnforced:        true,
		PolicyPassed:          true,
		ArtifactsReproducible: true,
		ReproducibleArtifacts: map[string]string{"bin/app": "deadbeef"},
		ProvenanceChainHead:   "chain-head-99",
		Shards: []ShardAttestation{
			{
				Index:          0,
				MachineID:      "vm-0",
				Status:         "passed",
				PolicyPassed:   true,
				ViolationCount: 0,
				Artifacts:      map[string]string{"bin/app": "deadbeef"},
				BPFProgIDs:     []uint32{11},
			},
		},
	}

	if _, err := BuildSignedAttestation(base, nil); err == nil {
		t.Fatalf("expected empty signing key to be rejected")
	}

	signed, err := BuildSignedAttestation(base, key)
	if err != nil {
		t.Fatalf("BuildSignedAttestation: %v", err)
	}
	if signed.Version != AttestationVersion {
		t.Fatalf("Version = %q, want %q", signed.Version, AttestationVersion)
	}
	if signed.GeneratedAt == "" || signed.StatementSHA256 == "" || signed.HMACSHA256 == "" {
		t.Fatalf("expected populated metadata and signatures: %+v", signed)
	}

	if err := VerifyAttestation(signed, key); err != nil {
		t.Fatalf("VerifyAttestation valid: %v", err)
	}
	if err := VerifyAttestation(signed, nil); err == nil {
		t.Fatalf("expected empty verify key to fail")
	}
	if err := VerifyAttestation(signed, wrongKey); err == nil {
		t.Fatalf("expected wrong key to fail verification")
	}

	noSHA := signed
	noSHA.StatementSHA256 = ""
	if err := VerifyAttestation(noSHA, key); err == nil {
		t.Fatalf("expected missing statement_sha256 to fail verification")
	}

	noHMAC := signed
	noHMAC.HMACSHA256 = ""
	if err := VerifyAttestation(noHMAC, key); err == nil {
		t.Fatalf("expected missing hmac_sha256 to fail verification")
	}

	// Single-field tamper must fail both digest and signature checks.
	tampered := signed
	tampered.PolicyPassed = false
	if err := VerifyAttestation(tampered, key); err == nil {
		t.Fatalf("expected tampered PolicyPassed to fail verification")
	}

	tamperedDigest := signed
	tamperedDigest.StatementSHA256 = strings.Repeat("0", 64)
	if err := VerifyAttestation(tamperedDigest, key); err == nil {
		t.Fatalf("expected tampered statement_sha256 to fail verification")
	}
}

func TestPipelinePolicyConfigValidation(t *testing.T) {
	base := `
[project]
name = "demo"

[cluster]
base_image = "ubuntu:24.04"
cpus = 2
memory = "1GiB"

[[stages]]
name = "build"
command = "go build ./..."

[shards]
count = 2
split_strategy = "env"
command_template = "go test ./..."
`
	cases := []struct {
		name    string
		extra   string
		wantErr string
	}{
		{
			name: "valid enabled policy",
			extra: `
[policy]
enabled = true
enforce = true
allowed_exec_prefixes = ["/usr/bin/"]
allowed_write_prefixes = ["/workspace/"]
deny_unexpected_connect = true
allowed_connect_cidrs = ["127.0.0.0/8", "10.0.0.0/8"]
deny_fatal_signals = true
collect_artifacts = ["/workspace/out.bin"]
require_reproducible_artifacts = true
`,
		},
		{
			name: "invalid cidr",
			extra: `
[policy]
enabled = true
allowed_connect_cidrs = ["not-a-cidr"]
`,
			wantErr: "policy.allowed_connect_cidrs[0]",
		},
		{
			name: "blank exec prefix",
			extra: `
[policy]
enabled = true
allowed_exec_prefixes = ["   "]
`,
			wantErr: "policy.allowed_exec_prefixes[0]",
		},
		{
			name: "blank write prefix",
			extra: `
[policy]
enabled = true
allowed_write_prefixes = [""]
`,
			wantErr: "policy.allowed_write_prefixes[0]",
		},
		{
			name: "blank collect artifact",
			extra: `
[policy]
enabled = true
collect_artifacts = ["\t"]
`,
			wantErr: "policy.collect_artifacts[0]",
		},
		{
			name: "disabled ignores invalid entries",
			extra: `
[policy]
enabled = false
allowed_connect_cidrs = ["invalid"]
allowed_exec_prefixes = [""]
`,
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".toml")
			if err := os.WriteFile(path, []byte(base+tc.extra), 0o644); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, err := pipeline.Load(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err=%v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
