package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

	// Sequenced mode: evaluation is strictly gated on Seq > maxBaseSeq so replaying
	// a baseline event post-step CANNOT evade policy via multiset subtraction.
	seqBaseline := []*guestv1.FlightEvent{
		{Seq: 1, Kind: "execve", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Seq: 2, Kind: "FILE_WRITE", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Seq: 3, Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Seq: 4, Kind: "SIGNAL", Comm: "kiln-guest", Signal: 15},
	}
	seqRetainedOnly := []*guestv1.FlightEvent{
		{Seq: 1, Kind: "EXECVE", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Seq: 2, Kind: "FILE_WRITE", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Seq: 3, Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Seq: 4, Kind: "SIGNAL", Comm: "kiln-guest", Signal: 15},
	}
	vClean := EvaluateFlightLog(cfg, seqBaseline, seqRetainedOnly)
	if !vClean.Passed || vClean.NetNewCount != 0 {
		t.Fatalf("expected retained baseline seq<=4 to pass with 0 net-new, got %+v", vClean)
	}

	seqWithReplay := append([]*guestv1.FlightEvent(nil), seqRetainedOnly...)
	seqWithReplay = append(seqWithReplay, &guestv1.FlightEvent{
		Seq: 5, Kind: "EXECVE", Comm: "sh", PathOrAddr: "/sbin/virtax-init",
	})
	vReplay := EvaluateFlightLog(cfg, seqBaseline, seqWithReplay)
	if vReplay.Passed || vReplay.NetNewCount != 1 || len(vReplay.Violations) != 1 {
		t.Fatalf("expected seq=5 replay of baseline EXECVE to fail, got %+v", vReplay)
	}
	if vReplay.Violations[0].Rule != "unexpected_exec" || vReplay.Violations[0].EventSeq != 5 {
		t.Fatalf("unexpected violation: %+v", vReplay.Violations[0])
	}

	// Legacy zero-seq synthetic events fall back to multiset subtraction.
	zeroBaseline := []*guestv1.FlightEvent{
		{Kind: "execve", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Kind: "FILE_WRITE", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Kind: "SIGNAL", Comm: "kiln-guest", Signal: 15},
	}
	zeroCleanAfter := []*guestv1.FlightEvent{
		{Kind: "EXECVE", Comm: "virtax-init", PathOrAddr: "/sbin/virtax-init"},
		{Kind: "file_write", Comm: "tokio-rt-worker", PathOrAddr: "/run/virtax.sock"},
		{Kind: "CONNECT_ATTEMPT", Comm: "kiln-guest", PathOrAddr: "169.254.169.254", Port: 80},
		{Kind: "SIGNAL", Comm: "kiln-guest", Signal: 15},
	}
	verdict := EvaluateFlightLog(cfg, zeroBaseline, zeroCleanAfter)
	if !verdict.Passed {
		t.Fatalf("expected clean zero-seq post log to pass, got violations: %+v", verdict.Violations)
	}
	if verdict.BaselineCount != 4 || verdict.PostCount != 4 || verdict.NetNewCount != 0 {
		t.Fatalf("unexpected counts: %+v", verdict)
	}

	withExtra := append([]*guestv1.FlightEvent(nil), zeroCleanAfter...)
	withExtra = append(withExtra, &guestv1.FlightEvent{
		Kind: "EXECVE", Comm: "sh", PathOrAddr: "/sbin/virtax-init",
	})
	verdict2 := EvaluateFlightLog(cfg, zeroBaseline, withExtra)
	if verdict2.Passed || verdict2.NetNewCount != 1 || len(verdict2.Violations) != 1 {
		t.Fatalf("expected extra zero-seq EXECVE beyond baseline multiset to fail, got %+v", verdict2)
	}
}

func TestEvaluateFlightLogPathCanonicalizationAndTraversal(t *testing.T) {
	cfg := pipeline.PolicyConfig{
		Enabled:              true,
		AllowedExecPrefixes:  []string{"/bin", "/usr/local/bin/app"},
		AllowedWritePrefixes: []string{"/workspace/", "/tmp/out"},
	}

	events := []*guestv1.FlightEvent{
		// Allowed.
		{Seq: 1, Kind: "EXECVE", PathOrAddr: "/bin/sh"},
		{Seq: 2, Kind: "EXECVE", PathOrAddr: "/usr/local/bin/app"},
		{Seq: 3, Kind: "FILE_WRITE", PathOrAddr: "/workspace/build/out.bin"},
		{Seq: 4, Kind: "FILE_WRITE", PathOrAddr: "/workspace//nested/file.txt"},
		{Seq: 5, Kind: "FILE_WRITE", PathOrAddr: "/tmp/out"},

		// Rejected traversal, relative, and boundary-prefix mismatches.
		{Seq: 10, Kind: "EXECVE", PathOrAddr: "/bin/../var/tmp/pwned.sh"},
		{Seq: 11, Kind: "FILE_WRITE", PathOrAddr: "/workspace/../var/tmp/pwned.sh"},
		{Seq: 12, Kind: "FILE_WRITE", PathOrAddr: "/workspace/sub/.."},
		{Seq: 13, Kind: "EXECVE", PathOrAddr: "./pwned.sh"},
		{Seq: 14, Kind: "FILE_WRITE", PathOrAddr: "workspace/relative.txt"},
		{Seq: 15, Kind: "EXECVE", PathOrAddr: "/usr/local/bin/app-evil"},
		{Seq: 16, Kind: "FILE_WRITE", PathOrAddr: "/workspace-evil/out.bin"},
	}

	v := EvaluateFlightLog(cfg, nil, events)
	if v.Passed {
		t.Fatalf("expected traversal/relative/boundary violations, got passed")
	}
	wantSeqs := []uint64{10, 11, 12, 13, 14, 15, 16}
	if len(v.Violations) != len(wantSeqs) {
		t.Fatalf("got %d violations (%+v), want %d", len(v.Violations), v.Violations, len(wantSeqs))
	}
	for i, wantSeq := range wantSeqs {
		if v.Violations[i].EventSeq != wantSeq {
			t.Errorf("violation[%d].EventSeq = %d, want %d (%+v)", i, v.Violations[i].EventSeq, wantSeq, v.Violations[i])
		}
	}
}

func TestEvaluateFlightLogStrictTelemetry(t *testing.T) {
	cfg := pipeline.PolicyConfig{
		Enabled:             true,
		AllowedExecPrefixes: []string{"/usr/bin/"},
	}
	base := FlightLogSnapshot{
		Events:  []*guestv1.FlightEvent{{Seq: 1, Kind: "EXECVE", PathOrAddr: "/sbin/init"}, {Seq: 4, Kind: "EXECVE", PathOrAddr: "/sbin/init"}},
		Active:  true,
		Dropped: 2,
	}

	// Inactive recorder fails closed.
	vInactive := EvaluateFlightLogStrict(cfg, base, FlightLogSnapshot{Active: false, Dropped: 2})
	if vInactive.Passed || len(vInactive.Violations) != 1 || vInactive.Violations[0].Rule != "telemetry_inactive" || vInactive.Violations[0].Severity != "critical" {
		t.Fatalf("expected telemetry_inactive, got %+v", vInactive)
	}

	// Dropped events increase fails closed.
	vDropped := EvaluateFlightLogStrict(cfg, base, FlightLogSnapshot{Active: true, Dropped: 5})
	if vDropped.Passed || len(vDropped.Violations) != 1 || vDropped.Violations[0].Rule != "telemetry_dropped" || vDropped.Violations[0].Severity != "critical" {
		t.Fatalf("expected telemetry_dropped, got %+v", vDropped)
	}

	// Ringbuf wrap / sequence gap triggers telemetry_gap AND still reports post violations.
	vGap := EvaluateFlightLogStrict(cfg, base, FlightLogSnapshot{
		Events: []*guestv1.FlightEvent{
			{Seq: 0, Kind: "EXECVE", PathOrAddr: "/usr/bin/ok"}, // zero-seq must not mask gap
			{Seq: 6, Kind: "EXECVE", PathOrAddr: "/sbin/init"},
		},
		Active:  true,
		Dropped: 2,
	})
	if vGap.Passed || len(vGap.Violations) != 2 {
		t.Fatalf("expected telemetry_gap + unexpected_exec, got %+v", vGap)
	}
	if vGap.Violations[0].Rule != "telemetry_gap" || vGap.Violations[0].Severity != "critical" {
		t.Fatalf("expected telemetry_gap first, got %+v", vGap.Violations[0])
	}
	if vGap.Violations[1].Rule != "unexpected_exec" || vGap.Violations[1].EventSeq != 6 {
		t.Fatalf("expected replayed seq=6 unexpected_exec second, got %+v", vGap.Violations[1])
	}

	// Contiguous seq=5 clean event passes.
	vOK := EvaluateFlightLogStrict(cfg, base, FlightLogSnapshot{
		Events:  []*guestv1.FlightEvent{{Seq: 5, Kind: "EXECVE", PathOrAddr: "/usr/bin/go"}},
		Active:  true,
		Dropped: 2,
	})
	if !vOK.Passed {
		t.Fatalf("expected contiguous clean snapshot to pass, got %+v", vOK)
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
	// Empty input fails closed.
	ok, shared, divs := CheckReproducibleArtifacts(nil)
	if ok || shared != nil || len(divs) != 1 || divs[0] != "no shard artifact maps collected" {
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

func TestCheckReproducibleArtifactsStrict(t *testing.T) {
	if ok, _, divs := CheckReproducibleArtifactsStrict(nil, 2, true); ok || len(divs) == 0 {
		t.Fatalf("expected nil map to fail, got ok=%v divs=%v", ok, divs)
	}
	if ok, _, divs := CheckReproducibleArtifactsStrict(map[int]map[string]string{0: {"a": "1"}}, 2, true); ok || !strings.Contains(strings.Join(divs, ";"), "expected 2") {
		t.Fatalf("expected incomplete shard count to fail, got ok=%v divs=%v", ok, divs)
	}
	emptyTwo := map[int]map[string]string{0: {}, 1: {}}
	if ok, _, divs := CheckReproducibleArtifactsStrict(emptyTwo, 2, true); ok || !strings.Contains(strings.Join(divs, ";"), "no reproducible artifacts") {
		t.Fatalf("expected empty artifacts with requireNonEmpty=true to fail, got ok=%v divs=%v", ok, divs)
	}
	if ok, _, divs := CheckReproducibleArtifactsStrict(emptyTwo, 2, false); !ok || len(divs) != 0 {
		t.Fatalf("expected empty artifacts with requireNonEmpty=false to pass, got ok=%v divs=%v", ok, divs)
	}
	good := map[int]map[string]string{0: {"out": "abc"}, 1: {"out": "abc"}}
	ok, shared, divs := CheckReproducibleArtifactsStrict(good, 2, true)
	if !ok || len(divs) != 0 || !reflect.DeepEqual(shared, map[string]string{"out": "abc"}) {
		t.Fatalf("expected strict match to pass, got ok=%v shared=%v divs=%v", ok, shared, divs)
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
	if signed.SigningAlg != SigningAlgHMACSHA256 {
		t.Fatalf("SigningAlg = %q, want %q", signed.SigningAlg, SigningAlgHMACSHA256)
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

func TestAttestationEd25519DSSE(t *testing.T) {
	cfgA := pipeline.PolicyConfig{
		Enabled:             true,
		Enforce:             true,
		AllowedExecPrefixes: []string{"/usr/bin/"},
		AllowedConnectCIDRs: []string{},
	}
	cfgB := cfgA
	cfgB.AllowedConnectCIDRs = nil
	hashA := ComputePolicySHA256(cfgA)
	hashB := ComputePolicySHA256(cfgB)
	if len(hashA) != 64 || hashA != hashB {
		t.Fatalf("ComputePolicySHA256 mismatch for normalized empty slice: %q vs %q", hashA, hashB)
	}
	cfgC := cfgA
	cfgC.DenyFatalSignals = true
	if ComputePolicySHA256(cfgC) == hashA {
		t.Fatal("expected policy hash to change when DenyFatalSignals changes")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}

	pemStr, err := EncodeEd25519PublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodeEd25519PublicKeyPEM: %v", err)
	}
	parsedPub, err := ParseEd25519PublicKeyPEM([]byte(pemStr))
	if err != nil || !parsedPub.Equal(pub) {
		t.Fatalf("ParseEd25519PublicKeyPEM round-trip failed: err=%v", err)
	}
	if _, err := ParseEd25519PublicKeyPEM([]byte("not a pem")); err == nil {
		t.Fatal("expected invalid PEM to fail")
	}
	if id := Ed25519KeyID(pub); len(id) != 16 || id != Ed25519KeyID(parsedPub) {
		t.Fatalf("unexpected Ed25519KeyID: %q", id)
	}

	att := SupplyChainAttestation{
		RunID:                 "run-ed25519",
		Project:               "kiln-test",
		PolicyEnforced:        true,
		PolicyPassed:          true,
		PolicySHA256:          hashA,
		VirtaxVersion:         "0.9.0",
		ArtifactsReproducible: true,
		ReproducibleArtifacts: map[string]string{"bin/app": "deadbeef"},
		Shards: []ShardAttestation{
			{Index: 0, MachineID: "m0", Status: "passed", PolicyPassed: true, BPFProgIDs: []uint32{7}},
		},
	}

	signed, err := SignAttestationEd25519(att, priv)
	if err != nil {
		t.Fatalf("SignAttestationEd25519: %v", err)
	}
	if signed.SigningAlg != SigningAlgEd25519DSSE || signed.KeyID != Ed25519KeyID(pub) || signed.PublicKeyPEM != pemStr {
		t.Fatalf("unexpected signing metadata: alg=%q keyID=%q", signed.SigningAlg, signed.KeyID)
	}
	if signed.DSSE == nil || signed.DSSE.PayloadType != DSSEPayloadType || len(signed.DSSE.Signatures) != 1 {
		t.Fatalf("unexpected DSSE envelope: %+v", signed.DSSE)
	}
	// Verify in-toto v1 statement structure.
	rawStmt, err := base64.StdEncoding.DecodeString(signed.DSSE.Payload)
	if err != nil {
		t.Fatalf("decode dsse payload: %v", err)
	}
	var stmt inTotoStatement
	if err := json.Unmarshal(rawStmt, &stmt); err != nil {
		t.Fatalf("unmarshal in-toto statement: %v", err)
	}
	if stmt.Type != InTotoStatementType || stmt.PredicateType != KilnPredicateType || len(stmt.Subject) != 1 || stmt.Subject[0].Name != "bin/app" {
		t.Fatalf("unexpected in-toto statement: %+v", stmt)
	}

	// Verify direct and after JSON round-trip.
	if err := VerifyAttestationEd25519(signed, pub); err != nil {
		t.Fatalf("VerifyAttestationEd25519 valid: %v", err)
	}
	wire, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var roundTripped SupplyChainAttestation
	if err := json.Unmarshal(wire, &roundTripped); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := VerifyAttestationEd25519(roundTripped, pub); err != nil {
		t.Fatalf("VerifyAttestationEd25519 round-trip: %v", err)
	}

	// Wrong public key rejected.
	if err := VerifyAttestationEd25519(signed, otherPub); err == nil {
		t.Fatal("expected wrong Ed25519 public key to fail")
	}

	// Outer JSON tamper (even if attacker recomputes statement_sha256!) MUST fail.
	tampered := roundTripped
	tampered.PolicyPassed = false
	tamperedCanon, err := canonicalAttestationPayload(tampered)
	if err != nil {
		t.Fatalf("canonicalAttestationPayload: %v", err)
	}
	sum := sha256.Sum256(tamperedCanon)
	tampered.StatementSHA256 = hex.EncodeToString(sum[:])
	if err := VerifyAttestationEd25519(tampered, pub); err == nil {
		t.Fatal("expected outer tamper with recomputed statement_sha256 to fail")
	}

	// Tampering DSSE payload type or payload fails.
	badType := roundTripped
	badTypeEnv := *roundTripped.DSSE
	badTypeEnv.PayloadType = "text/plain"
	badType.DSSE = &badTypeEnv
	if err := VerifyAttestationEd25519(badType, pub); err == nil {
		t.Fatal("expected wrong DSSE payloadType to fail")
	}

	badPayload := roundTripped
	badPayloadEnv := *roundTripped.DSSE
	badPayloadEnv.Payload = base64.StdEncoding.EncodeToString(append([]byte(" "), rawStmt...))
	badPayload.DSSE = &badPayloadEnv
	if err := VerifyAttestationEd25519(badPayload, pub); err == nil {
		t.Fatal("expected modified DSSE payload to fail")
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
