package guest

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
	initpb "github.com/kabirrajsingh/kiln/gen/virtax/init"
	"github.com/klauspost/compress/zstd"
)

type tarItem struct {
	name     string
	mode     int64
	body     []byte
	typeflag byte
	linkname string
}

func makeZstdTar(t *testing.T, items []tarItem) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := it.mode
		if mode == 0 && tf == tar.TypeReg {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     it.name,
			Mode:     mode,
			Size:     int64(len(it.body)),
			Typeflag: tf,
			Linkname: it.linkname,
		}
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(it.body) > 0 && (tf == tar.TypeReg || tf == tar.TypeRegA) {
			if _, err := tw.Write(it.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestConfigureAndLifecycleHooks(t *testing.T) {
	ws := t.TempDir()
	runDir := filepath.Join(t.TempDir(), "run-kiln")
	scratchFile := filepath.Join(ws, "ephemeral.secret")
	scratchDir := filepath.Join(ws, "scratch-dir")
	nestedSecret := filepath.Join(scratchDir, "sub", "token.tmp")
	keepFile := filepath.Join(ws, "keep.txt")

	if err := os.MkdirAll(filepath.Dir(nestedSecret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scratchFile, []byte("top-secret-build-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nestedSecret, []byte("nested-secret-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keepFile, []byte("must-survive"), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := NewService(Options{
		RunDir:         runDir,
		BootIDPath:     filepath.Join(t.TempDir(), "boot_id"),
		UrandomPath:    "/nonexistent/dev/urandom-test", // verify graceful unprivileged failure
		SkipGlobalSync: true,
	})
	if HookTimeout != 4*time.Second {
		t.Fatalf("expected HookTimeout=4s, got %v", HookTimeout)
	}

	markerFile := filepath.Join(ws, "quiesced.ok")
	cfgJSON, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		QuiesceCmds:  []string{"echo ok > " + markerFile},
		ScrubPaths:   []string{scratchFile, scratchDir},
	})
	cfgAns, err := svc.Configure(context.Background(), &initpb.ConfigureRequest{
		Config:  string(cfgJSON),
		Machine: "vm-parent-1",
		Why:     initpb.Why_WHY_STARTED,
	})
	if err != nil || !cfgAns.GetConfigured() {
		t.Fatalf("Configure failed: ans=%v err=%v", cfgAns, err)
	}

	// Empty / null config is handled gracefully.
	if _, err := NewService().Configure(context.Background(), &initpb.ConfigureRequest{Config: "null"}); err != nil {
		t.Fatalf("null config should succeed: %v", err)
	}

	// HOOK_BEFORE_CAPTURE runs quiesce cmd and scrubs ONLY configured paths.
	ans, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_BEFORE_CAPTURE})
	if err != nil || !ans.GetDone() {
		t.Fatalf("HOOK_BEFORE_CAPTURE failed: ans=%v err=%v", ans, err)
	}
	if _, err := os.Stat(markerFile); err != nil {
		t.Fatalf("expected quiesce marker file to exist: %v", err)
	}
	if _, err := os.Stat(scratchFile); !os.IsNotExist(err) {
		t.Fatalf("expected scratch file removed, stat err=%v", err)
	}
	if _, err := os.Stat(nestedSecret); !os.IsNotExist(err) {
		t.Fatalf("expected nested scratch file removed, stat err=%v", err)
	}
	if data, err := os.ReadFile(keepFile); err != nil || string(data) != "must-survive" {
		t.Fatalf("keepFile should be untouched, got %q err=%v", string(data), err)
	}

	// HOOK_AFTER_START_FROM_POINT generates unique 256-bit nonces and writes state files.
	ans1, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT})
	if err != nil || !ans1.GetDone() {
		t.Fatalf("first HOOK_AFTER_START_FROM_POINT failed: ans=%v err=%v", ans1, err)
	}
	st1, _ := svc.Status(context.Background(), &guestv1.StatusRequest{})
	if len(st1.GetShardNonceHex()) != 64 || st1.GetForkGeneration() != 1 || st1.GetEntropyStirred() {
		t.Fatalf("unexpected status after fork 1: nonce=%q gen=%d stirred=%v", st1.GetShardNonceHex(), st1.GetForkGeneration(), st1.GetEntropyStirred())
	}
	nonceFileBytes, err := os.ReadFile(filepath.Join(runDir, "shard_nonce"))
	if err != nil || strings.TrimSpace(string(nonceFileBytes)) != st1.GetShardNonceHex() {
		t.Fatalf("shard_nonce file mismatch: %q err=%v", string(nonceFileBytes), err)
	}
	genFileBytes, err := os.ReadFile(filepath.Join(runDir, "fork_generation"))
	if err != nil || strings.TrimSpace(string(genFileBytes)) != "1" {
		t.Fatalf("fork_generation file mismatch: %q err=%v", string(genFileBytes), err)
	}

	ans2, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT})
	if err != nil || !ans2.GetDone() {
		t.Fatalf("second HOOK_AFTER_START_FROM_POINT failed: ans=%v err=%v", ans2, err)
	}
	st2, _ := svc.Status(context.Background(), &guestv1.StatusRequest{})
	if st2.GetForkGeneration() != 2 || st2.GetShardNonceHex() == st1.GetShardNonceHex() {
		t.Fatalf("expected incremented gen and unique nonce: gen=%d nonce1=%s nonce2=%s", st2.GetForkGeneration(), st1.GetShardNonceHex(), st2.GetShardNonceHex())
	}

	// HOOK_AFTER_WAKE records hook event cleanly.
	ans3, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_WAKE})
	if err != nil || !ans3.GetDone() {
		t.Fatalf("HOOK_AFTER_WAKE failed: ans=%v err=%v", ans3, err)
	}

	// Verify workspace fallback when runDir is not writable (file in place of dir).
	blockedRunDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockedRunDir, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	svcFallback := NewService(Options{RunDir: blockedRunDir})
	_, _ = svcFallback.Configure(context.Background(), &initpb.ConfigureRequest{
		Config:  `{"workspace_dir":"` + ws + `"}`,
		Machine: "vm-fallback",
	})
	if ans, err := svcFallback.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT}); err != nil || !ans.GetDone() {
		t.Fatalf("fallback HOOK_AFTER_START_FROM_POINT failed: ans=%v err=%v", ans, err)
	}
	if _, err := os.Stat(filepath.Join(ws, ".kiln", "shard_nonce")); err != nil {
		t.Fatalf("expected fallback shard_nonce in workspace/.kiln: %v", err)
	}
}

func TestHookTimeoutEnforcement(t *testing.T) {
	ws := t.TempDir()
	svc := NewService(Options{
		RunDir:         filepath.Join(t.TempDir(), "run"),
		HookTimeout:    250 * time.Millisecond,
		SkipGlobalSync: true,
	})
	cfgJSON, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		QuiesceCmds:  []string{"sleep 30"},
	})
	if _, err := svc.Configure(context.Background(), &initpb.ConfigureRequest{Config: string(cfgJSON)}); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	ans, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_BEFORE_CAPTURE})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Hook should return cleanly on timeout, got err=%v", err)
	}
	if ans.GetDone() {
		t.Fatalf("expected Done=false on timed-out quiesce hook")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("hook timeout not enforced promptly, elapsed=%v", elapsed)
	}
}

func TestApplyDeltaChunkedAndSecurity(t *testing.T) {
	svc := NewService()
	targetDir := filepath.Join(t.TempDir(), "workspace")

	archive, wantSHA := makeZstdTar(t, []tarItem{
		{name: "src/main.go", mode: 0o644, body: []byte("package main\n")},
		{name: "bin/run.sh", mode: 0o755, body: []byte("#!/bin/sh\necho hi\n")},
		{name: "bin/latest", typeflag: tar.TypeSymlink, linkname: "run.sh"},
	})

	mid := len(archive) / 2
	// Send chunk 1 before chunk 0 to verify out-of-order assembly.
	r1, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-1",
		ChunkIndex:     1,
		TotalChunks:    2,
		TargetDir:      targetDir,
		ExpectedSha256: wantSHA,
		Data:           archive[mid:],
	})
	if err != nil || r1.GetComplete() || r1.GetReceivedChunks() != 1 {
		t.Fatalf("chunk 1 unexpected reply: %+v err=%v", r1, err)
	}
	r0, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-1",
		ChunkIndex:     0,
		TotalChunks:    2,
		TargetDir:      targetDir,
		ExpectedSha256: wantSHA,
		Data:           archive[:mid],
	})
	if err != nil || !r0.GetComplete() || r0.GetFilesExtracted() != 2 || r0.GetActualSha256() != wantSHA {
		t.Fatalf("chunk 0 unexpected reply: %+v err=%v", r0, err)
	}
	fi, err := os.Stat(filepath.Join(targetDir, "bin/run.sh"))
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable bit preserved, fi=%v err=%v", fi, err)
	}

	// SHA-256 mismatch must fail without altering targetDir.
	if _, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-bad-sha",
		ChunkIndex:     0,
		TotalChunks:    1,
		TargetDir:      targetDir,
		ExpectedSha256: strings.Repeat("a", 64),
		Data:           archive,
	}); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	// ZipSlip / absolute path / symlink escape attacks must all be rejected.
	attacks := []struct {
		name  string
		items []tarItem
	}{
		{name: "dotdot", items: []tarItem{{name: "../escape.txt", body: []byte("pwn")}}},
		{name: "nested-dotdot", items: []tarItem{{name: "a/../../escape.txt", body: []byte("pwn")}}},
		{name: "absolute", items: []tarItem{{name: "/tmp/escape.txt", body: []byte("pwn")}}},
		{name: "symlink-escape", items: []tarItem{{name: "dir/evil", typeflag: tar.TypeSymlink, linkname: "../../etc/passwd"}}},
		{name: "hardlink-escape", items: []tarItem{{name: "evil", typeflag: tar.TypeLink, linkname: "../outside"}}},
	}
	for _, atk := range attacks {
		badDir := filepath.Join(t.TempDir(), "safe")
		badArchive, sha := makeZstdTar(t, atk.items)
		_, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
			TransferId:     "tx-" + atk.name,
			ChunkIndex:     0,
			TotalChunks:    1,
			TargetDir:      badDir,
			ExpectedSha256: sha,
			Data:           badArchive,
		})
		if err == nil {
			t.Fatalf("expected attack %q to be rejected", atk.name)
		}
		if _, statErr := os.Stat(badDir); !os.IsNotExist(statErr) {
			t.Fatalf("attack %q should not have created target dir", atk.name)
		}
	}

	// reset_dir=true replaces old files cleanly.
	oldFile := filepath.Join(targetDir, "stale.txt")
	if err := os.WriteFile(oldFile, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	freshArchive, freshSHA := makeZstdTar(t, []tarItem{{name: "fresh.txt", body: []byte("new")}})
	if _, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-reset",
		ChunkIndex:     0,
		TotalChunks:    1,
		TargetDir:      targetDir,
		ResetDir:       true,
		ExpectedSha256: freshSHA,
		Data:           freshArchive,
	}); err != nil {
		t.Fatalf("reset_dir ApplyDelta failed: %v", err)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale.txt removed on reset_dir=true")
	}
	if data, err := os.ReadFile(filepath.Join(targetDir, "fresh.txt")); err != nil || string(data) != "new" {
		t.Fatalf("expected fresh.txt=new, got %q err=%v", string(data), err)
	}
}

func TestRunStepCollectArtifactsAndQuiesce(t *testing.T) {
	ws := t.TempDir()
	svc := NewService(Options{
		RunDir:         filepath.Join(t.TempDir(), "run"),
		SkipGlobalSync: true,
	})
	_, _ = svc.Configure(context.Background(), &initpb.ConfigureRequest{
		Config:  `{"workspace_dir":"` + ws + `"}`,
		Machine: "vm-step",
	})

	// Successful step with env, stdout, stderr, and rusage.
	res, err := svc.RunStep(context.Background(), &guestv1.RunStepRequest{
		StepId: "s1",
		Shell:  `echo "hello $FOO"; echo "warn" >&2`,
		Env:    map[string]string{"FOO": "kiln"},
	})
	if err != nil {
		t.Fatalf("RunStep failed: %v", err)
	}
	if res.GetExitCode() != 0 || res.GetTimedOut() {
		t.Fatalf("unexpected step result: code=%d timed_out=%v", res.GetExitCode(), res.GetTimedOut())
	}
	if string(res.GetStdout()) != "hello kiln\n" || string(res.GetStderr()) != "warn\n" {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", res.GetStdout(), res.GetStderr())
	}
	if res.GetMaxRssKb() <= 0 || res.GetMachineId() != "vm-step" {
		t.Fatalf("expected positive rusage max_rss_kb and machine_id, got rss=%d id=%q", res.GetMaxRssKb(), res.GetMachineId())
	}

	// Non-zero exit code + stdout truncation.
	res, err = svc.RunStep(context.Background(), &guestv1.RunStepRequest{
		StepId:         "s2",
		Shell:          `printf '0123456789abcdef'; exit 7`,
		MaxOutputBytes: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetExitCode() != 7 || !res.GetStdoutTruncated() || string(res.GetStdout()) != "01234567" {
		t.Fatalf("unexpected truncation/exit: code=%d trunc=%v stdout=%q", res.GetExitCode(), res.GetStdoutTruncated(), res.GetStdout())
	}

	// Timeout kills process group.
	start := time.Now()
	res, err = svc.RunStep(context.Background(), &guestv1.RunStepRequest{
		StepId:     "s3",
		Shell:      "sleep 30",
		TimeoutSec: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetTimedOut() || res.GetExitCode() != -1 || time.Since(start) > 5*time.Second {
		t.Fatalf("expected timeout kill, got timed_out=%v code=%d elapsed=%v", res.GetTimedOut(), res.GetExitCode(), time.Since(start))
	}

	// CollectArtifacts.
	artDir := filepath.Join(ws, "dist", "nested")
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		t.Fatal(err)
	}
	aPath := filepath.Join(artDir, "app.bin")
	aData := []byte("compiled-binary-payload")
	if err := os.WriteFile(aPath, aData, 0o755); err != nil {
		t.Fatal(err)
	}
	artReply, err := svc.CollectArtifacts(context.Background(), &guestv1.CollectArtifactsRequest{
		BaseDir: ws,
		Globs:   []string{"dist/**/*.bin"},
	})
	if err != nil {
		t.Fatalf("CollectArtifacts failed: %v", err)
	}
	if len(artReply.GetEntries()) != 1 || artReply.GetEntries()[0].GetPath() != "dist/nested/app.bin" {
		t.Fatalf("unexpected artifact entries: %+v", artReply.GetEntries())
	}
	wantArcSum := sha256.Sum256(artReply.GetZstdTar())
	if artReply.GetArchiveSha256() != hex.EncodeToString(wantArcSum[:]) {
		t.Fatalf("archive sha256 mismatch")
	}

	// Quiesce RPC with extra scrub path.
	extra := filepath.Join(ws, "extra.tmp")
	if err := os.WriteFile(extra, []byte("scrub-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	qReply, err := svc.Quiesce(context.Background(), &guestv1.QuiesceRequest{
		ExtraCommands:   []string{"true"},
		ExtraScrubPaths: []string{extra},
	})
	if err != nil || !qReply.GetOk() {
		t.Fatalf("Quiesce failed: %+v err=%v", qReply, err)
	}
	if _, err := os.Stat(extra); !os.IsNotExist(err) {
		t.Fatalf("expected extra.tmp scrubbed")
	}
}

func TestApplyDeltaChainedSymlinkAndOverlayParentGuard(t *testing.T) {
	svc := NewService()

	// Chained symlink attack: sub/x -> .. (stays in root), sub/y -> x/../.. (escapes via x!).
	chainDir := filepath.Join(t.TempDir(), "chain-safe")
	chainArchive, chainSHA := makeZstdTar(t, []tarItem{
		{name: "sub/x", typeflag: tar.TypeSymlink, linkname: ".."},
		{name: "sub/y", typeflag: tar.TypeSymlink, linkname: "x/.."},
	})
	if _, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-chain",
		ChunkIndex:     0,
		TotalChunks:    1,
		TargetDir:      chainDir,
		ExpectedSha256: chainSHA,
		Data:           chainArchive,
	}); err == nil {
		t.Fatalf("expected chained symlink escape to be rejected")
	}

	// Overlay into existing dir containing intermediate symlink pointing outside targetDir must fail.
	outside := t.TempDir()
	target := filepath.Join(t.TempDir(), "overlay-safe")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(target, "sub")); err != nil {
		t.Fatal(err)
	}
	overlayArchive, overlaySHA := makeZstdTar(t, []tarItem{
		{name: "sub/pwned.txt", body: []byte("escaped")},
	})
	if _, err := svc.ApplyDelta(context.Background(), &guestv1.ApplyDeltaRequest{
		TransferId:     "tx-overlay-sym",
		ChunkIndex:     0,
		TotalChunks:    1,
		TargetDir:      target,
		ResetDir:       false,
		ExpectedSha256: overlaySHA,
		Data:           overlayArchive,
	}); err == nil {
		t.Fatalf("expected overlay through symlink parent to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned.txt")); !os.IsNotExist(err) {
		t.Fatalf("escaped file must not exist outside targetDir")
	}
}

func TestQuiesceSkipIfCleanTelemetry(t *testing.T) {
	ws := t.TempDir()
	stateDir := t.TempDir()
	lsnFile := filepath.Join(stateDir, "cur_lsn")
	prevLSNFile := filepath.Join(stateDir, "prev_lsn")
	flushCountFile := filepath.Join(stateDir, "flushes")
	scrubTarget := filepath.Join(ws, "ephemeral.secret")
	hookScript := filepath.Join(ws, "fake_quiesce.sh")

	if err := os.WriteFile(lsnFile, []byte("0/16B3748\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(flushCountFile, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
set -eu
CUR="$(cat "` + lsnFile + `")"
PREV=""
if [ -r "` + prevLSNFile + `" ]; then
  PREV="$(cat "` + prevLSNFile + `")"
fi
if [ "$CUR" = "$PREV" ]; then
  printf 'quiesce pg=skip-clean(%s) valkey=skip-clean(dirty=0) sync=0\n' "$CUR"
  exit 0
fi
COUNT="$(cat "` + flushCountFile + `")"
COUNT=$((COUNT + 1))
printf '%s\n' "$COUNT" > "` + flushCountFile + `"
printf '%s\n' "$CUR" > "` + prevLSNFile + `"
printf 'quiesce pg=checkpoint(%s) valkey=save(dirty=10000) sync=1\n' "$CUR"
`
	if err := os.WriteFile(hookScript, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var syncCalls atomic.Int32
	svc := NewService(Options{
		RunDir:         filepath.Join(t.TempDir(), "run-kiln"),
		SkipGlobalSync: true,
		SyncFunc:       func() { syncCalls.Add(1) },
		DisableEBPF:    true,
	})
	cfgJSON, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		QuiesceCmds:  []string{"sh " + hookScript},
		ScrubPaths:   []string{scrubTarget},
	})
	if _, err := svc.Configure(context.Background(), &initpb.ConfigureRequest{
		Config:  string(cfgJSON),
		Machine: "vm-pg-skip",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Dirty capture (nothing scrubbed): runs checkpoint and syncs (syncCalls == 1).
	ans1, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_BEFORE_CAPTURE})
	if err != nil || !ans1.GetDone() {
		t.Fatalf("first HOOK_BEFORE_CAPTURE failed: ans=%v err=%v", ans1, err)
	}
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("expected syncCalls=1 after dirty capture, got %d", got)
	}

	// 2. Clean capture (skip-clean + sync=0, len(scrubbed)==0): skips checkpoint and sync (syncCalls == 1).
	ans2, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_BEFORE_CAPTURE})
	if err != nil || !ans2.GetDone() {
		t.Fatalf("second HOOK_BEFORE_CAPTURE failed: ans=%v err=%v", ans2, err)
	}
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("expected syncCalls=1 after clean skip with no scrubs, got %d", got)
	}

	st, err := svc.Status(context.Background(), &guestv1.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	events := st.GetHookEvents()
	if len(events) < 2 {
		t.Fatalf("expected >=2 hook events, got %d", len(events))
	}
	d1 := events[len(events)-2].GetDetail()
	d2 := events[len(events)-1].GetDetail()
	if !strings.HasPrefix(d1, "cmds=1 scrubbed=0") || !strings.Contains(d1, "pg=checkpoint(0/16B3748)") {
		t.Fatalf("unexpected dirty hook detail: %q", d1)
	}
	if !strings.HasPrefix(d2, "cmds=1 scrubbed=0") || !strings.Contains(d2, "pg=skip-clean(0/16B3748)") {
		t.Fatalf("unexpected clean-skip hook detail: %q", d2)
	}
	if cnt := strings.TrimSpace(readTrimmedFile(flushCountFile)); cnt != "1" {
		t.Fatalf("expected flush count 1 after clean skip, got %q", cnt)
	}

	// 3. Clean DB/cache (skip-clean + sync=0), BUT secret file exists -> scrub removes it and MUST sync (syncCalls == 2).
	if err := os.WriteFile(scrubTarget, []byte("transient-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	qScrub, err := svc.Quiesce(context.Background(), &guestv1.QuiesceRequest{})
	if err != nil || !qScrub.GetOk() {
		t.Fatalf("Quiesce with scrub target failed: %+v err=%v", qScrub, err)
	}
	if _, err := os.Stat(scrubTarget); !os.IsNotExist(err) {
		t.Fatalf("expected scrubTarget removed, stat err=%v", err)
	}
	if len(qScrub.GetScrubbedPaths()) != 1 {
		t.Fatalf("expected 1 scrubbed path, got %+v", qScrub.GetScrubbedPaths())
	}
	if got := syncCalls.Load(); got != 2 {
		t.Fatalf("expected fail-closed syncCalls=2 after scrubbing during clean quiesce, got %d", got)
	}
	if cnt := strings.TrimSpace(readTrimmedFile(flushCountFile)); cnt != "1" {
		t.Fatalf("expected flush count still 1 after scrub-only sync, got %q", cnt)
	}

	// 4. Mutating WAL LSN causes the next Quiesce RPC to checkpoint and sync again (syncCalls == 3).
	if err := os.WriteFile(lsnFile, []byte("0/16B9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	qReply, err := svc.Quiesce(context.Background(), &guestv1.QuiesceRequest{})
	if err != nil || !qReply.GetOk() {
		t.Fatalf("Quiesce after mutation failed: %+v err=%v", qReply, err)
	}
	if len(qReply.GetCommandResults()) != 1 || !strings.Contains(qReply.GetCommandResults()[0], "pg=checkpoint(0/16B9999)") {
		t.Fatalf("expected checkpoint summary after LSN advance, got %+v", qReply.GetCommandResults())
	}
	if cnt := strings.TrimSpace(readTrimmedFile(flushCountFile)); cnt != "2" {
		t.Fatalf("expected flush count 2 after LSN advance, got %q", cnt)
	}
	if got := syncCalls.Load(); got != 3 {
		t.Fatalf("expected syncCalls=3 after dirty LSN advance, got %d", got)
	}
}

func TestAfterStartFromPointPostForkCmds(t *testing.T) {
	ws := t.TempDir()
	runDir := filepath.Join(t.TempDir(), "run-kiln")
	marker := filepath.Join(ws, "post-fork-env.txt")

	svc := NewService(Options{
		RunDir:         runDir,
		BootIDPath:     filepath.Join(t.TempDir(), "boot_id"),
		UrandomPath:    "/nonexistent/dev/urandom-test",
		SkipGlobalSync: true,
		DisableEBPF:    true,
	})
	cfgJSON, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		PostForkCmds: []string{
			`printf '%s|%s|%s\n' "$KILN_SHARD_NONCE" "$KILN_FORK_GENERATION" "$KILN_RUN_DIR" > ` + marker + ` && echo "post_fork pg_terminated=1 setseed=0.123456"`,
		},
	})
	if _, err := svc.Configure(context.Background(), &initpb.ConfigureRequest{Config: string(cfgJSON), Machine: "vm-p12"}); err != nil {
		t.Fatal(err)
	}

	ans, err := svc.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT})
	if err != nil || !ans.GetDone() {
		t.Fatalf("HOOK_AFTER_START_FROM_POINT failed: ans=%v err=%v", ans, err)
	}
	st, err := svc.Status(context.Background(), &guestv1.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("expected post-fork marker file: %v", err)
	}
	wantLine := st.GetShardNonceHex() + "|1|" + runDir
	if strings.TrimSpace(string(data)) != wantLine {
		t.Fatalf("marker mismatch: got %q want %q", strings.TrimSpace(string(data)), wantLine)
	}
	events := st.GetHookEvents()
	if len(events) == 0 {
		t.Fatalf("expected hook events recorded")
	}
	detail := events[len(events)-1].GetDetail()
	if !strings.Contains(detail, "post_cmds=1") || !strings.Contains(detail, "post_fork pg_terminated=1 setseed=0.123456") || !strings.Contains(detail, "crng_reseeded=false") {
		t.Fatalf("unexpected post-fork hook detail: %q", detail)
	}

	// Failing post_fork_cmds must fail closed (Done=false).
	svcFail := NewService(Options{
		RunDir:         filepath.Join(t.TempDir(), "run-fail"),
		BootIDPath:     filepath.Join(t.TempDir(), "boot_id"),
		UrandomPath:    "/nonexistent/dev/urandom-test",
		SkipGlobalSync: true,
		DisableEBPF:    true,
	})
	failCfg, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		PostForkCmds: []string{"echo post-fork-boom >&2; exit 7"},
	})
	if _, err := svcFail.Configure(context.Background(), &initpb.ConfigureRequest{Config: string(failCfg)}); err != nil {
		t.Fatal(err)
	}
	failAns, err := svcFail.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT})
	if err != nil {
		t.Fatalf("expected clean Hook reply on post_fork_cmds failure, got err=%v", err)
	}
	if failAns.GetDone() {
		t.Fatalf("expected Done=false when post_fork_cmds fails")
	}
	failSt, err := svcFail.Status(context.Background(), &guestv1.StatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(failSt.GetHookEvents()) == 0 || !strings.Contains(failSt.GetHookEvents()[len(failSt.GetHookEvents())-1].GetDetail(), "post-fork-boom") {
		t.Fatalf("expected stderr tail 'post-fork-boom' in fail hook detail, got %+v", failSt.GetHookEvents())
	}

	// Timed-out post_fork_cmds must be killed promptly under HookTimeout.
	svcTimeout := NewService(Options{
		RunDir:         filepath.Join(t.TempDir(), "run-timeout"),
		HookTimeout:    250 * time.Millisecond,
		BootIDPath:     filepath.Join(t.TempDir(), "boot_id"),
		UrandomPath:    "/nonexistent/dev/urandom-test",
		SkipGlobalSync: true,
		DisableEBPF:    true,
	})
	timeoutCfg, _ := json.Marshal(Config{
		WorkspaceDir: ws,
		PostForkCmds: []string{"sleep 30"},
	})
	if _, err := svcTimeout.Configure(context.Background(), &initpb.ConfigureRequest{Config: string(timeoutCfg)}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	timeoutAns, err := svcTimeout.Hook(context.Background(), &initpb.HookRequest{Moment: initpb.Hook_HOOK_AFTER_START_FROM_POINT})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected clean Hook reply on timeout, got err=%v", err)
	}
	if timeoutAns.GetDone() {
		t.Fatalf("expected Done=false on timed-out post_fork_cmds")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("post_fork_cmds timeout not enforced promptly, elapsed=%v", elapsed)
	}
}
