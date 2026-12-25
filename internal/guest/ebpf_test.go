package guest

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/cilium/ebpf/asm"
	guestv1 "github.com/kabirrajsingh/kiln/gen/kiln/guest/v1"
)

func resolveJumpOffsetsForTest(t *testing.T, insns asm.Instructions) {
	t.Helper()
	symOffs := make(map[string]asm.RawInstructionOffset)
	iter := insns.Iterate()
	for iter.Next() {
		sym := iter.Ins.Symbol()
		if sym == "" {
			continue
		}
		if _, dup := symOffs[sym]; dup {
			t.Fatalf("duplicate symbol %q at insn %d", sym, iter.Index)
		}
		symOffs[sym] = iter.Offset
	}
	iter = insns.Iterate()
	for iter.Next() {
		ins := iter.Ins
		ref := ins.Reference()
		if ref == "" {
			continue
		}
		target, ok := symOffs[ref]
		if !ok {
			t.Fatalf("insn %d (%v): unresolved jump label %q", iter.Index, ins, ref)
		}
		if ins.OpCode.Class().IsJump() {
			rel := int64(target) - int64(iter.Offset) - 1
			if rel < -32768 || rel > 32767 {
				t.Fatalf("insn %d (%v): jump offset %d to %q overflows int16", iter.Index, ins, rel, ref)
			}
		}
	}
}

func instructionsEqual(a, b asm.Instructions) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].OpCode != b[i].OpCode ||
			a[i].Dst != b[i].Dst ||
			a[i].Src != b[i].Src ||
			a[i].Offset != b[i].Offset ||
			a[i].Constant != b[i].Constant ||
			a[i].Symbol() != b[i].Symbol() ||
			a[i].Reference() != b[i].Reference() {
			return false
		}
	}
	return true
}

func buildRawFlightBytes(
	tsNs uint64,
	pid, tgid, uid, kind uint32,
	syscallNr, ret int64,
	port uint32,
	sig int32,
	comm string,
	pathOrIP []byte,
) []byte {
	buf := make([]byte, flightEventSize)
	binary.LittleEndian.PutUint64(buf[offFlightTsNs:offFlightTsNs+8], tsNs)
	binary.LittleEndian.PutUint32(buf[offFlightPid:offFlightPid+4], pid)
	binary.LittleEndian.PutUint32(buf[offFlightTgid:offFlightTgid+4], tgid)
	binary.LittleEndian.PutUint32(buf[offFlightUid:offFlightUid+4], uid)
	binary.LittleEndian.PutUint32(buf[offFlightKind:offFlightKind+4], kind)
	binary.LittleEndian.PutUint64(buf[offFlightSyscallNr:offFlightSyscallNr+8], uint64(syscallNr))
	binary.LittleEndian.PutUint64(buf[offFlightRet:offFlightRet+8], uint64(ret))
	binary.LittleEndian.PutUint32(buf[offFlightPort:offFlightPort+4], port)
	binary.LittleEndian.PutUint32(buf[offFlightSignal:offFlightSignal+4], uint32(sig))
	copy(buf[offFlightComm:offFlightComm+flightEventCommLen], comm)
	copy(buf[offFlightPath:offFlightPath+flightEventPathLen], pathOrIP)
	return buf
}

func TestBPFBytecodeWellFormedBothArches(t *testing.T) {
	if _, err := flightABIForArch("mips"); err == nil {
		t.Fatal("expected unsupported arch error for mips")
	}

	// Sanity check sizes, "/proc/" little-endian prefix constants, and ABI offsets.
	if flightEventSize != 192 || flightEventPathLen != 128 || pendingConnValueSize != 24 {
		t.Fatalf("unexpected sizes: event=%d path=%d pendingVal=%d", flightEventSize, flightEventPathLen, pendingConnValueSize)
	}
	if amd64FlightABI.ptRegsArg4 != 56 || amd64FlightABI.ptRegsArg5 != 72 || amd64FlightABI.ptRegsArg6 != 64 {
		t.Fatalf("unexpected amd64 pt_regs offsets: arg4=%d arg5=%d arg6=%d", amd64FlightABI.ptRegsArg4, amd64FlightABI.ptRegsArg5, amd64FlightABI.ptRegsArg6)
	}
	if arm64FlightABI.ptRegsArg4 != 24 || arm64FlightABI.ptRegsArg5 != 32 || arm64FlightABI.ptRegsArg6 != 40 {
		t.Fatalf("unexpected arm64 pt_regs offsets: arg4=%d arg5=%d arg6=%d", arm64FlightABI.ptRegsArg4, arm64FlightABI.ptRegsArg5, arm64FlightABI.ptRegsArg6)
	}
	var procBytes [6]byte
	binary.LittleEndian.PutUint32(procBytes[0:4], uint32(procPrefixLE0))
	binary.LittleEndian.PutUint16(procBytes[4:6], uint16(procPrefixLE1))
	if string(procBytes[:]) != "/proc/" {
		t.Fatalf("proc prefix constants decoded to %q, want %q", string(procBytes[:]), "/proc/")
	}
	if openatWriteMask != 0x243 {
		t.Fatalf("openatWriteMask = 0x%x, want 0x243", openatWriteMask)
	}

	type progCase struct {
		name            string
		build           func(abi flightArchABI) asm.Instructions
		requiredHelpers []asm.BuiltinFunc
		forbiddenHelper []asm.BuiltinFunc
	}

	cases := []progCase{
		{
			name: "sys_enter",
			build: func(abi flightArchABI) asm.Instructions {
				return buildSysEnterProgram(abi, 3, 4)
			},
			requiredHelpers: []asm.BuiltinFunc{
				asm.FnProbeReadKernel,
				asm.FnProbeReadUser,
				asm.FnProbeReadUserStr,
				asm.FnMapUpdateElem,
				asm.FnRingbufReserve,
				asm.FnRingbufSubmit,
				asm.FnRingbufDiscard,
				asm.FnKtimeGetNs,
				asm.FnGetCurrentPidTgid,
				asm.FnGetCurrentUidGid,
				asm.FnGetCurrentComm,
			},
			forbiddenHelper: []asm.BuiltinFunc{
				asm.FnGetCurrentTaskBtf,
			},
		},
		{
			name: "sys_exit",
			build: func(abi flightArchABI) asm.Instructions {
				return buildSysExitProgram(abi, 3, 4)
			},
			requiredHelpers: []asm.BuiltinFunc{
				asm.FnGetCurrentPidTgid,
				asm.FnMapLookupElem,
				asm.FnMapDeleteElem,
				asm.FnRingbufReserve,
				asm.FnRingbufSubmit,
				asm.FnKtimeGetNs,
				asm.FnGetCurrentUidGid,
				asm.FnGetCurrentComm,
			},
			forbiddenHelper: []asm.BuiltinFunc{
				asm.FnGetCurrentTaskBtf,
				asm.FnProbeReadKernel,
			},
		},
		{
			name: "signal_generate",
			build: func(_ flightArchABI) asm.Instructions {
				return buildSignalGenerateProgram(3)
			},
			requiredHelpers: []asm.BuiltinFunc{
				asm.FnRingbufReserve,
				asm.FnRingbufSubmit,
				asm.FnKtimeGetNs,
				asm.FnGetCurrentPidTgid,
				asm.FnGetCurrentUidGid,
				asm.FnGetCurrentComm,
			},
			forbiddenHelper: []asm.BuiltinFunc{
				asm.FnGetCurrentTaskBtf,
				asm.FnProbeReadKernel,
			},
		},
	}

	for _, arch := range []string{"amd64", "arm64"} {
		abi, err := flightABIForArch(arch)
		if err != nil {
			t.Fatalf("flightABIForArch(%s): %v", arch, err)
		}
		for _, tc := range cases {
			t.Run(arch+"/"+tc.name, func(t *testing.T) {
				insns := tc.build(abi)
				if len(insns) == 0 {
					t.Fatal("program has no instructions")
				}

				// Validate jump labels, duplicate symbols, and int16 jump ranges on every OS.
				resolveJumpOffsetsForTest(t, insns)
				// On Linux, also perform full kernel wire-format Marshal (macOS rejects Linux helper tags).
				if runtime.GOOS == "linux" {
					var encoded bytes.Buffer
					if err := insns.Marshal(&encoded, binary.LittleEndian); err != nil {
						t.Fatalf("Marshal failed: %v", err)
					}
					if encoded.Len() == 0 || encoded.Len()%8 != 0 {
						t.Fatalf("unexpected encoded bytecode length %d", encoded.Len())
					}
				}

				last := insns[len(insns)-1]
				if last.OpCode.JumpOp() != asm.Exit {
					t.Fatalf("last instruction = %v, want Exit", last)
				}

				seenHelpers := make(map[asm.BuiltinFunc]int)
				for i, ins := range insns {
					if ins.OpCode == asm.InvalidOpCode {
						t.Fatalf("insn %d is InvalidOpCode", i)
					}
					if ins.IsKfuncCall() {
						t.Fatalf("insn %d uses BTF kfunc call %v", i, ins)
					}
					// Every stack memory access must stay strictly within [-512, 0).
					if (ins.OpCode.Class() == asm.LdXClass || ins.OpCode.Class() == asm.StXClass || ins.OpCode.Class() == asm.StClass) &&
						ins.OpCode.Mode() == asm.MemMode {
						reg := ins.Dst
						if ins.OpCode.Class() == asm.LdXClass {
							reg = ins.Src
						}
						if reg == asm.RFP && (ins.Offset >= 0 || ins.Offset < -512) {
							t.Fatalf("insn %d accesses out-of-bounds stack offset %d", i, ins.Offset)
						}
						// raw_tracepoint ctx (R6) reads must be 8-byte aligned DWord.
						if ins.OpCode.Class() == asm.LdXClass && ins.Src == asm.R6 {
							if ins.OpCode.Size() != asm.DWord || ins.Offset%8 != 0 || ins.Offset < 0 {
								t.Fatalf("insn %d performs non-DWord/unaligned raw_tp ctx read: %v", i, ins)
							}
						}
					}
					if ins.IsBuiltinCall() {
						fn := asm.BuiltinFunc(ins.Constant)
						seenHelpers[fn]++

						// Require immediate JEq R0 == 0 after ringbuf_reserve and map_lookup_elem.
						if fn == asm.FnRingbufReserve || fn == asm.FnMapLookupElem {
							if i+1 >= len(insns) {
								t.Fatalf("insn %d (%v) missing null check", i, fn)
							}
							next := insns[i+1]
							if next.OpCode.JumpOp() != asm.JEq || next.Dst != asm.R0 || next.Constant != 0 {
								t.Fatalf("insn %d (%v) not immediately followed by JEq R0, 0; got %v", i, fn, next)
							}
						}
					}
				}

				for _, h := range tc.requiredHelpers {
					if seenHelpers[h] == 0 {
						t.Errorf("missing required BPF helper %v", h)
					}
				}
				for _, h := range tc.forbiddenHelper {
					if seenHelpers[h] > 0 {
						t.Errorf("unexpected forbidden BPF helper %v", h)
					}
				}

				// Verify every reserved ringbuf path has a balancing submit/discard.
				if seenHelpers[asm.FnRingbufReserve] > seenHelpers[asm.FnRingbufSubmit]+seenHelpers[asm.FnRingbufDiscard] {
					t.Errorf("ringbuf reserves (%d) exceed submit+discard (%d+%d)",
						seenHelpers[asm.FnRingbufReserve],
						seenHelpers[asm.FnRingbufSubmit],
						seenHelpers[asm.FnRingbufDiscard])
				}

				// Every jump referencing a label must resolve (checked above), and no
				// unlabelled conditional/unconditional jump may retain Offset == -1.
				for i, ins := range insns {
					if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() != asm.Call && ins.OpCode.JumpOp() != asm.Exit && ins.Offset == -1 && ins.Reference() == "" {
						t.Errorf("insn %d has unresolved jump offset: %v", i, ins)
					}
				}
			})
		}
	}

	// Sanity check amd64 and arm64 sys_enter programs encode distinct ABI constants.
	amd64Enter := buildSysEnterProgram(amd64FlightABI, 3, 4)
	arm64Enter := buildSysEnterProgram(arm64FlightABI, 3, 4)
	if instructionsEqual(amd64Enter, arm64Enter) {
		t.Fatal("expected distinct instructions for amd64 and arm64 ABIs")
	}

	// Verify openat2, sendto, AF_INET6 constants, sendto pending-map bypass, and 16B ringbuf path zeroing.
	for _, tc := range []struct {
		name string
		abi  flightArchABI
	}{
		{"amd64", amd64FlightABI},
		{"arm64", arm64FlightABI},
	} {
		t.Run(tc.name+"/hardened_syscalls_and_ipv6", func(t *testing.T) {
			enter := buildSysEnterProgram(tc.abi, 3, 4)
			var sawOpenat2, sawSendto, sawAFInet6, sawSendtoSkip, sawPathZero0, sawPathZero8 bool
			for _, ins := range enter {
				if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.JEq && ins.Dst == asm.R8 {
					if ins.Constant == int64(tc.abi.sysOpenat2) && ins.Reference() == "handle_openat2" {
						sawOpenat2 = true
					}
					if ins.Constant == int64(tc.abi.sysSendto) && ins.Reference() == "handle_sendto" {
						sawSendto = true
					}
					if ins.Constant == int64(tc.abi.sysSendto) && ins.Reference() == "emit_connect_event" {
						sawSendtoSkip = true
					}
				}
				if ins.OpCode.Class().IsJump() && ins.OpCode.JumpOp() == asm.JEq && ins.Dst == asm.R0 && ins.Constant == int64(afInet6) && ins.Reference() == "parse_inet6" {
					sawAFInet6 = true
				}
				if ins.OpCode == asm.StoreImmOp(asm.DWord) && ins.Dst == asm.R7 && ins.Offset == offFlightPath && ins.Constant == 0 {
					sawPathZero0 = true
				}
				if ins.OpCode == asm.StoreImmOp(asm.DWord) && ins.Dst == asm.R7 && ins.Offset == offFlightPath+8 && ins.Constant == 0 {
					sawPathZero8 = true
				}
			}
			if !sawOpenat2 || !sawSendto || !sawAFInet6 || !sawSendtoSkip || !sawPathZero0 || !sawPathZero8 {
				t.Fatalf("missing expected hardened bytecode feature: openat2=%v sendto=%v afInet6=%v sendtoSkip=%v zero0=%v zero8=%v",
					sawOpenat2, sawSendto, sawAFInet6, sawSendtoSkip, sawPathZero0, sawPathZero8)
			}

			// Verify sys_exit copies all 24 bytes from pending_connects value via 3 DWord loads.
			exitProg := buildSysExitProgram(tc.abi, 3, 4)
			var copiedOffs [3]bool
			for _, ins := range exitProg {
				if ins.OpCode == asm.LoadMemOp(asm.DWord) && ins.Src == asm.R0 && ins.Dst == asm.R9 {
					switch ins.Offset {
					case 0:
						copiedOffs[0] = true
					case 8:
						copiedOffs[1] = true
					case 16:
						copiedOffs[2] = true
					}
				}
			}
			if !copiedOffs[0] || !copiedOffs[1] || !copiedOffs[2] {
				t.Fatalf("sys_exit did not copy full 24B pending_connects value: %v", copiedOffs)
			}
		})
	}

	// Verify fd=0 map loads remain valid.
	resolveJumpOffsetsForTest(t, buildSysExitProgram(arm64FlightABI, 0, 1))
}

func TestDecodeRawFlightEventAllKinds(t *testing.T) {
	if _, err := decodeRawFlightEvent(make([]byte, flightEventSize-1), 1, 0, ""); err == nil {
		t.Fatal("expected error for short event buffer")
	}

	tests := []struct {
		name     string
		raw      []byte
		wantKind string
		wantPath string
		wantPort uint32
		wantRet  int64
		wantSig  int32
		wantComm string
	}{
		{
			name:     "execve",
			raw:      buildRawFlightBytes(1001, 12, 10, 0, flightKindExecve, 59, 0, 0, 0, "sh\x00junk", []byte("/usr/bin/pytest\x00trailing")),
			wantKind: "EXECVE",
			wantPath: "/usr/bin/pytest",
			wantComm: "sh",
		},
		{
			name:     "file_write_full_len_128",
			raw:      buildRawFlightBytes(1002, 13, 10, 1000, flightKindFileWrite, 257, 0, 0, 0, "python3", bytes.Repeat([]byte("a"), 128)),
			wantKind: "FILE_WRITE",
			wantPath: string(bytes.Repeat([]byte("a"), 128)),
			wantComm: "python3",
		},
		{
			name:     "execve_long_path_110",
			raw:      buildRawFlightBytes(1008, 13, 10, 1000, flightKindExecve, 59, 0, 0, 0, "runner", append([]byte("/opt/kiln/"), bytes.Repeat([]byte("x"), 100)...)),
			wantKind: "EXECVE",
			wantPath: "/opt/kiln/" + string(bytes.Repeat([]byte("x"), 100)),
			wantComm: "runner",
		},
		{
			name:     "connect_attempt_legacy_family_0",
			raw:      buildRawFlightBytes(1003, 14, 10, 1000, flightKindConnectAttempt, 42, 0, 5432, 0, "psql", []byte{10, 42, 0, 7}),
			wantKind: "CONNECT_ATTEMPT",
			wantPath: "10.42.0.7",
			wantPort: 5432,
			wantComm: "psql",
		},
		{
			name:     "connect_attempt_af_inet",
			raw:      buildRawFlightBytes(1009, 14, 10, 1000, flightKindConnectAttempt, 42, 0, (uint32(afInet)<<16)|443, 0, "curl", []byte{1, 1, 1, 1}),
			wantKind: "CONNECT_ATTEMPT",
			wantPath: "1.1.1.1",
			wantPort: 443,
			wantComm: "curl",
		},
		{
			name: "connect_attempt_af_inet6",
			raw: buildRawFlightBytes(1010, 14, 10, 1000, flightKindConnectAttempt, 42, 0, (uint32(afInet6)<<16)|8443, 0, "curl",
				[]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}),
			wantKind: "CONNECT_ATTEMPT",
			wantPath: "2001:db8::1",
			wantPort: 8443,
			wantComm: "curl",
		},
		{
			name: "connect_result_af_inet6_v4mapped",
			raw: buildRawFlightBytes(1011, 14, 10, 1000, flightKindConnectResult, 42, -111, (uint32(afInet6)<<16)|443, 0, "curl",
				[]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1}),
			wantKind: "CONNECT_RESULT",
			wantPath: "::ffff:1.1.1.1",
			wantPort: 443,
			wantRet:  -111,
			wantComm: "curl",
		},
		{
			name:     "connect_attempt_unknown_family",
			raw:      buildRawFlightBytes(1012, 14, 10, 1000, flightKindConnectAttempt, 42, 0, (uint32(99)<<16)|1234, 0, "weird", []byte{1, 2, 3, 4}),
			wantKind: "CONNECT_ATTEMPT",
			wantPath: "",
			wantPort: 1234,
			wantComm: "weird",
		},
		{
			name:     "connect_result_econnrefused",
			raw:      buildRawFlightBytes(1004, 14, 10, 1000, flightKindConnectResult, 42, -111, (uint32(afInet)<<16)|6379, 0, "redis-cli", []byte{127, 0, 0, 1}),
			wantKind: "CONNECT_RESULT",
			wantPath: "127.0.0.1",
			wantPort: 6379,
			wantRet:  -111,
			wantComm: "redis-cli",
		},
		{
			name:     "signal_sigsegv",
			raw:      buildRawFlightBytes(1005, 15, 15, 0, flightKindSignal, 0, 0, 0, 11, "worker", []byte("ignored")),
			wantKind: "SIGNAL",
			wantPath: "",
			wantSig:  11,
			wantComm: "worker",
		},
		{
			name:     "kill_sigkill",
			raw:      buildRawFlightBytes(1006, 16, 16, 0, flightKindKill, 62, 0, 0, 9, "killer", []byte("ignored")),
			wantKind: "KILL",
			wantPath: "",
			wantSig:  9,
			wantComm: "killer",
		},
		{
			name:     "unknown_kind",
			raw:      buildRawFlightBytes(1007, 1, 1, 0, 99, 0, 0, 0, 0, "x", nil),
			wantKind: "UNKNOWN_99",
			wantComm: "x",
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			seq := uint64(i + 1)
			ev, err := decodeRawFlightEvent(tc.raw, seq, 7, "deadbeef")
			if err != nil {
				t.Fatalf("decodeRawFlightEvent: %v", err)
			}
			if ev.Seq != seq || ev.ForkGeneration != 7 || ev.ShardNonce != "deadbeef" {
				t.Fatalf("unexpected metadata: %+v", ev)
			}
			if ev.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", ev.Kind, tc.wantKind)
			}
			if ev.PathOrAddr != tc.wantPath {
				t.Errorf("PathOrAddr = %q, want %q", ev.PathOrAddr, tc.wantPath)
			}
			if ev.Port != tc.wantPort {
				t.Errorf("Port = %d, want %d", ev.Port, tc.wantPort)
			}
			if ev.Ret != tc.wantRet {
				t.Errorf("Ret = %d, want %d", ev.Ret, tc.wantRet)
			}
			if ev.Signal != tc.wantSig {
				t.Errorf("Signal = %d, want %d", ev.Signal, tc.wantSig)
			}
			if ev.Comm != tc.wantComm {
				t.Errorf("Comm = %q, want %q", ev.Comm, tc.wantComm)
			}
		})
	}
}

func TestFlightRecorderRingCheckpointAndConcurrency(t *testing.T) {
	fr := NewFlightRecorder(4)
	fr.SetContext(2, "nonce-a")

	// Missing checkpoint file is a clean no-op.
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.jsonl")
	if err := fr.LoadPersisted(missingPath); err != nil {
		t.Fatalf("LoadPersisted(missing): %v", err)
	}

	// Push 6 events into a ring of capacity 4 -> 2 evicted.
	for i := 1; i <= 6; i++ {
		fr.RecordSynthetic(&guestv1.FlightEvent{
			Kind:       "EXECVE",
			PathOrAddr: filepath.Join("/bin", string(rune('a'+i-1))),
			Ret:        int64(i),
		})
	}

	evs, total, dropped := fr.Snapshot(10, false)
	if total != 6 || dropped != 2 {
		t.Fatalf("got total=%d dropped=%d, want total=6 dropped=2", total, dropped)
	}
	if len(evs) != 4 {
		t.Fatalf("len(evs) = %d, want 4", len(evs))
	}
	if evs[0].Seq != 3 || evs[3].Seq != 6 {
		t.Fatalf("expected seq 3..6, got %d..%d", evs[0].Seq, evs[3].Seq)
	}
	if evs[0].ForkGeneration != 2 || evs[0].ShardNonce != "nonce-a" {
		t.Fatalf("unexpected context stamp: %+v", evs[0])
	}

	// Tail slicing with max < len.
	tail, _, _ := fr.Snapshot(2, false)
	if len(tail) != 2 || tail[0].Seq != 5 || tail[1].Seq != 6 {
		t.Fatalf("unexpected tail snapshot: %+v", tail)
	}

	// Caller mutation must not mutate internal ring.
	tail[0].Comm = "mutated"
	check, _, _ := fr.Snapshot(2, false)
	if check[0].Comm == "mutated" {
		t.Fatal("Snapshot returned aliased proto pointer")
	}

	// Checkpoint to disk atomically (no leftover .tmp files).
	ckptDir := t.TempDir()
	ckptPath := filepath.Join(ckptDir, "sub", "flight.jsonl")
	if err := fr.Checkpoint(ckptPath); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(ckptPath))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "flight.jsonl" {
		t.Fatalf("unexpected files in checkpoint dir: %v", entries)
	}

	// Reload into a fresh recorder simulating post-fork restart.
	fr2 := NewFlightRecorder(4)
	fr2.SetContext(3, "nonce-b")
	if err := fr2.LoadPersisted(ckptPath); err != nil {
		t.Fatalf("LoadPersisted: %v", err)
	}
	fr2.RecordSynthetic(&guestv1.FlightEvent{
		Kind:       "CONNECT_RESULT",
		PathOrAddr: "127.0.0.1",
		Port:       5432,
		Ret:        -111,
	})

	liveOnly, _, _ := fr2.Snapshot(10, false)
	if len(liveOnly) != 1 || liveOnly[0].Seq != 7 {
		t.Fatalf("expected live seq=7, got %+v", liveOnly)
	}
	if liveOnly[0].ForkGeneration != 3 || liveOnly[0].ShardNonce != "nonce-b" {
		t.Fatalf("expected fork context 3/nonce-b, got %+v", liveOnly[0])
	}

	withPersisted, _, _ := fr2.Snapshot(10, true)
	if len(withPersisted) != 5 {
		t.Fatalf("expected 5 combined events (4 persisted + 1 live), got %d", len(withPersisted))
	}
	if withPersisted[0].Seq != 3 || withPersisted[4].Seq != 7 {
		t.Fatalf("expected seq 3..7, got %d..%d", withPersisted[0].Seq, withPersisted[4].Seq)
	}

	// Malformed JSONL must return an error.
	badPath := filepath.Join(ckptDir, "bad.jsonl")
	if err := os.WriteFile(badPath, []byte("{not-json\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := fr2.LoadPersisted(badPath); err == nil {
		t.Fatal("expected error for malformed JSONL")
	}

	// Exercise non-fatal Start()/Close() behavior.
	if runtime.GOOS != "linux" {
		if err := fr2.Start(); err == nil {
			t.Fatal("expected Start() error on non-Linux")
		}
		if fr2.Active() {
			t.Fatal("expected Active() == false on non-Linux")
		}
		if fr2.Error() == "" {
			t.Fatal("expected non-empty Error() on non-Linux")
		}
		if ids := fr2.ProgIDs(); len(ids) != 0 {
			t.Fatalf("expected empty ProgIDs(), got %v", ids)
		}
		if fr2.KernelRelease() == "" {
			t.Fatal("expected non-empty KernelRelease()")
		}
	}
	if err := fr2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Race-check concurrent writers/readers.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				fr.SetContext(uint64(id), "race")
				fr.RecordSynthetic(&guestv1.FlightEvent{Kind: "SIGNAL", Signal: 15})
				_, _, _ = fr.Snapshot(4, true)
			}
		}(g)
	}
	wg.Wait()
}

func TestOpenatPreservesPathAfterReserveZeroing(t *testing.T) {
	insns := buildSysEnterProgram(amd64FlightABI, 3, 4)
	inOpenat := false
	sawPathRead := false
	for i, ins := range insns {
		switch ins.Symbol() {
		case "handle_openat":
			inOpenat = true
		case "handle_connect":
			inOpenat = false
		}
		if !inOpenat {
			continue
		}
		if ins.OpCode.JumpOp() == asm.Call && ins.OpCode.Source() == asm.ImmSource && asm.BuiltinFunc(ins.Constant) == asm.FnProbeReadUserStr {
			sawPathRead = true
		}
		if sawPathRead && ins.OpCode == asm.StoreImmOp(asm.DWord) && ins.Dst == asm.R7 && (ins.Offset == offFlightPath || ins.Offset == offFlightPath+8) {
			t.Fatalf("insn %d zeroes R7+%d after FnProbeReadUserStr in handle_openat/handle_openat2, clobbering FILE_WRITE path", i, ins.Offset)
		}
	}
	if !sawPathRead {
		t.Fatal("did not locate FnProbeReadUserStr inside handle_openat")
	}
}
