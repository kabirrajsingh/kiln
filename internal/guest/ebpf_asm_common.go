package guest

import (
	"fmt"

	"github.com/cilium/ebpf/asm"
)

const (
	// Stack offsets used by the eBPF programs (strictly <= 512 bytes, 8-byte aligned).
	stackPtRegTmp  int16 = -8  // 8 bytes: bpf_probe_read_kernel/user scratch (pt_regs field or open_how.flags)
	stackSockAddr  int16 = -40 // 32 bytes: struct sockaddr_in (16B) / sockaddr_in6 (28B)
	stackConnKey   int16 = -48 // 8 bytes: pid_tgid key for pending_connects map
	stackConnValue int16 = -72 // 24 bytes: {family uint32, port uint32, addr [16]byte}
	stackConnPort  int16 = -68 // offset +4 within stackConnValue
	stackConnAddr  int16 = -64 // offset +8 within stackConnValue (16 bytes)

	// openat(2)/openat2(2) write/create/truncate flags: O_WRONLY | O_RDWR | O_CREAT | O_TRUNC.
	openatWriteMask int32 = 0x1 | 0x2 | 0x40 | 0x200 // 0x243

	afInet  int32 = 2
	afInet6 int32 = 10

	pendingConnValueSize = 24

	// Little-endian integer constants for matching the "/proc/" prefix in path[0..6].
	procPrefixLE0 int32 = 0x6f72702f // "/pro"
	procPrefixLE1 int32 = 0x2f63     // "c/"
)

// flightArchABI holds verified Linux ABI pt_regs offsets and syscall numbers
// for zero-BTF raw_tracepoint attachment.
type flightArchABI struct {
	goarch      string
	ptRegsArg1  int16
	ptRegsArg2  int16
	ptRegsArg3  int16
	ptRegsArg4  int16
	ptRegsArg5  int16
	ptRegsArg6  int16
	sysExecve   int32
	sysExecveat int32
	sysOpen     int32 // -1 on arches without legacy open(2) (e.g. arm64)
	sysCreat    int32 // -1 on arches without legacy creat(2) (e.g. arm64)
	sysOpenat   int32
	sysOpenat2  int32
	sysConnect  int32
	sysSendto   int32
	sysKill     int32
	sysTgkill   int32
}

var (
	amd64FlightABI = flightArchABI{
		goarch:      "amd64",
		ptRegsArg1:  112, // rdi
		ptRegsArg2:  104, // rsi
		ptRegsArg3:  96,  // rdx
		ptRegsArg4:  56,  // r10
		ptRegsArg5:  72,  // r8
		ptRegsArg6:  64,  // r9
		sysExecve:   59,
		sysExecveat: 322,
		sysOpen:     2,
		sysCreat:    85,
		sysOpenat:   257,
		sysOpenat2:  437,
		sysConnect:  42,
		sysSendto:   44,
		sysKill:     62,
		sysTgkill:   234,
	}
	arm64FlightABI = flightArchABI{
		goarch:      "arm64",
		ptRegsArg1:  0,  // x0
		ptRegsArg2:  8,  // x1
		ptRegsArg3:  16, // x2
		ptRegsArg4:  24, // x3
		ptRegsArg5:  32, // x4
		ptRegsArg6:  40, // x5
		sysExecve:   221,
		sysExecveat: 281,
		sysOpen:     -1,
		sysCreat:    -1,
		sysOpenat:   56,
		sysOpenat2:  437,
		sysConnect:  203,
		sysSendto:   206,
		sysKill:     129,
		sysTgkill:   131,
	}
)

var trackedSignals = []int32{
	2,  // SIGINT
	6,  // SIGABRT
	7,  // SIGBUS
	8,  // SIGFPE
	9,  // SIGKILL
	11, // SIGSEGV
	14, // SIGALRM
	15, // SIGTERM
}

func flightABIForArch(goarch string) (flightArchABI, error) {
	switch goarch {
	case "amd64":
		return amd64FlightABI, nil
	case "arm64":
		return arm64FlightABI, nil
	default:
		return flightArchABI{}, fmt.Errorf("unsupported eBPF architecture %q (want amd64 or arm64)", goarch)
	}
}

// emitReadPtReg reads an 8-byte register field from the struct pt_regs pointer
// held in R9 via bpf_probe_read_kernel into stackPtRegTmp, jumping to errLabel
// on failure, and loads the value into dst.
// Clobbers R0..R5; preserves R6..R8 (and R9 unless dst == R9).
func emitReadPtReg(dst asm.Register, offset int16, errLabel string) asm.Instructions {
	insns := asm.Instructions{
		asm.StoreImm(asm.RFP, stackPtRegTmp, 0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, int32(stackPtRegTmp)),
		asm.Mov.Imm(asm.R2, 8),
		asm.Mov.Reg(asm.R3, asm.R9),
	}
	if offset != 0 {
		insns = append(insns, asm.Add.Imm(asm.R3, int32(offset)))
	}
	insns = append(insns,
		asm.FnProbeReadKernel.Call(),
		asm.JNE.Imm(asm.R0, 0, errLabel),
		asm.LoadMem(dst, asm.RFP, stackPtRegTmp, asm.DWord),
	)
	return insns
}

// emitReserveRingBuf reserves a fixed 192-byte rawFlightEvent sample in ringbufFD.
// Jumps to emptyLabel if reservation returns NULL; otherwise stores the verified
// non-null sample pointer in R7 and zeroes reusable variable fields before any
// handler populates them. Clobbers R0..R5.
func emitReserveRingBuf(ringbufFD int, emptyLabel string) asm.Instructions {
	return asm.Instructions{
		asm.LoadMapPtr(asm.R1, ringbufFD),
		asm.Mov.Imm(asm.R2, flightEventSize),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnRingbufReserve.Call(),
		asm.JEq.Imm(asm.R0, 0, emptyLabel),
		asm.Mov.Reg(asm.R7, asm.R0),
		// Zero stale reused ringbuf fields before handler writes (ret, port, signal, 16B addr/path prefix).
		asm.StoreImm(asm.R7, offFlightRet, 0, asm.DWord),
		asm.StoreImm(asm.R7, offFlightPort, 0, asm.DWord),
		asm.StoreImm(asm.R7, offFlightPath, 0, asm.DWord),
		asm.StoreImm(asm.R7, offFlightPath+8, 0, asm.DWord),
	}
}

// emitFillEventHeader populates ts_ns, pid, tgid, uid, kind, syscall_nr, and comm
// on the reserved ringbuf sample pointed to by R7.
// If useImmSyscall is true, syscall_nr is set to syscallImm; otherwise from syscallReg.
// Clobbers R0..R5; preserves R6..R9.
func emitFillEventHeader(kind uint32, syscallReg asm.Register, syscallImm int32, useImmSyscall bool) asm.Instructions {
	insns := asm.Instructions{
		// ts_ns (0..8)
		asm.FnKtimeGetNs.Call(),
		asm.StoreMem(asm.R7, offFlightTsNs, asm.R0, asm.DWord),
		// pid (8..12, low 32) and tgid (12..16, high 32)
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.R7, offFlightPid, asm.R0, asm.DWord),
		// uid (16..20, low 32)
		asm.FnGetCurrentUidGid.Call(),
		asm.StoreMem(asm.R7, offFlightUid, asm.R0, asm.Word),
		// kind (20..24)
		asm.StoreImm(asm.R7, offFlightKind, int64(kind), asm.Word),
	}
	if useImmSyscall {
		insns = append(insns, asm.StoreImm(asm.R7, offFlightSyscallNr, int64(syscallImm), asm.DWord))
	} else {
		insns = append(insns, asm.StoreMem(asm.R7, offFlightSyscallNr, syscallReg, asm.DWord))
	}
	// comm (48..64)
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Add.Imm(asm.R1, offFlightComm),
		asm.Mov.Imm(asm.R2, flightEventCommLen),
		asm.FnGetCurrentComm.Call(),
	)
	return insns
}

// emitSubmitAndReturn submits the ringbuf sample in R7 and exits with return code 0.
func emitSubmitAndReturn() asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRingbufSubmit.Call(),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	}
}

// buildSysEnterProgram constructs the zero-BTF raw_tracepoint/sys_enter program.
// ctx layout: args[0] (offset 0) = struct pt_regs *regs, args[1] (offset 8) = long syscall_id.
//
// Callee-saved register usage:
//
//	R6: ctx
//	R7: socklen_t during connect/sendto parsing; reserved rawFlightEvent* inside emit blocks
//	R8: syscall_id
//	R9: regs ptr, then syscall-specific user pointer or signal number
func buildSysEnterProgram(abi flightArchABI, ringbufFD, pendingFD int) asm.Instructions {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R9, asm.R6, 0, asm.DWord), // args[0]: struct pt_regs *regs
		asm.LoadMem(asm.R8, asm.R6, 8, asm.DWord), // args[1]: long syscall_id
		asm.JEq.Imm(asm.R9, 0, "exit"),

		asm.JEq.Imm(asm.R8, abi.sysExecve, "handle_execve"),
		asm.JEq.Imm(asm.R8, abi.sysExecveat, "handle_execveat"),
		asm.JEq.Imm(asm.R8, abi.sysOpenat, "handle_openat"),
		asm.JEq.Imm(asm.R8, abi.sysOpenat2, "handle_openat2"),
	}
	if abi.sysOpen >= 0 {
		insns = append(insns, asm.JEq.Imm(asm.R8, abi.sysOpen, "handle_open"))
	}
	if abi.sysCreat >= 0 {
		insns = append(insns, asm.JEq.Imm(asm.R8, abi.sysCreat, "handle_creat"))
	}
	insns = append(insns,
		asm.JEq.Imm(asm.R8, abi.sysConnect, "handle_connect"),
		asm.JEq.Imm(asm.R8, abi.sysSendto, "handle_sendto"),
		asm.JEq.Imm(asm.R8, abi.sysKill, "handle_kill"),
		asm.JEq.Imm(asm.R8, abi.sysTgkill, "handle_tgkill"),
		asm.Ja.Label("exit"),
	)

	// handle_execve: execve(const char *filename, ...)
	execve := emitReadPtReg(asm.R9, abi.ptRegsArg1, "exit")
	execve[0] = execve[0].WithSymbol("handle_execve")
	execve = append(execve, asm.Ja.Label("emit_exec_path"))
	insns = append(insns, execve...)

	// handle_execveat: execveat(int dirfd, const char *pathname, ...)
	execveat := emitReadPtReg(asm.R9, abi.ptRegsArg2, "exit")
	execveat[0] = execveat[0].WithSymbol("handle_execveat")
	insns = append(insns, execveat...)

	// emit_exec_path: R8 = syscall_id, R9 = user pathname pointer
	insns = append(insns, asm.JEq.Imm(asm.R9, 0, "exit").WithSymbol("emit_exec_path"))
	insns = append(insns, emitReserveRingBuf(ringbufFD, "exit")...)
	insns = append(insns, emitFillEventHeader(flightKindExecve, asm.R8, 0, false)...)
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Add.Imm(asm.R1, offFlightPath),
		asm.Mov.Imm(asm.R2, flightEventPathLen),
		asm.Mov.Reg(asm.R3, asm.R9),
		asm.FnProbeReadUserStr.Call(),
	)
	insns = append(insns, emitSubmitAndReturn()...)

	// handle_openat: openat(int dirfd, const char *pathname, int flags, ...)
	openatFlags := emitReadPtReg(asm.R1, abi.ptRegsArg3, "exit")
	openatFlags[0] = openatFlags[0].WithSymbol("handle_openat")
	insns = append(insns, openatFlags...)
	insns = append(insns,
		asm.And.Imm(asm.R1, openatWriteMask),
		asm.JEq.Imm(asm.R1, 0, "exit"),
	)
	insns = append(insns, emitReadPtReg(asm.R9, abi.ptRegsArg2, "exit")...)
	insns = append(insns, asm.Ja.Label("emit_open_path"))

	// handle_openat2: openat2(int dirfd, const char *pathname, struct open_how *how, size_t size)
	openat2Size := emitReadPtReg(asm.R1, abi.ptRegsArg4, "exit")
	openat2Size[0] = openat2Size[0].WithSymbol("handle_openat2")
	insns = append(insns, openat2Size...)
	insns = append(insns, asm.JLT.Imm(asm.R1, 8, "exit"))
	insns = append(insns, emitReadPtReg(asm.R3, abi.ptRegsArg3, "exit")...)
	insns = append(insns,
		asm.JEq.Imm(asm.R3, 0, "exit"),
		asm.StoreImm(asm.RFP, stackPtRegTmp, 0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, int32(stackPtRegTmp)),
		asm.Mov.Imm(asm.R2, 8),
		asm.FnProbeReadUser.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R1, asm.RFP, stackPtRegTmp, asm.DWord),
		asm.And.Imm(asm.R1, openatWriteMask),
		asm.JEq.Imm(asm.R1, 0, "exit"),
	)
	insns = append(insns, emitReadPtReg(asm.R9, abi.ptRegsArg2, "exit")...)
	insns = append(insns, asm.Ja.Label("emit_open_path"))

	if abi.sysOpen >= 0 {
		// handle_open: open(const char *pathname, int flags, ...)
		openFlags := emitReadPtReg(asm.R1, abi.ptRegsArg2, "exit")
		openFlags[0] = openFlags[0].WithSymbol("handle_open")
		insns = append(insns, openFlags...)
		insns = append(insns,
			asm.And.Imm(asm.R1, openatWriteMask),
			asm.JEq.Imm(asm.R1, 0, "exit"),
		)
		insns = append(insns, emitReadPtReg(asm.R9, abi.ptRegsArg1, "exit")...)
		if abi.sysCreat >= 0 {
			insns = append(insns, asm.Ja.Label("emit_open_path"))
		}
	}
	if abi.sysCreat >= 0 {
		// handle_creat: creat(const char *pathname, mode_t mode) — always write/create/truncate.
		creatPath := emitReadPtReg(asm.R9, abi.ptRegsArg1, "exit")
		creatPath[0] = creatPath[0].WithSymbol("handle_creat")
		insns = append(insns, creatPath...)
	}

	insns = append(insns, asm.JEq.Imm(asm.R9, 0, "exit").WithSymbol("emit_open_path"))
	insns = append(insns, emitReserveRingBuf(ringbufFD, "exit")...)
	// Read pathname first so we can discard noisy "/proc/" opens before filling header.
	insns = append(insns,
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Add.Imm(asm.R1, offFlightPath),
		asm.Mov.Imm(asm.R2, flightEventPathLen),
		asm.Mov.Reg(asm.R3, asm.R9),
		asm.FnProbeReadUserStr.Call(),

		asm.LoadMem(asm.R1, asm.R7, offFlightPath, asm.Word),
		asm.JNE.Imm(asm.R1, procPrefixLE0, "openat_keep"),
		asm.LoadMem(asm.R2, asm.R7, offFlightPath+4, asm.Half),
		asm.JNE.Imm(asm.R2, procPrefixLE1, "openat_keep"),
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.Mov.Imm(asm.R2, 0),
		asm.FnRingbufDiscard.Call(),
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	)
	openatKeep := emitFillEventHeader(flightKindFileWrite, asm.R8, 0, false)
	openatKeep[0] = openatKeep[0].WithSymbol("openat_keep")
	insns = append(insns, openatKeep...)
	insns = append(insns, emitSubmitAndReturn()...)

	// handle_connect: connect(int fd, const struct sockaddr *addr, socklen_t addrlen)
	connectLen := emitReadPtReg(asm.R7, abi.ptRegsArg3, "exit")
	connectLen[0] = connectLen[0].WithSymbol("handle_connect")
	insns = append(insns, connectLen...)
	insns = append(insns,
		asm.Mov.Reg32(asm.R7, asm.R7), // zero-extend socklen_t (uint32)
		asm.JLT.Imm(asm.R7, 8, "exit"),
	)
	insns = append(insns, emitReadPtReg(asm.R9, abi.ptRegsArg2, "exit")...)
	insns = append(insns, asm.Ja.Label("parse_sockaddr"))

	// handle_sendto: sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen)
	sendtoLen := emitReadPtReg(asm.R7, abi.ptRegsArg6, "exit")
	sendtoLen[0] = sendtoLen[0].WithSymbol("handle_sendto")
	insns = append(insns, sendtoLen...)
	insns = append(insns,
		asm.Mov.Reg32(asm.R7, asm.R7), // zero-extend socklen_t (uint32)
		asm.JLT.Imm(asm.R7, 8, "exit"),
	)
	insns = append(insns, emitReadPtReg(asm.R9, abi.ptRegsArg5, "exit")...)

	// parse_sockaddr: R7 = socklen_t (uint32 >= 8), R8 = syscall_id, R9 = user sockaddr*
	insns = append(insns,
		asm.JEq.Imm(asm.R9, 0, "exit").WithSymbol("parse_sockaddr"),
		// Zero-initialize full 32B stackSockAddr and 24B stackConnValue before partial loads.
		asm.StoreImm(asm.RFP, stackSockAddr, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackSockAddr+8, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackSockAddr+16, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackSockAddr+24, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackConnValue, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackConnValue+8, 0, asm.DWord),
		asm.StoreImm(asm.RFP, stackConnValue+16, 0, asm.DWord),

		// Read initial 8 bytes to inspect sa_family (and full AF_INET prefix).
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, int32(stackSockAddr)),
		asm.Mov.Imm(asm.R2, 8),
		asm.Mov.Reg(asm.R3, asm.R9),
		asm.FnProbeReadUser.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),

		asm.LoadMem(asm.R0, asm.RFP, stackSockAddr, asm.Half),
		asm.JEq.Imm(asm.R0, afInet, "parse_inet4"),
		asm.JEq.Imm(asm.R0, afInet6, "parse_inet6"),
		asm.Ja.Label("exit"),

		// parse_inet4: convert BE16 sin_port at +2 to LE16 and store {AF_INET, port, sin_addr, 0..0}.
		asm.LoadMem(asm.R0, asm.RFP, stackSockAddr+2, asm.Half).WithSymbol("parse_inet4"),
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.And.Imm(asm.R1, 0xff),
		asm.LSh.Imm(asm.R1, 8),
		asm.RSh.Imm(asm.R0, 8),
		asm.Or.Reg(asm.R0, asm.R1),

		asm.StoreImm(asm.RFP, stackConnValue, int64(afInet), asm.Word),
		asm.StoreMem(asm.RFP, stackConnPort, asm.R0, asm.Word),
		asm.LoadMem(asm.R2, asm.RFP, stackSockAddr+4, asm.Word),
		asm.StoreMem(asm.RFP, stackConnAddr, asm.R2, asm.Word),
		asm.Ja.Label("store_connect_or_emit"),

		// parse_inet6: require socklen >= 28 (sizeof(struct sockaddr_in6)), read 28 bytes, store {AF_INET6, port, sin6_addr[16]}.
		asm.JLT.Imm(asm.R7, 28, "exit").WithSymbol("parse_inet6"),
		asm.Mov.Reg(asm.R1, asm.RFP),
		asm.Add.Imm(asm.R1, int32(stackSockAddr)),
		asm.Mov.Imm(asm.R2, 28),
		asm.Mov.Reg(asm.R3, asm.R9),
		asm.FnProbeReadUser.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),

		asm.LoadMem(asm.R0, asm.RFP, stackSockAddr+2, asm.Half),
		asm.Mov.Reg(asm.R1, asm.R0),
		asm.And.Imm(asm.R1, 0xff),
		asm.LSh.Imm(asm.R1, 8),
		asm.RSh.Imm(asm.R0, 8),
		asm.Or.Reg(asm.R0, asm.R1),

		asm.StoreImm(asm.RFP, stackConnValue, int64(afInet6), asm.Word),
		asm.StoreMem(asm.RFP, stackConnPort, asm.R0, asm.Word),
		asm.LoadMem(asm.R1, asm.RFP, stackSockAddr+8, asm.DWord),
		asm.StoreMem(asm.RFP, stackConnAddr, asm.R1, asm.DWord),
		asm.LoadMem(asm.R2, asm.RFP, stackSockAddr+16, asm.DWord),
		asm.StoreMem(asm.RFP, stackConnAddr+8, asm.R2, asm.DWord),

		// Do not overwrite pending_connects for sendto(2).
		asm.JEq.Imm(asm.R8, abi.sysSendto, "emit_connect_event").WithSymbol("store_connect_or_emit"),

		// Key pending_connects by bpf_get_current_pid_tgid().
		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, stackConnKey, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, pendingFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(stackConnKey)),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, int32(stackConnValue)),
		asm.Mov.Imm(asm.R4, 0), // BPF_ANY
		asm.FnMapUpdateElem.Call(),
	)
	connectReserve := emitReserveRingBuf(ringbufFD, "exit")
	connectReserve[0] = connectReserve[0].WithSymbol("emit_connect_event")
	insns = append(insns, connectReserve...)
	insns = append(insns, emitFillEventHeader(flightKindConnectAttempt, asm.R8, 0, false)...)
	insns = append(insns,
		asm.LoadMem(asm.R1, asm.RFP, stackConnValue, asm.Word),
		asm.LSh.Imm(asm.R1, 16),
		asm.LoadMem(asm.R2, asm.RFP, stackConnPort, asm.Word),
		asm.Or.Reg(asm.R1, asm.R2),
		asm.StoreMem(asm.R7, offFlightPort, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.RFP, stackConnAddr, asm.DWord),
		asm.StoreMem(asm.R7, offFlightPath, asm.R1, asm.DWord),
		asm.LoadMem(asm.R2, asm.RFP, stackConnAddr+8, asm.DWord),
		asm.StoreMem(asm.R7, offFlightPath+8, asm.R2, asm.DWord),
	)
	insns = append(insns, emitSubmitAndReturn()...)

	// handle_kill: kill(pid_t pid, int sig)
	killSig := emitReadPtReg(asm.R9, abi.ptRegsArg2, "exit")
	killSig[0] = killSig[0].WithSymbol("handle_kill")
	killSig = append(killSig, asm.Ja.Label("emit_kill_sig"))
	insns = append(insns, killSig...)

	// handle_tgkill: tgkill(pid_t tgid, pid_t tid, int sig)
	tgkillSig := emitReadPtReg(asm.R9, abi.ptRegsArg3, "exit")
	tgkillSig[0] = tgkillSig[0].WithSymbol("handle_tgkill")
	insns = append(insns, tgkillSig...)

	// emit_kill_sig: R8 = syscall_id, R9 = signal (skip signal 0 liveness probes).
	insns = append(insns,
		asm.Mov.Reg32(asm.R9, asm.R9).WithSymbol("emit_kill_sig"),
		asm.JEq.Imm(asm.R9, 0, "exit"),
	)
	insns = append(insns, emitReserveRingBuf(ringbufFD, "exit")...)
	insns = append(insns, emitFillEventHeader(flightKindKill, asm.R8, 0, false)...)
	insns = append(insns, asm.StoreMem(asm.R7, offFlightSignal, asm.R9, asm.Word))
	insns = append(insns, emitSubmitAndReturn()...)

	// exit
	insns = append(insns,
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
	return insns
}

// buildSysExitProgram constructs the zero-BTF raw_tracepoint/sys_exit program.
// ctx layout: args[0] (offset 0) = struct pt_regs *regs, args[1] (offset 8) = long ret.
// Pops pending_connects keyed by bpf_get_current_pid_tgid() and emits CONNECT_RESULT.
func buildSysExitProgram(abi flightArchABI, ringbufFD, pendingFD int) asm.Instructions {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R8, asm.R6, 8, asm.DWord), // args[1]: signed long ret

		asm.FnGetCurrentPidTgid.Call(),
		asm.StoreMem(asm.RFP, stackConnKey, asm.R0, asm.DWord),
		asm.LoadMapPtr(asm.R1, pendingFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(stackConnKey)),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),

		// Copy full 24-byte {family, port, addr[16]} onto stack before deleting map entry.
		asm.LoadMem(asm.R9, asm.R0, 0, asm.DWord),
		asm.StoreMem(asm.RFP, stackConnValue, asm.R9, asm.DWord),
		asm.LoadMem(asm.R9, asm.R0, 8, asm.DWord),
		asm.StoreMem(asm.RFP, stackConnValue+8, asm.R9, asm.DWord),
		asm.LoadMem(asm.R9, asm.R0, 16, asm.DWord),
		asm.StoreMem(asm.RFP, stackConnValue+16, asm.R9, asm.DWord),

		asm.LoadMapPtr(asm.R1, pendingFD),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, int32(stackConnKey)),
		asm.FnMapDeleteElem.Call(),
	}
	insns = append(insns, emitReserveRingBuf(ringbufFD, "exit")...)
	insns = append(insns, emitFillEventHeader(flightKindConnectResult, asm.R0, abi.sysConnect, true)...)
	insns = append(insns,
		asm.StoreMem(asm.R7, offFlightRet, asm.R8, asm.DWord),
		asm.LoadMem(asm.R1, asm.RFP, stackConnValue, asm.Word),
		asm.LSh.Imm(asm.R1, 16),
		asm.LoadMem(asm.R2, asm.RFP, stackConnPort, asm.Word),
		asm.Or.Reg(asm.R1, asm.R2),
		asm.StoreMem(asm.R7, offFlightPort, asm.R1, asm.Word),
		asm.LoadMem(asm.R1, asm.RFP, stackConnAddr, asm.DWord),
		asm.StoreMem(asm.R7, offFlightPath, asm.R1, asm.DWord),
		asm.LoadMem(asm.R2, asm.RFP, stackConnAddr+8, asm.DWord),
		asm.StoreMem(asm.R7, offFlightPath+8, asm.R2, asm.DWord),
	)
	insns = append(insns, emitSubmitAndReturn()...)
	insns = append(insns,
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
	return insns
}

// buildSignalGenerateProgram constructs the zero-BTF raw_tracepoint/signal_generate
// program. ctx layout: args[0] (offset 0) = int sig. Does NOT dereference task_struct.
func buildSignalGenerateProgram(ringbufFD int) asm.Instructions {
	insns := asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R8, asm.R6, 0, asm.DWord), // args[0]: int sig
		asm.Mov.Reg32(asm.R8, asm.R8),
	}
	for _, sig := range trackedSignals {
		insns = append(insns, asm.JEq.Imm(asm.R8, sig, "emit_signal"))
	}
	insns = append(insns, asm.Ja.Label("exit"))

	reserve := emitReserveRingBuf(ringbufFD, "exit")
	reserve[0] = reserve[0].WithSymbol("emit_signal")
	insns = append(insns, reserve...)
	insns = append(insns, emitFillEventHeader(flightKindSignal, asm.R0, 0, true)...)
	insns = append(insns, asm.StoreMem(asm.R7, offFlightSignal, asm.R8, asm.Word))
	insns = append(insns, emitSubmitAndReturn()...)
	insns = append(insns,
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
	return insns
}
