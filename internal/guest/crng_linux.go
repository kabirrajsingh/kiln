//go:build linux

package guest

import "syscall"

// ioctlRNDRESEEDCRNG is _IO('R', 0x07), identical on linux/amd64 and linux/arm64.
const ioctlRNDRESEEDCRNG = 0x5207

func tryReseedKernelCRNG(fd uintptr) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlRNDRESEEDCRNG, 0)
	return errno == 0
}
