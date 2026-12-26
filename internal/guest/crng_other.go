//go:build !linux

package guest

func tryReseedKernelCRNG(_ uintptr) bool {
	return false
}
