//go:build linux

package main

import "syscall"

func main() {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	// IPv4-mapped IPv6 address ::ffff:1.1.1.1:80 guarantees raw SYS_connect(AF_INET6).
	sa := &syscall.SockaddrInet6{
		Port: 80,
		Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1},
	}
	_ = syscall.Connect(fd, sa)
}
