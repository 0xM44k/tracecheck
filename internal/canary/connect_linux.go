//go:build linux

package canary

import "syscall"

const closeOnExec = syscall.O_CLOEXEC

// loopbackConnect makes one blocking TCP connection to a temporary listener on
// 127.0.0.1 and returns the port. A blocking connect returns success, which is
// what rules that record only successful connections look for; Go's own dialer
// connects without blocking, so its call returns "in progress".
func loopbackConnect() (int, error) {
	l, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(l)
	local := &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if err := syscall.Bind(l, local); err != nil {
		return 0, err
	}
	if err := syscall.Listen(l, 1); err != nil {
		return 0, err
	}
	name, err := syscall.Getsockname(l)
	if err != nil {
		return 0, err
	}
	port := name.(*syscall.SockaddrInet4).Port
	c, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(c)
	// A host firewall must not be able to hold the check up for minutes.
	if err := syscall.SetsockoptTimeval(c, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &syscall.Timeval{Sec: 3}); err != nil {
		return 0, err
	}
	local.Port = port
	return port, syscall.Connect(c, local)
}
