//go:build !linux

package canary

import "errors"

const closeOnExec = 0

func loopbackConnect() (int, error) { return 0, errors.New("only available on Linux") }
