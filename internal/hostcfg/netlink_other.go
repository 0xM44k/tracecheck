//go:build !linux

package hostcfg

import "errors"

func kernelExeFilters() ([]exeFilter, error) {
	return nil, errors.New("the kernel's audit rules can only be read on Linux")
}
