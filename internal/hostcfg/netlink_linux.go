package hostcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

const auditListRules = 1013

// kernelExeFilters asks the kernel for its audit rules, over the same netlink
// request auditctl uses, and returns their `exe` conditions in order. It only
// reads, and needs the same privilege as `auditctl -l`.
func kernelExeFilters() ([]exeFilter, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_AUDIT)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 3}); err != nil {
		return nil, err
	}
	req := make([]byte, syscall.NLMSG_HDRLEN)
	order := binary.NativeEndian
	order.PutUint32(req[0:], syscall.NLMSG_HDRLEN)
	order.PutUint16(req[4:], auditListRules)
	order.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	order.PutUint32(req[8:], 1)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []exeFilter
	buf := make([]byte, 64<<10)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, fmt.Errorf("reading the audit rules from the kernel: %w", err)
		}
		if k, ok := from.(*syscall.SockaddrNetlink); !ok || k.Pid != 0 {
			continue // not from the kernel
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return out, nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) >= 4 {
					if code := int32(order.Uint32(m.Data)); code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
			case auditListRules:
				f, err := exeFilters(m.Data)
				if err != nil {
					return nil, err
				}
				out = append(out, f...)
			default:
				return nil, errors.New("unexpected reply to the audit rule request")
			}
		}
	}
}
