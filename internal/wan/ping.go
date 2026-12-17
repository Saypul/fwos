package wan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"
)

var seq atomic.Uint32

// Ping sends one ICMP echo to target out of dev (SO_BINDTODEVICE, so the
// route through that interface is used) and waits for the reply.
func Ping(ctx context.Context, dev string, target netip.Addr, timeout time.Duration) (time.Duration, error) {
	if !target.Is4() {
		return 0, errors.New("only IPv4 monitors are supported")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_ICMP)
	if err != nil {
		return 0, fmt.Errorf("raw socket: %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev); err != nil {
		return 0, fmt.Errorf("bind to %s: %w", dev, err)
	}
	if d, ok := ctx.Deadline(); ok && time.Until(d) < timeout {
		timeout = time.Until(d)
	}
	id := uint16(os.Getpid())
	sq := uint16(seq.Add(1))
	pkt := make([]byte, 16)
	pkt[0] = 8 // echo request
	binary.BigEndian.PutUint16(pkt[4:], id)
	binary.BigEndian.PutUint16(pkt[6:], sq)
	copy(pkt[8:], "bentara!")
	binary.BigEndian.PutUint16(pkt[2:], checksum(pkt))
	to := &syscall.SockaddrInet4{Addr: target.As4()}
	start := time.Now()
	if err := syscall.Sendto(fd, pkt, 0, to); err != nil {
		return 0, fmt.Errorf("send: %w", err)
	}
	deadline := start.Add(timeout)
	buf := make([]byte, 1500)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, errors.New("timeout")
		}
		tv := syscall.NsecToTimeval(left.Nanoseconds())
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return 0, fmt.Errorf("receive: %w", err)
		}
		f, ok := from.(*syscall.SockaddrInet4)
		if !ok || netip.AddrFrom4(f.Addr) != target || n < 20 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if n < ihl+8 {
			continue
		}
		icmp := buf[ihl:n]
		if icmp[0] == 0 && binary.BigEndian.Uint16(icmp[4:]) == id && binary.BigEndian.Uint16(icmp[6:]) == sq {
			return time.Since(start), nil
		}
	}
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, out)
	}
	return nil
}
