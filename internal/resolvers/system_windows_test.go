//go:build windows

package resolvers

import (
	"errors"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestSystemWindows(t *testing.T) {
	rs, err := System()
	if err != nil {
		t.Fatalf("System: %v", err)
	}
	for _, r := range rs {
		if r.IP == "" || r.Port != "53" || !r.System {
			t.Fatalf("unexpected resolver: %+v", r)
		}
	}
}

func TestWindowsDNSServersWithErrorsAndRetry(t *testing.T) {
	t.Run("reports Win32 errno from r1", func(t *testing.T) {
		want := syscall.Errno(5) // ERROR_ACCESS_DENIED
		_, err := windowsDNSServersWith(func(_ []byte, _ *uint32) uintptr {
			return uintptr(want)
		})
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	})

	t.Run("rejects buffer smaller than fixedInfo", func(t *testing.T) {
		_, err := windowsDNSServersWith(func(_ []byte, _ *uint32) uintptr {
			return 0
		})
		if err == nil || !strings.Contains(err.Error(), "buffer too small") {
			t.Fatalf("got %v, want buffer too small error", err)
		}
	})

	t.Run("retries once on second ERROR_BUFFER_OVERFLOW", func(t *testing.T) {
		calls := 0
		need := uint32(unsafe.Sizeof(fixedInfo{}))
		ips, err := windowsDNSServersWith(func(buf []byte, size *uint32) uintptr {
			calls++
			switch calls {
			case 1:
				*size = need
				return errorBufferOverflow
			case 2:
				*size = need + 64
				return errorBufferOverflow
			default:
				info := (*fixedInfo)(unsafe.Pointer(&buf[0]))
				copy(info.DnsServerList.IpAddress[:], "1.1.1.1\x00")
				return 0
			}
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 3 {
			t.Fatalf("calls = %d, want 3", calls)
		}
		if len(ips) != 1 || ips[0] != "1.1.1.1" {
			t.Fatalf("ips = %v, want [1.1.1.1]", ips)
		}
	})
}

func TestCString(t *testing.T) {
	if got := cString([]byte{'1', '.', '1', '.', '1', '.', '1', 0, 'x'}); got != "1.1.1.1" {
		t.Fatalf("got %q", got)
	}
	if got := cString([]byte{'a', 'b'}); got != "ab" {
		t.Fatalf("no-nul: %q", got)
	}
	if got := cString(nil); got != "" {
		t.Fatalf("nil: %q", got)
	}
}
