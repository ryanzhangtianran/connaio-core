//go:build linux && !android

package process

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestSocketOwnerPortReuse(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	record := func(inode uint32) netlink.Message {
		r := &inetDiagResponse{Family: unix.AF_INET, INode: inode}
		binary.BigEndian.PutUint16(r.SrcPort[:], 43210)
		copy(r.Src[:], ip.AsSlice())
		return netlink.Message{Data: unsafe.Slice((*byte)(unsafe.Pointer(r)), inetDiagResponseSize)}
	}
	stale := record(0)
	if _, _, err := socketOwner([]netlink.Message{stale}, ip, 43210); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ownerless socket: %v", err)
	}
	_, inode, err := socketOwner([]netlink.Message{stale, record(42)}, ip, 43210)
	if err != nil || inode != 42 {
		t.Fatalf("expected live socket, got inode %d, err %v", inode, err)
	}
}
