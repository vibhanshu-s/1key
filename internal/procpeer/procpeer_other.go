//go:build !windows && !linux

package procpeer

import "net/netip"

// Supported reports whether this OS can bind keys to processes.
const Supported = false

const tieIsReuse = true

func startOf(int) (uint64, error) { return 0, ErrUnsupported }

func ownerOf(netip.Addr, uint16, netip.Addr, uint16) (int, error) { return 0, ErrUnsupported }
func info(int) (Proc, error)                                      { return Proc{}, ErrUnsupported }
func walkLookup() func(int) (Proc, error)                         { return info }
