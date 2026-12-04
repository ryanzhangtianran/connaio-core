package ruijie

import (
	"encoding/binary"
	"errors"
)

// Bounded LZO1X-1 packet codec for RG-SSLVPN datagrams (compressed whole frame
// before DTLS write and decompressed after DTLS read).
// Format specification: Linux kernel Documentation/staging/lzo.rst.

const maxLZOSize = 65535

var (
	errLZOTruncated = errors.New("lzo: truncated packet")
	errLZOOverflow  = errors.New("lzo: packet exceeds maximum size")
	errLZOBadMatch  = errors.New("lzo: invalid back-reference")
	errLZOBadEOF    = errors.New("lzo: invalid end marker")
)

// lzoCompress encodes src as a wire-compatible LZO1X-1 literal stream.
// Emitting literals guarantees bounded output expansion and avoids hash-table overhead.
func lzoCompress(src []byte) ([]byte, error) {
	if len(src) > maxLZOSize {
		return nil, errLZOOverflow
	}
	out := make([]byte, 0, len(src)+len(src)/255+5)
	n := len(src)
	switch {
	case n == 0:
	case n <= 238:
		out = append(out, byte(n+17))
	default:
		out = append(out, 0)
		rem := n - 18
		for rem > 255 {
			out = append(out, 0)
			rem -= 255
		}
		out = append(out, byte(rem))
	}
	out = append(out, src...)
	// LZO1X end-of-stream marker: op=17, offset=0x0000
	out = append(out, 17, 0, 0)
	if len(out) > maxLZOSize {
		return nil, errLZOOverflow
	}
	return out, nil
}

// lzoDecompress decodes an LZO1X-1 packet with a strict upper bound on output bytes.
func lzoDecompress(src []byte, limit int) ([]byte, error) {
	if limit < 0 || limit > maxLZOSize {
		return nil, errLZOOverflow
	}
	if len(src) == 0 {
		return nil, errLZOTruncated
	}
	if len(src) > maxLZOSize {
		return nil, errLZOOverflow
	}

	pos := 0
	out := make([]byte, 0, min(limit, 1500))

	readByte := func() (byte, error) {
		if pos >= len(src) {
			return 0, errLZOTruncated
		}
		b := src[pos]
		pos++
		return b, nil
	}

	readLE16 := func() (int, error) {
		if len(src)-pos < 2 {
			return 0, errLZOTruncated
		}
		v := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
		pos += 2
		return v, nil
	}

	readExtLen := func(low, base int) (int, error) {
		if low != 0 {
			return low, nil
		}
		total := base
		for {
			b, err := readByte()
			if err != nil {
				return 0, err
			}
			if b != 0 {
				if total > limit-int(b) {
					return 0, errLZOOverflow
				}
				return total + int(b), nil
			}
			if total > limit-255 {
				return 0, errLZOOverflow
			}
			total += 255
		}
	}

	copyLiterals := func(n int) error {
		if n < 0 || n > limit-len(out) {
			return errLZOOverflow
		}
		if n > len(src)-pos {
			return errLZOTruncated
		}
		out = append(out, src[pos:pos+n]...)
		pos += n
		return nil
	}

	copyMatch := func(dist, n int) error {
		if dist <= 0 || dist > len(out) {
			return errLZOBadMatch
		}
		if n < 0 || n > limit-len(out) {
			return errLZOOverflow
		}
		start := len(out) - dist
		for i := 0; i < n; i++ {
			out = append(out, out[start+i])
		}
		return nil
	}

	state := 0
	if src[0] > 17 {
		pos = 1
		litLen := int(src[0]) - 17
		if err := copyLiterals(litLen); err != nil {
			return nil, err
		}
		state = min(litLen, 4)
	}

	for {
		op, err := readByte()
		if err != nil {
			return nil, err
		}
		code := int(op)
		if code < 16 && state == 0 {
			litLen, err := readExtLen(code, 15)
			if err != nil {
				return nil, err
			}
			if err := copyLiterals(litLen + 3); err != nil {
				return nil, err
			}
			state = 4
			continue
		}

		var matchLen, dist, trailing int
		switch {
		case code < 16:
			hi, err := readByte()
			if err != nil {
				return nil, err
			}
			dist = 1 + (code >> 2) + (int(hi) << 2)
			matchLen = 2
			if state == 4 {
				dist += 2048
				matchLen = 3
			}
			trailing = code & 3
		case code >= 64:
			hi, err := readByte()
			if err != nil {
				return nil, err
			}
			matchLen = (code >> 5) + 1
			dist = 1 + ((code >> 2) & 7) + (int(hi) << 3)
			trailing = code & 3
		case code >= 32:
			matchLen, err = readExtLen(code&31, 31)
			if err != nil {
				return nil, err
			}
			matchLen += 2
			off, err := readLE16()
			if err != nil {
				return nil, err
			}
			dist = 1 + (off >> 2)
			trailing = off & 3
		default: // 16..31 (long distance or EOF marker)
			matchLen, err = readExtLen(code&7, 7)
			if err != nil {
				return nil, err
			}
			matchLen += 2
			off, err := readLE16()
			if err != nil {
				return nil, err
			}
			dist = ((code & 8) << 11) + (off >> 2)
			if dist == 0 {
				if matchLen != 3 || off != 0 || pos != len(src) {
					return nil, errLZOBadEOF
				}
				return out, nil
			}
			dist += 16384
			trailing = off & 3
		}

		if err := copyMatch(dist, matchLen); err != nil {
			return nil, err
		}
		if err := copyLiterals(trailing); err != nil {
			return nil, err
		}
		state = trailing
	}
}
