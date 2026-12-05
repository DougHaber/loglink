package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

type initialKey struct {
	flow
	version uint32
	dcid    string
}
type initialState struct {
	last       time.Time
	largest    uint64
	data, seen []byte
	contiguous int
	done       bool
}
type wire []byte

func (w *wire) take(n uint64) ([]byte, bool) {
	if n > uint64(len(*w)) {
		return nil, false
	}
	b := (*w)[:n]
	*w = (*w)[n:]
	return b, true
}
func (w *wire) number() (uint64, bool) {
	if len(*w) == 0 {
		return 0, false
	}
	b, ok := w.take(1 << ((*w)[0] >> 6))
	if !ok {
		return 0, false
	}
	v := uint64(b[0] & 63)
	for _, x := range b[1:] {
		v = v<<8 | uint64(x)
	}
	return v, true
}
func (w *wire) block() ([]byte, bool) {
	n, ok := w.number()
	if !ok {
		return nil, false
	}
	return w.take(n)
}
func (w *wire) id() ([]byte, bool) {
	n, ok := w.take(1)
	if !ok || n[0] > 20 {
		return nil, false
	}
	return w.take(uint64(n[0]))
}

func expandInitial(secret []byte, label string, size int) []byte {
	label = "tls13 " + label
	info := append([]byte{0, byte(size), byte(len(label))}, label...)
	key, _ := hkdf.Expand(sha256.New, secret, string(append(info, 0)), size)
	return key
}

// RFC 9001 section 5.2 and RFC 9369 section 3.3 define the public Initial keys.
func openInitial(packet []byte, offset int, key initialKey, expected uint64) ([]byte, uint64, bool) {
	salt, label := "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", "quic"
	if key.version != 1 {
		salt, label = "0dede3def700a6db819381be6e269dcbf9bd2ed9", "quicv2"
	}
	raw, _ := hex.DecodeString(salt)
	mac := hmac.New(sha256.New, raw)
	mac.Write([]byte(key.dcid))
	secret := expandInitial(mac.Sum(nil), "client in", 32)
	hp, _ := aes.NewCipher(expandInitial(secret, label+" hp", 16))
	var mask [16]byte
	hp.Encrypt(mask[:], packet[offset+4:offset+20])
	first := packet[0] ^ (mask[0] & 15)
	if first&12 != 0 {
		return nil, 0, false
	}
	n := int(first&3) + 1
	header := append([]byte(nil), packet[:offset+n]...)
	header[0] = first
	var truncated uint64
	for i := 0; i < n; i++ {
		header[offset+i] ^= mask[1+i]
		truncated = truncated<<8 | uint64(header[offset+i])
	}
	window := uint64(1) << (8 * n)
	pn := expected & ^(window-1) | truncated
	if pn+window/2 <= expected {
		pn += window
	} else if pn > expected+window/2 && pn >= window {
		pn -= window
	}
	iv := expandInitial(secret, label+" iv", 12)
	binary.BigEndian.PutUint64(iv[4:], binary.BigEndian.Uint64(iv[4:])^pn)
	block, _ := aes.NewCipher(expandInitial(secret, label+" key", 16))
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, 0, false
	}
	data, err := aead.Open(nil, iv, packet[len(header):], header)
	return data, pn, err == nil
}
func (p *engine) quic(f flow, e event, packet []byte, visible bool) {
	for len(packet) >= 7 && packet[0]&0xc0 == 0xc0 {
		version := binary.BigEndian.Uint32(packet[1:])
		typ := (packet[0] >> 4) & 3
		label := "v1"
		switch version {
		case 1:
			if typ != 0 {
				return
			}
		case 0x6b3343cf:
			if typ != 1 {
				return
			}
			label = "v2"
		default:
			return
		}
		w := wire(packet[5:])
		dcid, ok := w.id()
		if !ok {
			return
		}
		if _, ok = w.id(); !ok {
			return
		}
		if _, ok = w.block(); !ok {
			return
		}
		size, ok := w.number()
		if !ok || size < 20 || size > uint64(len(w)) {
			return
		}
		offset := len(packet) - len(w)
		end := offset + int(size)
		key := initialKey{f, version, string(dcid)}
		s := p.initials[key]
		expected := uint64(0)
		if s != nil {
			if s.done {
				return
			}
			expected = s.largest + 1
		}
		plain, pn, ok := openInitial(packet[:end], offset, key, expected)
		if !ok {
			return
		}
		if s == nil {
			room(p.initials, key, 256)
			s = &initialState{}
			p.initials[key] = s
		}
		s.last = e.Time
		s.largest = max(s.largest, pn)
		s.frames(plain)
		if s.contiguous >= 4 && s.data[0] == 1 {
			n := 4 + int(s.data[1])<<16 + int(s.data[2])<<8 + int(s.data[3])
			if n <= s.contiguous {
				hello, ok := quicHello(s.data[4:n])
				if ok {
					s.done = true
					s.data = nil
					s.seen = nil
					p.reportQUIC(f, e, visible, label, hello)
					return
				}
			}
		}
		packet = packet[end:]
	}
}
func (s *initialState) frames(w wire) {
	for len(w) > 0 {
		typ, ok := w.number()
		if !ok {
			return
		}
		switch typ {
		case 0, 1: // PADDING, PING
		case 2, 3: // ACK, optional ECN counters
			var ranges uint64
			for i := 0; i < 4; i++ {
				v, ok := w.number()
				if !ok {
					return
				}
				if i == 2 {
					ranges = v
				}
			}
			if ranges > uint64(len(w))/2 {
				return
			}
			fields := 2 * ranges
			if typ == 3 {
				fields += 3
			}
			for ; fields > 0; fields-- {
				if _, ok := w.number(); !ok {
					return
				}
			}
		case 6:
			off, ok := w.number()
			if !ok {
				return
			}
			data, ok := w.block()
			if !ok || off > 65536 || len(data) > 65536-int(off) {
				return
			}
			end := int(off) + len(data)
			if end > len(s.data) {
				s.data = append(s.data, make([]byte, end-len(s.data))...)
				s.seen = append(s.seen, make([]byte, end-len(s.seen))...)
			}
			copy(s.data[off:], data)
			for i := int(off); i < end; i++ {
				s.seen[i] = 1
			}
			for s.contiguous < len(s.seen) && s.seen[s.contiguous] != 0 {
				s.contiguous++
			}
		default:
			return
		}
	}
}

type quicClientHello struct {
	host      string
	outer     bool
	protocols []string
}

// Keep opaque handshake bytes within one field and ALPN list item.
func quicFieldValue(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c <= ' ' || c >= 0x7f || c == ',' || c == '\\' {
			fmt.Fprintf(&b, "\\x%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (p *engine) reportQUIC(f flow, e event, visible bool, version string, hello quicClientHello) {
	fields := []string{version}
	name := quicFieldValue(hello.host)
	if name != "" {
		if hello.outer {
			name = "outer-sni=" + name
			fields = append(fields, name)
		} else {
			fields = append(fields, "sni="+name)
		}
	}
	if len(hello.protocols) > 0 {
		protocols := make([]string, len(hello.protocols))
		for i, protocol := range hello.protocols {
			protocols[i] = quicFieldValue(protocol)
		}
		fields = append(fields, "alpn="+strings.Join(protocols, ","))
	}
	if name == "" {
		if hint := p.hint(f.ns, f.peer.Addr(), e.Time); hint != "" {
			fields = append(fields, hint)
		}
	}
	e.Event = "QUIC"
	e.Detail = strings.Join(fields, " ")
	p.observe(f, e, "QUIC", name)
	p.show(e, categoryQUIC, visible)
}

func quicHello(body cryptobyte.String) (quicClientHello, bool) {
	var hello quicClientHello
	var tmp, ext cryptobyte.String
	if !body.Skip(34) || !body.ReadUint8LengthPrefixed(&tmp) || !body.ReadUint16LengthPrefixed(&tmp) ||
		!body.ReadUint8LengthPrefixed(&tmp) || !body.ReadUint16LengthPrefixed(&ext) || !body.Empty() {
		return quicClientHello{}, false
	}
	for !ext.Empty() {
		var typ uint16
		var data, list cryptobyte.String
		if !ext.ReadUint16(&typ) || !ext.ReadUint16LengthPrefixed(&data) {
			return quicClientHello{}, false
		}
		switch typ {
		case 0:
			if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() {
				return quicClientHello{}, false
			}
			for !list.Empty() {
				var kind uint8
				if !list.ReadUint8(&kind) || !list.ReadUint16LengthPrefixed(&tmp) {
					return quicClientHello{}, false
				}
				if kind == 0 {
					hello.host = string(tmp)
				}
			}
		case 16:
			if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() {
				return quicClientHello{}, false
			}
			for !list.Empty() {
				if !list.ReadUint8LengthPrefixed(&tmp) || tmp.Empty() {
					return quicClientHello{}, false
				}
				hello.protocols = append(hello.protocols, string(tmp))
			}
		case 0xfe0d:
			hello.outer = true
		}
	}
	return hello, true
}
