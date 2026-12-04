package main

import (
	"bytes"
	"container/list"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Wire values emitted by bpf/watch.c.
const (
	tcpConnect uint16 = 1
	tcpAccept  uint16 = 2
	udpSend    uint16 = 3
	udpReceive uint16 = 4
	tcpSend    uint16 = 5
	tcpReceive uint16 = 6
)

type flow struct {
	socket uint64
	ns     uint32
	peer   netip.AddrPort
	kind   uint16
}

const maxUDPHistory = 65536

type history struct {
	order      *list.Element
	last       time.Time
	suppressed int
}
type lookup struct {
	socket         uint64
	ns             uint32
	client, server netip.AddrPort
	id             uint16
	question       dnsmessage.Question
	tcp            bool
}

const maxPendingDNS = 16384

type query struct {
	order  *list.Element
	e      event
	public bool
}
type host struct {
	ns uint32
	ip netip.Addr
}
type stream struct {
	body httpBody
	data []byte
	last time.Time
}

type engine struct {
	httpResponses map[flow]uint16 // socket and peer to the response direction
	nextExpiry    time.Time
	queue         list.List
	waiting       map[flow]*list.Element
	names         map[dnsScope]map[string]time.Time
	initials      map[initialKey]*initialState
	o             options
	write         func(event)
	udp           map[flow]*history
	udpOrder      list.List
	udpLimit      int
	streams       map[flow]stream
	pending       map[lookup]query
	pendingOrder  list.List
	hosts         map[host]map[string]time.Time
}

func newEngine(o options, w func(event)) *engine {
	return &engine{
		httpResponses: make(map[flow]uint16),
		o:             o,
		write:         w,
		waiting:       make(map[flow]*list.Element),
		names:         make(map[dnsScope]map[string]time.Time),
		initials:      make(map[initialKey]*initialState),
		udp:           make(map[flow]*history),
		udpLimit:      maxUDPHistory,
		streams:       make(map[flow]stream),
		pending:       make(map[lookup]query),
		hosts:         make(map[host]map[string]time.Time),
	}
}
func (p *engine) touchUDP(k flow) *history {
	if h := p.udp[k]; h != nil {
		p.udpOrder.MoveToBack(h.order)
		return h
	}
	if len(p.udp) >= p.udpLimit {
		oldest := p.udpOrder.Front()
		delete(p.udp, oldest.Value.(flow))
		p.udpOrder.Remove(oldest)
	}
	h := &history{order: p.udpOrder.PushBack(k)}
	p.udp[k] = h
	return h
}

func room[K comparable, V any](m map[K]V, k K, limit int) {
	if _, ok := m[k]; !ok && len(m) >= limit {
		for old := range m {
			delete(m, old)
			break
		}
	}
}

// IANA IPv4 and IPv6 Special-Purpose Address Registries. Specific exceptions
// take precedence over their parent allocations. Transition prefixes with
// conditional reachability (Teredo and 6to4) can carry Internet traffic.
var publicExceptions = parsePrefixes(`192.0.0.9/32 192.0.0.10/32
	2001::/32 2001:1::1/128 2001:1::2/128 2001:1::3/128
	2001:3::/32 2001:4:112::/48 2001:20::/28 2001:30::/28`)

var reserved = parsePrefixes(`0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24
	192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
	::/96 64:ff9b:1::/48 100::/64 100:0:0:1::/64 2001::/23 2001:db8::/32
	3fff::/20 5f00::/16 fec0::/10`)

func parsePrefixes(text string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, s := range strings.Fields(text) {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	return prefixes
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range publicExceptions {
		if p.Contains(ip) {
			return true
		}
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func (p *engine) emit(e event) {
	if p.o.matches(e) {
		p.write(e)
	}
}

func (p *engine) show(e event, cat eventCategory, visible bool) {
	if p.o.selected[cat] && (!p.o.internet || visible) {
		p.emit(e)
	}
}
func (p *engine) expire(now time.Time) {
	for k, names := range p.names {
		for name, expires := range names {
			if !now.Before(expires) {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(p.names, k)
		}
	}
	for k, s := range p.initials {
		if now.Sub(s.last) > 30*time.Second {
			delete(p.initials, k)
		}
	}
	p.flushDNS(now)
	for k, s := range p.streams {
		if now.Sub(s.last) > 2*time.Minute {
			delete(p.streams, k)
		}
	}
	for k, names := range p.hosts {
		for n, t := range names {
			if !now.Before(t) {
				delete(names, n)
			}
		}
		if len(names) == 0 {
			delete(p.hosts, k)
		}
	}
}

// A zero cutoff ends the capture and releases even recent queries.
func (p *engine) flushDNS(now time.Time) {
	for k, q := range p.pending {
		if !now.IsZero() && now.Sub(q.e.Time) < 5*time.Second {
			continue
		}
		if p.o.dns == "summary" {
			if now.IsZero() {
				q.e.Detail += " (no reply observed before capture ended)"
			} else {
				q.e.Detail += " (unanswered)"
			}
			p.show(q.e, categoryDNS, q.public)
		}
		p.pendingOrder.Remove(q.order)
		delete(p.pending, k)
	}
}

func (p *engine) finishCapture() {
	p.flushConnections(time.Time{})
	p.flushDNS(time.Time{})
}

// Advance on capture timestamps while reading records, or wall time once the reader is idle.
func (p *engine) advance(now time.Time) {
	p.flushConnections(now)
	if !now.Before(p.nextExpiry) {
		p.expire(now)
		p.nextExpiry = now.Add(250 * time.Millisecond)
	}
}
func (p *engine) consume(w watchEvent, e event) {
	p.advance(e.Time)
	peer := netip.AddrPortFrom(e.Destination, e.DestinationPort)
	k := flow{w.Socket, w.Ns, peer, w.Kind}
	visible := public(peer.Addr())
	// The probe always puts the peer in Destination. Preserve it in the flow key
	// before orienting the displayed endpoints in the direction of traffic.
	if w.Kind == tcpAccept || w.Kind == udpReceive || w.Kind == tcpReceive {
		e.Source, e.Destination = e.Destination, e.Source
		e.SourcePort, e.DestinationPort = e.DestinationPort, e.SourcePort
	}
	switch w.Kind {
	case tcpConnect, tcpAccept:
		responseKind := tcpReceive
		if w.Kind == tcpAccept {
			responseKind = tcpSend
		}
		p.setResponseDirection(k, responseKind)
		for _, kind := range []uint16{tcpSend, tcpReceive} {
			key := k
			key.kind = kind
			delete(p.streams, key)
		}
		e.Event = "CONNECT"
		if w.Kind == tcpAccept {
			e.Event = "ACCEPT"
		}
		e.Detail = p.hint(w.Ns, peer.Addr(), e.Time)
		if p.o.view == "connections" {
			if p.o.selected[categoryTCP] && (!p.o.internet || visible) {
				e.Event = "TCP"
				e.Detail = ""
				e.Host = p.connectionHost(k, e)
				p.startConnection(k, e)
			}
		} else {
			p.show(e, categoryTCP, visible)
		}
	case udpSend, udpReceive:
		data := w.Data[:w.Captured]
		dns := e.SourcePort == 53 || e.DestinationPort == 53
		if dns && p.dns(w, e, data, visible, false) {
			return
		}
		if !p.o.matches(e) {
			// Keep protocol collection independent of UDP display history.
			if p.o.selected[categoryQUIC] || (p.o.view == "connections" && p.o.selected[categoryUDP]) {
				p.quic(k, e, data, visible)
			}
			return
		}
		if p.o.view == "connections" {
			key := connectionKey(k)
			h := p.touchUDP(key)
			if p.o.selected[categoryUDP] && (!p.o.internet || visible) && (h.last.IsZero() || e.Time.Sub(h.last) >= p.o.idle) {
				e.Event = "UDP"
				e.Host = p.connectionHost(k, e)
				p.startConnection(key, e)
			}
			h.last = e.Time
			if p.o.selected[categoryUDP] || p.o.selected[categoryQUIC] {
				p.quic(k, e, data, visible)
			}
			return
		}
		if p.o.selected[categoryQUIC] {
			p.quic(k, e, data, visible)
		}
		h := p.touchUDP(k)
		elapsed := e.Time.Sub(h.last)
		if !h.last.IsZero() && elapsed < p.o.idle {
			h.suppressed++
		} else {
			if !h.last.IsZero() {
				e.Detail = fmt.Sprintf("last seen %s ago, %d suppressed", elapsed.Round(time.Millisecond), h.suppressed)
			}
			if hint := p.hint(w.Ns, peer.Addr(), e.Time); hint != "" {
				e.Detail = strings.TrimSpace(e.Detail + " " + hint)
			}
			e.Event = "UDP"
			p.show(e, categoryUDP, visible)
			h.suppressed = 0
		}
		h.last = e.Time
	case tcpSend, tcpReceive:
		p.consumeTCPStream(k, &w, e, visible)
	}
}

func (p *engine) setResponseDirection(k flow, kind uint16) {
	key := connectionKey(k)
	room(p.httpResponses, key, 65536)
	p.httpResponses[key] = kind
}

func (p *engine) consumeTCPStream(k flow, w *watchEvent, e event, visible bool) {
	if w.Size == 0 {
		return
	}
	s := p.streams[k]
	s.last = e.Time
	s.data = append(s.data, w.Data[:w.Captured]...)
	dns := e.SourcePort == 53 || e.DestinationPort == 53
	for len(s.data) > 0 {
		n := 0
		if s.body.active() {
			n = s.body.consume(s.data)
			if n == 0 {
				break
			}
		} else if dns {
			if len(s.data) < 2 {
				break
			}
			n = 2 + int(binary.BigEndian.Uint16(s.data))
			if n > len(s.data) {
				break
			}
			p.dns(*w, e, s.data[2:n], visible, true)
		} else if s.data[0] == 22 {
			detail, used, recognized := hello(s.data)
			n = used
			if n == 0 {
				break
			}
			if recognized {
				e.Event = "TLS"
				e.Detail = detail
				p.observe(k, e, "TLS", strings.TrimPrefix(detail, "sni="))
				p.show(e, categoryTLS, visible)
			}
		} else {
			direction := p.httpResponses[connectionKey(k)]
			if direction == 0 {
				response, partial := httpResponsePrefix(s.data)
				if response {
					// HTTP/1 responses and their bodies keep the same direction across requests.
					p.setResponseDirection(k, k.kind)
					delete(p.streams, k)
					return
				}
				if partial {
					break
				}
			}
			if direction == k.kind {
				delete(p.streams, k)
				return
			}
			n = httpRequest(s.data, &s.body, func(req *http.Request) {
				e.Event = "HTTP"
				e.Detail = req.Method + " " + req.Host + req.RequestURI
				p.observe(k, e, "HTTP", req.Host)
				p.show(e, categoryHTTP, visible)
			})
			if n == 0 {
				break
			}
		}
		if n < 0 {
			s.body = httpBody{}
			s.data = nil
			break
		}
		s.data = s.data[n:]
	}
	// Uncaptured bytes can be skipped safely only within a body of known length.
	missing := int64(w.Size) - int64(w.Captured)
	if missing > 0 && len(s.data) == 0 && missing <= s.body.remaining {
		s.body.remaining -= missing
		missing = 0
	}
	if (len(s.data) == 0 && !s.body.active()) || len(s.data) > 65536 || missing > 0 {
		delete(p.streams, k)
	} else {
		room(p.streams, k, 1024)
		p.streams[k] = s
	}
}

// DNS compares ASCII letters case-insensitively. Other label bytes are opaque.
func canonicalDNSName(n dnsmessage.Name) dnsmessage.Name {
	for i, b := range n.Data[:n.Length] {
		if b >= 'A' && b <= 'Z' {
			n.Data[i] = b + ('a' - 'A')
		}
	}
	return n
}

// Return the reachable answer owners and the shortest alias TTL on each path.
// Answers can arrive in any order. A repeated owner ends a malformed cycle.
func answerOwners(q dnsmessage.Question, answers []dnsmessage.Resource) map[string]uint32 {
	aliases := make(map[string]dnsmessage.Resource)
	for _, r := range answers {
		if _, ok := r.Body.(*dnsmessage.CNAMEResource); ok && r.Header.Class == q.Class {
			aliases[canonicalDNSName(r.Header.Name).String()] = r
		}
	}
	owners := make(map[string]uint32)
	owner := canonicalDNSName(q.Name).String()
	ttl := ^uint32(0)
	for {
		if _, seen := owners[owner]; seen {
			break
		}
		owners[owner] = ttl
		alias, ok := aliases[owner]
		if !ok {
			break
		}
		ttl = min(ttl, alias.Header.TTL)
		owner = canonicalDNSName(alias.Body.(*dnsmessage.CNAMEResource).CNAME).String()
	}
	return owners
}

func (p *engine) dns(w watchEvent, e event, data []byte, visible, tcp bool) bool {
	var m dnsmessage.Message
	if m.Unpack(data) != nil || len(m.Questions) == 0 {
		return false
	}
	q := m.Questions[0]
	client := netip.AddrPortFrom(e.Source, e.SourcePort)
	server := netip.AddrPortFrom(e.Destination, e.DestinationPort)
	if m.Response {
		client, server = server, client
	}
	key := lookup{w.Socket, w.Ns, client, server, m.ID, q, tcp}
	key.question.Name = canonicalDNSName(q.Name)
	e.Event = "DNS"
	name := strings.TrimSuffix(q.Name.String(), ".")
	e.Detail = strings.TrimPrefix(q.Type.String(), "Type") + " " + name
	if !m.Response {
		prior, exists := p.pending[key]
		if exists {
			p.pendingOrder.MoveToBack(prior.order)
		} else {
			if len(p.pending) == maxPendingDNS {
				oldest := p.pendingOrder.Front()
				oldKey := oldest.Value.(lookup)
				old := p.pending[oldKey]
				if p.o.dns == "summary" {
					old.e.Detail += " (reply tracking limit reached)"
					p.show(old.e, categoryDNS, old.public)
				}
				delete(p.pending, oldKey)
				p.pendingOrder.Remove(oldest)
			}
			prior.order = p.pendingOrder.PushBack(key)
		}
		p.pending[key] = query{order: prior.order, e: e, public: visible}
		if p.o.dns == "split" {
			e.Event = "DNS_QUERY"
			p.show(e, categoryDNS, visible)
		}
		return true
	}
	prior, matched := p.pending[key]
	if matched {
		p.pendingOrder.Remove(prior.order)
		delete(p.pending, key)
	}
	var owners map[string]uint32
	if matched && m.RCode == dnsmessage.RCodeSuccess && q.Class == dnsmessage.ClassINET {
		owners = answerOwners(q, m.Answers)
	}
	answers := []string{}
	for _, r := range m.Answers {
		var ip netip.Addr
		switch v := r.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(v.AAAA).Unmap()
		case *dnsmessage.CNAMEResource:
			answers = append(answers, v.CNAME.String())
			continue
		default:
			continue
		}
		answers = append(answers, ip.String())
		owner := canonicalDNSName(r.Header.Name).String()
		ttl := min(r.Header.TTL, owners[owner])
		if r.Header.Class == q.Class && ttl > 0 {
			hint := strings.TrimSuffix(key.question.Name.String(), ".")
			p.remember(w.Ns, prior.e.PID, ip, hint, e.Time.Add(time.Duration(ttl)*time.Second))
			h := host{w.Ns, ip}
			room(p.hosts, h, 16384)
			if p.hosts[h] == nil {
				p.hosts[h] = map[string]time.Time{}
			}
			for _, n := range []string{hint, strings.TrimSuffix(owner, ".")} {
				room(p.hosts[h], n, 32)
				p.hosts[h][n] = e.Time.Add(time.Duration(ttl) * time.Second)
			}
		}
	}
	if len(answers) == 0 {
		answers = append(answers, m.RCode.String())
	}
	detail := e.Detail + " → " + strings.Join(answers, ", ")
	if matched {
		detail += fmt.Sprintf(" (%s)", e.Time.Sub(prior.e.Time).Round(time.Microsecond))
		if p.o.dns == "summary" {
			e = prior.e
			visible = prior.public
		}
	}
	if p.o.dns == "split" {
		e.Event = "DNS_REPLY"
	}
	e.Detail = detail
	p.show(e, categoryDNS, visible)
	return true
}

type helloConn struct {
	net.Conn
	*bytes.Reader
}

func (c helloConn) Read(b []byte) (int, error)  { return c.Reader.Read(b) }
func (c helloConn) Write(b []byte) (int, error) { return len(b), nil }
func hello(b []byte) (string, int, bool) {
	end := 0
	payload := 0
	need := 0
	var header []byte
	for payload < need || len(header) < 4 {
		if len(b)-end < 5 {
			return "", 0, false
		}
		if b[end] != 22 || b[end+1] != 3 {
			return "", -1, false
		}
		size := int(binary.BigEndian.Uint16(b[end+3:]))
		if size > 18432 {
			return "", -1, false
		}
		if len(b)-end < 5+size {
			return "", 0, false
		}
		fragment := b[end+5 : end+5+size]
		if len(header) < 4 {
			header = append(header, fragment[:min(4-len(header), size)]...)
		}
		end += 5 + size
		payload += size
		if len(header) > 0 && header[0] != 1 {
			return "", -1, false
		}
		if len(header) == 4 {
			need = 4 + int(header[1])<<16 + int(header[2])<<8 + int(header[3])
			if need > 65536 {
				return "", -1, false
			}
		}
	}
	detail := ""
	recognized := false
	c := tls.Server(helloConn{Reader: bytes.NewReader(b[:end])}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		recognized = true
		if h.ServerName != "" {
			detail = "sni=" + h.ServerName
			if slices.Contains(h.Extensions, 0xfe0d) {
				detail = "outer-sni=" + h.ServerName
			}
		}
		return nil, errors.New("parsed")
	}})
	_ = c.Handshake()
	return detail, end, recognized
}
func (p *engine) hint(ns uint32, peer netip.Addr, now time.Time) string {
	var hints []string
	for name, t := range p.hosts[host{ns, peer}] {
		if now.Before(t) {
			hints = append(hints, name)
		}
	}
	slices.Sort(hints)
	if len(hints) > 0 {
		return "dns≈" + strings.Join(hints, ",")
	}
	return ""
}
