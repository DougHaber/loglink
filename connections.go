package main

import (
	"container/list"
	"net/netip"
	"strings"
	"time"
)

const enrichmentWindow = 200 * time.Millisecond

type connection struct {
	key      flow
	row      event
	deadline time.Time
}
type dnsScope struct {
	host
	pid uint32
}

func connectionKey(k flow) flow {
	switch k.kind {
	case tcpConnect, tcpAccept, tcpSend, tcpReceive:
		k.kind = tcpConnect
	default:
		k.kind = udpSend
	}
	return k
}

func (p *engine) startConnection(k flow, e event) {
	key := connectionKey(k)
	if old := p.waiting[key]; old != nil {
		p.finish(old)
	}
	if len(p.waiting) >= 8192 {
		p.finish(p.queue.Front())
	}
	p.waiting[key] = p.queue.PushBack(connection{key, e, e.Time.Add(enrichmentWindow)})
}

func (p *engine) finish(el *list.Element) {
	c := el.Value.(connection)
	delete(p.waiting, c.key)
	p.queue.Remove(el)
	p.write(c.row)
}

func (p *engine) flushConnections(now time.Time) {
	for el := p.queue.Front(); el != nil; el = p.queue.Front() {
		if !now.IsZero() && now.Before(el.Value.(connection).deadline) {
			return
		}
		p.finish(el)
	}
}

func (p *engine) observe(k flow, e event, app, name string) {
	el := p.waiting[connectionKey(k)]
	if el == nil {
		return
	}
	c := el.Value.(connection)
	if e.Time.After(c.deadline) {
		p.finish(el)
		return
	}
	if p.o.app {
		c.row.App = app
	}
	if strings.HasPrefix(name, "outer-sni=") {
		if c.row.Host == "" {
			c.row.Host = name
		}
	} else if name != "" {
		c.row.Host = name
	}
	el.Value = c
	p.finish(el)
}

func (p *engine) remember(ns, pid uint32, ip netip.Addr, name string, expires time.Time) {
	for _, id := range []uint32{pid, 0} {
		scope := dnsScope{host{ns, ip}, id}
		room(p.names, scope, 16384)
		names := p.names[scope]
		if names == nil {
			names = make(map[string]time.Time)
			p.names[scope] = names
		}
		room(names, name, 32)
		names[name] = expires
	}
}

func (p *engine) connectionHost(k flow, e event) string {
	for _, id := range []uint32{e.PID, 0} {
		found := ""
		for name, expires := range p.names[dnsScope{host{k.ns, k.peer.Addr()}, id}] {
			if e.Time.Before(expires) {
				if found != "" {
					return ""
				}
				found = name
			}
		}
		if found != "" {
			return "≈" + found
		}
	}
	return ""
}
