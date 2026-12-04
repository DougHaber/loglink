package main

import (
	"bufio"
	"bytes"
	"net/http"
	"strconv"
)

type chunkPhase uint8

const (
	fixedBody chunkPhase = iota
	chunkSize
	chunkEnd
	chunkTrailers
)

// remaining counts payload bytes, including for a chunk whose trailing CRLF
// is still due. No request body bytes need to be retained.
type httpBody struct {
	remaining int64
	phase     chunkPhase
}

func (b httpBody) active() bool { return b.remaining > 0 || b.phase != fixedBody }

// consume returns zero for incomplete framing and -1 for invalid framing.
func (b *httpBody) consume(data []byte) int {
	if b.remaining > 0 {
		n := min(int64(len(data)), b.remaining)
		b.remaining -= n
		return int(n)
	}
	end := bytes.Index(data, []byte("\r\n"))
	if end < 0 {
		return 0
	}
	switch b.phase {
	case chunkSize:
		size, _, _ := bytes.Cut(data[:end], []byte(";"))
		n, err := strconv.ParseUint(string(size), 16, 63)
		if err != nil {
			return -1
		}
		b.remaining = int64(n)
		b.phase = chunkEnd
		if n == 0 {
			b.phase = chunkTrailers
		}
	case chunkEnd:
		if end != 0 {
			return -1
		}
		b.phase = chunkSize
	case chunkTrailers:
		if end == 0 {
			b.phase = fixedBody
		}
	}
	return end + 2
}

// Recognize the status prefix before the request parser rejects the slash.
// Keep a partial prefix until the next read, including a split status code.
func httpResponsePrefix(data []byte) (response, partial bool) {
	const prefix = "HTTP/1."
	if len(data) < len(prefix) {
		return false, bytes.HasPrefix([]byte(prefix), data)
	}
	if !bytes.HasPrefix(data, []byte(prefix)) {
		return false, false
	}
	for i := len(prefix); i < min(len(data), 13); i++ {
		switch i {
		case 8:
			if data[i] != ' ' {
				return false, false
			}
		case 12:
			return data[i] == ' ' || data[i] == '\r', false
		default:
			if data[i] < '0' || data[i] > '9' {
				return false, false
			}
		}
	}
	return false, true
}

func httpRequest(b []byte, body *httpBody, emit func(*http.Request)) int {
	i := bytes.IndexByte(b, ' ')
	if i < 0 {
		i = len(b)
	}
	if i > 32 {
		return -1
	}
	for _, v := range b[:i] {
		if v < 'A' || v > 'Z' {
			return -1
		}
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		return 0
	}
	end += 4
	r := bytes.NewReader(b[:end])
	br := bufio.NewReader(r)
	req, err := http.ReadRequest(br)
	if err != nil {
		return -1
	}
	if len(req.TransferEncoding) > 0 {
		body.phase = chunkSize
	} else {
		body.remaining = req.ContentLength
	}
	emit(req)
	return end
}
