package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"time"
)

// Signed activation (X1 issue #1, finding 2).
//
// The classic link /xo-act/<key> travels over plain HTTP, so anyone on the
// path learns the key and can activate the entry for their own address
// whenever they like. The signed form never sends the key:
//
//	/xo-act2/<id>/<unix seconds>/<sig>
//	id  = first 16 hex of sha256("xo-act-id:" + key)
//	sig = first 32 hex of HMAC-SHA256(key, "xo-act2|" + unix seconds)
//
// A signature is good for sniActWindow either side of the entry's clock and
// only once, so a copy seen on the wire is worth nothing afterwards. Every
// answer carries "XO-Act: 2" (so an app knows the entry speaks it), and a
// refused one "XO-Time" (the entry's clock, for a phone whose clock is off).
// The classic link keeps working for older apps and for browsers.

const sniActWindow = 5 * 60 // seconds

func sniActID(key string) string {
	h := sha256.Sum256([]byte("xo-act-id:" + key))
	return hex.EncodeToString(h[:8])
}

func sniActSig(key string, ts int64) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("xo-act2|" + strconv.FormatInt(ts, 10)))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// sniActCheck: the key a signed path proves and its signature, or why not.
// ids maps sniActID(key) -> key; used holds signatures already spent.
func sniActCheck(path string, now int64, ids map[string]string, used map[string]int64) (key, sig, why string) {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	p := strings.Split(strings.Trim(path, "/"), "/")
	if len(p) != 3 {
		return "", "", "bad"
	}
	k, ok := ids[strings.ToLower(p[0])]
	if !ok {
		return "", "", "unknown"
	}
	ts, err := strconv.ParseInt(p[1], 10, 64)
	if err != nil {
		return "", "", "bad"
	}
	if d := now - ts; d > sniActWindow || d < -sniActWindow {
		return "", "", "time"
	}
	sig = strings.ToLower(p[2])
	if !hmac.Equal([]byte(sig), []byte(sniActSig(k, ts))) {
		return "", "", "sig"
	}
	if _, spent := used[sig]; spent {
		return "", "", "used"
	}
	return k, sig, ""
}

// activate2 answers a signed activation in plain text (it is for apps).
func (s *sniService) activate2(c net.Conn, src, path string) {
	now := time.Now().Unix()
	s.mu.Lock()
	ids := map[string]string{}
	for k := range s.keys {
		ids[sniActID(k)] = k
	}
	if s.used == nil {
		s.used = map[string]int64{}
	}
	for sig, until := range s.used {
		if until < now {
			delete(s.used, sig)
		}
	}
	key, sig, why := sniActCheck(path, now, ids, s.used)
	hours := s.spec.Hours
	if key != "" {
		s.used[sig] = now + 2*sniActWindow
		s.allow[src] = sniAllow{Key: key, Until: now + int64(hours)*3600, Since: now}
		s.saveLocked()
	}
	s.mu.Unlock()
	code, body := "200 OK", "ok\n"
	switch why {
	case "":
	case "unknown":
		code, body = "404 Not Found", "unknown key\n"
	case "bad":
		code, body = "400 Bad Request", "bad request\n"
	default: // time, sig, used
		code, body = "403 Forbidden", why+"\n"
	}
	_, _ = c.Write([]byte("HTTP/1.1 " + code + "\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\n" +
		"XO-Act: 2\r\nXO-Time: " + strconv.FormatInt(now, 10) + "\r\nXO-Unblock-Hours: " + strconv.Itoa(hours) + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body))
}
