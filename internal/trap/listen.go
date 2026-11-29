package trap

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Hit is one request that carried a password with the shape of a trap
// key's, as a listener writes it down.
type Hit struct {
	// Mark is the SHA-256 of the password, never the password.
	Mark string    `json:"key_sha256,omitempty"`
	At   time.Time `json:"at"`
	// From is the address the request came from.
	From   string `json:"from,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Agent  string `json:"user_agent,omitempty"`
	// Full is set, on a line of its own, when the listener's record had no
	// room for a request. From then on the record may lack requests.
	Full bool `json:"record_full,omitempty"`
}

const (
	// PerKey is how many requests with one password a listener keeps. The
	// first few say when the key was first used and from where; a thief's
	// tool that tries a key a million times fills no disk.
	PerKey = 20
	// MostKeys is how many passwords a listener keeps requests for.
	// Anyone can send passwords of the right shape, so there is a limit.
	MostKeys = 5000
	// ReadPath is where a listener hands out its record to whoever sends
	// its reading password.
	ReadPath = "/-/hits"
	// LeastReadToken is the shortest reading password a listener accepts.
	LeastReadToken = 24

	// longest is how much of a path or a user agent is kept.
	longest = 200
)

// Listener answers every request the same way, and writes down the ones
// that carry a password with the shape of a trap key's. It holds no key
// and no list of projects, and it never reads the body of a request.
type Listener struct {
	// File is where the record is kept, one request a line, or "" to
	// keep it in memory until the listener stops.
	File string
	// ReadToken is the password that reads the record at ReadPath, or ""
	// when the record is only read from the file.
	ReadToken string
	// VisitorHeader names the request header in which the proxy in front
	// of the listener gives the address a request came from. Empty means
	// there is no proxy.
	VisitorHeader string
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// Log is told about each request that is written down; nil means
	// nobody is.
	Log func(format string, args ...any)

	mu    sync.Mutex
	hits  []Hit
	count map[string]int
	full  bool
	out   *os.File
}

// Start reads the record the file already holds, so that a listener that
// was stopped carries on where it was.
func (l *Listener) Start() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.count = map[string]int{}
	if l.File == "" {
		return nil
	}
	if old, err := os.Open(l.File); err == nil {
		hits, err := ReadHits(old)
		old.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", l.File, err)
		}
		for _, hit := range hits {
			l.keep(hit)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out, err := os.OpenFile(l.File, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.out = out
	return nil
}

// Close ends the writing of the record.
func (l *Listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.out == nil {
		return nil
	}
	err := l.out.Close()
	l.out = nil
	return err
}

// keep takes a line of the record into memory.
func (l *Listener) keep(hit Hit) {
	if hit.Full {
		l.full = true
	} else {
		l.count[hit.Mark]++
	}
	l.hits = append(l.hits, hit)
}

// write adds a line to the record, in memory and in the file.
func (l *Listener) write(hit Hit) {
	l.keep(hit)
	if l.out == nil {
		return
	}
	line, err := json.Marshal(hit)
	if err == nil {
		_, err = l.out.Write(append(line, '\n'))
	}
	if err != nil && l.Log != nil {
		l.Log("the record could not be written: %v", err)
	}
}

func (l *Listener) now() time.Time {
	if l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

// Handler is the listener as a web server.
func (l *Listener) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if l.reads(req) {
			l.hand(w)
			return
		}
		if _, password, ok := req.BasicAuth(); ok && IsToken(strings.ToLower(password)) {
			l.record(req, MarkOf(strings.ToLower(password)))
		}
		// The same answer to everything: it gives nothing away, and a
		// program that holds a password and has not sent it sends it now.
		w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, "Unauthorized\n")
	})
}

// reads reports whether a request asks for the record and may have it.
func (l *Listener) reads(req *http.Request) bool {
	if l.ReadToken == "" || req.Method != http.MethodGet || req.URL.Path != ReadPath {
		return false
	}
	sent, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(sent), []byte(l.ReadToken)) == 1
}

// hand writes the record out, one request a line.
func (l *Listener) hand(w http.ResponseWriter) {
	l.mu.Lock()
	hits := append([]Hit(nil), l.hits...)
	l.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	for _, hit := range hits {
		enc.Encode(hit)
	}
}

func (l *Listener) record(req *http.Request, mark string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count == nil {
		l.count = map[string]int{}
	}
	n, known := l.count[mark]
	switch {
	case known && n >= PerKey:
		return
	case !known && len(l.count) >= MostKeys:
		if !l.full {
			l.write(Hit{At: l.now(), Full: true})
			if l.Log != nil {
				l.Log("the record holds requests for %d passwords and takes no more: from now on a request with a trap key may go unrecorded", MostKeys)
			}
		}
		return
	}
	hit := Hit{Mark: mark, At: l.now(), From: l.from(req), Method: plain(req.Method), Path: plain(req.URL.Path), Agent: plain(req.UserAgent())}
	l.write(hit)
	if l.Log != nil {
		l.Log("a request carried a password with the shape of a trap key's: %s %s from %s", hit.Method, hit.Path, hit.From)
	}
}

// from is the address a request came from.
func (l *Listener) from(req *http.Request) string {
	if l.VisitorHeader != "" {
		if values := req.Header.Values(l.VisitorHeader); len(values) > 0 {
			// The last address of the list was written by the proxy in
			// front of the listener; the ones before it may have been sent
			// by whoever made the request.
			list := strings.Split(values[len(values)-1], ",")
			if addr, err := netip.ParseAddr(strings.TrimSpace(list[len(list)-1])); err == nil {
				return addr.Unmap().WithZone("").String()
			}
		}
	}
	if at, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		return at.Addr().Unmap().WithZone("").String()
	}
	return plain(req.RemoteAddr)
}

// plain keeps the printable ASCII of a text a stranger sent, and no more
// of it than the record has room for: the record is printed on terminals.
func plain(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < longest; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// ReadHits reads a record, one request a line. A line that is not a
// request, such as one a stranger managed to add, is an error: a record
// that cannot be trusted must not read as "no key was used".
func ReadHits(r io.Reader) ([]Hit, error) {
	var hits []Hit
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for n := 1; lines.Scan(); n++ {
		text := strings.TrimSpace(lines.Text())
		if text == "" {
			continue
		}
		var hit Hit
		if err := json.Unmarshal([]byte(text), &hit); err != nil {
			return nil, fmt.Errorf("line %d is not a request of a listener's record: %w", n, err)
		}
		if !hit.Full && len(hit.Mark) != 64 {
			return nil, fmt.Errorf("line %d is not a request of a listener's record", n)
		}
		hit.From, hit.Method, hit.Path, hit.Agent = plain(hit.From), plain(hit.Method), plain(hit.Path), plain(hit.Agent)
		hits = append(hits, hit)
	}
	return hits, lines.Err()
}

// Sort puts the requests of a record in the order they came.
func Sort(hits []Hit) {
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].At.Before(hits[j].At) })
}

// Full reports whether a record says that it had no room for a request.
func Full(hits []Hit) bool {
	for _, hit := range hits {
		if hit.Full {
			return true
		}
	}
	return false
}

// Carrying returns the requests of a record that carried a key.
func Carrying(key Key, hits []Hit) []Hit {
	mark := key.Mark()
	var found []Hit
	for _, hit := range hits {
		if !hit.Full && hit.Mark == mark {
			found = append(found, hit)
		}
	}
	Sort(found)
	return found
}
