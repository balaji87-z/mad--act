package trap

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeListener struct {
	t   *testing.T
	l   *Listener
	web *httptest.Server
	at  time.Time
}

func newListener(t *testing.T, l *Listener) *fakeListener {
	t.Helper()
	f := &fakeListener{t: t, l: l, at: time.Date(2026, 1, 12, 9, 53, 0, 0, time.UTC)}
	l.Now = func() time.Time {
		f.at = f.at.Add(time.Second)
		return f.at
	}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	f.web = httptest.NewServer(l.Handler())
	t.Cleanup(func() {
		f.web.Close()
		l.Close()
	})
	return f
}

// ask sends a request and returns the status and the body of the answer.
func (f *fakeListener) ask(method, path string, set func(*http.Request)) (int, string, http.Header) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.web.URL+path, strings.NewReader("a body nobody reads"))
	if err != nil {
		f.t.Fatal(err)
	}
	if set != nil {
		set(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func withPassword(password string) func(*http.Request) {
	return func(req *http.Request) { req.SetBasicAuth("ci", password) }
}

func (f *fakeListener) record() []Hit {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	return append([]Hit(nil), f.l.hits...)
}

var someKey = Key{Token: strings.Repeat("ab", 16)}

// The listener gives every request the same answer, and that answer holds
// nothing: not whether the password was a key, and not that it is a trap.
func TestTheListenerAnswersEveryRequestTheSame(t *testing.T) {
	f := newListener(t, &Listener{ReadToken: strings.Repeat("r", 30)})
	type answer struct {
		status int
		body   string
		auth   string
	}
	var answers []answer
	for _, c := range []struct {
		method, path string
		set          func(*http.Request)
	}{
		{"GET", "/v2/", withPassword(someKey.Token)},
		{"GET", "/v2/", withPassword("hunter2")},
		{"GET", "/", nil},
		{"POST", "/v2/anything?x=1", withPassword(someKey.Token)},
		{"DELETE", "/admin", nil},
		{"GET", ReadPath, nil},
		{"GET", ReadPath, func(req *http.Request) { req.Header.Set("Authorization", "Bearer wrong") }},
		{"POST", ReadPath, func(req *http.Request) { req.Header.Set("Authorization", "Bearer "+strings.Repeat("r", 30)) }},
	} {
		status, body, header := f.ask(c.method, c.path, c.set)
		answers = append(answers, answer{status, body, header.Get("WWW-Authenticate")})
	}
	for i, a := range answers {
		if a != answers[0] {
			t.Errorf("answer %d = %+v, the first was %+v", i, a, answers[0])
		}
	}
	if a := answers[0]; a.status != http.StatusUnauthorized || a.body != "Unauthorized\n" || a.auth == "" {
		t.Errorf("answer = %+v", a)
	}
	for _, word := range []string{"trap", "mad-act", "key", someKey.Token} {
		if strings.Contains(strings.ToLower(answers[0].body+answers[0].auth), word) {
			t.Errorf("the answer says %q", word)
		}
	}
}

// Only a request with a password shaped like a key's is written down, and
// what is written is the time, the address, the path and the user agent,
// with the SHA-256 of the password in place of the password.
func TestTheListenerWritesDownOnlyWhatCarriesAKey(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hits.jsonl")
	f := newListener(t, &Listener{File: file})
	f.ask("GET", "/v2/_catalog", func(req *http.Request) {
		req.SetBasicAuth("ci", someKey.Token)
		req.Header.Set("User-Agent", "curl/8.5.0")
		req.Header.Set("Cookie", "session=someone-elses-secret")
	})
	// None of these is written down: no password, the password of a
	// stranger, and a key in a place where a key is not sent.
	f.ask("GET", "/", nil)
	f.ask("GET", "/v2/", withPassword("hunter2"))
	f.ask("GET", "/v2/", withPassword("correct-horse-battery-staple-0123"))
	f.ask("GET", "/v2/"+someKey.Token, nil)
	f.ask("GET", "/v2/?key="+someKey.Token, nil)
	// A password in capitals is the same key.
	f.ask("PUT", "/v2/", withPassword(strings.ToUpper(someKey.Token)))

	hits := f.record()
	if len(hits) != 2 {
		t.Fatalf("record = %+v", hits)
	}
	first := hits[0]
	if first.Mark != someKey.Mark() || first.From != "127.0.0.1" || first.Method != "GET" || first.Path != "/v2/_catalog" || first.Agent != "curl/8.5.0" ||
		first.At.Format(time.RFC3339) != "2026-01-12T09:53:01Z" {
		t.Errorf("first = %+v", first)
	}
	if hits[1].Mark != someKey.Mark() || hits[1].Method != "PUT" {
		t.Errorf("second = %+v", hits[1])
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range []string{someKey.Token, strings.ToUpper(someKey.Token), "hunter2", "correct-horse", "someone-elses-secret", "a body nobody reads"} {
		if strings.Contains(string(data), kept) {
			t.Errorf("the record holds %q:\n%s", kept, data)
		}
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("the record is kept with mode %o", info.Mode().Perm())
	}
	read, err := ReadHits(strings.NewReader(string(data)))
	if err != nil || len(read) != 2 || read[0] != hits[0] {
		t.Errorf("read back %+v, %v", read, err)
	}
	if got := Carrying(someKey, read); len(got) != 2 {
		t.Errorf("carrying = %+v", got)
	}
	if got := Carrying(Key{Token: strings.Repeat("cd", 16)}, read); len(got) != 0 {
		t.Errorf("another key carries %+v", got)
	}
}

// What a stranger sends is printed on terminals later, so only its plain
// letters are kept, and not more of them than there is room for.
func TestTheListenerKeepsOnlyPlainText(t *testing.T) {
	f := newListener(t, &Listener{})
	f.ask("GET", "/v2/"+strings.Repeat("a", 500), func(req *http.Request) {
		req.SetBasicAuth("ci", someKey.Token)
		req.Header.Set("User-Agent", "caf\u00e9/1.0")
	})
	hit := f.record()[0]
	if len(hit.Path) != 200 || hit.Agent != "caf??/1.0" {
		t.Errorf("path of %d letters, agent %q", len(hit.Path), hit.Agent)
	}
	if got := plain("evil\x1b[31mred\x07\r\n"); got != "evil?[31mred???" {
		t.Errorf("plain = %q", got)
	}
	// A record that was written by something else is cleaned the same way.
	read, err := ReadHits(strings.NewReader(fmt.Sprintf(`{"key_sha256":%q,"at":"2026-01-12T09:53:01Z","path":"/x\u001b[2J","from":"203.0.113.9\n"}`, someKey.Mark())))
	if err != nil || read[0].Path != "/x?[2J" || read[0].From != "203.0.113.9?" {
		t.Errorf("read %+v, %v", read, err)
	}
}

// The record is handed to whoever sends the reading password, and to
// nobody when no reading password is set.
func TestTheRecordIsReadWithTheReadingPassword(t *testing.T) {
	token := strings.Repeat("r", 30)
	f := newListener(t, &Listener{ReadToken: token})
	f.ask("GET", "/v2/", withPassword(someKey.Token))
	status, body, header := f.ask("GET", ReadPath, func(req *http.Request) { req.Header.Set("Authorization", "Bearer "+token) })
	if status != http.StatusOK || header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("status %d, %v", status, header)
	}
	hits, err := ReadHits(strings.NewReader(body))
	if err != nil || len(hits) != 1 || hits[0].Mark != someKey.Mark() {
		t.Errorf("hits = %+v, %v", hits, err)
	}
	if strings.Contains(body, someKey.Token) || strings.Contains(body, token) {
		t.Errorf("the record holds a key or the reading password:\n%s", body)
	}
	// The reading password is not taken for a key, and reading is not a
	// request that carried one.
	if len(f.record()) != 1 {
		t.Errorf("record = %+v", f.record())
	}

	closed := newListener(t, &Listener{})
	closed.ask("GET", "/v2/", withPassword(someKey.Token))
	for _, sent := range []string{"", "Bearer ", "Bearer " + token} {
		status, body, _ := closed.ask("GET", ReadPath, func(req *http.Request) { req.Header.Set("Authorization", sent) })
		if status != http.StatusUnauthorized || strings.Contains(body, "key_sha256") {
			t.Errorf("without a reading password, %q got %d:\n%s", sent, status, body)
		}
	}
}

// One key that is tried a million times fills no disk, and neither do a
// million made-up passwords. When there is no more room the record says
// so, once.
func TestTheRecordHasLimits(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hits.jsonl")
	f := newListener(t, &Listener{File: file})
	for i := 0; i < PerKey+15; i++ {
		f.ask("GET", "/v2/", withPassword(someKey.Token))
	}
	if n := len(f.record()); n != PerKey {
		t.Errorf("%d requests kept for one key, want %d", n, PerKey)
	}

	// Fill the record without sending thousands of requests.
	f.l.mu.Lock()
	for i := 0; len(f.l.count) < MostKeys; i++ {
		f.l.count[MarkOf(fmt.Sprintf("%032x", i))] = 1
	}
	f.l.mu.Unlock()
	late := Key{Token: strings.Repeat("cd", 16)}
	f.ask("GET", "/v2/", withPassword(late.Token))
	f.ask("GET", "/v2/", withPassword(strings.Repeat("ef", 16)))
	hits := f.record()
	if n := len(hits); n != PerKey+1 || !hits[n-1].Full || !Full(hits) {
		t.Fatalf("record of %d lines, last %+v", len(hits), hits[len(hits)-1])
	}
	if len(Carrying(late, hits)) != 0 || len(Carrying(someKey, hits)) != PerKey {
		t.Error("a request was kept after the record was full, or one before it lost")
	}
	// A key the record knows already is still counted up to its limit.
	data, _ := os.ReadFile(file)
	if n := strings.Count(string(data), "\n"); n != PerKey+1 || strings.Count(string(data), `"record_full":true`) != 1 {
		t.Errorf("the file holds %d lines:\n%s", n, data)
	}
}

// A listener that is started again carries on with the record it had.
func TestTheListenerCarriesOnWithItsRecord(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hits.jsonl")
	first := newListener(t, &Listener{File: file})
	for i := 0; i < PerKey-1; i++ {
		first.ask("GET", "/v2/", withPassword(someKey.Token))
	}
	first.web.Close()
	first.l.Close()

	second := newListener(t, &Listener{File: file})
	if n := len(second.record()); n != PerKey-1 {
		t.Fatalf("%d requests read back, want %d", n, PerKey-1)
	}
	second.ask("GET", "/v2/", withPassword(someKey.Token))
	second.ask("GET", "/v2/", withPassword(someKey.Token))
	if n := len(second.record()); n != PerKey {
		t.Errorf("%d requests after a restart, want %d", n, PerKey)
	}
	data, _ := os.ReadFile(file)
	if n := strings.Count(string(data), "\n"); n != PerKey {
		t.Errorf("the file holds %d lines, want %d", n, PerKey)
	}

	// A record that something else wrote into is not carried on with.
	os.WriteFile(file, []byte("not a record\n"), 0o600)
	if err := (&Listener{File: file}).Start(); err == nil {
		t.Error("a listener started on a file that is not a record")
	}
}

// Behind a proxy the address is the one the proxy gives, and not one the
// sender wrote in front of it.
func TestTheListenerTakesTheAddressFromTheProxy(t *testing.T) {
	f := newListener(t, &Listener{VisitorHeader: "X-Forwarded-For"})
	f.ask("GET", "/v2/", func(req *http.Request) {
		req.SetBasicAuth("ci", someKey.Token)
		req.Header.Set("X-Forwarded-For", "10.0.0.1, 203.0.113.9")
	})
	f.ask("GET", "/v2/", withPassword(someKey.Token))
	hits := f.record()
	if hits[0].From != "203.0.113.9" || hits[1].From != "127.0.0.1" {
		t.Errorf("from %q and %q", hits[0].From, hits[1].From)
	}
}

// A record that cannot be trusted must not read as "no key was used".
func TestReadHitsRefusesWhatIsNotARecord(t *testing.T) {
	for _, text := range []string{"hello\n", `{"at":"2026-01-12T09:53:01Z"}`, `{"key_sha256":"abc","at":"2026-01-12T09:53:01Z"}`, `{"key_sha256":`} {
		if hits, err := ReadHits(strings.NewReader(text)); err == nil {
			t.Errorf("%q was read as %+v", text, hits)
		}
	}
	hits, err := ReadHits(strings.NewReader("\n" + `{"record_full":true,"at":"2026-01-12T09:53:01Z"}` + "\n\n"))
	if err != nil || len(hits) != 1 || !Full(hits) {
		t.Errorf("hits = %+v, %v", hits, err)
	}
	if hits, err := ReadHits(strings.NewReader("")); err != nil || len(hits) != 0 || Full(hits) {
		t.Errorf("empty record: %+v, %v", hits, err)
	}
}
