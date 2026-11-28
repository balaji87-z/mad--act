package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPublishTimes(t *testing.T) {
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/tiny-queue", "/@acme%2Ftiny-queue":
			fmt.Fprint(w, `{"name":"tiny-queue","versions":{"2.4.0":{"name":"tiny-queue"}},
				"time":{"created":"2025-01-10T10:00:00.000Z","modified":"2026-05-02T08:10:00.000Z",
				"2.4.0":"2026-05-02T08:10:00.123Z","0.0.1-security":"2026-05-03T00:00:00.000Z","odd":"not a time"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c := New(server.URL)

	for _, name := range []string{"tiny-queue", "@acme/tiny-queue"} {
		times, err := c.PublishTimes(context.Background(), name)
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, 5, 2, 8, 10, 0, 123_000_000, time.UTC)
		if len(times) != 2 || !times["2.4.0"].Equal(want) || times["0.0.1-security"].IsZero() {
			t.Errorf("%s: times = %v", name, times)
		}
	}
	if asked[1] != "/@acme%2Ftiny-queue" {
		t.Errorf("a scoped name was asked for as %s", asked[1])
	}
	if _, err := c.PublishTimes(context.Background(), "gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v, want ErrNotFound", err)
	}
}

func TestPackage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"dist-tags":{"latest":"2.4.0"},
			"time":{"created":"2025-01-10T10:00:00.000Z","2.3.0":"2025-11-20T14:00:00.000Z","2.4.0":"2026-05-02T08:10:00.000Z"},
			"versions":{
				"2.4.0":{"scripts":{"test":"node test.js","postinstall":"node setup.js","install":"  ","preinstall":7},
					"dependencies":{"left":"^1.0.0","odd":["not text"]},"optionalDependencies":{"right":"2.0.0"}},
				"9.9.9":"not a description"}}`)
	}))
	defer server.Close()

	p, err := New(server.URL).Package(context.Background(), "tiny-queue")
	if err != nil {
		t.Fatal(err)
	}
	if p.Latest != "2.4.0" || len(p.Times) != 2 || !p.Times["2.3.0"].Equal(time.Date(2025, 11, 20, 14, 0, 0, 0, time.UTC)) {
		t.Errorf("unexpected answer: %+v", p)
	}
	// 2.3.0 was published and is no longer handed out.
	if _, ok := p.Version("2.3.0"); ok {
		t.Error("2.3.0 should be gone")
	}
	v, ok := p.Version("2.4.0")
	if !ok || len(v.InstallScripts) != 1 || v.InstallScripts["postinstall"] != "node setup.js" {
		t.Errorf("install scripts = %v", v.InstallScripts)
	}
	if len(v.Dependencies) != 2 || v.Dependencies["left"] != "^1.0.0" || v.Dependencies["right"] != "2.0.0" {
		t.Errorf("dependencies = %v", v.Dependencies)
	}
	// A description that is not one still counts as a version that is there.
	if v, ok := p.Version("9.9.9"); !ok || len(v.InstallScripts) != 0 {
		t.Errorf("9.9.9: %v %v", v, ok)
	}
}
