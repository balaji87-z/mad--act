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
