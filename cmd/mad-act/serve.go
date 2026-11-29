package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/balaji87-z/mad-act/internal/checker"
	"github.com/balaji87-z/mad-act/internal/github"
)

const serveUsage = `mad-act serve runs the public checker: a web page on which anyone names a
public project on GitHub and reads whether a known attack reached it.

Usage:
  mad-act serve [options]

It listens on this computer only, at http://127.0.0.1:8321/, until it is
stopped with Ctrl-C. Open that address in a browser, enter a project as
owner/project, and the page checks it as "mad-act scan owner/project" would:
its files on every branch and pull request, its history, and its build
records, against every incident the tool knows.

The checker reads only what anyone can read. A project that is not public
is answered like one that does not exist, and GitHub is never asked for the
names or dates of a project's stored secrets, whatever the token may see.
The copy of a project made for a check is deleted when the check ends.

A token is taken from the environment, as for "mad-act scan":
MAD_ACT_GITHUB_TOKEN, or GH_TOKEN, or GITHUB_TOKEN. Without one GitHub
allows 60 requests an hour, which is one or two checks, and build logs are
not read. Any token raises the limit to 5,000 requests an hour. The best one
to give it is a token that may read no private project at all: the checker
has no use for more.

Options:
  --addr host:port  where to listen (default 127.0.0.1:8321). With another
                    host, such as 0.0.0.0:8321, other computers can reach
                    the page, and every check they ask for is made with
                    your token's allowance of requests
  --incident path   an incident file, or a folder of them (may be repeated);
                    without it, the incidents built into the tool are used
  --max-size n      the largest project that is checked, in megabytes, by
                    the size GitHub gives for it (default 500)
  --timeout time    how long one check may take (default 10m)
  --checks n        how many projects are checked at once (default 2); up
                    to ten times as many may wait for a place
  --keep time       how long an answer is shown before the project is
                    checked afresh (default 15m)
  --cache folder    where a project is fetched to for its check (default:
                    mad-act/checker in the user's cache folder)
`

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, serveUsage) }
	var incidentPaths paths
	fs.Var(&incidentPaths, "incident", "")
	addr := fs.String("addr", "127.0.0.1:8321", "")
	maxSize := fs.Int("max-size", 500, "")
	timeout := fs.Duration("timeout", 10*time.Minute, "")
	checks := fs.Int("checks", 2, "")
	keep := fs.Duration("keep", 15*time.Minute, "")
	cache := fs.String("cache", "", "")
	apiURL := fs.String("api-url", "", "")
	rest, err := parse(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	switch {
	case err != nil:
		return 2
	case len(rest) > 0:
		return fail(fmt.Errorf("serve takes no project: the projects are named on the page (got %q)", rest[0]))
	case *maxSize < 1 || *checks < 1 || *timeout < time.Second || *keep < 0:
		return fail(errors.New("--max-size and --checks must be at least 1, --timeout at least 1s, and --keep not negative"))
	}
	if *cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return fail(fmt.Errorf("no cache folder to fetch projects into (%v); name one with --cache", err))
		}
		*cache = filepath.Join(dir, "mad-act", "checker")
	}
	incidents, err := loadIncidents(incidentPaths)
	if err != nil {
		return fail(err)
	}
	token := ""
	for _, name := range []string{"MAD_ACT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"} {
		if token = os.Getenv(name); token != "" {
			break
		}
	}

	server := &checker.Server{
		NewClient: func() *github.Client {
			client := github.New(*apiURL, token)
			client.RetryWait = scanRetryWait
			return client
		},
		Incidents: incidents, Cache: *cache, MaxSize: *maxSize, Timeout: *timeout, Keep: *keep,
		Checks: *checks, Waiting: 10 * *checks, Tool: versionString(),
		Log: func(format string, args ...any) {
			fmt.Fprintf(stderr, "mad-act: %s "+format+"\n", append([]any{time.Now().UTC().Format("15:04:05")}, args...)...)
		},
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		return fail(err)
	}
	// A browser sends little and reads quickly. The limits keep a visitor
	// who does neither from holding a connection open.
	web := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}

	fmt.Fprintf(stdout, "The checker is at http://%s/ and knows %d incidents. Stop it with Ctrl-C.\n", listener.Addr(), len(incidents))
	if token == "" {
		fmt.Fprintln(stderr, "mad-act: no token in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN: GitHub allows 60 requests an hour, which is one or two checks, and build logs are not read")
	}
	if host, _, err := net.SplitHostPort(listener.Addr().String()); err == nil {
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			fmt.Fprintln(stderr, "mad-act: other computers can reach this page, and every check they ask for is made with your allowance of requests to GitHub")
		}
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	failed := make(chan error, 1)
	go func() { failed <- web.Serve(listener) }()
	select {
	case err := <-failed:
		return fail(err)
	case <-stop.Done():
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	web.Shutdown(ctx)
	server.Close()
	return 0
}
