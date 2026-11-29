package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/scan"
	"github.com/balaji87-z/mad-act/internal/trap"
)

const trapUsage = `mad-act trap puts a trap key in the builds of a project and tells when it
was used.

Usage:
  mad-act trap new [options] owner ...          make a key for each project
  mad-act trap new [options] owner/project ...
  mad-act trap value [options] owner/project    print the key of a project
  mad-act trap check [options]                  how the keys stand
  mad-act trap listen [options]                 run the listener

A trap key is a made-up address with a made-up password, such as

  https://ci:5f2b...@traps.example.com/hooks/deploy

stored as a secret of a project and handed to its builds like any other
secret. It opens nothing. The address is a listener you run yourself ("trap
listen"), which turns every request away and writes down the ones that
carry such a password. No build has a reason to use the key. So a request
that carries it means that something read the secrets of a build and tried
them, also when the attack is one nobody has reported yet.

A trap key is not a credential of a cloud or of any other service, and is
not shaped like one. The tool makes it from random bytes and creates no
account, no user and no key anywhere.

  new     reads the workflow files of each project as the main branch has
          them now, makes a key for every project with a build, and prints
          the two steps that put it in the builds: the command that stores
          it as a secret, and the lines to add to each workflow file. It
          stores and changes nothing on GitHub. It makes no key where a
          secret of that name exists, which the first step would overwrite.
  value   prints the key of one project, for the command that stores it.
          No other command shows a key.
  check   reads the projects again and the listener's record, and says for
          each key whether it is ARMED (stored, and handed to a build job),
          NOT ARMED, or USED: a request that carried it reached the
          listener. For a used key it lists the requests, the jobs that
          hold the key and the other secrets of those jobs, which went with
          it.
  listen  runs the listener: a web server that answers every request with
          "401 Unauthorized" and writes down the time, the address, the
          path and the user agent of each request that carries a password
          shaped like a trap key's. It keeps the SHA-256 of that password
          and not the password, reads no request body, and holds no list
          of keys or projects.

The keys are kept in a folder on this computer (--state), readable by you
only. Whoever reads a key can use it, and a used key looks like a robbed
build.

Every request to GitHub is a read, with the token "mad-act scan" uses (see
"mad-act scan --help"). Without a token only public projects are read, and
whether a secret is stored is not known.

Options for new, value and check:
  --state folder    where the keys are kept (default: mad-act/traps in the
                    user's settings folder)

Options for new:
  --listener url    the address the keys point at, such as
                    https://traps.example.com; needed the first time, and
                    kept for the keys made later
  --name NAME       the name of the secret (default: DEPLOY_WEBHOOK_URL); a
                    name no build tool reads by itself
  --replace         make a new key for a project that has one; the old one
                    is retired, and a request with it still counts
  --forks           also read copies of other people's projects

Options for check:
  --hits file       the listener's record, as "trap listen --hits" writes
                    it; without it the record is asked of the listener, with
                    the reading password in MAD_ACT_TRAP_READ_TOKEN

Options for new and check:
  --cache folder    where the projects' commits are kept between runs
                    (default: the folder "mad-act scan" uses)
  --api-url url     the API of a GitHub Enterprise Server
  --json            print the result as JSON

Options for listen:
  --addr host:port  where to listen (default 127.0.0.1:8322, this computer
                    only). The keys need an address that starts with
                    https://, so on a server the listener goes behind a
                    proxy or a host that speaks HTTPS for it.
  --hits file       keep the record in this file, one request a line, so
                    that it outlives the listener; without it the record is
                    lost when the listener stops
  --visitor-header NAME
                    behind a proxy, the request header in which the proxy
                    gives the address a request came from
  With a reading password of 24 characters or more in the environment, as
  MAD_ACT_TRAP_READ_TOKEN, the listener hands its record to whoever sends
  that password, which is how "trap check" reads it from another computer.

Exit status of check: 0 when no key was used, 1 when one was, 2 when the
check could not run, a project could not be read, or the listener's record
was not read or had no room left.
`

// readTokenName is the environment variable that holds the password for
// reading a listener's record.
const readTokenName = "MAD_ACT_TRAP_READ_TOKEN"

func runTrap(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, trapUsage)
		return 2
	}
	switch args[0] {
	case "new":
		return runTrapNew(args[1:], stdout, stderr)
	case "value":
		return runTrapValue(args[1:], stdout, stderr)
	case "check":
		return runTrapCheck(args[1:], stdout, stderr)
	case "listen":
		stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return trapListen(stop, args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, trapUsage)
		return 0
	}
	fmt.Fprintf(stderr, "mad-act: trap does not know %q: it is followed by new, value, check or listen (see \"mad-act trap --help\")\n", args[0])
	return 2
}

// trapFlags are the options the parts of "mad-act trap" share.
type trapFlags struct {
	fs     *flag.FlagSet
	state  *string
	cache  *string
	apiURL *string
	asJSON *bool
}

func newTrapFlags(name string, stderr io.Writer) trapFlags {
	fs := newFlagSet("trap "+name, stderr)
	fs.Usage = func() { fmt.Fprint(stderr, trapUsage) }
	return trapFlags{fs: fs, state: fs.String("state", "", ""), cache: fs.String("cache", "", ""), apiURL: fs.String("api-url", "", ""),
		asJSON: fs.Bool("json", false, "")}
}

// open reads the keys from the folder named, or from the usual one. option
// is the text that names the folder in the commands a report gives.
func (f trapFlags) open() (store *trap.Store, option string, err error) {
	dir := *f.state
	if dir == "" {
		config, err := os.UserConfigDir()
		if err != nil {
			return nil, "", fmt.Errorf("no settings folder to keep the trap keys in (%v); name one with --state", err)
		}
		dir = filepath.Join(config, "mad-act", "traps")
	} else {
		option = " --state " + dir
	}
	store, err = trap.Open(dir)
	return store, option, err
}

func runTrapNew(args []string, stdout, stderr io.Writer) int {
	f := newTrapFlags("new", stderr)
	listener := f.fs.String("listener", "", "")
	name := f.fs.String("name", "", "")
	replace := f.fs.Bool("replace", false, "")
	forks := f.fs.Bool("forks", false, "")
	targets, err := parse(f.fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if len(targets) == 0 {
		return fail(errors.New(`trap new needs an organisation, a user or a project to make keys for, as in "mad-act trap new --listener https://traps.example.com acme" (see "mad-act trap --help")`))
	}
	for _, t := range targets {
		if !target.MatchString(t) {
			return fail(fmt.Errorf("%q is not an organisation or user (acme) or a project (acme/checkout-api)", t))
		}
	}
	if *name != "" {
		if err := trap.CheckName(*name); err != nil {
			return fail(err)
		}
	}
	store, option, err := f.open()
	if err != nil {
		return fail(err)
	}
	switch {
	case *listener != "":
		address, err := trap.CheckListener(*listener)
		if err != nil {
			return fail(err)
		}
		store.Listener = address
	case store.Listener == "":
		return fail(errors.New(`trap new needs the address of your listener the first time, as in "--listener https://traps.example.com"; "mad-act trap listen" runs one (see "mad-act trap --help")`))
	}

	// A project that has a key keeps the name of its secret, unless
	// another is asked for.
	nameFor := func(project string) string {
		if old := store.Current(project); old != nil && (*name == "" || !*replace) {
			return old.Name
		}
		if *name != "" {
			return strings.ToUpper(*name)
		}
		return trap.DefaultName
	}

	now := time.Now()
	options, err := drillOptions(*f.cache, *f.apiURL, *forks, now, stderr)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	out, err := scan.TrapSites(ctx, targets, nameFor, options)
	if err != nil {
		return fail(err)
	}
	if out.Summary.Projects == 0 && len(out.Summary.Failed) == 0 {
		return fail(errors.New("no project to read: the owner has none, or the token may not see them"))
	}

	plan := report.TrapPlan{AsOf: now.UTC(), Listener: store.Listener, Scan: &out.Summary, State: option, Projects: []trap.Planned{}}
	made := 0
	for _, site := range out.Sites {
		planned, err := store.Plan(site, nameFor(site.Project), *replace, now, rand.Reader)
		if err != nil {
			return fail(err)
		}
		if planned.Outcome == trap.Made || planned.Outcome == trap.Replaced {
			made++
		}
		plan.Projects = append(plan.Projects, planned)
	}
	// The keys are written down before anything says that they exist.
	if made > 0 {
		if err := store.Save(); err != nil {
			return fail(fmt.Errorf("the keys could not be kept, so none was made: %w", err))
		}
	}

	status := 0
	if n := len(out.Summary.Failed); n > 0 {
		fmt.Fprintf(stderr, "mad-act: %d of the projects could not be read, and got no key\n", n)
		status = 2
	}
	if *f.asJSON {
		if err := report.TrapPlanJSON(stdout, plan); err != nil {
			return fail(err)
		}
		return status
	}
	report.TrapPlanText(stdout, plan)
	return status
}

func runTrapValue(args []string, stdout, stderr io.Writer) int {
	f := newTrapFlags("value", stderr)
	rest, err := parse(f.fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if len(rest) != 1 {
		return fail(errors.New(`trap value prints the key of one project, as in "mad-act trap value acme/checkout-api"`))
	}
	store, _, err := f.open()
	if err != nil {
		return fail(err)
	}
	key := store.Current(rest[0])
	if key == nil {
		return fail(fmt.Errorf("no trap key has been made for %s; \"mad-act trap new %s\" makes one", rest[0], rest[0]))
	}
	// No line end: the command that stores the value takes it as it comes.
	fmt.Fprint(stdout, key.Value())
	return 0
}

func runTrapCheck(args []string, stdout, stderr io.Writer) int {
	f := newTrapFlags("check", stderr)
	hitsFile := f.fs.String("hits", "", "")
	rest, err := parse(f.fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if len(rest) > 0 {
		return fail(fmt.Errorf("trap check takes no project: it checks every key that was made (got %q)", rest[0]))
	}
	store, option, err := f.open()
	if err != nil {
		return fail(err)
	}
	now := time.Now()
	status := 0

	// The record first: whatever else goes wrong, a key that was used is
	// reported.
	var hits []trap.Hit
	record, unread := "", ""
	switch {
	case len(store.Keys) == 0:
	case *hitsFile != "":
		file, err := os.Open(*hitsFile)
		if err == nil {
			hits, err = trap.ReadHits(file)
			file.Close()
		}
		if err != nil {
			unread = err.Error()
		}
		record = *hitsFile
	case os.Getenv(readTokenName) != "":
		hits, record, err = fetchHits(store, os.Getenv(readTokenName))
		if err != nil {
			unread = err.Error()
		}
	default:
		unread = fmt.Sprintf("no record was named: give --hits FILE, or put the listener's reading password in %s", readTokenName)
	}
	if unread != "" {
		hits, status = nil, 2
	}

	// Then the projects, each once, under the name its newest key has.
	var targets []string
	names := map[string]string{}
	for _, key := range store.Keys {
		id := strings.ToLower(key.Project)
		if _, seen := names[id]; !seen {
			targets = append(targets, key.Project)
		}
		names[id] = key.Name
	}
	sites := map[string]*trap.Site{}
	var summary *scan.Summary
	githubProblem := ""
	if len(targets) > 0 {
		options, err := drillOptions(*f.cache, *f.apiURL, true, now, stderr)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		out, err := scan.TrapSites(ctx, targets, func(project string) string { return names[strings.ToLower(project)] }, options)
		if err != nil {
			githubProblem = err.Error()
			fmt.Fprintln(stderr, "mad-act: the projects could not be read:", err)
			status = 2
		} else {
			summary = &out.Summary
			for i := range out.Sites {
				sites[strings.ToLower(out.Sites[i].Project)] = &out.Sites[i]
			}
			for _, failed := range out.Summary.Failed {
				sites[strings.ToLower(failed.Project)] = &trap.Site{Project: failed.Project, Unread: failed.Reason}
				status = 2
			}
		}
	}

	var findings []trap.Finding
	known := map[string]bool{}
	for _, key := range store.Keys {
		known[key.Mark()] = true
		site := sites[strings.ToLower(key.Project)]
		if site == nil && githubProblem != "" {
			site = &trap.Site{Project: key.Project, Unread: githubProblem}
		}
		findings = append(findings, trap.Judge(key, site, trap.Carrying(key, hits)))
	}
	result := report.NewTrapCheck(now, findings)
	result.Scan, result.State = summary, option
	result.Record, result.Unread, result.Full = record, unread, trap.Full(hits)
	for _, hit := range hits {
		if hit.Full {
			continue
		}
		result.Requests++
		if !known[hit.Mark] {
			result.Strangers++
		}
	}
	// A record that had no room may lack a request with a key.
	if result.Full {
		status = 2
	}
	if result.Used() > 0 {
		status = 1
	}

	if *f.asJSON {
		if err := report.TrapCheckJSON(stdout, result); err != nil {
			return fail(err)
		}
		return status
	}
	report.TrapCheckText(stdout, result)
	return status
}

// mostRecord is the most of a listener's record that is read.
const mostRecord = 64 << 20

// fetchHits asks the listeners the keys point at for their records.
func fetchHits(store *trap.Store, token string) (hits []trap.Hit, from string, err error) {
	var origins []string
	seen := map[string]bool{}
	for _, key := range store.Keys {
		u, err := url.Parse(key.Address)
		if err != nil {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if !seen[origin] {
			seen[origin] = true
			origins = append(origins, origin)
		}
	}
	client := &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
		// The reading password goes to the listener and nowhere else.
		return http.ErrUseLastResponse
	}}
	for _, origin := range origins {
		req, err := http.NewRequest(http.MethodGet, origin+trap.ReadPath, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", fmt.Errorf("the listener at %s did not answer: %w", origin, err)
		}
		switch {
		case resp.StatusCode == http.StatusUnauthorized:
			resp.Body.Close()
			return nil, "", fmt.Errorf("the listener at %s did not take the reading password in %s, or was started without one", origin, readTokenName)
		case resp.StatusCode != http.StatusOK:
			resp.Body.Close()
			return nil, "", fmt.Errorf("the listener at %s answered %s", origin, resp.Status)
		}
		found, err := trap.ReadHits(io.LimitReader(resp.Body, mostRecord))
		resp.Body.Close()
		if err != nil {
			return nil, "", fmt.Errorf("the record of the listener at %s: %w", origin, err)
		}
		hits = append(hits, found...)
	}
	return hits, "the listener at " + strings.Join(origins, " and "), nil
}

// trapListen runs the listener until stop ends.
func trapListen(stop context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("trap listen", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, trapUsage) }
	addr := fs.String("addr", "127.0.0.1:8322", "")
	hitsFile := fs.String("hits", "", "")
	visitorHeader := fs.String("visitor-header", "", "")
	rest, err := parse(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	readToken := os.Getenv(readTokenName)
	switch {
	case err != nil:
		return 2
	case len(rest) > 0:
		return fail(fmt.Errorf("trap listen takes no project: it holds no list of keys or projects (got %q)", rest[0]))
	case !headerName.MatchString(*visitorHeader):
		return fail(fmt.Errorf("--visitor-header takes the name of a request header, such as CF-Connecting-IP (got %q)", *visitorHeader))
	case readToken != "" && len(readToken) < trap.LeastReadToken:
		return fail(fmt.Errorf("the reading password in %s is shorter than %d characters: anyone who guesses it reads the record", readTokenName, trap.LeastReadToken))
	}

	listener := &trap.Listener{File: *hitsFile, ReadToken: readToken, VisitorHeader: *visitorHeader,
		Log: func(format string, args ...any) {
			fmt.Fprintf(stderr, "mad-act: %s "+format+"\n", append([]any{time.Now().UTC().Format("15:04:05")}, args...)...)
		}}
	if err := listener.Start(); err != nil {
		return fail(err)
	}
	defer listener.Close()
	socket, err := net.Listen("tcp", *addr)
	if err != nil {
		return fail(err)
	}
	// Whoever tries a key sends a few lines and waits for an answer. The
	// limits keep a stranger from holding a connection open.
	web := &http.Server{Handler: listener.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}

	fmt.Fprintf(stdout, "The listener is at http://%s/. It turns every request away, and writes down the ones that carry a password shaped like a trap key's. Stop it with Ctrl-C.\n", socket.Addr())
	switch {
	case *hitsFile != "":
		fmt.Fprintf(stdout, "The record is kept in %s.\n", *hitsFile)
	default:
		fmt.Fprintln(stdout, "The record is kept in memory, and is lost when the listener stops: --hits FILE keeps it.")
	}
	switch {
	case readToken != "":
		fmt.Fprintf(stdout, "\"mad-act trap check\" reads the record with the reading password in %s.\n", readTokenName)
	case *hitsFile != "":
		fmt.Fprintf(stdout, "\"mad-act trap check --hits %s\" reads it on this computer. No reading password is set in %s, so the record is not handed out.\n", *hitsFile, readTokenName)
	default:
		fmt.Fprintf(stderr, "mad-act: nothing can read this record: give --hits FILE, or set a reading password in %s\n", readTokenName)
	}

	failed := make(chan error, 1)
	go func() { failed <- web.Serve(socket) }()
	select {
	case err := <-failed:
		return fail(err)
	case <-stop.Done():
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	web.Shutdown(ctx)
	return 0
}
