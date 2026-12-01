package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/balaji87-z/mad-act/internal/activity"
	"github.com/balaji87-z/mad-act/internal/keyuse"
	"github.com/balaji87-z/mad-act/internal/report"
	"github.com/balaji87-z/mad-act/internal/timeline"
)

const keyuseUsage = `mad-act keyuse reads what audit logs say was done after an incident and
prints the key-use report: whether each exposed key was used by someone
else, and the actions that stand out, in the order they happened. After
them, apart, it lists what does not stand out and is of a kind that carries
an attack further: a new key, a new member, a code push, a package release.
Last, for each account that was added or given a key since the incident
began, where the log names it, it lists what that account did from then on.

Usage:
  mad-act keyuse [options] --since TIME --until TIME [record ...]

It reads files, and asks no service for anything. What it reads:

  record            an activity record: a text file with one event a line,
                    each saying when, in which log, what was done, by which
                    account, from which address and to what (see "How the
                    activity record works" in IDEA.md). Several may be
                    given.
  --log SOURCE=FILE an audit log that was exported to a file, as its source
                    writes it (may be repeated). SOURCE is github (the
                    audit log of an organisation), aws (CloudTrail), gcp
                    (Cloud audit logs) or azure (the activity log). Only
                    the fields that hold names, times and addresses are
                    taken from an entry.
  --keys FILE       the exposed keys, as JSON: a list with one entry for
                    each key, such as
                      [{"name": "AWS_DEPLOY_KEY", "source": "aws",
                        "key_id": "AKIAIOSFODNN7EXAMPLE"},
                       {"name": "AZURE_CREDENTIALS", "source": "azure",
                        "account": "3f2a1b0c-0000-4000-8000-0000000000aa"}]
                    name is what the team calls the key, source the log
                    that shows its use, key_id what that log names the key
                    by (the ID of an AWS access key, the name of a Google
                    service account key, or sha256: and the SHA-256 of a
                    token), and account the account it signs in as, for a
                    log that names no key. Without --keys the report is
                    the timeline alone.

The key itself is never given, and no file may hold one. A list of keys
with any other field, or with something that is not the name of a key
where a name belongs, is refused, and so is a record in which a text is
shaped like a secret or an access token. The message says where, and does
not repeat what was found. The report holds no ID of a key.

The time to check:
  --since TIME      when the incident began. What was done at or after it
                    is judged, and what was done before it is what is usual.
  --until TIME      the end of the time to check: when the keys were
                    replaced, or when the logs were exported.
  TIME is a day, 2026-01-12, or a moment, 2026-01-12T09:35:00Z. A day given
  for --since is its first second and for --until its last, in UTC.

What the logs cover:
  A record can show that a key was used. It shows that a key was not used
  only when the logs cover all of the time from --since to --until. A log
  given with --log covers the time from its first entry to its last, and a
  record says nothing about what its logs cover.
  --covers SOURCE=FROM/TO
                    the logs of this source hold everything that was done
                    from FROM to TO, as an export that was asked for by
                    time does (may be repeated). Both are moments, as in
                    aws=2026-01-01T00:00:00Z/2026-01-12T18:00:00Z. It is
                    taken on your word.
  Where the logs leave part of the time open, or hold an entry that could
  not be read, the answer for that source is UNKNOWN, and the report names
  what is missing.

Other options:
  --own ADDRESS     an address of your own, or a range of them, such as
                    198.51.100.7 or 198.51.100.0/24 (may be repeated): what
                    is done from there is as usual
  --json            print the report as JSON

Exit status: 1 when an exposed key is UNFAMILIAR or TRIED, or the timeline
is SUSPICIOUS; if not, 2 when a key or the timeline is UNKNOWN (the report
is printed all the same) or when the report could not be made; if not, 0.
What is listed apart from the timeline does not change the exit status,
and neither does what is listed for an account that was added or given a
key.
`

// logSources are the sources that keep a log.
var logSources = []string{activity.GitHub, activity.AWS, activity.GCP, activity.Azure}

func keepsLog(source string) bool {
	for _, s := range logSources {
		if s == source {
			return true
		}
	}
	return false
}

// runKeyUse reads what it is told to, and hands it to the key-use report.
// Nothing is decided here: which use of a key is unfamiliar, what stands
// out, which action may have spread the attack and what is left out of a
// text are the work of the packages keyuse, timeline and report.
//
// What is given on the command line where a time, a source or an address
// belongs, and is none, is not repeated in a message, and neither is the
// name of a file that could not be opened: it may be a key that was put
// in the wrong place.
func runKeyUse(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keyuse", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, keyuseUsage) }
	sinceText := fs.String("since", "", "")
	untilText := fs.String("until", "", "")
	keysFile := fs.String("keys", "", "")
	var logFiles, covers, own paths
	fs.Var(&logFiles, "log", "")
	fs.Var(&covers, "covers", "")
	fs.Var(&own, "own", "")
	asJSON := fs.Bool("json", false, "")
	records, err := parse(fs, args)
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

	var opts keyuse.Options
	var ok bool
	const times = "a day, such as 2026-01-12, or a moment, such as 2026-01-12T09:35:00Z"
	switch {
	case *sinceText == "":
		return fail(errors.New(`keyuse needs the time the incident began, as in "--since 2026-01-12T09:35:00Z" (see "mad-act keyuse --help")`))
	case *untilText == "":
		return fail(errors.New(`keyuse needs the end of the time to check, when the keys were replaced or the logs were exported, as in "--until 2026-01-12T18:00:00Z" (see "mad-act keyuse --help")`))
	}
	if opts.Since, ok = moment(*sinceText, false); !ok {
		return fail(errors.New("--since takes " + times + "; what was given is neither"))
	}
	if opts.Until, ok = moment(*untilText, true); !ok {
		return fail(errors.New("--until takes " + times + "; what was given is neither"))
	}
	if err := opts.Valid(); err != nil {
		return fail(err)
	}
	for i, text := range own {
		ours, ok := addresses(text)
		if !ok {
			return fail(fmt.Errorf("%s is not an IP address or a range of them, such as 198.51.100.7 or 198.51.100.0/24", nth("--own", i, len(own))))
		}
		opts.Own = append(opts.Own, ours)
	}
	if len(records) == 0 && len(logFiles) == 0 {
		return fail(errors.New(`keyuse needs something to read: an activity record, or a log that was exported to a file, as in "--log aws=cloudtrail.json" (see "mad-act keyuse --help")`))
	}

	// The files. read are the sources of which something was read.
	var events []activity.Event
	read := map[string]bool{}
	for i, path := range records {
		file, err := os.Open(path)
		if err != nil {
			return fail(fmt.Errorf("%s cannot be opened: %s", nth("the record", i, len(records)), reason(err)))
		}
		found, err := activity.Read(file)
		file.Close()
		if err != nil {
			return fail(fmt.Errorf("%s: %w", path, err))
		}
		for _, e := range found {
			read[e.Source] = true
		}
		events = append(events, found...)
	}
	for i, text := range logFiles {
		source, path, _ := strings.Cut(text, "=")
		if !keepsLog(source) || path == "" {
			return fail(fmt.Errorf("%s is not written SOURCE=FILE with one of the sources %s, as in --log aws=cloudtrail.json", nth("--log", i, len(logFiles)), strings.Join(logSources, ", ")))
		}
		file, err := os.Open(path)
		if err != nil {
			return fail(fmt.Errorf("the file of %s cannot be opened: %s", nth("--log", i, len(logFiles)), reason(err)))
		}
		batch, err := activity.From(source, file)
		file.Close()
		if err != nil {
			return fail(fmt.Errorf("%s: %w", path, err))
		}
		read[source] = true
		events = append(events, batch.Events...)
		opts.Logs = append(opts.Logs, keyuse.LogOf(source, batch))
		noteUnread(stderr, path, batch)
	}
	for i, text := range covers {
		name := nth("--covers", i, len(covers))
		source, stretch, _ := strings.Cut(text, "=")
		from, to, _ := strings.Cut(stretch, "/")
		log := keyuse.Log{Source: source}
		var okFrom, okTo bool
		// A day is not taken here: what a log covers is said to the second.
		log.From, okFrom = instant(from)
		log.To, okTo = instant(to)
		switch {
		case !keepsLog(source) || !okFrom || !okTo:
			return fail(fmt.Errorf("%s is not written SOURCE=FROM/TO with one of the sources %s and two moments, as in --covers aws=2026-01-01T00:00:00Z/2026-01-12T18:00:00Z", name, strings.Join(logSources, ", ")))
		case !log.To.After(log.From):
			return fail(fmt.Errorf("%s: the time it covers does not end after it begins", name))
		case !read[source]:
			return fail(fmt.Errorf("%s says what the logs of %s cover, and nothing of %s was read: give its log with --log %s=FILE, or a record that holds its events", name, source, source, source))
		}
		opts.Logs = append(opts.Logs, log)
	}
	// Two exports of one log overlap, and an entry is one action.
	events = activity.Unique(events)

	var keys []keyuse.Key
	if *keysFile != "" {
		file, err := os.Open(*keysFile)
		if err != nil {
			return fail(fmt.Errorf("the file given with --keys cannot be opened: %s", reason(err)))
		}
		keys, err = keyuse.ReadKeys(file)
		file.Close()
		if err != nil {
			return fail(fmt.Errorf("%s: %w", *keysFile, err))
		}
	}

	result, err := report.NewKeyUse(events, keys, opts)
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		if err := report.KeyUseJSON(stdout, result); err != nil {
			return fail(err)
		}
	} else {
		report.KeyUseText(stdout, result)
	}
	status := keyUseStatus(result)
	if status == 2 {
		fmt.Fprintln(stderr, "mad-act: the logs that were read leave something open: the report says UNKNOWN where they do, and what is missing")
	}
	return status
}

// keyUseStatus is the exit status for a report: 1 when it found
// something, 2 when it found nothing and cannot say that there is
// nothing, and 0 when the logs prove that there is nothing.
func keyUseStatus(r report.KeyUse) int {
	found, open := r.Activity.State == timeline.Suspicious, r.Activity.State == timeline.Unknown
	for _, key := range r.Keys {
		switch key.State {
		case keyuse.Unfamiliar, keyuse.Tried:
			found = true
		case keyuse.Unknown:
			open = true
		}
	}
	switch {
	case found:
		return 1
	case open:
		return 2
	}
	return 0
}

// moment reads a time given as an option: a moment, or a day, which
// stands for its first second, or for its last when it ends a stretch of
// time. A day is a day in UTC.
func moment(text string, end bool) (time.Time, bool) {
	if day, err := time.Parse("2006-01-02", text); err == nil {
		if end {
			day = day.Add(24*time.Hour - time.Second)
		}
		return day, true
	}
	return instant(text)
}

// instant reads a moment: a day, a time to the second and how far from
// UTC it is told.
func instant(text string) (time.Time, bool) {
	at, err := time.Parse(time.RFC3339, text)
	return at.UTC(), err == nil
}

// addresses reads one address or a range of them.
func addresses(text string) (netip.Prefix, bool) {
	if addr, err := netip.ParseAddr(text); err == nil {
		addr = addr.Unmap().WithZone("")
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(text)
	return prefix.Masked(), err == nil
}

// nth names one value of an option that may be repeated by its place
// among them, so that a message can say which one it is about without
// repeating it.
func nth(option string, i, of int) string {
	if of == 1 {
		return option
	}
	return fmt.Sprintf("%s number %d", option, i+1)
}

// reason says why a file could not be opened, without its name.
func reason(err error) string {
	var at *os.PathError
	if errors.As(err, &at) {
		return at.Err.Error()
	}
	return "it could not be read"
}

// noteUnread says which entries of a log gave no event. Why an entry was
// not read never repeats what the entry holds.
func noteUnread(stderr io.Writer, path string, batch activity.Batch) {
	const shown = 3
	var unread, other int
	var which []string
	for _, entry := range batch.Unread {
		if entry.NotAudit {
			other++
			continue
		}
		if unread++; unread <= shown {
			which = append(which, fmt.Sprintf("entry %d %s", entry.Entry, entry.Why))
		}
	}
	if unread > shown {
		which = append(which, fmt.Sprintf("and %d more", unread-shown))
	}
	if unread > 0 {
		fmt.Fprintf(stderr, "mad-act: %s: %d of %d entries could not be read, and may be something that was done with a key: %s\n", path, unread, batch.Entries, strings.Join(which, "; "))
	}
	if other > 0 {
		fmt.Fprintf(stderr, "mad-act: %s: %d of %d entries are not part of an audit log, and were left out\n", path, other, batch.Entries)
	}
}
