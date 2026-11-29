package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/balaji87-z/mad-act/internal/check"
	"github.com/balaji87-z/mad-act/internal/github"
	"github.com/balaji87-z/mad-act/internal/report"
)

const tasksUsage = `mad-act tasks writes a task for every project an incident reached.

Usage:
  mad-act tasks [options] owner ...
  mad-act tasks [options] owner/project ...

It scans as "mad-act scan" does, and for every project that is CONFIRMED,
LISTED or POSSIBLE it writes a task: what was found, a checklist of the
secrets to replace and the files to repair, and the steps for replacing
each of those secrets (see "mad-act guide --help"). A secret that GitHub
shows as changed since the attack is ticked, and so is a file that no
longer names the poisoned code.

Without --open the tasks are only printed. With --open each one is opened
as an issue in its own project, which is the one thing this tool ever
writes to GitHub. A later run finds the issue again by a hidden first line
and brings its text and ticks up to date; it opens no second one, and it
never closes one.

Options:
  --open            open the tasks as issues, or bring the ones opened by
                    an earlier run up to date; the token needs to be allowed
                    to write issues
  --json            print the tasks as JSON
  and every option of "mad-act scan" except --all and --guides

Exit status: 0 when there is no task, 1 when there is one, 2 when the scan
could not run or a task could not be opened.
`

const reportUsage = `mad-act report writes the report on an incident for people who were not
part of the response: what happened, which projects it reached, what was
in reach, what has been done, how long it took and what is still open.

Usage:
  mad-act report [options] owner ...
  mad-act report [options] owner/project ...

It scans as "mad-act scan" does and writes one report, in Markdown, for
each incident that reached a project. Use --incident to name the incident
when the report is wanted for one.

Options:
  --out file        write the report to a file instead of printing it
  --all             also write a report for the incidents that reached no
                    project
  and every option of "mad-act scan" except --guides and --json

Exit status: 0 when no project is CONFIRMED, LISTED or POSSIBLE, 1 when one
is, 2 when the scan could not run or a project could not be read.
`

func runTasks(args []string, stdout, stderr io.Writer) int {
	var open, asJSON *bool
	done, status := scanFor("tasks", tasksUsage, args, stderr, func(fs *flag.FlagSet) {
		open = fs.Bool("open", false, "")
		asJSON = fs.Bool("json", false, "")
	})
	if done == nil {
		return status
	}
	defer done.done()

	var tasks []report.Task
	for _, in := range done.run.Incidents {
		tasks = append(tasks, report.Tasks(in, done.now)...)
	}
	failed := 0
	if *open {
		failed = openTasks(done, tasks, stdout, stderr)
	} else if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if tasks == nil {
			tasks = []report.Task{}
		}
		if err := enc.Encode(tasks); err != nil {
			fmt.Fprintln(stderr, "mad-act:", err)
			return 2
		}
	} else {
		for n, t := range tasks {
			if n > 0 {
				fmt.Fprintln(stdout)
			}
			where := t.Project
			if t.Repo != "" {
				where = t.Repo
			}
			fmt.Fprintf(stdout, "======== Task for %s: %s\n\n%s", where, t.Title, t.Body)
		}
		if len(tasks) == 0 {
			fmt.Fprintln(stdout, "No project is CONFIRMED, LISTED or POSSIBLE, so there is no task to write.")
		} else {
			fmt.Fprintf(stdout, "\n%s written and none opened. Run again with --open to open them as issues.\n", plural(len(tasks), "task", "tasks"))
		}
	}
	status = done.status(stderr)
	if failed > 0 {
		return 2
	}
	return status
}

// openTasks opens each task as an issue in its project, or brings the
// issue an earlier run opened up to date. It returns how many failed.
func openTasks(done *scanned, tasks []report.Task, stdout, stderr io.Writer) (failed int) {
	if len(tasks) == 0 {
		fmt.Fprintln(stdout, "No project is CONFIRMED, LISTED or POSSIBLE, so there is no task to open.")
		return 0
	}
	if done.client.Token == "" {
		fmt.Fprintln(stderr, "mad-act: --open needs a token that may write issues, in MAD_ACT_GITHUB_TOKEN, GH_TOKEN or GITHUB_TOKEN")
		return len(tasks)
	}
	login, err := done.client.Login(done.ctx)
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return len(tasks)
	}
	issues := map[string][]github.Issue{}
	for _, t := range tasks {
		if t.Repo == "" {
			fmt.Fprintf(stderr, "mad-act: %s is not a project on GitHub, so its task was not opened\n", t.Project)
			failed++
			continue
		}
		have, listed := issues[t.Repo]
		if !listed {
			if have, err = done.client.IssuesBy(done.ctx, t.Repo, login); err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", t.Repo, why(err))
				failed++
				continue
			}
			issues[t.Repo] = have
		}
		var earlier *github.Issue
		for i := range have {
			if strings.HasPrefix(strings.TrimSpace(have[i].Body), report.Marker(t.Incident)) {
				earlier = &have[i]
				break
			}
		}
		ticks := fmt.Sprintf("%d of %d ticked", t.Done, t.Done+t.Open)
		switch {
		case earlier == nil:
			issue, err := done.client.OpenIssue(done.ctx, t.Repo, t.Title, t.Body)
			if err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", t.Repo, why(err))
				failed++
				continue
			}
			fmt.Fprintf(stdout, "opened     %s (%s, %s)\n", issue.HTMLURL, t.Verdict, ticks)
		case sameText(earlier.Body, t.Body) && earlier.Title == t.Title:
			fmt.Fprintf(stdout, "unchanged  %s (%s, %s)\n", earlier.HTMLURL, t.Verdict, ticks)
		default:
			issue, err := done.client.EditIssue(done.ctx, t.Repo, earlier.Number, t.Title, t.Body)
			if err != nil {
				fmt.Fprintf(stderr, "mad-act: %s: %v\n", t.Repo, why(err))
				failed++
				continue
			}
			fmt.Fprintf(stdout, "updated    %s (%s, %s)\n", issue.HTMLURL, t.Verdict, ticks)
		}
	}
	return failed
}

// sameText compares two task texts apart from the line that says when the
// scan ran, so that a run which found nothing new changes nothing.
func sameText(a, b string) bool {
	strip := func(text string) string {
		var kept []string
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if !strings.HasPrefix(line, "As of ") {
				kept = append(kept, line)
			}
		}
		return strings.TrimSpace(strings.Join(kept, "\n"))
	}
	return strip(a) == strip(b)
}

// why adds what to do about a refusal to write.
func why(err error) error {
	switch {
	case github.Denied(err) || github.NotFound(err):
		return fmt.Errorf("%w; the token may not write issues there", err)
	case isGone(err):
		return fmt.Errorf("%w; the project has issues switched off", err)
	}
	return err
}

func isGone(err error) bool {
	var e *github.Error
	return errors.As(err, &e) && e.Status == 410
}

const dashboardUsage = `mad-act dashboard writes one page that shows where the response stands.

Usage:
  mad-act dashboard [options] owner ...
  mad-act dashboard [options] owner/project ...

It scans as "mad-act scan" does and writes a page of HTML: the incidents
with something still open, the projects each one reached with what was
found and what is done, the secrets in reach with whether GitHub shows
each as replaced, and how to replace them.

The page is one file that holds everything it needs. It loads nothing from
the network and runs no script, so it can be opened from disk, mailed, or
put on a web server as it is. It is a picture of one scan: run the command
again, on a schedule if you like, to bring it up to date.

The page names the projects and the secrets that were in reach, though
never the value of a secret. Publish it only where the people who may read
it may know that.

Options:
  --out file        write the page to a file instead of printing it
  and every option of "mad-act scan" except --all, --guides and --json

Exit status: 0 when no project is CONFIRMED, LISTED or POSSIBLE, 1 when one
is, 2 when the scan could not run or a project could not be read.
`

func runDashboard(args []string, stdout, stderr io.Writer) int {
	var out *string
	done, status := scanFor("dashboard", dashboardUsage, args, stderr, func(fs *flag.FlagSet) {
		out = fs.String("out", "", "")
	})
	if done == nil {
		return status
	}
	defer done.done()

	page, err := report.Dashboard(done.run, done.now, versionString())
	if err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	}
	if *out == "" {
		fmt.Fprint(stdout, page)
	} else if err := os.WriteFile(*out, []byte(page), 0o644); err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	} else {
		fmt.Fprintf(stdout, "dashboard written to %s\n", *out)
	}
	return done.status(stderr)
}

func runReport(args []string, stdout, stderr io.Writer) int {
	var out *string
	var all *bool
	done, status := scanFor("report", reportUsage, args, stderr, func(fs *flag.FlagSet) {
		out = fs.String("out", "", "")
		all = fs.Bool("all", false, "")
	})
	if done == nil {
		return status
	}
	defer done.done()

	var reports []string
	for _, in := range done.run.Incidents {
		if *all || check.Worst(in.Results) >= check.Possible {
			reports = append(reports, report.Final(done.run, in, done.now, versionString()))
		}
	}
	text := strings.Join(reports, "\n\n")
	if len(reports) == 0 {
		text = fmt.Sprintf("No incident reached a project: %s checked against %s, and none is CONFIRMED, LISTED or POSSIBLE. Run with --all for a report on each incident all the same.\n",
			plural(done.run.Projects, "project was", "projects were"), plural(len(done.run.Incidents), "incident", "incidents"))
	}
	if *out == "" {
		fmt.Fprint(stdout, text)
	} else if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
		fmt.Fprintln(stderr, "mad-act:", err)
		return 2
	} else {
		fmt.Fprintf(stdout, "%s written to %s\n", plural(len(reports), "report", "reports"), *out)
	}
	return done.status(stderr)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
