package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Outcome is how the tool's verdict for one project and one incident
// compares with what was planted.
type Outcome string

const (
	// Found: the poisoned code reached the project, or its files name it,
	// and the tool said so.
	Found Outcome = "found"
	// NoAnswer: the tool said UNKNOWN.
	NoAnswer Outcome = "no answer"
	// Missed: the poisoned code reached the project and the tool called it
	// clear.
	Missed Outcome = "missed"
	// WronglyFlagged: the poisoned code never reached the project and the
	// tool flagged it.
	WronglyFlagged Outcome = "wrongly flagged"
	// Cleared: the poisoned code never reached the project and the tool
	// called it clear.
	Cleared Outcome = "cleared"
)

// outcome compares a verdict with the planted truth.
func outcome(truth Truth, verdict string) Outcome {
	flagged := verdict == "CONFIRMED" || verdict == "LISTED" || verdict == "POSSIBLE"
	switch {
	case verdict == "UNKNOWN":
		return NoAnswer
	case truth == Untouched && flagged:
		return WronglyFlagged
	case truth == Untouched:
		return Cleared
	// A project whose files name the poisoned version and that was never
	// built must be flagged, but not as confirmed: no build ran it.
	case truth == Named && verdict == "CONFIRMED":
		return WronglyFlagged
	case flagged:
		return Found
	}
	return Missed
}

// Row is one line of the results: a project, an incident, what was planted
// and what the tool said.
type Row struct {
	Project  string  `json:"project"`
	Incident string  `json:"incident"`
	Truth    Truth   `json:"truth"`
	What     string  `json:"planted,omitempty"`
	Want     string  `json:"designed_verdict"`
	Got      string  `json:"verdict"`
	Outcome  Outcome `json:"outcome"`
	// AsDesigned is set when the verdict is the one the tool is designed
	// to give for this case.
	AsDesigned bool   `json:"as_designed"`
	Limit      string `json:"limit,omitempty"`
}

// score reads the JSON report of "mad-act scan" and compares it with what
// was planted. A project the scan did not report is an error: the results
// must cover everything that was planted. The scan names a project as it
// is on GitHub, with or without its owner; the prefix of the run is taken
// off, and the owner's other projects are left out.
func score(scanJSON []byte, prefix string) ([]Row, error) {
	var report struct {
		Incidents []struct {
			Incident struct {
				ID string `json:"id"`
			} `json:"incident"`
			Results []struct {
				Project string `json:"project"`
				Verdict string `json:"verdict"`
			} `json:"results"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(scanJSON, &report); err != nil {
		return nil, fmt.Errorf("the scan report is not JSON: %w", err)
	}
	verdicts := map[[2]string]string{}
	for _, in := range report.Incidents {
		for _, r := range in.Results {
			name := r.Project[strings.LastIndex(r.Project, "/")+1:]
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			verdicts[[2]string{in.Incident.ID, strings.TrimPrefix(name, prefix)}] = r.Verdict
		}
	}

	var rows []Row
	for _, pr := range append(append([]plantedProject{}, projects...), supporting...) {
		for _, c := range []struct {
			incident string
			expect   expectation
		}{{packageIncident, pr.Package}, {stepIncident, pr.Step}} {
			got, ok := verdicts[[2]string{c.incident, pr.Name}]
			if !ok {
				return nil, fmt.Errorf("the scan report has no verdict for %s in %s", pr.Name, c.incident)
			}
			rows = append(rows, Row{
				Project: pr.Name, Incident: c.incident, Truth: c.expect.Truth, What: c.expect.What,
				Want: c.expect.Want, Got: got, Outcome: outcome(c.expect.Truth, got),
				AsDesigned: got == c.expect.Want || (c.expect.Rebuilt != "" && got == c.expect.Rebuilt), Limit: c.expect.Limit,
			})
		}
	}
	return rows, nil
}

// Tally counts the outcomes.
type Tally struct {
	// Reached is how many planted cases the poisoned code reached, or
	// whose files name it; the next four say what the tool did with them.
	Reached   int `json:"cases_the_poisoned_code_reached"`
	Confirmed int `json:"found_and_confirmed"`
	Flagged   int `json:"found_but_not_confirmed"`
	NoAnswer  int `json:"reached_but_unknown"`
	Missed    int `json:"missed"`
	// Clean is how many planted cases it never reached.
	Clean          int `json:"cases_it_never_reached"`
	Cleared        int `json:"cleared"`
	CleanNoAnswer  int `json:"clean_but_unknown"`
	WronglyFlagged int `json:"wrongly_flagged"`
	NotAsDesigned  int `json:"verdicts_not_as_designed"`
}

func tally(rows []Row) Tally {
	var t Tally
	for _, r := range rows {
		if !r.AsDesigned {
			t.NotAsDesigned++
		}
		if r.Truth == Untouched {
			t.Clean++
			switch r.Outcome {
			case Cleared:
				t.Cleared++
			case NoAnswer:
				t.CleanNoAnswer++
			case WronglyFlagged:
				t.WronglyFlagged++
			}
			continue
		}
		t.Reached++
		switch {
		case r.Outcome == WronglyFlagged:
			t.WronglyFlagged++
		case r.Outcome == Found && r.Got == "CONFIRMED":
			t.Confirmed++
		case r.Outcome == Found:
			t.Flagged++
		case r.Outcome == NoAnswer:
			t.NoAnswer++
		case r.Outcome == Missed:
			t.Missed++
		}
	}
	return t
}

var truthWords = map[Truth]string{
	Ran:        "ran in a build",
	Downloaded: "fetched by a build, not run",
	Named:      "named in its files, never built",
	Untouched:  "never reached it",
}

// markdown writes the results as the tables that planted/README.md holds.
func markdown(rows []Row) string {
	var b strings.Builder
	t := tally(rows)
	fmt.Fprintf(&b, "| | Cases | What the tool said |\n|---|---|---|\n")
	fmt.Fprintf(&b, "| The poisoned code reached the project, or its files name it | %d | %d confirmed, %d flagged without being confirmed, %d unknown, **%d missed** |\n",
		t.Reached, t.Confirmed, t.Flagged, t.NoAnswer, t.Missed)
	fmt.Fprintf(&b, "| It never reached the project | %d | %d clear, %d unknown, **%d wrongly flagged** |\n\n",
		t.Clean, t.Cleared, t.CleanNoAnswer, t.WronglyFlagged)

	for _, incident := range []string{packageIncident, stepIncident} {
		fmt.Fprintf(&b, "Incident `%s`:\n\n", incident)
		fmt.Fprintf(&b, "| Project | What was planted | The poisoned code | Verdict | Result |\n|---|---|---|---|---|\n")
		var plain []string
		for _, r := range rows {
			if r.Incident != incident {
				continue
			}
			// The projects that have nothing to do with an incident are
			// summed up in one line below the table.
			if r.What == "" && r.Outcome == Cleared {
				plain = append(plain, r.Project)
				continue
			}
			result := string(r.Outcome)
			if r.Outcome == Found && r.Got != "CONFIRMED" {
				result = "found, not confirmed"
			}
			if r.Limit != "" && r.AsDesigned && r.Got != "CONFIRMED" && r.Got != "CLEAR" {
				result += ": " + r.Limit
			}
			if !r.AsDesigned {
				result += fmt.Sprintf(" (designed to say %s)", r.Want)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.Project, r.What, truthWords[r.Truth], r.Got, result)
		}
		if len(plain) > 0 {
			sort.Strings(plain)
			fmt.Fprintf(&b, "\nClear, and rightly so, because they have nothing to do with it: %s.\n", strings.Join(plain, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}
