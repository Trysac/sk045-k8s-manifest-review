package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

const version = "1.0.0"

type Summary struct {
	Findings   int `json:"findings"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Suppressed int `json:"suppressed"`
}

type Report struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	Files       []string  `json:"files"`
	MinSeverity string    `json:"min_severity"`
	Findings    []Finding `json:"findings"`
	Suppressed  []Finding `json:"suppressed"`
	Summary     Summary   `json:"summary"`
}

func newReport(files []string, min string, fs, sup []Finding) Report {
	r := Report{Tool: "k8srev", Version: version, Files: files, MinSeverity: min, Findings: fs, Suppressed: sup}
	if r.Files == nil {
		r.Files = []string{}
	}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Suppressed == nil {
		r.Suppressed = []Finding{}
	}
	r.Summary.Findings = len(fs)
	r.Summary.Suppressed = len(sup)
	for _, f := range fs {
		switch f.Severity {
		case "high":
			r.Summary.High++
		case "medium":
			r.Summary.Medium++
		default:
			r.Summary.Low++
		}
	}
	return r
}

func writeJSON(w io.Writer, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	enc.Encode(v)
	w.Write(b.Bytes())
}

func writeMD(w io.Writer, r Report) {
	fmt.Fprintf(w, "# k8srev report\n\nFiles: %d | Findings: %d (high %d, medium %d, low %d) | Suppressed: %d | Min severity: %s\n",
		len(r.Files), r.Summary.Findings, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Suppressed, r.MinSeverity)
	group := func(title string, fs []Finding, sup bool) {
		if len(fs) == 0 {
			return
		}
		fmt.Fprintf(w, "\n## %s\n", title)
		var order []string
		by := map[string][]Finding{}
		for _, f := range fs {
			k := f.Workload + " (" + f.File + ", document " + fmt.Sprint(f.Document) + ")"
			if _, ok := by[k]; !ok {
				order = append(order, k)
			}
			by[k] = append(by[k], f)
		}
		for _, k := range order {
			fmt.Fprintf(w, "\n### %s\n\n", k)
			g := by[k]
			sort.SliceStable(g, func(i, j int) bool { return sevRank[g[i].Severity] > sevRank[g[j].Severity] })
			for _, f := range g {
				fmt.Fprintf(w, "- [%s] %s line %d `%s`: %s\n", f.Severity, f.Rule, f.Line, f.Path, f.Message)
				if sup {
					fmt.Fprintf(w, "  Suppressed: %s\n", f.Reason)
				} else {
					fmt.Fprintf(w, "  Fix: %s\n", f.Fix)
				}
			}
		}
	}
	group("Findings", r.Findings, false)
	group("Suppressed", r.Suppressed, true)
}

func writeRules(w io.Writer, format string) {
	if format == "json" {
		writeJSON(w, map[string]any{"tool": "k8srev", "version": version, "rules": rules})
		return
	}
	fmt.Fprint(w, "| Rule | Severity | Title |\n|---|---|---|\n")
	for _, r := range rules {
		fmt.Fprintf(w, "| %s | %s | %s |\n", r.ID, r.Severity, strings.ReplaceAll(r.Title, "|", "/"))
	}
}
