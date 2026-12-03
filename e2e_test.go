package main

import (
	"os"
	"strings"
	"testing"
)

func TestE2EExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{"scan", "testdata/clean"}, 0},
		{[]string{"scan", "testdata/rules/r01_pos.yaml"}, 1},
		{[]string{"scan", "testdata/missing.yaml"}, 2},
		{[]string{"scan", "testdata/clean", "--bogus"}, 2},
		{[]string{"scan", "testdata/clean", "--format", "xml"}, 2},
		{[]string{"scan", "testdata/clean", "--min-severity", "urgent"}, 2},
		{[]string{"scan", "testdata/clean", "--config", "testdata/nope.yaml"}, 2},
		{[]string{"scan"}, 2},
		{[]string{"frobnicate"}, 2},
		{[]string{}, 2},
		{[]string{"fix", "testdata/rules/r01_pos.yaml"}, 2},
		{[]string{"fix", "testdata/rules/r01_pos.yaml", "--suggest"}, 1},
		{[]string{"fix", "testdata/clean", "--suggest"}, 0},
		{[]string{"rules"}, 0},
		{[]string{"--version"}, 0},
		{[]string{"--help"}, 0},
	}
	for _, c := range cases {
		if got, _, _ := runCLI(c.args...); got != c.want {
			t.Errorf("%v: exit %d want %d", c.args, got, c.want)
		}
	}
}

func TestE2ECleanDeployment(t *testing.T) {
	code, out, _ := runCLI("scan", "testdata/clean/deploy.yaml")
	if code != 0 || !strings.Contains(out, "Findings: 0") {
		t.Errorf("clean deployment: exit %d\n%s", code, out)
	}
}

func TestE2ENoLimitsGivesR01(t *testing.T) {
	code, out, _ := runCLI("scan", "testdata/rules/r01_pos.yaml")
	if code != 1 || !strings.Contains(out, "SK045-R01") || !strings.Contains(out, "resources.limits") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestE2ERootWithEscalation(t *testing.T) {
	_, out, _ := runCLI("scan", "testdata/rules/r03_r04_pos.yaml")
	for _, r := range []string{"SK045-R03", "SK045-R04"} {
		if !strings.Contains(out, r) {
			t.Errorf("missing %s\n%s", r, out)
		}
	}
}

func TestE2ETwoReplicasNoPDB(t *testing.T) {
	_, out, _ := runCLI("scan", "testdata/rules/r07_pos.yaml")
	if !strings.Contains(out, "SK045-R07") {
		t.Errorf("missing R07\n%s", out)
	}
	if code, _, _ := runCLI("scan", "testdata/rules/r07_neg_pdb.yaml"); code != 0 {
		t.Errorf("a matching PDB must clear R07")
	}
}

func TestE2EClusterRoleWildcard(t *testing.T) {
	_, out, _ := runCLI("scan", "testdata/rules/r08_pos.yaml")
	if !strings.Contains(out, "SK045-R08") || !strings.Contains(out, "ClusterRole/too-broad") {
		t.Errorf("missing R08\n%s", out)
	}
}

func TestE2EInvalidDocumentReportsNumber(t *testing.T) {
	code, _, errs := runCLI("scan", "testdata/invalid/multi-invalid.yaml.bad")
	if code != 2 || !strings.Contains(errs, "document 2") || !strings.Contains(errs, "line ") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}

func TestE2EExceptionIsSuppressed(t *testing.T) {
	code, out, _ := runCLI("scan", "testdata/exception")
	if code != 0 || !strings.Contains(out, "Suppressed") || !strings.Contains(out, "sized by the platform team") {
		t.Errorf("exit %d\n%s", code, out)
	}
	_, js, _ := runCLI("scan", "testdata/exception", "--format", "json")
	if !strings.Contains(js, `"suppressed": [`) || !strings.Contains(js, `"reason"`) {
		t.Errorf("json must list suppressed findings with a reason:\n%s", js)
	}
	// An explicit empty config disables the discovered exceptions.
	empty := t.TempDir() + "/c.yaml"
	os.WriteFile(empty, []byte("exceptions: []\n"), 0o644)
	if code, _, _ := runCLI("scan", "testdata/exception", "--config", empty); code != 1 {
		t.Errorf("explicit config must replace discovery, exit %d", code)
	}
}

func TestE2EDeterministic(t *testing.T) {
	for _, f := range []string{"json", "md"} {
		_, a, _ := runCLI("scan", "testdata", "--format", f)
		_, b, _ := runCLI("scan", "testdata", "--format", f)
		if a != b || a == "" {
			t.Fatalf("%s output differs between runs", f)
		}
	}
	_, a, _ := runCLI("fix", "testdata/misc/combo.yaml", "--suggest")
	_, b, _ := runCLI("fix", "testdata/misc/combo.yaml", "--suggest")
	if a != b {
		t.Fatal("patch output differs between runs")
	}
}

func TestE2EStdin(t *testing.T) {
	b, _ := os.ReadFile("testdata/rules/r03_pos.yaml")
	code, out, _ := runIn(string(b), "scan", "-", "--format", "json")
	if code != 1 || !strings.Contains(out, `"file": "stdin"`) {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestE2EPathsAndSorting(t *testing.T) {
	_, out, _ := runCLI("scan", "testdata/rules", "--format", "json")
	if strings.Contains(out, `\\`) || !strings.Contains(out, `"file": "r01_pos.yaml"`) {
		t.Errorf("paths must be relative with forward slashes")
	}
	r := scanReport(t, "testdata")
	for i := 1; i < len(r.Findings); i++ {
		a, b := r.Findings[i-1], r.Findings[i]
		if a.File > b.File || (a.File == b.File && a.Line > b.Line) {
			t.Fatalf("findings not sorted: %v then %v", a, b)
		}
	}
}

func TestE2ERulesListing(t *testing.T) {
	_, md, _ := runCLI("rules")
	_, js, _ := runCLI("rules", "--format", "json")
	for i := 1; i <= 9; i++ {
		id := "SK045-R0" + string(rune('0'+i))
		if !strings.Contains(md, id) || !strings.Contains(js, id) {
			t.Errorf("rules listing misses %s", id)
		}
	}
}

func TestE2EFixNeverWrites(t *testing.T) {
	before, _ := os.ReadFile("testdata/rules/r01_pos.yaml")
	runCLI("fix", "testdata/rules/r01_pos.yaml", "--suggest")
	after, _ := os.ReadFile("testdata/rules/r01_pos.yaml")
	if string(before) != string(after) {
		t.Fatal("fix --suggest modified the input file")
	}
}
