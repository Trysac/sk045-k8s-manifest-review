package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// runCLI runs the CLI in-process and returns exit code, stdout and stderr.
func runCLI(args ...string) (int, string, string) { return runIn("", args...) }

func runIn(stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func scanReport(t *testing.T, args ...string) Report {
	t.Helper()
	_, out, errs := runCLI(append([]string{"scan"}, append(args, "--format", "json")...)...)
	var r Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("bad json for %v: %v\n%s\n%s", args, err, out, errs)
	}
	return r
}

func ruleIDs(fs []Finding) []string {
	res := []string{}
	for _, f := range fs {
		res = append(res, strings.TrimPrefix(f.Rule, "SK045-"))
	}
	return res
}

func TestUnitRuleFixtures(t *testing.T) {
	none := []string{}
	cases := []struct {
		file string
		want []string
	}{
		{"testdata/rules/r01_pos.yaml", []string{"R01", "R01"}},
		{"testdata/rules/r01_neg.yaml", none},
		{"testdata/rules/r02_pos.yaml", []string{"R02", "R02"}},
		{"testdata/rules/r02_neg.yaml", none},
		{"testdata/rules/r03_pos.yaml", []string{"R03"}},
		{"testdata/rules/r03_neg.yaml", none},
		{"testdata/rules/r03_r04_pos.yaml", []string{"R03", "R04"}},
		{"testdata/rules/r04_pos.yaml", []string{"R04"}},
		{"testdata/rules/r04_neg.yaml", none},
		{"testdata/rules/r05_pos.yaml", []string{"R05"}},
		{"testdata/rules/r05_neg.yaml", none},
		{"testdata/rules/r06_pos.yaml", []string{"R06"}},
		{"testdata/rules/r06_pos_tag.yaml", []string{"R06"}},
		{"testdata/rules/r06_neg.yaml", none},
		{"testdata/rules/r07_pos.yaml", []string{"R07"}},
		{"testdata/rules/r07_pos_otherns.yaml", []string{"R07"}},
		{"testdata/rules/r07_neg_single.yaml", none},
		{"testdata/rules/r07_neg_pdb.yaml", none},
		{"testdata/rules/r08_pos.yaml", []string{"R08", "R08"}},
		{"testdata/rules/r08_neg.yaml", none},
		{"testdata/rules/r09_pos.yaml", []string{"R09"}},
		{"testdata/rules/r09_neg.yaml", none},
		{"testdata/clean", none},
		{"testdata/misc/cronjob.yaml", none},
		{"testdata/misc/pod-level-sc.yaml", none},
		{"testdata/misc/statefulset-partial-requests.yaml", []string{"R01", "R01"}},
	}
	for _, c := range cases {
		got := ruleIDs(scanReport(t, c.file).Findings)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.file, got, c.want)
		}
	}
}

func TestUnitComboFindsEverything(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range scanReport(t, "testdata/misc/combo.yaml").Findings {
		seen[f.Rule] = true
	}
	for _, r := range []string{"R01", "R02", "R03", "R04", "R05", "R06", "R07", "R09"} {
		if !seen["SK045-"+r] {
			t.Errorf("combo: missing %s", r)
		}
	}
}

func TestUnitFieldPaths(t *testing.T) {
	f := scanReport(t, "testdata/rules/r03_pos.yaml").Findings[0]
	if f.Path != "spec.template.spec.containers[0].securityContext.runAsNonRoot" {
		t.Errorf("path = %q", f.Path)
	}
	if f.Workload != "Deployment/web" || f.Namespace != "shop" || f.Line == 0 || f.File != "testdata/rules/r03_pos.yaml" {
		t.Errorf("unexpected finding %+v", f)
	}
	for _, f := range scanReport(t, "testdata/misc/cronjob-bad.yaml").Findings {
		if f.Rule == "SK045-R02" {
			t.Errorf("CronJob containers must not need probes")
		}
		if f.Rule == "SK045-R03" && !strings.HasPrefix(f.Path, "spec.jobTemplate.spec.template.spec.containers[0]") {
			t.Errorf("cronjob path = %q", f.Path)
		}
	}
	r8 := scanReport(t, "testdata/rules/r08_pos.yaml").Findings
	if r8[0].Path != "rules[0].verbs" || r8[1].Path != "rules[1].resources" {
		t.Errorf("rbac paths: %q %q", r8[0].Path, r8[1].Path)
	}
}

func TestUnitListAndPod(t *testing.T) {
	fs := scanReport(t, "testdata/misc/list.yaml").Findings
	if len(fs) == 0 || fs[0].Workload != "Pod/solo" {
		t.Fatalf("list items must be scanned: %+v", fs)
	}
	for _, f := range fs {
		if f.Rule == "SK045-R04" && f.Path != "spec.containers[0].securityContext.allowPrivilegeEscalation" {
			t.Errorf("pod path = %q", f.Path)
		}
	}
}

func TestUnitMinSeverity(t *testing.T) {
	if code, _, _ := runCLI("scan", "testdata/rules/r01_pos.yaml", "--min-severity", "high"); code != 0 {
		t.Errorf("medium finding must not trip a high threshold, exit %d", code)
	}
	r := scanReport(t, "testdata/misc/combo.yaml", "--min-severity", "high")
	for _, f := range r.Findings {
		if f.Severity != "high" {
			t.Errorf("non-high finding %s with --min-severity high", f.Rule)
		}
	}
	if len(r.Findings) == 0 {
		t.Error("combo must have high findings")
	}
}

func TestUnitParser(t *testing.T) {
	src := "a: 1 # comment\nb:\n  - x\n  - y: \"q: z\"\n    w: [1, 'two', {k: v}]\nc: |\n  line1\n  line2\nd: >\n  folded\n  text\ne:\n- p\n- q\nf: \"multi\n  line\"\n"
	root, err := ParseDoc(strings.Split(src, "\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if root.Get("a").Text() != "1" || root.Path("b").Items[1].Get("y").Text() != "q: z" {
		t.Errorf("basic values wrong")
	}
	if got := root.Path("b").Items[1].Get("w").Items[2].Get("k").Text(); got != "v" {
		t.Errorf("flow map value = %q", got)
	}
	if !strings.HasPrefix(root.Get("c").Text(), "line1") || root.Get("e").Items[1].Text() != "q" {
		t.Errorf("block scalar or same-indent sequence wrong: %q", root.Get("c").Text())
	}
	if root.Get("a").Line != 1 || root.Get("e").Line != 13 {
		t.Errorf("line numbers wrong: %d %d", root.Get("a").Line, root.Get("e").Line)
	}
}

func TestUnitParserErrors(t *testing.T) {
	bad := map[string]string{
		"tab":       "a:\n\tb: 1\n",
		"duplicate": "a: 1\na: 2\n",
		"anchor":    "a: &x 1\n",
		"flow":      "a: [1, 2\n",
		"quote":     "a: \"open\n",
	}
	for name, src := range bad {
		if _, err := ParseDoc(strings.Split(src, "\n"), 1); err == nil || !strings.HasPrefix(err.Error(), "line ") {
			t.Errorf("%s: want a 'line N:' error, got %v", name, err)
		}
	}
}

func TestUnitSplitDocs(t *testing.T) {
	docs := SplitDocs("a: 1\n---\n# only a comment\n---\nb: 2\n...\n")
	if len(docs) != 2 || docs[0].index != 1 || docs[1].index != 2 {
		t.Fatalf("docs = %+v", docs)
	}
	if docs[1].first != 5 {
		t.Errorf("second doc starts at line %d, want 5", docs[1].first)
	}
}

func TestUnitConfig(t *testing.T) {
	ex, err := parseConfig("exceptions:\n  - rule: SK045-R05\n    workload: web\n    reason: tmp\n  - rule: SK045-R09\n    reason: all\n")
	if err != nil || len(ex) != 2 || ex[0].Workload != "web" {
		t.Fatalf("ex=%v err=%v", ex, err)
	}
	if _, err := parseConfig("exceptions:\n  - rule: SK045-R99\n"); err == nil {
		t.Error("unknown rule must fail")
	}
	if _, err := parseConfig("exceptions: nope\n"); err == nil {
		t.Error("exceptions must be a list")
	}
}

func TestUnitSuppression(t *testing.T) {
	r := scanReport(t, "testdata/exception")
	if len(r.Findings) != 0 || len(r.Suppressed) != 2 {
		t.Fatalf("findings=%d suppressed=%d", len(r.Findings), len(r.Suppressed))
	}
	if r.Suppressed[0].Reason == "" || r.Summary.Suppressed != 2 {
		t.Errorf("suppressed entry needs a reason: %+v", r.Suppressed[0])
	}
}

// mergeNode applies a strategic-merge patch: maps merge recursively and
// lists of maps merge by name.
func mergeNode(dst, src *Node) {
	for i, k := range src.Keys {
		idx := -1
		for j, dk := range dst.Keys {
			if dk == k {
				idx = j
			}
		}
		if idx < 0 {
			dst.Keys = append(dst.Keys, k)
			dst.Vals = append(dst.Vals, src.Vals[i])
			continue
		}
		d, s := dst.Vals[idx], src.Vals[i]
		switch {
		case d.Kind == 'm' && s.Kind == 'm':
			mergeNode(d, s)
		case d.Kind == 's' && s.Kind == 's':
			mergeList(d, s)
		default:
			dst.Vals[idx] = s
		}
	}
}

func mergeList(d, s *Node) {
	named := len(s.Items) > 0
	for _, it := range s.Items {
		if it.Kind != 'm' || it.Get("name") == nil {
			named = false
		}
	}
	if !named {
		d.Items = s.Items
		return
	}
	for _, it := range s.Items {
		found := false
		for _, o := range d.Items {
			if o.Get("name").Text() == it.Get("name").Text() {
				mergeNode(o, it)
				found = true
			}
		}
		if !found {
			d.Items = append(d.Items, it)
		}
	}
}

func loadDocs(t *testing.T, src, name string) []docRef {
	t.Helper()
	var docs []docRef
	for _, rd := range SplitDocs(src) {
		root, err := ParseDoc(rd.lines, rd.first)
		if err != nil {
			t.Fatalf("%s doc %d: %v", name, rd.index, err)
		}
		docs = append(docs, docRef{name, rd.index, root})
	}
	return docs
}

func TestUnitPatchesRemoveFindings(t *testing.T) {
	files := []string{
		"testdata/rules/r01_pos.yaml", "testdata/rules/r02_pos.yaml", "testdata/rules/r03_r04_pos.yaml",
		"testdata/rules/r05_pos.yaml", "testdata/rules/r06_pos.yaml", "testdata/rules/r06_pos_tag.yaml",
		"testdata/rules/r07_pos.yaml", "testdata/rules/r07_pos_otherns.yaml", "testdata/rules/r08_pos.yaml",
		"testdata/rules/r09_pos.yaml", "testdata/misc/combo.yaml", "testdata/misc/cronjob-bad.yaml",
		"testdata/misc/list.yaml", "testdata/misc/statefulset-partial-requests.yaml",
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs := expandLists(loadDocs(t, string(b), f))
		fs := Analyze(docs)
		if len(fs) == 0 {
			t.Fatalf("%s: expected findings", f)
		}
		patches := BuildPatches(fs)
		if len(patches) == 0 {
			t.Fatalf("%s: no patches", f)
		}
		for _, p := range patches {
			for _, pd := range loadDocs(t, p.body, "patch") {
				target := -1
				for i, d := range docs {
					if d.root.Get("kind").Text() == pd.root.Get("kind").Text() &&
						d.root.Path("metadata", "name").Text() == pd.root.Path("metadata", "name").Text() &&
						d.root.Path("metadata", "namespace").Text() == pd.root.Path("metadata", "namespace").Text() {
						target = i
					}
				}
				if target < 0 {
					docs = append(docs, docRef{f, len(docs) + 1, pd.root})
				} else {
					mergeNode(docs[target].root, pd.root)
				}
			}
		}
		if left := Analyze(docs); len(left) != 0 {
			t.Errorf("%s: %d findings remain after patches, first: %s %s", f, len(left), left[0].Rule, left[0].Path)
		}
	}
}

func TestUnitPatchContent(t *testing.T) {
	_, out, _ := runCLI("fix", "testdata/rules/r07_pos.yaml", "--suggest")
	for _, want := range []string{"kind: PodDisruptionBudget", "minAvailable: 1", `app: "web"`} {
		if !strings.Contains(out, want) {
			t.Errorf("R07 patch missing %q:\n%s", want, out)
		}
	}
	_, out, _ = runCLI("fix", "testdata/rules/r06_pos.yaml", "--suggest")
	if !strings.Contains(out, "web@sha256:") || strings.Contains(out, ":latest") {
		t.Errorf("R06 patch must pin the image:\n%s", out)
	}
	_, out, _ = runCLI("fix", "testdata/rules/r08_pos.yaml", "--suggest")
	if strings.Contains(out, `"*"`) || !strings.Contains(out, `"watch"`) {
		t.Errorf("R08 patch must replace wildcards:\n%s", out)
	}
}
