package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func sortStrings(s []string) { sort.Strings(s) }

const usage = `k8srev - review rendered Kubernetes manifests (files only, never a cluster)

Usage:
  k8srev scan <path|-> [--format json|md] [--min-severity low|medium|high] [--config FILE]
  k8srev fix <path|-> --suggest [--min-severity ...] [--config FILE]
  k8srev rules [--format json|md]
  k8srev --version | --help

Exit codes: 0 no findings, 1 findings, 2 usage or input error.
`

type opts struct {
	format, minSev, config string
	suggest                bool
	pos                    []string
}

func parseArgs(args []string) (opts, error) {
	o := opts{format: "md", minSev: "low"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s needs a value", a)
			}
			i++
			return args[i], nil
		}
		var err error
		switch {
		case a == "--format":
			o.format, err = val()
		case a == "--min-severity":
			o.minSev, err = val()
		case a == "--config":
			o.config, err = val()
		case a == "--suggest":
			o.suggest = true
		case a == "-":
			o.pos = append(o.pos, a)
		case strings.HasPrefix(a, "-"):
			err = fmt.Errorf("unknown flag %s", a)
		default:
			o.pos = append(o.pos, a)
		}
		if err != nil {
			return o, err
		}
	}
	if o.format != "json" && o.format != "md" {
		return o, fmt.Errorf("--format must be json or md")
	}
	if _, ok := sevRank[o.minSev]; !ok {
		return o, fmt.Errorf("--min-severity must be low, medium or high")
	}
	return o, nil
}

func run(args []string, stdin io.Reader, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	switch args[0] {
	case "--version":
		fmt.Fprintln(out, "k8srev "+version)
		return 0
	case "--help", "-h":
		fmt.Fprint(out, usage)
		return 0
	}
	cmd := args[0]
	o, err := parseArgs(args[1:])
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 2
	}
	switch cmd {
	case "rules":
		writeRules(out, o.format)
		return 0
	case "scan", "fix":
	default:
		fmt.Fprintf(errw, "error: unknown command %q\n", cmd)
		return 2
	}
	if len(o.pos) != 1 {
		fmt.Fprintln(errw, "error: expected exactly one path (or - for stdin)")
		return 2
	}
	if cmd == "fix" && !o.suggest {
		fmt.Fprintln(errw, "error: fix needs --suggest; k8srev never writes files")
		return 2
	}
	path := o.pos[0]
	files, cfgPath, err := collect(path)
	if err != nil {
		fmt.Fprintln(errw, "error:", err)
		return 2
	}
	if o.config != "" {
		cfgPath = o.config
	}
	var exc []Exception
	if cfgPath != "" {
		b, err := os.ReadFile(cfgPath)
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 2
		}
		exc, err = parseConfig(string(b))
		if err != nil {
			fmt.Fprintf(errw, "error: config %s: %v\n", filepath.ToSlash(cfgPath), err)
			return 2
		}
	}
	var docs []docRef
	var names []string
	for _, f := range files {
		var src []byte
		if path == "-" {
			src, err = io.ReadAll(stdin)
		} else {
			src, err = os.ReadFile(f.abs)
		}
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 2
		}
		names = append(names, f.rel)
		for _, rd := range SplitDocs(string(src)) {
			root, err := ParseDoc(rd.lines, rd.first)
			if err != nil {
				fmt.Fprintf(errw, "error: %s: document %d: %v\n", f.rel, rd.index, err)
				return 2
			}
			if root == nil {
				continue
			}
			if root.Kind != 'm' {
				fmt.Fprintf(errw, "error: %s: document %d: expected a mapping at the top level\n", f.rel, rd.index)
				return 2
			}
			docs = append(docs, docRef{f.rel, rd.index, root})
		}
	}
	all := Analyze(docs)
	var fs, sup []Finding
	for _, f := range all {
		if sevRank[f.Severity] < sevRank[o.minSev] {
			continue
		}
		done := false
		for _, e := range exc {
			if e.matches(f) {
				f.Reason = e.Reason
				sup = append(sup, f)
				done = true
				break
			}
		}
		if !done {
			fs = append(fs, f)
		}
	}
	sortFindings(fs)
	sortFindings(sup)
	if cmd == "fix" {
		if len(fs) == 0 {
			fmt.Fprintln(out, "# no findings, nothing to patch")
			return 0
		}
		fmt.Fprint(out, FormatPatches(BuildPatches(fs)))
		return 1
	}
	rep := newReport(names, o.minSev, fs, sup)
	if o.format == "json" {
		writeJSON(out, rep)
	} else {
		writeMD(out, rep)
	}
	if len(fs) > 0 {
		return 1
	}
	return 0
}

type srcFile struct{ abs, rel string }

// collect lists the YAML files to read and the auto-discovered config path.
func collect(path string) ([]srcFile, string, error) {
	if path == "-" {
		return []srcFile{{"-", "stdin"}}, "", nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s: no such file or directory", filepath.ToSlash(path))
	}
	if !st.IsDir() {
		return []srcFile{{path, filepath.ToSlash(filepath.Clean(path))}}, "", nil
	}
	var fs []srcFile
	err = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != path && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if !d.IsDir() && (ext == ".yaml" || ext == ".yml") {
			rel, _ := filepath.Rel(path, p)
			fs = append(fs, srcFile{p, filepath.ToSlash(rel)})
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.Slice(fs, func(i, j int) bool { return fs[i].rel < fs[j].rel })
	cfg := ""
	if _, err := os.Stat(filepath.Join(path, ".k8srev.yaml")); err == nil {
		cfg = filepath.Join(path, ".k8srev.yaml")
	}
	return fs, cfg, nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
