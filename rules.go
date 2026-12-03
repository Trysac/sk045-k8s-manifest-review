package main

import (
	"sort"
	"strconv"
	"strings"
)

// Rule describes one check.
type Rule struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	Fix      string `json:"fix"`
}

var rules = []Rule{
	{"SK045-R01", "medium", "Missing resource requests or limits", "Without requests the scheduler cannot place the pod well; without a memory limit one pod can starve the node.", "Set resources.requests.cpu, resources.requests.memory and resources.limits.memory."},
	{"SK045-R02", "medium", "Missing readiness or liveness probe", "Traffic reaches pods that are not ready, and hung containers are never restarted.", "Add readinessProbe and livenessProbe to every long-running container."},
	{"SK045-R03", "high", "runAsNonRoot is not set to true", "A compromised process runs as root and has more ways to escape the container.", "Set securityContext.runAsNonRoot: true on the container or the pod."},
	{"SK045-R04", "high", "allowPrivilegeEscalation is not false", "A process can gain more privileges than its parent through setuid binaries.", "Set securityContext.allowPrivilegeEscalation: false."},
	{"SK045-R05", "low", "readOnlyRootFilesystem is not true", "An attacker can write tools or modify binaries inside the container.", "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir volumes where writes are needed."},
	{"SK045-R06", "medium", "Image uses :latest or has no digest", "The running image can change without a manifest change, and rollbacks are not reproducible.", "Pin the image with a digest: repo/name@sha256:<digest>."},
	{"SK045-R07", "medium", "Deployment with more than one replica has no PodDisruptionBudget", "A node drain can evict all replicas at once.", "Add a PodDisruptionBudget that selects the pods (minAvailable: 1)."},
	{"SK045-R08", "high", "RBAC rule uses * in verbs or resources", "Wildcards grant access to every verb or resource, including ones added later.", "List only the verbs and resources the subject needs."},
	{"SK045-R09", "low", "automountServiceAccountToken is not disabled", "Every pod gets an API token it usually does not need, which helps an attacker who breaks in.", "Set automountServiceAccountToken: false on the pod spec unless the pod calls the API."},
}

var ruleByID = func() map[string]Rule {
	m := map[string]Rule{}
	for _, r := range rules {
		m[r.ID] = r
	}
	return m
}()

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3}

// Finding is one problem in a manifest.
type Finding struct {
	File      string `json:"file"`
	Document  int    `json:"document"`
	Line      int    `json:"line"`
	Rule      string `json:"rule"`
	Severity  string `json:"severity"`
	Workload  string `json:"workload"`
	Namespace string `json:"namespace,omitempty"`
	Path      string `json:"path"`
	Message   string `json:"message"`
	Fix       string `json:"fix"`
	Reason    string `json:"reason,omitempty"`

	w    *workload
	cidx int
	kind string // sub-kind for patches: requests, limits, readiness, liveness
}

type workload struct {
	file     string
	doc      int
	root     *Node
	kind     string
	name     string
	ns       string
	podPath  []string
	pod      *Node
	labels   map[string]string
	replicas int
}

func (w *workload) id() string { return w.kind + "/" + w.name }

var podPaths = map[string][]string{
	"Pod":         {"spec"},
	"Deployment":  {"spec", "template", "spec"},
	"StatefulSet": {"spec", "template", "spec"},
	"DaemonSet":   {"spec", "template", "spec"},
	"ReplicaSet":  {"spec", "template", "spec"},
	"Job":         {"spec", "template", "spec"},
	"CronJob":     {"spec", "jobTemplate", "spec", "template", "spec"},
}

type docRef struct {
	file string
	doc  int
	root *Node
}

// expandLists replaces kind: List documents by their items.
func expandLists(docs []docRef) []docRef {
	var out []docRef
	for _, d := range docs {
		if d.root.Get("kind").Text() == "List" {
			if items := d.root.Get("items"); items != nil && items.Kind == 's' {
				for _, it := range items.Items {
					if it.Kind == 'm' {
						out = append(out, docRef{d.file, d.doc, it})
					}
				}
			}
			continue
		}
		out = append(out, d)
	}
	return out
}

func labelsOf(n *Node) map[string]string {
	m := map[string]string{}
	if n != nil && n.Kind == 'm' {
		for i, k := range n.Keys {
			m[k] = n.Vals[i].Text()
		}
	}
	return m
}

func nsOf(root *Node) string {
	ns := root.Path("metadata", "namespace").Text()
	if ns == "" {
		return "default"
	}
	return ns
}

func deepLine(n *Node, keys ...string) int {
	line := n.Line
	for _, k := range keys {
		n = n.Get(k)
		if n == nil {
			break
		}
		line = n.Line
	}
	return line
}

// Analyze runs every rule on the parsed documents.
func Analyze(docs []docRef) []Finding {
	docs = expandLists(docs)
	type pdb struct {
		ns     string
		match  map[string]string
		anyExp bool
	}
	var pdbs []pdb
	for _, d := range docs {
		if d.root.Get("kind").Text() == "PodDisruptionBudget" {
			sel := d.root.Path("spec", "selector")
			pdbs = append(pdbs, pdb{nsOf(d.root), labelsOf(sel.Get("matchLabels")), sel.Get("matchExpressions") != nil})
		}
	}
	var out []Finding
	for _, d := range docs {
		kind := d.root.Get("kind").Text()
		name := d.root.Path("metadata", "name").Text()
		if kind == "Role" || kind == "ClusterRole" {
			w := &workload{file: d.file, doc: d.doc, root: d.root, kind: kind, name: name, ns: d.root.Path("metadata", "namespace").Text()}
			rs := d.root.Get("rules")
			if rs != nil && rs.Kind == 's' {
				for i, r := range rs.Items {
					for _, f := range []string{"verbs", "resources"} {
						list := r.Get(f)
						if list == nil || list.Kind != 's' {
							continue
						}
						for _, it := range list.Items {
							if it.Text() == "*" {
								out = append(out, w.finding("SK045-R08", "rules["+strconv.Itoa(i)+"]."+f, list.Line, i, "",
									"RBAC rule "+strconv.Itoa(i)+" uses * in "+f+"."))
								break
							}
						}
					}
				}
			}
			continue
		}
		pp, ok := podPaths[kind]
		if !ok {
			continue
		}
		w := &workload{file: d.file, doc: d.doc, root: d.root, kind: kind, name: name, ns: d.root.Path("metadata", "namespace").Text(), podPath: pp, replicas: 1}
		w.pod = d.root.Path(pp...)
		if w.pod == nil || w.pod.Kind != 'm' {
			continue
		}
		w.labels = labelsOf(d.root.Path(append(append([]string{}, pp[:len(pp)-1]...), "metadata", "labels")...))
		if kind == "Pod" {
			w.labels = labelsOf(d.root.Path("metadata", "labels"))
		}
		if r := d.root.Path("spec", "replicas"); r != nil {
			if v, err := strconv.Atoi(r.Text()); err == nil {
				w.replicas = v
			}
		}
		pod := strings.Join(pp, ".")
		long := kind != "Job" && kind != "CronJob"
		for _, grp := range []string{"initContainers", "containers"} {
			cs := w.pod.Get(grp)
			if cs == nil || cs.Kind != 's' {
				continue
			}
			for i, c := range cs.Items {
				if c.Kind != 'm' {
					continue
				}
				base := pod + "." + grp + "[" + strconv.Itoa(i) + "]"
				cname := c.Get("name").Text()
				sc := c.Get("securityContext")
				psc := w.pod.Get("securityContext")
				bl := func(p ...string) int { return deepLine(c, p...) }
				// R01
				res := c.Get("resources")
				if res.Path("requests", "cpu") == nil || res.Path("requests", "memory") == nil {
					out = append(out, w.finding("SK045-R01", base+".resources.requests", bl("resources", "requests"), i, "requests",
						"Container "+cname+" has no resources.requests for cpu and memory."))
				}
				if res.Path("limits", "memory") == nil {
					out = append(out, w.finding("SK045-R01", base+".resources.limits", bl("resources", "limits"), i, "limits",
						"Container "+cname+" has no resources.limits.memory."))
				}
				// R02
				if long && grp == "containers" {
					for _, pr := range []string{"readinessProbe", "livenessProbe"} {
						if c.Get(pr) == nil {
							out = append(out, w.finding("SK045-R02", base+"."+pr, c.Line, i, pr, "Container "+cname+" has no "+pr+"."))
						}
					}
				}
				// R03
				if !sc.Get("runAsNonRoot").IsTrue() && !psc.Get("runAsNonRoot").IsTrue() {
					out = append(out, w.finding("SK045-R03", base+".securityContext.runAsNonRoot", bl("securityContext", "runAsNonRoot"), i, "", "Container "+cname+" may run as root: runAsNonRoot is not true."))
				}
				// R04
				if !sc.Get("allowPrivilegeEscalation").IsFalse() {
					out = append(out, w.finding("SK045-R04", base+".securityContext.allowPrivilegeEscalation", bl("securityContext", "allowPrivilegeEscalation"), i, "", "Container "+cname+" can gain privileges: allowPrivilegeEscalation is not false."))
				}
				// R05
				if !sc.Get("readOnlyRootFilesystem").IsTrue() {
					out = append(out, w.finding("SK045-R05", base+".securityContext.readOnlyRootFilesystem", bl("securityContext", "readOnlyRootFilesystem"), i, "", "Container "+cname+" has a writable root filesystem."))
				}
				// R06
				img := c.Get("image").Text()
				if !strings.Contains(img, "@sha256:") {
					why := "has no digest"
					if t := imageTag(img); t == "latest" || t == "" {
						why = "uses :latest or no tag and has no digest"
					}
					out = append(out, w.finding("SK045-R06", base+".image", bl("image"), i, "", "Image "+img+" "+why+"."))
				}
			}
		}
		// R09
		if !w.pod.Get("automountServiceAccountToken").IsFalse() {
			out = append(out, w.finding("SK045-R09", pod+".automountServiceAccountToken", deepLine(w.pod, "automountServiceAccountToken"), -1, "", "automountServiceAccountToken is not false on the pod spec."))
		}
		// R07
		if kind == "Deployment" && w.replicas > 1 {
			covered := false
			for _, p := range pdbs {
				if p.ns != nsOf(d.root) {
					continue
				}
				if len(p.match) == 0 && !p.anyExp {
					continue
				}
				sub := true
				for k, v := range p.match {
					if w.labels[k] != v {
						sub = false
					}
				}
				if sub {
					covered = true
				}
			}
			if !covered {
				out = append(out, w.finding("SK045-R07", "spec.replicas", deepLine(d.root, "spec", "replicas"), -1, "",
					"Deployment has "+strconv.Itoa(w.replicas)+" replicas and no PodDisruptionBudget selects its pods."))
			}
		}
	}
	return out
}

func imageTag(img string) string {
	slash := strings.LastIndex(img, "/")
	colon := strings.LastIndex(img, ":")
	if colon > slash {
		return img[colon+1:]
	}
	return ""
}

func (w *workload) finding(rule, path string, line, cidx int, kind, msg string) Finding {
	r := ruleByID[rule]
	return Finding{File: w.file, Document: w.doc, Line: line, Rule: rule, Severity: r.Severity, Workload: w.id(), Namespace: w.ns,
		Path: path, Message: msg, Fix: r.Fix, w: w, cidx: cidx, kind: kind}
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Path < b.Path
	})
}

// Exception is one suppression from .k8srev.yaml.
type Exception struct{ Rule, Workload, Reason string }

func parseConfig(src string) ([]Exception, error) {
	docs := SplitDocs(src)
	if len(docs) == 0 {
		return nil, nil
	}
	root, err := ParseDoc(docs[0].lines, docs[0].first)
	if err != nil {
		return nil, err
	}
	if root == nil || root.Kind != 'm' {
		return nil, errAt(1, "config must be a mapping")
	}
	var ex []Exception
	list := root.Get("exceptions")
	if list != nil && list.Kind != 's' {
		return nil, errAt(list.Line, "exceptions must be a list")
	}
	if list != nil {
		for _, it := range list.Items {
			e := Exception{it.Get("rule").Text(), it.Get("workload").Text(), it.Get("reason").Text()}
			if _, ok := ruleByID[e.Rule]; !ok {
				return nil, errAt(it.Line, "unknown rule %q in exceptions", e.Rule)
			}
			ex = append(ex, e)
		}
	}
	return ex, nil
}

func (e Exception) matches(f Finding) bool {
	if e.Rule != f.Rule {
		return false
	}
	return e.Workload == "" || e.Workload == f.Workload || f.Workload == f.w.kind+"/"+e.Workload
}
