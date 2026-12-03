package main

import (
	"strconv"
	"strings"
)

// om is an ordered map used to build patch documents.
type om struct {
	keys []string
	m    map[string]any
}

func newOm() *om { return &om{m: map[string]any{}} }

func (o *om) put(k string, v any) {
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

func (o *om) child(k string) *om {
	if c, ok := o.m[k].(*om); ok {
		return c
	}
	c := newOm()
	o.put(k, c)
	return c
}

func (o *om) emit(b *strings.Builder, ind int) {
	pad := strings.Repeat(" ", ind)
	for _, k := range o.keys {
		switch v := o.m[k].(type) {
		case string:
			b.WriteString(pad + k + ": " + v + "\n")
		case *om:
			b.WriteString(pad + k + ":\n")
			v.emit(b, ind+2)
		case []*om:
			b.WriteString(pad + k + ":\n")
			for _, it := range v {
				var tmp strings.Builder
				it.emit(&tmp, ind+4)
				s := tmp.String()
				b.WriteString(pad + "  - " + strings.TrimPrefix(s, strings.Repeat(" ", ind+4)))
			}
		}
	}
}

func quoteList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

const zeroDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

func pinImage(img string) string {
	if i := strings.Index(img, "@"); i >= 0 {
		img = img[:i]
	}
	if t := imageTag(img); t != "" {
		img = img[:len(img)-len(t)-1]
	}
	return img + "@" + zeroDigest + " # replace with the real digest"
}

type patchDoc struct {
	header string
	body   string
}

// BuildPatches returns one strategic-merge patch document per affected workload,
// plus PodDisruptionBudget documents for R07.
func BuildPatches(fs []Finding) []patchDoc {
	type wk struct {
		file string
		doc  int
		kind string
		name string
	}
	type entry struct {
		w     *workload
		rules map[string]bool
		fs    []Finding
	}
	var order []wk
	ents := map[wk]*entry{}
	for _, f := range fs {
		k := wk{f.File, f.Document, f.w.kind, f.w.name}
		e, ok := ents[k]
		if !ok {
			e = &entry{w: f.w, rules: map[string]bool{}}
			ents[k] = e
			order = append(order, k)
		}
		e.rules[f.Rule] = true
		e.fs = append(e.fs, f)
	}
	var out []patchDoc
	for _, k := range order {
		e := ents[k]
		w := e.w
		var ids []string
		for _, r := range rules {
			if e.rules[r.ID] {
				ids = append(ids, strings.TrimPrefix(r.ID, "SK045-"))
			}
		}
		header := "# " + strings.Join(ids, ", ") + " " + w.id() + " (" + w.file + ", document " + strconv.Itoa(w.doc) + ")"
		root := newOm()
		root.put("apiVersion", w.root.Get("apiVersion").Text())
		root.put("kind", w.kind)
		md := root.child("metadata")
		md.put("name", w.name)
		if w.ns != "" {
			md.put("namespace", w.ns)
		}
		if w.kind == "Role" || w.kind == "ClusterRole" {
			rs := w.root.Get("rules")
			var items []*om
			for _, r := range rs.Items {
				it := newOm()
				for _, f := range []string{"apiGroups", "resources", "resourceNames", "nonResourceURLs", "verbs"} {
					l := r.Get(f)
					if l == nil || l.Kind != 's' {
						continue
					}
					var vals []string
					for _, x := range l.Items {
						t := x.Text()
						if t == "*" && f == "verbs" {
							vals = append(vals, "get", "list", "watch")
						} else if t == "*" && f == "resources" {
							vals = append(vals, "<resource>")
						} else {
							vals = append(vals, t)
						}
					}
					it.put(f, quoteList(vals))
				}
				items = append(items, it)
			}
			root.put("rules", items)
			out = append(out, patchDoc{header, render(root)})
			continue
		}
		cur := root
		for _, p := range w.podPath {
			cur = cur.child(p)
		}
		pod := cur
		cont := map[string]*om{}
		lists := map[string][]*om{}
		getC := func(grp string, idx int) *om {
			key := grp + strconv.Itoa(idx)
			if c, ok := cont[key]; ok {
				return c
			}
			c := newOm()
			c.put("name", w.pod.Get(grp).Items[idx].Get("name").Text())
			cont[key] = c
			lists[grp] = append(lists[grp], c)
			return c
		}
		for _, f := range e.fs {
			if f.Rule == "SK045-R09" {
				pod.put("automountServiceAccountToken", "false")
				continue
			}
			if f.Rule == "SK045-R07" || f.Rule == "SK045-R08" {
				continue
			}
			grp := "containers"
			if strings.Contains(f.Path, ".initContainers[") {
				grp = "initContainers"
			}
			cn := w.pod.Get(grp).Items[f.cidx]
			c := getC(grp, f.cidx)
			switch f.Rule {
			case "SK045-R01":
				res := c.child("resources")
				if f.kind == "requests" {
					rq := res.child("requests")
					if cn.Path("resources", "requests", "cpu") == nil {
						rq.put("cpu", "100m")
					}
					if cn.Path("resources", "requests", "memory") == nil {
						rq.put("memory", "128Mi")
					}
				} else {
					res.child("limits").put("memory", "256Mi")
				}
			case "SK045-R02":
				port := "8080"
				if ps := cn.Get("ports"); ps != nil && ps.Kind == 's' && len(ps.Items) > 0 {
					if v := ps.Items[0].Get("containerPort").Text(); v != "" {
						port = v
					}
				}
				p := c.child(f.kind)
				hg := p.child("httpGet")
				if f.kind == "readinessProbe" {
					hg.put("path", "/readyz # adjust to your endpoint")
				} else {
					hg.put("path", "/healthz # adjust to your endpoint")
				}
				hg.put("port", port)
			case "SK045-R03":
				c.child("securityContext").put("runAsNonRoot", "true")
			case "SK045-R04":
				c.child("securityContext").put("allowPrivilegeEscalation", "false")
			case "SK045-R05":
				c.child("securityContext").put("readOnlyRootFilesystem", "true")
			case "SK045-R06":
				c.put("image", pinImage(cn.Get("image").Text()))
			}
		}
		for _, grp := range []string{"initContainers", "containers"} {
			if l, ok := lists[grp]; ok {
				pod.put(grp, l)
			}
		}
		if len(root.child("spec").keys) > 0 || len(e.fs) > 0 {
			hasBody := false
			for _, f := range e.fs {
				if f.Rule != "SK045-R07" {
					hasBody = true
				}
			}
			if hasBody {
				out = append(out, patchDoc{header, render(root)})
			}
		}
		if e.rules["SK045-R07"] {
			sel := w.labels
			ml := w.root.Path("spec", "selector", "matchLabels")
			if len(sel) == 0 {
				sel = labelsOf(ml)
			}
			p := newOm()
			p.put("apiVersion", "policy/v1")
			p.put("kind", "PodDisruptionBudget")
			pm := p.child("metadata")
			pm.put("name", w.name)
			if w.ns != "" {
				pm.put("namespace", w.ns)
			}
			sp := p.child("spec")
			sp.put("minAvailable", "1")
			ms := sp.child("selector").child("matchLabels")
			var keys []string
			for k := range sel {
				keys = append(keys, k)
			}
			sortStrings(keys)
			for _, k := range keys {
				ms.put(k, strconv.Quote(sel[k]))
			}
			out = append(out, patchDoc{"# R07 " + w.id() + " (" + w.file + ", document " + strconv.Itoa(w.doc) + "): new document", render(p)})
		}
	}
	return out
}

func render(o *om) string {
	var b strings.Builder
	o.emit(&b, 0)
	return b.String()
}

// FormatPatches joins patch documents into one multi-document stream.
func FormatPatches(ps []patchDoc) string {
	var b strings.Builder
	for i, p := range ps {
		if i > 0 {
			b.WriteString("---\n")
		}
		b.WriteString(p.header + "\n" + p.body)
	}
	return b.String()
}
