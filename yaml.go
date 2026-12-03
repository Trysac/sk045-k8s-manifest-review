package main

import (
	"fmt"
	"strconv"
	"strings"
)

// Node is a parsed YAML value. Kind is 'm' (mapping), 's' (sequence), 'v' (scalar) or 'n' (null).
type Node struct {
	Kind   byte
	Keys   []string
	Vals   []*Node
	Items  []*Node
	Str    string
	Quoted bool
	Line   int
}

// Get returns the value of a mapping key, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != 'm' {
		return nil
	}
	for i, k := range n.Keys {
		if k == key {
			return n.Vals[i]
		}
	}
	return nil
}

// Path follows several mapping keys.
func (n *Node) Path(keys ...string) *Node {
	for _, k := range keys {
		n = n.Get(k)
		if n == nil {
			return nil
		}
	}
	return n
}

// Text returns the scalar text, or "" for other kinds.
func (n *Node) Text() string {
	if n == nil || n.Kind != 'v' {
		return ""
	}
	return n.Str
}

// IsTrue reports an unquoted scalar true.
func (n *Node) IsTrue() bool { return n != nil && n.Kind == 'v' && !n.Quoted && n.Str == "true" }

// IsFalse reports an unquoted scalar false.
func (n *Node) IsFalse() bool { return n != nil && n.Kind == 'v' && !n.Quoted && n.Str == "false" }

type tok struct {
	ri, no, indent int
	text           string
}

type parser struct {
	raw  []string
	toks []tok
	p    int
}

func errAt(line int, format string, a ...any) error {
	return fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, a...))
}

// stripComment removes a trailing comment that starts outside quotes.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					q = 0
				}
			} else if c == '\\' && q == '"' {
				i++
			}
		case (c == '"' || c == '\'') && (i == 0 || s[i-1] == ' ' || s[i-1] == '[' || s[i-1] == '{' || s[i-1] == ',' || s[i-1] == ':'):
			q = c
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return s[:i]
		}
	}
	return s
}

// ParseDoc parses one YAML document. firstLine is the file line of its first raw line.
func ParseDoc(lines []string, firstLine int) (*Node, error) {
	ps := &parser{raw: lines}
	for i, l := range lines {
		ind := 0
		for ind < len(l) && l[ind] == ' ' {
			ind++
		}
		if ind < len(l) && l[ind] == '\t' {
			return nil, errAt(firstLine+i, "tab used for indentation")
		}
		t := strings.TrimRight(stripComment(l[ind:]), " \t\r")
		if t == "" {
			continue
		}
		ps.toks = append(ps.toks, tok{i, firstLine + i, ind, t})
	}
	if len(ps.toks) == 0 {
		return nil, nil
	}
	n, err := ps.block(ps.toks[0].indent)
	if err != nil {
		return nil, err
	}
	if ps.p < len(ps.toks) {
		return nil, errAt(ps.toks[ps.p].no, "unexpected content (bad indentation)")
	}
	return n, nil
}

func isSeq(t string) bool { return t == "-" || strings.HasPrefix(t, "- ") }

// splitKey splits "key: rest". ok is false if the text is not a mapping entry.
func splitKey(t string) (key, rest string, ok bool) {
	if t == "" {
		return
	}
	if t[0] == '"' || t[0] == '\'' {
		q := t[0]
		for i := 1; i < len(t); i++ {
			if t[i] == '\\' && q == '"' {
				i++
				continue
			}
			if t[i] == q {
				if i+1 < len(t) && t[i+1] == ':' && (i+2 == len(t) || t[i+2] == ' ') {
					k, _ := unquote(t[:i+1])
					return k, strings.TrimSpace(t[i+2:]), true
				}
				return
			}
		}
		return
	}
	if t[0] == '[' || t[0] == '{' {
		return
	}
	for i := 0; i < len(t); i++ {
		if t[i] == ':' && (i+1 == len(t) || t[i+1] == ' ') && i > 0 {
			return t[:i], strings.TrimSpace(t[i+1:]), true
		}
	}
	return
}

func (ps *parser) block(ind int) (*Node, error) {
	t := ps.toks[ps.p]
	if isSeq(t.text) {
		return ps.seq(ind)
	}
	if _, _, ok := splitKey(t.text); ok {
		return ps.mapping(ind)
	}
	n, err := ps.scalarTok(t)
	ps.p++
	return n, err
}

func (ps *parser) scalarTok(t tok) (*Node, error) {
	text := t.text
	// quoted scalars may continue on later lines
	if (text[0] == '"' || text[0] == '\'') && !closedQuote(text) {
		for j := ps.p + 1; j < len(ps.toks); j++ {
			text += " " + ps.toks[j].text
			if closedQuote(text) {
				ps.p = j
				break
			}
		}
	}
	n, err := scalar(text, t.no)
	return n, err
}

func closedQuote(s string) bool {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && q == '"' {
			i++
			continue
		}
		if s[i] == q {
			if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func (ps *parser) seq(ind int) (*Node, error) {
	n := &Node{Kind: 's', Line: ps.toks[ps.p].no}
	for ps.p < len(ps.toks) && ps.toks[ps.p].indent == ind && isSeq(ps.toks[ps.p].text) {
		t := ps.toks[ps.p]
		rest := strings.TrimLeft(t.text[1:], " ")
		if rest == "" {
			ps.p++
			if ps.p < len(ps.toks) && ps.toks[ps.p].indent > ind {
				c, err := ps.block(ps.toks[ps.p].indent)
				if err != nil {
					return nil, err
				}
				n.Items = append(n.Items, c)
			} else {
				n.Items = append(n.Items, &Node{Kind: 'n', Line: t.no})
			}
			continue
		}
		off := len(t.text) - len(rest)
		ps.toks[ps.p].indent = ind + off
		ps.toks[ps.p].text = rest
		c, err := ps.block(ind + off)
		if err != nil {
			return nil, err
		}
		n.Items = append(n.Items, c)
	}
	return n, nil
}

func (ps *parser) mapping(ind int) (*Node, error) {
	n := &Node{Kind: 'm', Line: ps.toks[ps.p].no}
	for ps.p < len(ps.toks) && ps.toks[ps.p].indent == ind && !isSeq(ps.toks[ps.p].text) {
		t := ps.toks[ps.p]
		key, rest, ok := splitKey(t.text)
		if !ok {
			return nil, errAt(t.no, "expected 'key: value', got %q", t.text)
		}
		for _, k := range n.Keys {
			if k == key {
				return nil, errAt(t.no, "duplicate key %q", key)
			}
		}
		var val *Node
		switch {
		case rest == "":
			ps.p++
			if ps.p < len(ps.toks) && (ps.toks[ps.p].indent > ind || (ps.toks[ps.p].indent == ind && isSeq(ps.toks[ps.p].text))) {
				c, err := ps.block(ps.toks[ps.p].indent)
				if err != nil {
					return nil, err
				}
				val = c
			} else {
				val = &Node{Kind: 'n', Line: t.no}
			}
		case isBlockScalar(rest):
			end := t.ri + 1
			var body []string
			for end < len(ps.raw) {
				l := ps.raw[end]
				if strings.TrimSpace(l) != "" && indentOf(l) <= ind {
					break
				}
				body = append(body, strings.TrimSpace(l))
				end++
			}
			val = &Node{Kind: 'v', Str: strings.TrimRight(strings.Join(body, "\n"), "\n"), Quoted: true, Line: t.no}
			ps.p++
			for ps.p < len(ps.toks) && ps.toks[ps.p].ri < end {
				ps.p++
			}
		default:
			v, err := ps.scalarTok(tok{t.ri, t.no, t.indent, rest})
			if err != nil {
				return nil, err
			}
			val = v
			ps.p++
			for ps.p < len(ps.toks) && ps.toks[ps.p].indent > ind && val.Kind == 'v' && !val.Quoted {
				val.Str += " " + ps.toks[ps.p].text
				ps.p++
			}
		}
		n.Keys = append(n.Keys, key)
		n.Vals = append(n.Vals, val)
	}
	if ps.p < len(ps.toks) && ps.toks[ps.p].indent > ind {
		return nil, errAt(ps.toks[ps.p].no, "bad indentation")
	}
	return n, nil
}

func indentOf(l string) int {
	i := 0
	for i < len(l) && l[i] == ' ' {
		i++
	}
	return i
}

func isBlockScalar(s string) bool {
	if s == "" || (s[0] != '|' && s[0] != '>') {
		return false
	}
	for _, c := range s[1:] {
		if c != '-' && c != '+' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func unquote(s string) (string, error) {
	q := s[0]
	if len(s) < 2 || s[len(s)-1] != q {
		return "", fmt.Errorf("unterminated quoted string")
	}
	body := s[1 : len(s)-1]
	if q == '\'' {
		return strings.ReplaceAll(body, "''", "'"), nil
	}
	if u, err := strconv.Unquote(`"` + strings.ReplaceAll(body, `\/`, `/`) + `"`); err == nil {
		return u, nil
	}
	return body, nil
}

func scalar(s string, line int) (*Node, error) {
	switch s[0] {
	case '[', '{':
		fp := &flow{s: s, line: line}
		n, err := fp.value()
		if err != nil {
			return nil, err
		}
		fp.skip()
		if fp.i != len(fp.s) {
			return nil, errAt(line, "unexpected text after flow value")
		}
		return n, nil
	case '"', '\'':
		u, err := unquote(s)
		if err != nil {
			return nil, errAt(line, "%v", err)
		}
		return &Node{Kind: 'v', Str: u, Quoted: true, Line: line}, nil
	case '&', '*', '!':
		return nil, errAt(line, "anchors, aliases and tags are not supported")
	}
	if s == "~" || s == "null" {
		return &Node{Kind: 'n', Line: line}, nil
	}
	return &Node{Kind: 'v', Str: s, Line: line}, nil
}

type flow struct {
	s    string
	i    int
	line int
}

func (f *flow) skip() {
	for f.i < len(f.s) && f.s[f.i] == ' ' {
		f.i++
	}
}

func (f *flow) value() (*Node, error) {
	f.skip()
	if f.i >= len(f.s) {
		return nil, errAt(f.line, "unterminated flow collection")
	}
	switch f.s[f.i] {
	case '[':
		f.i++
		n := &Node{Kind: 's', Line: f.line}
		for {
			f.skip()
			if f.i >= len(f.s) {
				return nil, errAt(f.line, "unterminated flow sequence")
			}
			if f.s[f.i] == ']' {
				f.i++
				return n, nil
			}
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, v)
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
			}
		}
	case '{':
		f.i++
		n := &Node{Kind: 'm', Line: f.line}
		for {
			f.skip()
			if f.i >= len(f.s) {
				return nil, errAt(f.line, "unterminated flow mapping")
			}
			if f.s[f.i] == '}' {
				f.i++
				return n, nil
			}
			k, err := f.value()
			if err != nil {
				return nil, err
			}
			f.skip()
			var v *Node
			if f.i < len(f.s) && f.s[f.i] == ':' {
				f.i++
				if v, err = f.value(); err != nil {
					return nil, err
				}
			} else {
				v = &Node{Kind: 'n', Line: f.line}
			}
			n.Keys = append(n.Keys, k.Str)
			n.Vals = append(n.Vals, v)
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == ',' {
				f.i++
			}
		}
	case '"', '\'':
		q := f.s[f.i]
		j := f.i + 1
		for j < len(f.s) {
			if f.s[j] == '\\' && q == '"' {
				j += 2
				continue
			}
			if f.s[j] == q {
				break
			}
			j++
		}
		if j >= len(f.s) {
			return nil, errAt(f.line, "unterminated quoted string")
		}
		u, _ := unquote(f.s[f.i : j+1])
		f.i = j + 1
		return &Node{Kind: 'v', Str: u, Quoted: true, Line: f.line}, nil
	}
	j := f.i
	for j < len(f.s) && !strings.ContainsRune(",]}", rune(f.s[j])) && !(f.s[j] == ':' && (j+1 == len(f.s) || f.s[j+1] == ' ')) {
		j++
	}
	t := strings.TrimSpace(f.s[f.i:j])
	f.i = j
	if t == "null" || t == "~" || t == "" {
		return &Node{Kind: 'n', Line: f.line}, nil
	}
	return &Node{Kind: 'v', Str: t, Line: f.line}, nil
}

// SplitDocs splits multi-document YAML text into documents with their first file line.
type rawDoc struct {
	lines []string
	first int
	index int // 1-based among non-empty documents
}

func SplitDocs(src string) []rawDoc {
	var docs []rawDoc
	var cur []string
	first := 1
	flush := func() {
		for _, l := range cur {
			t := strings.TrimSpace(stripComment(l))
			if t != "" {
				docs = append(docs, rawDoc{cur, first, len(docs) + 1})
				break
			}
		}
		cur = nil
	}
	for i, l := range strings.Split(src, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "---" || strings.HasPrefix(l, "--- ") || l == "..." {
			flush()
			first = i + 2
			continue
		}
		cur = append(cur, l)
	}
	flush()
	return docs
}
