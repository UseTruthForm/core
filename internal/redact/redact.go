// Package redact takes secret values out of text before it is printed.
//
// A value that TruthForm reads from a vault, a source cluster or a file is
// sent to a platform, and a platform's error may quote what it was sent.
// The quote is seldom the value as it is: an API server writes a string Go
// style ("pa\"ss"), a JSON body escapes it, a Secret's data is base64, and
// a URL or form carries it escaped. A Redactor knows each value in every
// such form and replaces all of them.
package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// MinLen is the shortest value taken out. A shorter one would match too
// much ordinary text to leave the rest readable, and is no credential.
const MinLen = 4

// Forms returns the ways v may be written in output, each at least MinLen
// long: as it is; each of its lines (output is read a line at a time); as
// JSON writes it, with HTML characters escaped and not; as Go quotes it;
// as base64, standard and URL, with padding and without; escaped for a URL
// query and a URL path; and single-quoted as YAML writes it.
func Forms(v []byte) [][]byte {
	if len(v) < MinLen {
		return nil
	}
	var out [][]byte
	seen := map[string]bool{}
	add := func(f []byte) {
		if len(f) >= MinLen && !seen[string(f)] {
			seen[string(f)] = true
			out = append(out, f)
		}
	}
	s := string(v)
	add(v)
	for _, line := range bytes.Split(v, []byte("\n")) {
		add(bytes.TrimSuffix(line, []byte("\r")))
	}
	for _, html := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		if enc.Encode(s) == nil {
			j := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
			add(j[1 : len(j)-1])
		}
	}
	q := strconv.Quote(s)
	add([]byte(q[1 : len(q)-1]))
	q = strconv.QuoteToASCII(s)
	add([]byte(q[1 : len(q)-1]))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		add([]byte(enc.EncodeToString(v)))
	}
	add([]byte(url.QueryEscape(s)))
	add([]byte(url.PathEscape(s)))
	add([]byte(strings.ReplaceAll(s, "'", "''")))
	return out
}

// A Redactor replaces every form of the values it is given with a mark.
// It is safe to use from more than one goroutine.
type Redactor struct {
	mark []byte
	mu   sync.RWMutex
	take [][]byte // longest first, so a value holding another goes whole
}

// New returns a Redactor that writes mark where a value was.
func New(mark string, values ...[]byte) *Redactor {
	r := &Redactor{mark: []byte(mark)}
	for _, v := range values {
		r.Add(v)
	}
	return r
}

// Add adds a value to take out.
func (r *Redactor) Add(v []byte) {
	forms := Forms(v)
	if len(forms) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	have := map[string]bool{}
	for _, t := range r.take {
		have[string(t)] = true
	}
	for _, f := range forms {
		if !have[string(f)] {
			r.take = append(r.take, f)
		}
	}
	sort.SliceStable(r.take, func(i, j int) bool { return len(r.take[i]) > len(r.take[j]) })
}

// AddString adds a value given as text.
func (r *Redactor) AddString(v string) { r.Add([]byte(v)) }

// Empty reports a Redactor with nothing to take out.
func (r *Redactor) Empty() bool {
	if r == nil {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.take) == 0
}

// Bytes returns b with every value taken out. A nil Redactor returns b.
func (r *Redactor) Bytes(b []byte) []byte {
	if r == nil {
		return b
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, v := range r.take {
		if bytes.Contains(b, v) {
			b = bytes.ReplaceAll(b, v, r.mark)
		}
	}
	return b
}

// String returns s with every value taken out.
func (r *Redactor) String(s string) string {
	if r == nil {
		return s
	}
	return string(r.Bytes([]byte(s)))
}
