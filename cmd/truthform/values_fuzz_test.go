package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/usetruthform/core/internal/redact"
	"github.com/usetruthform/core/internal/sources"
	yaml3 "go.yaml.in/yaml/v3"
)

// The scrub is all that stands between a value read from a vault and
// what the command prints. Whatever the values and whatever the text, no
// value may be left whole outside what was put in its place.
func FuzzScrubLeavesNoValue(f *testing.F) {
	f.Add([]byte("hunter2pw"), []byte("pw"), []byte(`error: "hunter2pw" is not allowed`))
	f.Add([]byte("line one\nline two"), []byte("x"), []byte("got line two\r\n"))
	f.Add([]byte(`q"uo\te`), []byte("abcd"), []byte(`{"v":"q\"uo\\te"}`))
	f.Add([]byte("abcdabcd"), []byte("cdab"), []byte("abcdabcdabcd"))
	f.Add([]byte("ünïcødé"), []byte("\u2028sep"), []byte(`"\u00fcn\u00efc\u00f8d\u00e9"`))
	f.Fuzz(func(t *testing.T, a, b, text []byte) {
		values := [][]byte{a, b}
		red := redact.New(scrubbed, values...)
		if red.Empty() {
			for _, v := range values {
				if len(v) >= redact.MinLen {
					t.Fatalf("nothing to take out, given %q", v)
				}
			}
			return
		}
		out := red.Bytes
		// The values as they would be printed: alone, inside the text,
		// and side by side.
		for _, in := range [][]byte{
			text,
			append(append(append([]byte{}, text...), a...), text...),
			append(append([]byte{}, a...), b...),
			append(append([]byte{}, b...), a...),
		} {
			got := out(in)
			for _, v := range values {
				if len(v) < redact.MinLen || bytes.Contains([]byte(scrubbed), v) {
					continue // too short to take out, or part of what stands in
				}
				if leaked(got, v) {
					t.Fatalf("value %q left in %q (from %q)", v, got, in)
				}
			}
		}
	})
}

// leaked reports v in b where it does not overlap what stands in for a
// value: text made partly of the stand-in is no value printed.
func leaked(b, v []byte) bool {
	var covered []bool = make([]bool, len(b))
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte(scrubbed))
		if j < 0 {
			break
		}
		for k := i + j; k < i+j+len(scrubbed); k++ {
			covered[k] = true
		}
		i += j + 1
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], v)
		if j < 0 {
			return false
		}
		start := i + j
		over := false
		for k := start; k < start+len(v); k++ {
			if covered[k] {
				over = true
				break
			}
		}
		if !over {
			return true
		}
		i = start + 1
	}
}

// A --values file is untrusted text. Reading it must not panic, an error
// must never quote a value a reference gave, and every reference that was
// read is one the scrubber is given.
func FuzzValuesFileNeverQuotesAValue(f *testing.F) {
	f.Add([]byte("Microsoft.Sql/servers/data/sql:\n  administratorLoginPassword: {from: azurekv://kv-prod/sql-admin}\n"))
	f.Add([]byte("a:\n  - {from: azurekv://kv-prod/one}\n  - {from: azurekv://kv-prod/two}\n  - {from: 3}\n"))
	f.Add([]byte("a: {from: azurekv://kv-prod/x, other: y}\nb: [{from: azurekv://kv-prod/missing}]\n"))
	f.Add([]byte("a: &x {from: azurekv://kv-prod/one}\nb: *x\nc: !!binary aGk=\n"))
	f.Add([]byte("{from: azurekv://kv-prod/one}"))
	f.Add([]byte("a: {from: exec:echo hi}\n"))
	dir := f.TempDir()
	file := filepath.Join(dir, "values.yaml")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		var given [][]byte
		r := &sources.Resolver{Run: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
			if name != "az" {
				t.Fatalf("ran %s %v", name, args) // exec: without --allow-exec must run nothing
			}
			h := sha256.Sum256([]byte(strings.Join(args, " ")))
			v := "SECRET-" + hex.EncodeToString(h[:8])
			given = append(given, []byte(v))
			return []byte(`"` + v + `"`), nil, nil
		}}
		in, err := readValuesFile(context.Background(), file, false, r)
		if err != nil {
			for _, v := range given {
				if strings.Contains(err.Error(), string(v)) {
					t.Fatalf("error quotes a value: %v", err)
				}
			}
			return
		}
		for _, v := range given {
			found := false
			for _, r := range in.read {
				if bytes.Equal(r, v) {
					found = true
				}
			}
			if !found {
				t.Fatalf("value %q read but not given to the scrubber", v)
			}
			if bytes.Contains(data, v) {
				continue // the file itself had it
			}
		}
		// What the platforms read is still YAML.
		var doc yaml3.Node
		if err := yaml3.Unmarshal(in.data, &doc); err != nil {
			t.Fatalf("rewritten values are not YAML: %v\n%s", err, in.data)
		}
	})
}
