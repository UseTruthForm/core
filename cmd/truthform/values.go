package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/usetruthform/core/internal/kube"
	"github.com/usetruthform/core/internal/redact"
	"github.com/usetruthform/core/internal/sources"
	yaml3 "go.yaml.in/yaml/v3"
)

// A --values file gives what a platform never returns: a database's admin
// password, a VM's, a webhook's secret. A team keeps those in a vault, and
// should not have to copy them into a file to rebuild. So a value may be
// a reference, as a secret sources file gives one: a map whose only key
// is "from".
//
//	Microsoft.Sql/servers/data/sql-main:
//	  administratorLoginPassword: {from: azurekv://kv-prod/sql-admin}
//
// Each is read when the command runs, into memory, and never written:
// not to the file, not to the snapshot, and not to what the command
// prints (see scrub). An exec: reference runs its command only with
// --allow-exec. One that cannot be read stops the command before anything
// is applied.

// valuesInput is a --values file as the platforms read it: its references
// read, and the values they gave.
type valuesInput struct {
	name string   // the file, for a message
	data []byte   // YAML, with each reference replaced by its value
	read [][]byte // what no output may hold: each value a reference gave, and each written under a credential's name
}

// readValuesFile reads file and every reference in it. A map with "from"
// and nothing else is a reference, wherever it is; its text must be one
// (a secret sources file's: azurekv://, op://, env:, file:, exec:).
func readValuesFile(ctx context.Context, file string, allowExec bool, r *sources.Resolver) (*valuesInput, error) {
	if file == "" {
		return nil, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	in := &valuesInput{name: file, data: b}
	var doc yaml3.Node
	if err := yaml3.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if r == nil {
		r = &sources.Resolver{}
	}
	r.AllowExec = allowExec
	n := 0
	var walk func(*yaml3.Node) error
	walk = func(node *yaml3.Node) error {
		// A value written into the file under a credential's name is kept
		// out of what is printed too: a platform's error may quote it.
		if node.Kind == yaml3.MappingNode {
			for i := 0; i+1 < len(node.Content); i += 2 {
				k, v := node.Content[i], node.Content[i+1]
				if v.Kind == yaml3.ScalarNode && kube.SaysCredential(k.Value) {
					in.read = append(in.read, []byte(v.Value))
				}
			}
		}
		if ref, ok := reference(node); ok {
			v, err := r.Resolve(ctx, ref)
			if err != nil {
				return fmt.Errorf("%s: %w; nothing was applied", file, err)
			}
			// Its anchor kept: an alias elsewhere (*x) names it.
			*node = yaml3.Node{Kind: yaml3.ScalarNode, Tag: "!!str", Value: string(v), Style: yaml3.DoubleQuotedStyle, Anchor: node.Anchor}
			in.read = append(in.read, v)
			n++
			return nil
		}
		for _, c := range node.Content {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(&doc); err != nil {
		return nil, err
	}
	if n > 0 {
		out, err := yaml3.Marshal(&doc)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		in.data = out
	}
	return in, nil
}

// reference reports a map that is a reference: "from" and nothing else,
// with text.
func reference(n *yaml3.Node) (string, bool) {
	if n.Kind != yaml3.MappingNode || len(n.Content) != 2 {
		return "", false
	}
	k, v := n.Content[0], n.Content[1]
	if k.Kind != yaml3.ScalarNode || k.Value != "from" || v.Kind != yaml3.ScalarNode || v.Tag != "!!str" {
		return "", false
	}
	return v.Value, true
}

// scrubbed is what stands where a value read from a reference was.
const scrubbed = "(a value read from a reference)"

// scrubFinish, once scrub is on, prints what is still in its pipes; main
// calls it (finishOutput) before the process exits.
var scrubFinish func()

// scrub takes every value read out of all the process prints from now
// until it exits: standard output, standard error, and the --json
// document. A platform's error can quote what it was sent (AWS's does,
// for a value that fails a constraint), and an error is printed after the
// command returns. Each value is taken out as it is, line by line (output
// is read a line at a time), and in each form a message may quote it in
// (redact.Forms). Values shorter than four characters are left: taking
// them out would garble the rest.
func scrub(values [][]byte) {
	red := redact.New(scrubbed, values...)
	if red.Empty() {
		return
	}
	out := red.Bytes

	var wg sync.WaitGroup
	var closers []func()
	pipe := func(f **os.File) {
		orig := *f
		r, w, err := os.Pipe()
		if err != nil {
			return
		}
		*f = w
		wg.Add(1)
		go func() {
			defer wg.Done()
			br := bufio.NewReader(r)
			for {
				line, err := br.ReadBytes('\n')
				if len(line) > 0 {
					orig.Write(out(line))
				}
				if err != nil {
					// io.EOF once the process is done. Anything else, and
					// what is left is not printed unread.
					return
				}
			}
		}()
		closers = append(closers, func() { w.Close(); *f = orig })
	}
	pipe(&os.Stdout)
	pipe(&os.Stderr)
	origJSON := jsonDst
	jsonDst = scrubWriter{jsonDst, out}
	closers = append(closers, func() { jsonDst = origJSON })
	scrubFinish = func() {
		for _, c := range closers {
			c()
		}
		wg.Wait()
	}
}

// finishOutput prints what scrub still holds. Called before the process
// exits.
func finishOutput() {
	if scrubFinish != nil {
		scrubFinish()
		scrubFinish = nil
	}
}

// scrubWriter writes what is written to it with the values taken out. The
// --json document is written in one piece.
type scrubWriter struct {
	w   io.Writer
	out func([]byte) []byte
}

func (s scrubWriter) Write(b []byte) (int, error) {
	if _, err := s.w.Write(s.out(b)); err != nil {
		return 0, err
	}
	return len(b), nil
}
