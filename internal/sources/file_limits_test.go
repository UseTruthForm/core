//go:build !windows

package sources

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A file: reference reads a value a person put in a file, and nothing
// else: not a FIFO (which would wait for a writer past any timeout), not
// a device, not the system's own files, and not more than a value holds.
func TestAFileReferenceReadsOnlyAValuesFile(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, maxFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "environ")
	if err := os.Symlink("/proc/self/environ", link); err != nil {
		t.Fatal(err)
	}
	ok := filepath.Join(dir, "pw")
	if err := os.WriteFile(ok, []byte("hunter2pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"file:" + fifo:            "not a regular file",
		"file:" + big:             "more than a value holds",
		"file:/proc/self/environ": "the system's",
		"file:" + link:            "the system's",
		"file:/dev/zero":          "the system's",
		"file:" + dir:             "not a regular file",
	} {
		done := make(chan error, 1)
		go func() { _, err := (&Resolver{}).Resolve(context.Background(), ref); done <- err }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", ref, err, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still reading after 5s", ref)
		}
	}
	if v, err := (&Resolver{}).Resolve(context.Background(), "file:"+ok); err != nil || string(v) != "hunter2pw" {
		t.Errorf("a value's file: %q %v", v, err)
	}
}
