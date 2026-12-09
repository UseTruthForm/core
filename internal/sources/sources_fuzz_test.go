package sources

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A secret sources file is text a person or a pipeline wrote, and a
// restore reads every reference in it. Whatever it holds, reading it must
// not panic, a reference must run nothing it was not let run, and no
// error may quote what a reference gave.
func FuzzSourcesFileRunsOnlyWhatItMay(f *testing.F) {
	f.Add([]byte("secrets:\n  - secret: shop/db\n    from:\n      password: azurekv://kv-prod/db-pw\n      user: op://dr/db/user\n"))
	f.Add([]byte("secrets:\n  - secret: shop/db\n    from: {k: \"exec:cat /run/pw\", e: \"empty:\"}\nsettings:\n  - object: apps/v1|Deployment|shop|api\n    from: {\"spec.x\": \"op://dr/api/token\"}\n"))
	f.Add([]byte("secrets:\n  - secret: a/b\n    from: {j: \"azurekv://v/s/abc; rm -rf /\", k: \"op://v/i/f --account x\"}\n"))
	f.Add([]byte("secrets:\n  - secret: keda/certs\n    leave: KEDA makes its own\n"))
	dir := f.TempDir()
	file := filepath.Join(dir, "sources.yaml")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		sf, err := Read(file)
		if err != nil {
			return
		}
		const given = "VALUE-GIVEN-BY-A-CLI"
		r := &Resolver{Run: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
			switch name {
			case "op":
				return []byte(given), nil, nil
			case "az":
				return []byte(`"` + given + `"`), nil, nil
			}
			t.Fatalf("ran %s %q without --allow-exec", name, args)
			return nil, nil, nil
		}}
		var refs []string
		for _, e := range sf.Secrets {
			for _, ref := range e.From {
				refs = append(refs, ref)
			}
		}
		for _, e := range sf.Settings {
			for _, ref := range e.From {
				refs = append(refs, ref)
			}
		}
		for _, ref := range refs {
			if strings.HasPrefix(ref, "env:") || strings.HasPrefix(ref, "file:") {
				continue // the machine's, not the fuzzer's
			}
			if _, err := r.Resolve(context.Background(), ref); err != nil && strings.Contains(err.Error(), given) {
				t.Fatalf("an error quotes a value: %v", err)
			}
		}
	})
}
