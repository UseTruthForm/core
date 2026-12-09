package kube

import (
	"encoding/json"
	"reflect"
	"testing"
	"unicode/utf8"
)

// A capture reads objects from a cluster it does not control. Whatever
// an object holds, withholding must not panic, and a restore from the
// source must put back exactly what was taken: a value lost or put in the
// wrong place is a broken rebuild, and one put into another slot is a
// credential where it does not belong.

// stripWithheld takes this capture's annotation out of obj, as withholding
// does of the live object it reads.
func stripWithheld(obj map[string]any) {
	md, _ := obj["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	if ann == nil {
		return
	}
	delete(ann, WithheldEnvAnnotation)
	if len(ann) == 0 {
		delete(md, "annotations")
	}
}

func restoresWhatItTook(t *testing.T, live map[string]any) {
	t.Helper()
	metadataOf(live) // where what was withheld is named
	stripWithheld(live)
	snap := deepCopy(live)
	paths := withholdEnv(snap)
	if len(paths) == 0 {
		if !reflect.DeepEqual(snap, live) {
			t.Fatalf("nothing withheld, yet the object changed:\n got %v\nwant %v", snap, live)
		}
		return
	}
	restored := deepCopy(snap)
	got := withheldEnv(restored)
	if !reflect.DeepEqual(got, paths) {
		t.Fatalf("the annotation names %v, withholding returned %v", got, paths)
	}
	if err := fillFrom(live, restored, got); err != nil {
		t.Fatalf("restore from the source: %v\nobject %v", err, live)
	}
	stripWithheld(restored)
	if !reflect.DeepEqual(restored, live) {
		t.Fatalf("restored from the source:\n got %v\nwant %v", restored, live)
	}
}

// Any object, as JSON.
func FuzzWithholdingRestoresWhatItTook(f *testing.F) {
	seeds := []map[string]any{
		deployment(map[string]any{"args": words("start", "--db-password=hunter2pw", "--db-password", "x9", "-Dkey.password=p4ss")}),
		deployment(map[string]any{"env": []any{map[string]any{"name": "DB_PASSWORD", "value": "hunter2pw"}, map[string]any{"name": "URL", "value": "postgres://u:hunter2pw@db/x"}}}),
		deployment(map[string]any{"command": words("/bin/sh", "-c", "kc.sh start --db-password hunter2pw")}),
		k8sObj("ConfigMap", "ns", "c", nil, map[string]any{"data": map[string]any{"API_TOKEN": "tok3nhunter2pw", "app.properties": "a=b\npassword=hunter2pw\n"}}),
		k8sObj("HelmRelease", "ns", "h", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2", "spec": map[string]any{"values": map[string]any{
			"extraArgs": words("--token=hunter2pw"), "javaOpts": "-Dpassword=hunter2pw -Xmx1g", "auth": map[string]any{"password": "hunter2pw"}}}}),
	}
	for _, s := range seeds {
		b, _ := json.Marshal(s)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var obj map[string]any
		// An object comes from the API server as JSON, so its text is
		// always UTF-8 (copying it through JSON would change any other).
		if !utf8.Valid(data) || json.Unmarshal(data, &obj) != nil || obj == nil {
			return
		}
		restoresWhatItTook(t, obj)
	})
}

// A container's words, which is where command lines are read word by word.
func FuzzCommandWordsRestoreInPlace(f *testing.F) {
	f.Add("--db-password=hunter2pw", "--db-password", "hunter2pw", "sh -c 'x --token t0kenvalue'")
	f.Add("-Dssl.keyStorePassword=p", "--token", "--x", "$(KC_DB_PASSWORD)")
	f.Add("DB_PASSWORD=hunter2pw", "--admin-token", "", "Authorization: Bearer abcdefabcdef")
	f.Add("--set=db.password=x", "--password-stdin", "--password", "/run/secrets/pw")
	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		if !utf8.ValidString(a) || !utf8.ValidString(b) || !utf8.ValidString(c) || !utf8.ValidString(d) {
			return // as above: never so from the API server
		}
		restoresWhatItTook(t, deployment(map[string]any{"command": words(a, b), "args": words(c, d, b, a)}))
		restoresWhatItTook(t, k8sObj("HelmRelease", "ns", "h", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"spec": map[string]any{"values": map[string]any{"extraArgs": words(a, b, c), "javaOpts": d}}}))
	})
}

// A Secret keeps no value, whatever it holds.
func FuzzSecretKeepsNoValue(f *testing.F) {
	f.Add([]byte(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s","annotations":{"truthform.org/withheld":"x"}},"data":{"a":"aGk="},"stringData":{"b":"hi"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var obj map[string]any
		if json.Unmarshal(data, &obj) != nil || obj == nil {
			return
		}
		withhold(obj)
		if _, ok := obj["stringData"]; ok {
			t.Fatal("stringData kept")
		}
		if d, ok := obj["data"].(map[string]any); ok {
			for k, v := range d {
				if v != "" {
					t.Fatalf("data[%q] kept %v", k, v)
				}
			}
		}
	})
}
