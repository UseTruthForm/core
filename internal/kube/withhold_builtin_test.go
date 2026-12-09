package kube

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/usetruthform/core/internal/snapshot"
)

// A header a probe sends is withheld by its name or its shape, and put
// back where it was; one that names no credential is kept.
func TestAProbesHeaderIsWithheldAndRestored(t *testing.T) {
	live := deepCopy(deployment(map[string]any{"livenessProbe": map[string]any{"httpGet": map[string]any{"path": "/healthz", "port": 8080, "httpHeaders": []any{
		map[string]any{"name": "Accept", "value": "application/json"},
		map[string]any{"name": "Authorization", "value": "Basic c3ZjOmh1bnRlcjJwdw=="},
		map[string]any{"name": "Cookie", "value": "session=hunter2pw"},
	}}}}))
	snap := deepCopy(live)
	paths := withholdEnv(snap)
	b, _ := json.Marshal(snap)
	if len(paths) != 2 || strings.Contains(string(b), "hunter2pw") || strings.Contains(string(b), "c3ZjOm") || !strings.Contains(string(b), "application/json") {
		t.Fatalf("withheld %v:\n%s", paths, b)
	}
	restored := deepCopy(snap)
	if err := fillFrom(live, restored, withheldEnv(restored)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored["spec"], live["spec"]) {
		t.Errorf("restored:\n got %v\nwant %v", restored["spec"], live["spec"])
	}
}

// A copy of a Secret kept in its annotations goes with its values; what
// else is annotated stays, though it may say a word a value says too.
func TestASecretsCopyInAnAnnotationIsTakenOut(t *testing.T) {
	obj := map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
		"metadata": map[string]any{"name": "s", "namespace": "default", "annotations": map[string]any{
			"kubernetes.io/service-account.name": "default",
			"kapp.k14s.io/original":              `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"s"},"data":{"password":"b2xkLXZhbHVl"}}`,
			"example.com/note":                   "rotated from hunter2-the-db-password",
		}},
		"data": map[string]any{"namespace": "ZGVmYXVsdA==", "password": "aHVudGVyMi10aGUtZGItcGFzc3dvcmQ="}}
	withhold(obj)
	ann := obj["metadata"].(map[string]any)["annotations"].(map[string]any)
	if _, ok := ann["kapp.k14s.io/original"]; ok {
		t.Error("the copy was kept")
	}
	if _, ok := ann["example.com/note"]; ok {
		t.Error("an annotation holding the value was kept")
	}
	if ann["kubernetes.io/service-account.name"] != "default" {
		t.Errorf("the account's name went: %v", ann)
	}
}

// With a baseline, a Secret someone changed is not taken for the one the
// distribution ships: withheld, the two look the same.
func TestAChangedSecretIsNotTheBaselines(t *testing.T) {
	gvr := schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	secret := func(pw string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": map[string]any{"name": "addon-admin", "namespace": "addons"},
			"data": map[string]any{"password": pw}}
	}
	base := secret("ZGlzdHJpYnV0aW9uLWRlZmF1bHQ=")
	normalize("", "secrets", base)
	p := Policy{}.WithBaseline(snapshot.Snapshot{Objects: []snapshot.Object{{Body: base}}}, "sha256:b")
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{gvr: "SecretList"},
		&unstructured.Unstructured{Object: secret("Y2hhbmdlZC1ieS1zb21lb25l")})
	var snap snapshot.Snapshot
	if err := captureType(context.Background(), &Clients{Dynamic: dyn}, p, gvr, "Secret", &snapshot.Coverage{}, &snap, newOwnership()); err != nil {
		t.Fatal(err)
	}
	if len(snap.Objects) != 1 {
		t.Errorf("objects=%d skips=%+v", len(snap.Objects), snap.Skips)
	}
}
