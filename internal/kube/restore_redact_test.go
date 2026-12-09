package kube

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/usetruthform/core/internal/snapshot"
)

// An apply the target refuses is reported with what the API server said,
// and the API server, or an admission webhook in front of it, may quote
// the object it was sent. A value put into that object must not come back
// in the report, in any form, wherever it was read from.
func TestARefusedApplyRepeatsNoValueItWasGiven(t *testing.T) {
	const path = "spec.template.spec.containers[api].env[API_TOKEN]"
	deployment := func(value string, withheld bool) map[string]any {
		md := map[string]any{"name": "api", "namespace": "shop"}
		if withheld {
			md["annotations"] = map[string]any{WithheldEnvAnnotation: path}
		}
		return map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": md,
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "api", "image": "x",
				"env": []any{map[string]any{"name": "API_TOKEN", "value": value}}}}}}}}
	}
	secret := func(data map[string]any, withheld bool) map[string]any {
		md := map[string]any{"name": "db", "namespace": "shop"}
		if withheld {
			md["annotations"] = map[string]any{WithheldAnnotation: "password"}
		}
		return map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": md, "data": data}
	}
	deployments := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}
	secrets := schema.GroupVersionResource{Version: "v1", Resource: "secrets"}
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Version: "v1", Kind: "Secret"}, meta.RESTScopeNamespace)
	lists := map[schema.GroupVersionResource]string{deployments: "DeploymentList", secrets: "SecretList"}

	// The target refuses each apply with a message made by say from what
	// it was sent.
	refusing := func(say func(sent []byte) string) *Clients {
		c := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists)
		c.PrependReactor("patch", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New(say(a.(clienttesting.PatchAction).GetPatch()))
		})
		return &Clients{Dynamic: c}
	}
	echo := func(sent []byte) string {
		return `admission webhook "policy.example.com" denied the request: ` + string(sent)
	}

	const token = `s3cr3t-"token"-<from>-the-source`
	quoted := func(string) func([]byte) string { // as the API server writes a value it refuses
		return func([]byte) string {
			return `Deployment.apps "api" is invalid: spec.x: Invalid value: ` + strconv.Quote(token) + `: must match`
		}
	}
	source := &Clients{Dynamic: dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), lists,
		&unstructured.Unstructured{Object: deployment(token, false)},
		&unstructured.Unstructured{Object: secret(map[string]any{"password": base64.StdEncoding.EncodeToString([]byte(token))}, false)})}
	fromFile := RestoreOptions{
		Settings: func(context.Context, string, []string) (map[string]string, bool, error) {
			return map[string]string{path: token}, true, nil
		},
		Values: func(context.Context, string, string, []string) (map[string][]byte, bool, error) {
			return map[string][]byte{"password": []byte(token)}, true, nil
		},
	}
	fromCluster := RestoreOptions{SecretSource: source}

	for name, c := range map[string]struct {
		target *Clients
		obj    map[string]any
		opt    RestoreOptions
	}{
		"a variable from a secret sources file, echoed":          {refusing(echo), deployment("", true), fromFile},
		"a variable from the source cluster, echoed":             {refusing(echo), deployment("", true), fromCluster},
		"a variable from a secret sources file, quoted":          {refusing(quoted(token)), deployment("", true), fromFile},
		"a variable from the source cluster, quoted":             {refusing(quoted(token)), deployment("", true), fromCluster},
		"a Secret's value from a secret sources file, as base64": {refusing(echo), secret(map[string]any{"password": ""}, true), fromFile},
		"a Secret's value from the source cluster, as base64":    {refusing(echo), secret(map[string]any{"password": ""}, true), fromCluster},
	} {
		res := applyOne(context.Background(), c.target, mapper, snapshot.Object{Body: c.obj}, c.opt)
		if res.OK {
			t.Fatalf("%s: applied", name)
		}
		b64 := base64.StdEncoding.EncodeToString([]byte(token))
		q := strconv.Quote(token)
		for _, form := range []string{token, q[1 : len(q)-1], b64, "s3cr3t"} {
			if strings.Contains(res.Detail, form) {
				t.Errorf("%s: the report repeats %q:\n%s", name, form, res.Detail)
			}
		}
		if !strings.Contains(res.Detail, "(a supplied value)") {
			t.Errorf("%s: nothing was taken out of:\n%s", name, res.Detail)
		}
	}
}
