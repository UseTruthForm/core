package kube

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// A credential given to a program as an argument is withheld like one in
// a variable: Keycloak is started with --db-password=x as often as with
// KC_DB_PASSWORD, and a snapshot kept it as plain configuration.

// deployment is a Deployment with one container.
func deployment(c map[string]any) map[string]any {
	c["name"] = "server"
	c["image"] = "app"
	return k8sObj("Deployment", "auth", "server", nil, map[string]any{"apiVersion": "apps/v1",
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{c}}}}})
}

func words(w ...string) []any {
	out := make([]any, len(w))
	for i, s := range w {
		out[i] = s
	}
	return out
}

// Each credential below is planted as hunter2pw, and must be gone from the
// snapshot; what is kept must be there still.
func TestCommandArgumentsAreRead(t *testing.T) {
	for name, c := range map[string]struct {
		obj  map[string]any
		kept []string // text that must still be in the snapshot
	}{
		"keycloak's flag and value": {deployment(map[string]any{"args": words("start", "--optimized", "--db-password=hunter2pw", "--db-username=keycloak")}),
			[]string{"--db-password=", "--db-username=keycloak", "--optimized"}},
		"the flag and its value as two words": {deployment(map[string]any{"args": words("start", "--db-password", "hunter2pw", "--hostname", "auth.example.com")}),
			[]string{"--db-password", "auth.example.com"}},
		"a JVM's property": {deployment(map[string]any{"command": words("java", "-Djavax.net.ssl.keyStorePassword=hunter2pw", "-jar", "app.jar")}),
			[]string{"-Djavax.net.ssl.keyStorePassword=", "app.jar"}},
		"a variable given to env": {deployment(map[string]any{"command": words("env", "DB_PASSWORD=hunter2pw", "LOG_LEVEL=info", "app")}),
			[]string{"DB_PASSWORD=", "LOG_LEVEL=info"}},
		"a shell script": {deployment(map[string]any{"command": words("/bin/sh", "-c"), "args": words("exec /opt/keycloak/bin/kc.sh start --db-password='hunter2pw' --http-port=8080")}),
			[]string{"/bin/sh"}},
		"a script with the flag and value as two words": {deployment(map[string]any{"args": words("sh", "-c", "kc.sh start --db-password hunter2pw")}),
			[]string{"sh"}},
		"an address that signs in": {deployment(map[string]any{"args": words("--db-url=postgres://kc:hunter2pw@db:5432/kc")}),
			[]string{"--db-url="}},
		"a token by its shape, under no name": {deployment(map[string]any{"args": words("push", "ghp_hunter2pwhunter2pwhunter2pwAB")}),
			[]string{"push"}},
		"an init container": {k8sObj("Pod", "auth", "p", nil, map[string]any{"spec": map[string]any{"initContainers": []any{
			map[string]any{"name": "migrate", "args": words("--admin-password=hunter2pw")}}}}), []string{"--admin-password="}},
		"a probe's command": {deployment(map[string]any{"livenessProbe": map[string]any{"exec": map[string]any{"command": words("check", "--token=hunter2pw")}}}),
			[]string{"check"}},
		"an argo workflow step": {k8sObj("Workflow", "ci", "w", nil, map[string]any{"apiVersion": "argoproj.io/v1alpha1", "spec": map[string]any{"templates": []any{
			map[string]any{"name": "t", "container": map[string]any{"image": "x", "args": words("--api-key=hunter2pw")}}}}}), []string{"--api-key="}},
		"a tekton step": {k8sObj("Task", "ci", "t", nil, map[string]any{"apiVersion": "tekton.dev/v1", "spec": map[string]any{"steps": []any{
			map[string]any{"name": "push", "image": "x", "args": words("--registry-token", "hunter2pw")}}}}), []string{"--registry-token"}},
		"a chart's extraArgs": {k8sObj("HelmRelease", "auth", "kc", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2", "spec": map[string]any{"values": map[string]any{
			"extraArgs": words("--log-level=info", "--db-password=hunter2pw")}}}), []string{"--log-level=info", "--db-password="}},
		"a chart's arguments as one string": {k8sObj("HelmRelease", "auth", "kc", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2", "spec": map[string]any{"values": map[string]any{
			"extraStartupArgs": "--db-password=hunter2pw"}}}), nil},
		"an application's args in valuesObject": {k8sObj("Application", "argocd", "kc", nil, map[string]any{"apiVersion": "argoproj.io/v1alpha1", "spec": map[string]any{"source": map[string]any{
			"repoURL": "https://charts.example.com", "helm": map[string]any{"valuesObject": map[string]any{"args": words("start", "--db-password=hunter2pw")}}}}}), []string{"start"}},
		"an application's args in values as text": {k8sObj("Application", "argocd", "kc", nil, map[string]any{"apiVersion": "argoproj.io/v1alpha1", "spec": map[string]any{"source": map[string]any{
			"repoURL": "https://charts.example.com", "helm": map[string]any{"values": "args:\n  - start\n  - --db-password=hunter2pw\n"}}}}), nil},
	} {
		t.Run(name, func(t *testing.T) {
			withholdEnv(c.obj)
			b, _ := json.Marshal(c.obj)
			if strings.Contains(string(b), "hunter2pw") {
				t.Errorf("the credential is in the snapshot: %s", b)
			}
			for _, k := range c.kept {
				if !strings.Contains(string(b), k) {
					t.Errorf("%q is gone from the snapshot: %s", k, b)
				}
			}
		})
	}
}

// What a command is commonly given, none of it a credential: each is kept.
func TestCommandArgumentsThatAreNoCredential(t *testing.T) {
	for name, args := range map[string][]any{
		"keycloak, its credential from a variable": words("start", "--optimized", "--db=postgres", "--db-url=jdbc:postgresql://db:5432/keycloak",
			"--db-username=keycloak", "--db-password=$(KC_DB_PASSWORD)", "--hostname=auth.example.com", "--http-relative-path=/auth",
			"--https-certificate-file=/etc/tls/tls.crt", "--https-certificate-key-file=/etc/tls/tls.key", "--features=token-exchange", "--cache=ispn"),
		"a script that reads it from a variable": words("/bin/sh", "-c", `exec kc.sh start --db-password="$KC_DB_PASSWORD" --db-username=keycloak`),
		"a script that reads it as ${VAR}":       words("sh", "-c", "app --api-key=${API_KEY} --port=8080"),
		"the api server's files": words("kube-apiserver", "--secure-port=6443", "--tls-cert-file=/etc/k/apiserver.crt",
			"--tls-private-key-file=/etc/k/apiserver.key", "--service-account-key-file=/etc/k/sa.pub", "--service-account-signing-key-file=/etc/k/sa.key",
			"--authorization-mode=Node,RBAC", "--token-auth-file=/etc/k/tokens.csv", "--client-ca-file=/etc/k/ca.crt"),
		"a controller's settings": words("--leader-elect=true", "--metrics-bind-address=:8080", "--health-probe-bind-address=:8081",
			"--zap-log-level=info", "--token-ttl=1h", "--secret-name=app-tls", "--existing-secret=app-db", "--key-prefix=app/"),
		"a password read from standard input": words("login", "--password-stdin", "registry.example.com"),
		"a flag alone, then a flag":           words("--insecure", "--password", "--verbose"),
		"a short flag":                        words("mysql", "-u", "root", "-p", "--host=db"),
		"booleans":                            words("--auth=false", "--enable-token=true"),
	} {
		t.Run(name, func(t *testing.T) {
			obj := deployment(map[string]any{"args": args})
			before, _ := json.Marshal(obj)
			if got := withholdEnv(obj); got != nil {
				t.Errorf("withheld %v", got)
			}
			if after, _ := json.Marshal(obj); string(after) != string(before) {
				t.Errorf("changed:\n%s\n%s", before, after)
			}
		})
	}
}

// A restore puts each withheld word back as it was, from the source
// cluster and from a secret sources file, and the flag is never given
// twice or lost.
func TestCommandArgumentsAreRestoredInPlace(t *testing.T) {
	live := deployment(map[string]any{
		"command": words("/bin/sh", "-c", "exec kc.sh start --db-password=hunter2pw"),
		"args":    words("--db-password=hunter2pw", "--admin-token", "tok3n-hunter2pw", "-Dssl.keyStorePassword=hunter2pw", "--port=8080"),
	})
	snap := deepCopy(live)
	paths := withholdEnv(snap)
	if len(paths) != 4 {
		t.Fatalf("withheld %v: want the script, the flag's value, the word after --admin-token and the property", paths)
	}

	fromSource := deepCopy(snap)
	got := withheldEnv(fromSource)
	if err := fillFrom(live, fromSource, got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromSource, live) {
		t.Errorf("from the source:\n got %v\nwant %v", fromSource, live)
	}

	// A secret sources file gives each slot's value as plan secrets asks
	// for it: the value after the flag, the word, the script.
	fromFile := deepCopy(snap)
	got = withheldEnv(fromFile)
	values := map[string]string{}
	for _, sl := range slots(live) {
		values[sl.path] = sl.value
	}
	given := map[string]string{}
	for _, p := range got {
		at, _ := pathOf(p)
		given[p] = values[at]
	}
	if err := setSlots(fromFile, got, given); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromFile, live) {
		t.Errorf("from a file:\n got %v\nwant %v", fromFile, live)
	}
}

// A snapshot of an earlier build withheld a chart's argument whole, by
// its shape (--db-url=postgres://u:p@h). This build reads the word as a
// flag and its value; a restore from the source still puts the whole
// word back, flag and all.
func TestAWordWithheldWholeBeforeIsRestoredWhole(t *testing.T) {
	release := func(word string) map[string]any {
		return k8sObj("HelmRelease", "auth", "kc", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2", "spec": map[string]any{"values": map[string]any{
			"extraArgs": words("--log-level=info", word)}}})
	}
	live := release("--db-url=postgres://kc:hunter2pw@db/kc")
	old := release("")
	if err := fillFrom(live, old, []string{"spec.values.extraArgs[1]"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(old, live) {
		t.Errorf("got %v\nwant %v", old, live)
	}
}

// A chart's argument of several lines was read as text before the rule
// for a command's words, and still is: a line in it that sets a
// credential is withheld though no word of it is a flag.
func TestAChartsArgumentOfSeveralLinesIsStillReadAsText(t *testing.T) {
	obj := k8sObj("HelmRelease", "auth", "kc", nil, map[string]any{"apiVersion": "helm.toolkit.fluxcd.io/v2", "spec": map[string]any{"values": map[string]any{
		"extraArgs": words("--log-level=info", "db:\n  password: hunter2pw\n"),
		"args":      "db:\n  password: hunter2pw\n"}}})
	withholdEnv(obj)
	if b, _ := json.Marshal(obj); strings.Contains(string(b), "hunter2pw") {
		t.Errorf("the credential is in the snapshot: %s", b)
	}
}
