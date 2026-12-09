package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/usetruthform/core/internal/sources"
	"sigs.k8s.io/yaml"
)

// fakeAz answers az keyvault secret show for the vault kv-prod.
func fakeAz(secrets map[string]string) *sources.Resolver {
	return &sources.Resolver{Run: func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		if name != "az" {
			return nil, nil, fmt.Errorf("ran %s", name)
		}
		var vault, secret string
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "--vault-name":
				vault = args[i+1]
			case "--name":
				secret = args[i+1]
			}
		}
		v, ok := secrets[vault+"/"+secret]
		if !ok {
			return nil, []byte("SecretNotFound"), fmt.Errorf("exit status 3")
		}
		b, _ := json.Marshal(v)
		return b, nil, nil
	}}
}

func valuesFileOf(t *testing.T, s string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// A reference is read wherever it is in the file, into memory: the file
// is left as it was, and what the platforms read has the values.
func TestValueReferencesAreReadIntoMemory(t *testing.T) {
	t.Setenv("TF_TEST_TOKEN", "tok-from-the-environment")
	text := `Microsoft.Sql/servers/data/sql-main:
  administratorLoginPassword: {from: azurekv://kv-prod/sql-admin}
  properties:
    replicas: 3
    nested:
      - {from: env:TF_TEST_TOKEN}
      - plain
AWS::RDS::DBInstance/app:
  MasterUserPassword:
    from: azurekv://kv-prod/rds-master
  Note: "{from: azurekv://kv-prod/x} is only text"
`
	file := valuesFileOf(t, text)
	in, err := readValuesFile(context.Background(), file, false, fakeAz(map[string]string{
		"kv-prod/sql-admin":  "S3cret: with\nlines \"and quotes\"",
		"kv-prod/rds-master": "rds-master-pw",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(in.data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"Microsoft.Sql/servers/data/sql-main": map[string]any{
			"administratorLoginPassword": "S3cret: with\nlines \"and quotes\"",
			"properties":                 map[string]any{"replicas": float64(3), "nested": []any{"tok-from-the-environment", "plain"}},
		},
		"AWS::RDS::DBInstance/app": map[string]any{"MasterUserPassword": "rds-master-pw", "Note": "{from: azurekv://kv-prod/x} is only text"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%v\nwant\n%v", got, want)
	}
	if len(in.read) != 3 {
		t.Errorf("read %d values, want 3", len(in.read))
	}
	if b, _ := os.ReadFile(file); string(b) != text {
		t.Errorf("the file was changed:\n%s", b)
	}
}

// What is not a reference is a value, and is sent as it is: a map with
// more than "from", or one whose "from" is no text.
func TestWhatIsNoReferenceIsLeftAsItIs(t *testing.T) {
	text := "A/b:\n  window: {from: \"09:00\", to: \"17:00\"}\n  port: {from: 8080}\n  list: [{from: [a]}]\n"
	in, err := readValuesFile(context.Background(), valuesFileOf(t, text), false, fakeAz(nil))
	if err != nil {
		t.Fatal(err)
	}
	if string(in.data) != text || len(in.read) != 0 {
		t.Errorf("changed:\n%s", in.data)
	}
}

// A reference that cannot be read stops the command before anything is
// applied, and the message names the reference, never a value.
// A reference named once (&pw) and used again (*pw) gives its value to
// both places; replacing it must not leave the second naming nothing,
// which no platform could read.
func TestAReferenceUsedTwiceGivesBoth(t *testing.T) {
	text := "A/one:\n  password: &pw {from: azurekv://kv-prod/shared}\nA/two:\n  password: *pw\n"
	in, err := readValuesFile(context.Background(), valuesFileOf(t, text), false, fakeAz(map[string]string{"kv-prod/shared": "s3cret-shared"}))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]map[string]string
	if err := yaml.Unmarshal(in.data, &got); err != nil {
		t.Fatalf("%v\n%s", err, in.data)
	}
	if got["A/one"]["password"] != "s3cret-shared" || got["A/two"]["password"] != "s3cret-shared" {
		t.Errorf("got %v", got)
	}
}

func TestAReferenceThatCannotBeReadStopsEverything(t *testing.T) {
	for name, c := range map[string]struct {
		text, want string
		allowExec  bool
	}{
		"a secret the vault does not hold": {"A/b:\n  p: {from: azurekv://kv-prod/missing}\n", "azurekv://kv-prod/missing", false},
		"a value where a reference goes":   {"A/b:\n  p: {from: hunter2pw-literal}\n", "is not a reference", false},
		"exec: without --allow-exec":       {"A/b:\n  p: {from: \"exec:echo hunter2pw\"}\n", "--allow-exec", false},
		"a vault name that is a command":   {"A/b:\n  p: {from: \"azurekv://kv;rm -rf x/s\"}\n", "Azure Key Vault reference", false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readValuesFile(context.Background(), valuesFileOf(t, c.text), c.allowExec, fakeAz(nil))
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was applied") {
				t.Errorf("err %v, want %q and nothing applied", err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), "hunter2pw") {
				t.Errorf("the message holds the value: %v", err)
			}
		})
	}
}

// Every value read is taken out of standard output, standard error and
// the --json document: as it is, line by line, and as JSON writes it.
func TestScrubTakesValuesOutOfEverything(t *testing.T) {
	dir := t.TempDir()
	outF, _ := os.Create(filepath.Join(dir, "out"))
	errF, _ := os.Create(filepath.Join(dir, "err"))
	var js bytes.Buffer
	oldOut, oldErr, oldJSON := os.Stdout, os.Stderr, jsonDst
	os.Stdout, os.Stderr, jsonDst = outF, errF, &js
	defer func() { os.Stdout, os.Stderr, jsonDst = oldOut, oldErr, oldJSON }()

	secrets := []string{"plain-s3cret", "first-line-xx\nsecond-line-yy", `with "quotes" in`, "abc"}
	read := make([][]byte, len(secrets))
	for i, s := range secrets {
		read[i] = []byte(s)
	}
	scrub(read)
	fmt.Println("NOT APPLIED x: value 'plain-s3cret' fails a constraint")
	fmt.Fprintln(os.Stderr, "error: second-line-yy is not valid; first-line-xx neither")
	fmt.Print("no line end: plain-s3cret")
	emit(map[string]string{"detail": `sent with "quotes" in, and first-line-xx` + "\nsecond-line-yy"})
	finishOutput()
	if os.Stdout != outF || os.Stderr != errF || jsonDst != io.Writer(&js) {
		t.Errorf("output is not put back")
	}
	outF.Close()
	errF.Close()
	o, _ := os.ReadFile(filepath.Join(dir, "out"))
	e, _ := os.ReadFile(filepath.Join(dir, "err"))
	all := string(o) + string(e) + js.String()
	for _, s := range []string{"plain-s3cret", "first-line-xx", "second-line-yy", "quotes"} {
		if strings.Contains(all, s) {
			t.Errorf("%q is in the output:\n%s", s, all)
		}
	}
	if !strings.Contains(string(o), "no line end: "+scrubbed) || strings.Count(all, scrubbed) < 6 {
		t.Errorf("output:\n%s", all)
	}
}

// Through the command, against the Azure fake: a value given by a
// reference is sent to Azure, and where Azure's answer quotes it, it is
// taken out of what restore prints.
func TestAzureRestoreTakesAValueFromAReference(t *testing.T) {
	if captureOnly {
		t.Skip("restore is refused in the capture-only build")
	}
	t.Setenv("TF_TEST_PLAN", "Basic")
	cw := newCaseWorld(t)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "snap")
	cw.capture(t, dir)
	key := tableType + "/LOGS/law/" + tableDown
	vals := valuesFileOf(t, key+":\n  properties: {plan: {from: env:TF_TEST_PLAN}}\n")
	var mu sync.Mutex
	var body string
	refuse := false
	cw.dst.PutError = func(id string, b map[string]any) error {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(strings.ToLower(id), "/tables/"+strings.ToLower(tableUp)) {
			p, _ := b["properties"].(map[string]any)
			body = fmt.Sprint(p["plan"])
			if refuse {
				return fmt.Errorf("the plan %q is not one this workspace takes", body)
			}
		}
		return nil
	}
	target := []string{"--platform", "azure", "--subscription", caseDst, "--definitions", leaveDefs, "--from", dir, "--values", vals}
	run := func() int { code := restore(ctx, target); finishOutput(); return code }
	code, out, errOut := output(t, run)
	if code != 0 || body != "Basic" {
		t.Errorf("exit %d, plan sent %q\n%s%s", code, body, out, errOut)
	}

	// A fresh target, where Azure refuses the value and quotes it.
	refuse = true
	t.Setenv("TF_TEST_PLAN", "Analytics-s3cret")
	cw2 := newCaseWorld(t)
	cw2.dst.PutError = cw.dst.PutError
	dir2 := filepath.Join(t.TempDir(), "snap")
	cw2.capture(t, dir2)
	target = []string{"--platform", "azure", "--subscription", caseDst, "--definitions", leaveDefs, "--from", dir2, "--values", vals}
	_, out, errOut = output(t, run)
	if body != "Analytics-s3cret" {
		t.Fatalf("plan sent %q", body)
	}
	if strings.Contains(out+errOut, "Analytics-s3cret") || !strings.Contains(out+errOut, scrubbed) {
		t.Errorf("Azure's answer quoted the value, and restore printed it:\n%s%s", out, errOut)
	}
}

// A value written in the file under a credential's name is kept out of
// what is printed like one read from a reference; any other is not.
func TestALiteralCredentialIsGivenToTheScrub(t *testing.T) {
	text := "A/sql:\n  administratorLoginPassword: written-in-plain\n  sku: Standard_D4s_v5\n"
	in, err := readValuesFile(context.Background(), valuesFileOf(t, text), false, fakeAz(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(in.read) != 1 || string(in.read[0]) != "written-in-plain" {
		t.Errorf("given to the scrub: %q", in.read)
	}
	if string(in.data) != text {
		t.Errorf("the file was changed:\n%s", in.data)
	}
}
