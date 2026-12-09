package redact

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// Each way a value is written in what a platform says back is taken out.
func TestEveryFormIsTakenOut(t *testing.T) {
	for _, v := range []string{
		`Pa"ss<w0rd>&x'y`,
		`back\slash and	tab`,
		"ünïcødé-värde",
		"line one\nline two",
		"plainvalue123",
	} {
		r := New("[gone]", []byte(v))
		j, _ := json.Marshal(v)
		q := strconv.Quote(v)
		forms := map[string]string{
			"as it is":          v,
			"as JSON":           string(j),
			"as Go quotes it":   q,
			"as ASCII Go":       strconv.QuoteToASCII(v),
			"base64":            base64.StdEncoding.EncodeToString([]byte(v)),
			"base64, URL":       base64.RawURLEncoding.EncodeToString([]byte(v)),
			"in a query":        "?p=" + url.QueryEscape(v),
			"in a path":         "/x/" + url.PathEscape(v),
			"YAML single quote": "'" + strings.ReplaceAll(v, "'", "''") + "'",
		}
		for name, text := range forms {
			msg := fmt.Sprintf("error: %s was refused", text)
			got := r.String(msg)
			if !strings.Contains(got, "[gone]") {
				t.Errorf("%q %s: not taken out of %q", v, name, got)
			}
			for _, line := range strings.Split(v, "\n") {
				if len(line) >= MinLen && strings.Contains(got, line) {
					t.Errorf("%q %s: %q left in %q", v, name, line, got)
				}
			}
		}
	}
}

// A JSON body that escapes a quote but not an angle bracket is still
// caught: both of encoding/json's ways are known.
func TestJSONWithAndWithoutHTMLEscapes(t *testing.T) {
	r := New("[gone]", []byte(`a"b<c>d`))
	for _, text := range []string{`{"v":"a\"b<c>d"}`, `{"v":"a\"b<c>d"}`} {
		if got := r.String(text); strings.Contains(got, "b<c") || strings.Contains(got, `b<`) {
			t.Errorf("left in %q", got)
		}
	}
}

// What is too short to take out is left, and a nil Redactor leaves all.
func TestShortValuesAndNil(t *testing.T) {
	r := New("[gone]", []byte("abc"), nil)
	if !r.Empty() || r.String("abc abc") != "abc abc" {
		t.Error("a short value was taken out")
	}
	var none *Redactor
	if none.String("x") != "x" || !none.Empty() {
		t.Error("nil Redactor")
	}
}

// A value that holds another is taken out whole.
func TestLongestFirst(t *testing.T) {
	r := New("[gone]", []byte("abcd"), []byte("abcdefgh"))
	if got := r.String("x abcdefgh y"); got != "x [gone] y" {
		t.Errorf("got %q", got)
	}
}
