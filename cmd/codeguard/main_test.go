package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

func TestCLI(t *testing.T) {
	const marker = "synthetic-canary-94723"
	for _, tc := range []struct {
		name  string
		args  []string
		input io.Reader
		code  int
		want  string
	}{
		{"clean", []string{"scan"}, strings.NewReader("hello"), 0, `{"version":"1","findings":[]}`},
		{"match", []string{"scan", "-"}, strings.NewReader("hello\r\npassword=" + marker), 1, `{"version":"1","findings":[{"rule":"credential-assignment","line":2}]}`},
		{"path", []string{"scan", marker + "/missing"}, nil, 2, ""},
		{"usage", []string{marker}, nil, 2, ""},
		{"read", []string{"scan"}, io.MultiReader(strings.NewReader("password="+marker+"\n"), iotest.ErrReader(errors.New(marker))), 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			code := run(tc.args, tc.input, &out, &diag, scan.Lines{detectors.Assignment{}})
			if strings.Contains(out.String()+diag.String(), marker) {
				t.Fatal("canary leaked")
			}
			if code != tc.code || strings.TrimSpace(out.String()) != tc.want || (diag.Len() > 0) != (code == 2) {
				t.Fatalf("unexpected CLI behavior (exit %d)", code)
			}
		})
	}
}
