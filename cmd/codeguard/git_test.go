package main

import (
	"bytes"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
)

func TestHistoryArguments(t *testing.T) {
	e := detectors.Default()
	for i, args := range [][]string{
		{"--branch", "--private-marker"}, {"--branch", "private-marker;id"},
		{"--tag", "../private-marker"}, {"--range", "HEAD..--private-marker"},
		{"--branch="}, {"--since", "private-marker"}, {"--all", "--branch", "private-marker"},
		{"--workers", "9"}, {"--max-commits", "0"}, {"--max-findings", "10001"},
		{"--max-file-size", "500GB"}, {"--max-total-size", "-1"},
	} {
		var out, diag bytes.Buffer
		if run(append([]string{"git"}, args...), nil, &out, &diag, e) != 2 || out.Len() != 0 || bytes.Contains(diag.Bytes(), []byte("private-marker")) {
			t.Fatalf("إخفاق رفض الوسائط %d", i)
		}
	}
}
