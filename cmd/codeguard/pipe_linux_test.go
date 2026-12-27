package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestIdlePipeTimeout(t *testing.T) {
	if os.Getenv("CODEGUARD_PIPE_TEST") == "child" {
		os.Args = []string{"codeguard", "scan", "--timeout", "50ms", "-"}
		main()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIdlePipeTimeout$")
	cmd.Env = append(os.Environ(), "CODEGUARD_PIPE_TEST=child")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("تعذّر إنشاء الأنبوب")
	}
	defer input.Close()
	err = cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatal("لم تنته القراءة بأمان عند انقضاء المهلة")
	}
}

func TestPartialPipeTimeout(t *testing.T) {
	if os.Getenv("CODEGUARD_PARTIAL_TEST") == "child" {
		os.Args = []string{"codeguard", "scan", "--timeout", "400ms", "-"}
		main()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPartialPipeTimeout$")
	cmd.Env = append(os.Environ(), "CODEGUARD_PARTIAL_TEST=child")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("تهيئة الأنبوب")
	}
	defer input.Close()
	var out, diag bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &diag
	if cmd.Start() != nil {
		t.Fatal("بدء الفحص")
	}
	if _, err = input.Write([]byte("password=synthetic-canary\npassword=synthetic-truncated")); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("تعذّرت كتابة العينة")
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(out.String(), `"reason":"cancelled"`) || strings.Count(out.String(), `"fingerprint"`) != 1 || strings.Contains(out.String()+diag.String(), "synthetic-") {
		t.Fatal("نتائج المهلة غير سليمة")
	}
}
