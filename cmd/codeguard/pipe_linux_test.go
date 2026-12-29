package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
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
	checkCancelledReport(t, cmd.Wait(), &out, &diag)
}

func TestContainerTermination(t *testing.T) {
	if os.Getenv("CODEGUARD_TERMINATION_TEST") == "child" {
		os.Args = []string{"codeguard", "scan", "-"}
		main()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestContainerTermination$")
	cmd.Env = append(os.Environ(), "CODEGUARD_TERMINATION_TEST=child")
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	pipe, err := cmd.StdinPipe()
	if err != nil || cmd.Start() != nil {
		t.Fatal("تعذر بدء اختبار الإلغاء")
	}
	defer pipe.Close()
	// نتجاوز سعة الأنبوب كي لا تصل الإشارة قبل بدء قراءة الأسطر.
	if _, err = pipe.Write([]byte("password=synthetic-marker\n" + strings.Repeat("clean\n", 400000))); err != nil || cmd.Process.Signal(syscall.SIGTERM) != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("تعذر إرسال الإشارة")
	}
	checkCancelledReport(t, cmd.Wait(), &out, &diag)
}

func checkCancelledReport(t *testing.T, err error, out, diag *bytes.Buffer) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatal("لم يعلن الفحص نقص التغطية")
	}
	report := out.String()
	if !strings.Contains(report, `"reason":"cancelled"`) || !strings.Contains(report, `"complete":false`) || strings.Count(report, `"fingerprint"`) != 1 {
		t.Fatal("لم تُحفظ النتيجة المكتملة وحدها عند الإلغاء")
	}
	if strings.Contains(report+diag.String(), "synthetic-") {
		t.Fatal("تسربت علامة العينة عند الإلغاء")
	}
}
