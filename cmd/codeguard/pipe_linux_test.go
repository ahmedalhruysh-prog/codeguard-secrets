package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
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
