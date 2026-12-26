package main

import (
	"context"
	"flag"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/detectors"
	"github.com/ahmedalhruysh-prog/codeguard-secrets/scan"
)

type budget struct {
	timeout time.Duration
	decode  int
}

func bindBudget(f *flag.FlagSet) *budget {
	b := new(budget)
	f.DurationVar(&b.timeout, "timeout", 0, "")
	f.IntVar(&b.decode, "decode-bytes", detectors.DecodeBytes, "")
	return b
}

func (b budget) valid() bool {
	return b.timeout >= 0 && b.decode > 0 && b.decode <= detectors.DecodeBytes
}

func (b budget) start() (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(b.timeout)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	if b.timeout == 0 {
		return ctx, stop
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	return ctx, func() { cancel(); stop() }
}

func (b budget) engine(e scan.Engine) scan.Engine {
	if b.decode == detectors.DecodeBytes {
		return e
	}
	return detectors.WithBudget(b.decode)
}

// يقرأ بايت تحقق إضافياً عند بلوغ الحد كي لا يُعتبر قطع التدفق نجاحاً.
type guardedReader struct {
	ctx  context.Context
	src  io.Reader
	left int64
}

// قد يتأخر إشعار المؤقت عن الموعد الفعلي عند جدولة قراءة قصيرة.
func streamError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

func (r *guardedReader) Read(p []byte) (int, error) {
	if err := streamError(r.ctx); err != nil {
		return 0, err
	}
	if r.left == 0 {
		var extra [1]byte
		n, err := r.src.Read(extra[:])
		if n != 0 {
			return 0, os.ErrInvalid
		}
		return 0, err
	}
	if r.left > 0 && int64(len(p)) > r.left {
		p = p[:r.left]
	}
	n, err := r.src.Read(p)
	if r.left > 0 {
		r.left -= int64(n)
	}
	return n, err
}
