//go:build !linux

package main

import "os"

func disableCore()                               {}
func interruptible(f *os.File) (*os.File, error) { return f, nil }
