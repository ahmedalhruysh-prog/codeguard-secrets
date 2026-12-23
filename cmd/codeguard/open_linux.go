package main

import (
	"github.com/ahmedalhruysh-prog/codeguard-secrets/discovery"
	"os"
)

func openRegular(name string) (*os.File, error) {
	f, err := discovery.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
