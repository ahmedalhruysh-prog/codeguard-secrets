//go:build !linux && !windows

package discovery

import "os"

func Open(string) (*os.File, error)                     { return nil, os.ErrPermission }
func child(*os.File, string, string) (*os.File, string) { return nil, "access" }
func single(os.FileInfo) bool                           { return false }
func mountID(*os.File) (string, error)                  { return "", os.ErrPermission }
func Unchanged(*os.File, os.FileInfo) bool              { return false }
