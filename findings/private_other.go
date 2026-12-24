//go:build !linux && !windows

package findings

import "os"

const readFlags = os.O_RDONLY

func linked(os.FileInfo) bool              { return true }
func private(*os.File, bool) bool          { return false }
func protect([]byte, bool) ([]byte, error) { return nil, invalid }
func rootID() (string, error)              { return "", invalid }
