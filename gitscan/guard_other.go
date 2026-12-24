//go:build !linux && !windows

package gitscan

import "os/exec"

// نرفض الفحص عند غياب آلية التحقق من هوية التركيب.
func identity(string) (uint64, error) { return 0, invalid }
func prepare(*exec.Cmd)               {}
