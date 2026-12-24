//go:build !linux && !windows

package gitscan

// نرفض الفحص عند غياب آلية التحقق من هوية التركيب.
func identity(string) (uint64, error) { return 0, invalid }
func (c *command) Start() error       { return invalid }
