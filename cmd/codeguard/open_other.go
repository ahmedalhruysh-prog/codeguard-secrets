//go:build !linux

package main

import "os"

// نرفض فتح المسارات عند غياب ضمانات الفتح الآمن، ويظل الإدخال القياسي متاحاً.
func openRegular(string) (*os.File, error) { return nil, os.ErrPermission }
