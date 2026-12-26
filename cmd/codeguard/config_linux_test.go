package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmedalhruysh-prog/codeguard-secrets/findings"
)

func TestControlPermissions(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if os.Mkdir(work, 0700) != nil {
		t.Fatal("المشروع")
	}
	t.Chdir(work)
	store := filepath.Join(root, "store")
	if findings.Init(store) != nil {
		t.Fatal("المخزن")
	}
	file := filepath.Join(store, "config.json")
	if os.WriteFile(file, []byte(`{"version":"config-1"}`), 0600) != nil || os.Chmod(file, 0644) != nil {
		t.Fatal("الصلاحيات")
	}
	reject := func() {
		var b, d bytes.Buffer
		if reports([]string{"policy", "evaluate", "--config", "--store", store}, &b, &d) != 3 || b.Len() != 0 {
			t.Fatal("قبول ملف تحكم غير آمن")
		}
	}
	reject()
	if os.Chmod(file, 0600) != nil || os.Rename(file, file+".old") != nil || os.Symlink(file+".old", file) != nil {
		t.Fatal("الرابط")
	}
	reject()
}
