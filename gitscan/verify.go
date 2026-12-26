package gitscan

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
)

// هذه هوية Git الداخلية وليست بصمة النتيجة المنشورة.
func objectHash(id, kind string, size int64) hash.Hash {
	var h hash.Hash = sha256.New()
	if len(id) == 40 {
		h = sha1.New()
	}
	fmt.Fprintf(h, "%s %d%c", kind, size, 0)
	return h
}

func (w *walk) verify(id, kind string) error {
	if kind == "tree" && w.trees[id] {
		return nil
	}
	if len(w.trees) >= 100000 {
		return invalid
	}
	b := w.meta
	if _, err := io.WriteString(b.input, id+"\n"); err != nil {
		return invalid
	}
	header, err := b.output.ReadSlice('\n')
	if err != nil {
		return invalid
	}
	parts := strings.Fields(string(header))
	if len(parts) != 3 || parts[0] != id || parts[1] != kind {
		return invalid
	}
	n, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || n < 0 || n > 16<<20 || n > w.metaRemaining {
		return invalid
	}
	w.metaRemaining -= n
	h := objectHash(id, kind, n)
	var root string
	src := io.TeeReader(io.LimitReader(b.output, n), h)
	if kind == "commit" {
		first := make([]byte, len(id)+6)
		if _, err := io.ReadFull(src, first); err != nil || !bytes.HasPrefix(first, []byte("tree ")) || first[len(first)-1] != '\n' {
			return invalid
		}
		root = string(first[5 : len(first)-1])
		if !oid.MatchString(root) {
			return invalid
		}
		n -= int64(len(first))
	}
	if count, err := io.Copy(io.Discard, src); err != nil || count != n {
		return invalid
	}
	if end, err := b.output.ReadByte(); err != nil || end != '\n' || fmt.Sprintf("%x", h.Sum(nil)) != id {
		return invalid
	}
	if kind == "commit" {
		w.currentRoot = root
		return w.verify(root, "tree")
	}
	w.trees[id] = true
	return nil
}
