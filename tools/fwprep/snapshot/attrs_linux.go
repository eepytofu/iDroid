// SPDX-License-Identifier: GPL-3.0-or-later
package snapshot

import (
	"archive/tar"
	"io/fs"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func metadata(p string, info fs.FileInfo, h *tar.Header, seen map[uint64]string) error {
	st := info.Sys().(*syscall.Stat_t)
	if info.Mode().IsRegular() && st.Nlink > 1 {
		if name, ok := seen[st.Ino]; ok {
			h.Typeflag = tar.TypeLink
			h.Linkname = name
			h.Size = 0
			return nil
		}
		seen[st.Ino] = h.Name
	}
	var buf [4096]byte
	n, err := unix.Listxattr(p, buf[:])
	if err == unix.ENOTSUP {
		return nil
	}
	if err == unix.ERANGE {
		big := make([]byte, 65536)
		n, err = unix.Listxattr(p, big)
		if err != nil {
			return err
		}
		return attrs(p, h, big[:n])
	}
	if err != nil {
		return err
	}
	return attrs(p, h, buf[:n])
}
func attrs(p string, h *tar.Header, names []byte) error {
	for _, key := range strings.Split(string(names), "\x00") {
		if !strings.HasPrefix(key, "user.") {
			continue
		}
		n, err := unix.Getxattr(p, key, nil)
		if err != nil {
			return err
		}
		data := make([]byte, n)
		if _, err = unix.Getxattr(p, key, data); err != nil {
			return err
		}
		if h.Xattrs == nil {
			h.Xattrs = map[string]string{}
		}
		h.Xattrs[key] = string(data)
	}
	return nil
}
func restoreAttrs(p string, h *tar.Header) error {
	for k, v := range h.Xattrs {
		if !strings.HasPrefix(k, "user.") {
			return invalid
		}
		if err := unix.Setxattr(p, k, []byte(v), 0); err != nil {
			return err
		}
	}
	return nil
}
