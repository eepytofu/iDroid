// SPDX-License-Identifier: GPL-3.0-or-later

// Package snapshot streams an offline iDroid volume without a second copy on Android.
package snapshot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const chunk = 1 << 20

var invalid = errors.New("invalid or incomplete backup")
var ErrAuthentication = errors.New("wrong password, incompatible firmware or damaged backup")

// Wire format: 16-byte random salt, then records of uint32be plaintext
// length and AES-GCM ciphertext (including tag). The nonce is the 96-bit
// record index starting at one. The last record authenticates an empty block.
// The firmware identity and archive kind are part of the key derivation.
type blocks struct {
	cipher.AEAD
	nonce [12]byte
	out   io.Writer
	in    io.Reader
	rest  []byte
	done  bool
}

func newBlocks(password, identity string, salt []byte) *blocks {
	key, err := pbkdf2.Key(sha256.New, password, append(salt, identity...), 600000, 32)
	if err != nil {
		panic(err)
	}
	c, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(c)
	return &blocks{AEAD: g}
}
func (b *blocks) next() []byte {
	binary.BigEndian.PutUint64(b.nonce[4:], binary.BigEndian.Uint64(b.nonce[4:])+1)
	return b.nonce[:]
}
func (b *blocks) Write(p []byte) (int, error) {
	total := 0
	for {
		n := min(len(p), chunk)
		buf := make([]byte, 4, n+4+b.Overhead())
		binary.BigEndian.PutUint32(buf, uint32(n))
		if _, err := b.out.Write(b.Seal(buf, b.next(), p[:n], nil)); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
		if len(p) == 0 {
			return total, nil
		}
	}
}
func (b *blocks) readBlock() error {
	var size [4]byte
	if _, err := io.ReadFull(b.in, size[:]); err != nil {
		return invalid
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > chunk {
		return invalid
	}
	buf := make([]byte, int(n)+b.Overhead())
	if _, err := io.ReadFull(b.in, buf); err != nil {
		return invalid
	}
	data, err := b.Open(buf[:0], b.next(), buf, nil)
	if err != nil {
		return ErrAuthentication
	}
	b.rest, b.done = data, n == 0
	return nil
}
func (b *blocks) Read(p []byte) (int, error) {
	if len(b.rest) == 0 && !b.done {
		if err := b.readBlock(); err != nil {
			return 0, err
		}
	}
	if b.done {
		return 0, io.EOF
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

func Export(dir, identity, password string, out io.Writer) error {
	salt := make([]byte, 16)
	rand.Read(salt)
	if _, err := out.Write(salt); err != nil {
		return err
	}
	b := newBlocks(password, identity, salt)
	b.out = out
	w := bufio.NewWriterSize(b, chunk)
	z, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if err = pack(dir, z); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	if err = w.Flush(); err != nil {
		return err
	}
	_, err = b.Write(nil) // authenticated end marker
	return err
}

func Import(dir, identity, password string, in io.Reader) error {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(in, salt); err != nil {
		return invalid
	}
	b := newBlocks(password, identity, salt)
	b.in = in
	return readArchive(b, func(r io.Reader) error { return unpack(dir, r) })
}

// v1 没有明文类型字段。只缓存第一条密文，分别用两种类型认证，无需重开或定位文档。
// Verify reports the type and regular file payload bytes only after checking the entire stream.
func Verify(in io.Reader, password, fullKey, dataKey string) (full bool, size int64, err error) {
	salt := make([]byte, 16)
	if _, err := io.ReadFull(in, salt); err != nil {
		return false, 0, invalid
	}
	var first bytes.Buffer
	b := newBlocks(password, fullKey, salt)
	b.in = io.TeeReader(in, &first)
	full = true
	if err = b.readBlock(); errors.Is(err, ErrAuthentication) {
		full = false
		b = newBlocks(password, dataKey, salt)
		b.in = &first
		err = b.readBlock()
	}
	if err != nil {
		return false, 0, err
	}
	b.in = in
	err = readArchive(b, func(r io.Reader) error {
		t := tar.NewReader(r)
		root := false
		for {
			h, err := t.Next()
			if err == io.EOF && root {
				return nil
			}
			if err != nil || !validPath(h.Name) {
				return invalid
			}
			if !root {
				if h.Name != "." || h.Typeflag != tar.TypeDir {
					return invalid
				}
				root = true
			} else if h.Name == "." {
				return invalid
			}
			switch h.Typeflag {
			case tar.TypeReg:
				n, err := io.Copy(io.Discard, t)
				if err != nil || n != h.Size || size+n < size {
					return invalid
				}
				size += n
			case tar.TypeLink:
				if !validPath(h.Linkname) {
					return invalid
				}
			case tar.TypeDir, tar.TypeSymlink:
			default:
				return invalid
			}
		}
	})
	if err != nil {
		// The first record authenticated, so a later failure is not a bad password.
		return false, 0, invalid
	}
	return full, size, nil
}

func readArchive(b *blocks, consume func(io.Reader) error) error {
	z, err := gzip.NewReader(b)
	if err != nil {
		return err
	}
	defer z.Close()
	if err = consume(z); err != nil {
		return err
	}
	n, err := io.Copy(io.Discard, z)
	if err != nil {
		return err
	}
	if n != 0 || !b.done {
		return invalid
	}
	var extra [1]byte
	if _, err := io.ReadFull(b.in, extra[:]); err != io.EOF {
		return invalid
	}
	return nil
}

func Clone(src, dst string) error {
	r, w := io.Pipe()
	finished := make(chan error, 1)
	go func() {
		err := pack(src, w)
		w.CloseWithError(err)
		finished <- err
	}()
	err := unpack(dst, r)
	r.CloseWithError(err)
	return errors.Join(err, <-finished)
}

func pack(dir string, out io.Writer) error {
	t := tar.NewWriter(out)
	seen := map[uint64]string{}
	err := filepath.Walk(dir, func(path string, info fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode()&(os.ModeSocket|os.ModeNamedPipe|os.ModeDevice) != 0 {
			return nil
		}
		var link string
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		h, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(name)
		h.Format = tar.FormatPAX
		if link == "" {
			if err = metadata(path, info, h, seen); err != nil {
				return err
			}
		}
		if err = t.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(t, f)
		return err
	})
	if err != nil {
		return err
	}
	return t.Close()
}

func validPath(name string) bool {
	return fs.ValidPath(name) && filepath.IsLocal(name) && (os.PathSeparator != '\\' || !strings.Contains(name, "\\"))
}

// Only extract into a newly created directory. Defer guest symlinks (including
// absolute iOS paths) until all writes and hard links have finished.
func unpack(dir string, in io.Reader) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	t := tar.NewReader(in)
	var dirs, links []*tar.Header
	files := map[string]bool{}
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if !validPath(h.Name) {
			return invalid
		}
		p := filepath.Join(dir, h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Name != "." {
				if err = os.Mkdir(p, 0700); err != nil {
					return err
				}
			} else if len(dirs) != 0 {
				return invalid
			}
			dirs = append(dirs, h)
		case tar.TypeSymlink:
			links = append(links, h)
		case tar.TypeLink:
			if !files[h.Linkname] {
				return invalid
			}
			source := filepath.Join(dir, h.Linkname)
			if err = os.Link(source, p); err != nil {
				if !errors.Is(err, os.ErrPermission) {
					return err
				}
				// Android can forbid hard links even inside our private files.
				info, e := os.Stat(source)
				if e != nil {
					return e
				}
				copyHeader, e := tar.FileInfoHeader(info, "")
				if e != nil {
					return e
				}
				if e = metadata(source, info, copyHeader, map[uint64]string{}); e != nil {
					return e
				}
				src, e := os.Open(source)
				if e != nil {
					return e
				}
				dst, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if e != nil {
					src.Close()
					return e
				}
				_, e = io.Copy(dst, src)
				if e = errors.Join(e, dst.Close(), src.Close()); e != nil {
					return e
				}
				if e = apply(p, copyHeader); e != nil {
					return e
				}
			}
		case tar.TypeReg:
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, t)
			err = errors.Join(err, f.Close())
			if err != nil {
				return err
			}
			if err = apply(p, h); err != nil {
				return err
			}
			files[h.Name] = true
		default:
			return fmt.Errorf("unsupported entry %q", h.Name)
		}
	}
	if len(dirs) == 0 || dirs[0].Name != "." {
		return invalid
	}
	for _, h := range links {
		if err := os.Symlink(h.Linkname, filepath.Join(dir, h.Name)); err != nil {
			return err
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := apply(filepath.Join(dir, dirs[i].Name), dirs[i]); err != nil {
			return err
		}
	}
	return nil
}
func apply(path string, h *tar.Header) error {
	if err := restoreAttrs(path, h); err != nil {
		return err
	}
	if err := os.Chtimes(path, time.Now(), h.ModTime); err != nil {
		return err
	}
	return os.Chmod(path, h.FileInfo().Mode()&(os.ModePerm|os.ModeSticky))
}
