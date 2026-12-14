// SPDX-License-Identifier: GPL-3.0-or-later
package snapshot

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
)

func TestVerifyV1(t *testing.T) {
	const full = "idroid-v1/iPhone14,7/24B156/full=true"
	const data = "idroid-v1/iPhone14,7/24B156/full=false"
	const password = "test-only"
	dir := t.TempDir()
	payload := make([]byte, 2*chunk+11)
	rand.Read(payload)
	if err := os.WriteFile(filepath.Join(dir, "file"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	for _, key := range []string{full, data} {
		buf.Reset()
		if err := Export(dir, key, password, &buf); err != nil {
			t.Fatal(err)
		}
		// A document provider need not support seeking, or fill each read.
		isFull, n, err := Verify(iotest.HalfReader(bytes.NewReader(buf.Bytes())), password, full, data)
		if err != nil || isFull != (key == full) || n != int64(len(payload)) {
			t.Fatalf("wrong verification result: %t %d %v", isFull, n, err)
		}
	}
	b := buf.Bytes()
	tampered := bytes.Clone(b)
	tampered[chunk+60] ^= 1
	for _, test := range []struct {
		input       []byte
		pw, dataKey string
		want        error
	}{
		{b, "incorrect", data, ErrAuthentication},
		{b, password, "other firmware", ErrAuthentication},
		{b[:7], password, data, invalid},
		{b[:50], password, data, invalid},
		{b[:len(b)-20], password, data, invalid},
		{b[:len(b)-1], password, data, invalid},
		{tampered, password, data, invalid},
		{append(bytes.Clone(b), 0), password, data, invalid},
	} {
		isFull, n, err := Verify(bytes.NewReader(test.input), test.pw, full, test.dataKey)
		if !errors.Is(err, test.want) || isFull || n != 0 {
			t.Fatalf("bad archive returned %t %d %v, want %v", isFull, n, err, test.want)
		}
	}
	// Do not treat a provider error after the end marker as a clean EOF.
	if _, _, err := Verify(io.MultiReader(bytes.NewReader(b), iotest.ErrReader(io.ErrUnexpectedEOF)), password, full, data); err == nil {
		t.Fatal("accepted provider error")
	}
}

func TestSnapshot(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "src")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(src, 0700))
	data := make([]byte, 2*chunk+79)
	rand.Read(data)
	must(os.WriteFile(filepath.Join(src, "app"), data, 0700))
	var buf bytes.Buffer
	must(Export(src, "phone/data", "secret", &buf))
	dst := filepath.Join(d, "out")
	must(Import(dst, "phone/data", "secret", bytes.NewReader(buf.Bytes())))
	clone := filepath.Join(d, "clone")
	must(Clone(dst, clone))
	must(os.WriteFile(filepath.Join(src, "app"), nil, 0600))
	for _, p := range []string{dst, clone} {
		got, err := os.ReadFile(filepath.Join(p, "app"))
		must(err)
		if !bytes.Equal(got, data) {
			t.Fatal("data changed")
		}
	}
	for _, test := range []struct {
		key, pw string
		n       int
	}{{"phone/data", "bad", 0}, {"watch/data", "secret", 0}, {"phone/data", "secret", 1}, {"phone/data", "secret", 20}, {"phone/data", "secret", 1000}} {
		if Import(filepath.Join(t.TempDir(), "new"), test.key, test.pw, bytes.NewReader(buf.Bytes()[:buf.Len()-test.n])) == nil {
			t.Fatal("accepted invalid archive")
		}
	}
}

func TestTamperedOrExtended(t *testing.T) {
	src := t.TempDir()
	var b bytes.Buffer
	if err := Export(src, "phone/data", "password", &b); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(b.Bytes())
	tampered[22] ^= 1
	for _, bad := range [][]byte{tampered, append(bytes.Clone(b.Bytes()), 1)} {
		if err := Import(filepath.Join(t.TempDir(), "stage"), "phone/data", "password", bytes.NewReader(bad)); err == nil {
			t.Fatal("accepted modified backup")
		}
	}
}

func TestUnsafePaths(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "alias/file", "file"} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range []*tar.Header{{Name: ".", Typeflag: tar.TypeDir}, {Name: "alias", Typeflag: tar.TypeSymlink, Linkname: ".."}, {Name: "file", Typeflag: tar.TypeReg}, {Name: name, Typeflag: tar.TypeReg}} {
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		w.Close()
		if unpack(filepath.Join(t.TempDir(), "stage"), &b) == nil {
			t.Fatal(name)
		}
	}
}
