// Copyright (c) 2026, go-filesystems
// SPDX-License-Identifier: BSD-3-Clause

package iso9660

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

// The 2026-12-11 audit: create.go wrapped a file of 4 GiB or more into a
// 32-bit extent length. No test allocates such a file; the size rule is
// checked on the number alone (checkFileLen is what AddFile and layout call).
func TestCheckFileLen(t *testing.T) {
	for _, tc := range []struct {
		n  uint64
		ok bool
	}{
		{0, true},
		{1, true},
		{maxExtentLen, true},
		{maxExtentLen + 1, false},
		{math.MaxUint32, false},
		{math.MaxUint32 + 1, false},
		{1 << 40, false},
	} {
		err := NewBuilder("X").checkFileLen("BIG", tc.n)
		if tc.ok && err != nil {
			t.Errorf("checkFileLen(%d) = %v, want nil", tc.n, err)
		}
		if !tc.ok && !errors.Is(err, ErrTooLarge) {
			t.Errorf("checkFileLen(%d) = %v, want ErrTooLarge", tc.n, err)
		}
	}
	// The largest accepted length must round up to sectors without wrapping.
	if got := sectorsFor(uint32(maxExtentLen)); uint64(got)*sectorSize != maxExtentLen {
		t.Errorf("sectorsFor(maxExtentLen) = %d sectors, wraps", got)
	}
}

func TestBuilderRefusesMoreDirsThanPathTableAddresses(t *testing.T) {
	b := NewBuilder("MANY")
	for i := 0; i <= maxPathTableDirs; i++ { // root + this many > 65535
		if err := b.AddDir(fmt.Sprintf("/D%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.WriteTo(&memImage{}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("WriteTo with %d directories = %v, want ErrTooLarge", maxPathTableDirs+2, err)
	}
}

// The real limits need 4 GiB to reach, so these tests lower them (Builder.lim)
// and check that every field is refused instead of wrapped.
func TestBuilderLowLimits(t *testing.T) {
	data := func(n int) []byte { return make([]byte, n) }
	mk := func(l limits, f func(b *Builder)) error {
		b := NewBuilder("LIM")
		b.lim = l
		f(b)
		return b.WriteTo(&memImage{})
	}
	big := limits{extent: 1 << 20, sectors: 1 << 20, dirs: 100}
	cases := []struct {
		name string
		lim  limits
		add  func(b *Builder)
		want bool // ErrTooLarge expected, from AddFile or WriteTo
	}{
		{"within limits", big, func(b *Builder) { _ = b.AddFile("/D/F", data(10)) }, false},
		{"file over extent at AddFile", limits{extent: 4096, sectors: 1 << 20, dirs: 100},
			func(b *Builder) {
				if err := b.AddFile("/F", data(4096)); err != nil {
					t.Errorf("4096 bytes at the cap: %v", err)
				}
				if err := b.AddFile("/G", data(4097)); !errors.Is(err, ErrTooLarge) {
					t.Errorf("4097 bytes: %v, want ErrTooLarge", err)
				}
			}, false},
		{"file over extent at layout", big, func(b *Builder) {
			_ = b.AddFile("/D/F", data(3000))
			b.lim.extent = 2048
		}, true},
		{"path table over extent", limits{extent: 5, sectors: 1 << 20, dirs: 100}, func(b *Builder) {}, true},
		{"directory over extent", limits{extent: 1000, sectors: 1 << 20, dirs: 100}, func(b *Builder) {}, true},
		{"too many directories", limits{extent: 1 << 20, sectors: 1 << 20, dirs: 2},
			func(b *Builder) { _ = b.AddDir("/A"); _ = b.AddDir("/B") }, true},
		{"dirs exhaust the sectors", limits{extent: 1 << 20, sectors: 20, dirs: 100}, func(b *Builder) {}, true},
		{"file exhausts the sectors", limits{extent: 1 << 20, sectors: 21, dirs: 100},
			func(b *Builder) { _ = b.AddFile("/F", data(10)) }, true},
		{"nested file exhausts the sectors", limits{extent: 1 << 20, sectors: 22, dirs: 100},
			func(b *Builder) { _ = b.AddFile("/D/F", data(10)) }, true},
	}
	// The path-table guard is the first to fire; the directory one would
	// refuse the same image later, so tell them apart by message.
	if err := mk(limits{extent: 5, sectors: 1 << 20, dirs: 100}, func(*Builder) {}); err == nil ||
		!strings.Contains(err.Error(), "path table") {
		t.Errorf("path table over extent: err = %v, want a path table refusal", err)
	}
	for _, tc := range cases {
		err := mk(tc.lim, tc.add)
		if got := errors.Is(err, ErrTooLarge); got != tc.want {
			t.Errorf("%s: err = %v, ErrTooLarge = %v, want %v", tc.name, err, got, tc.want)
		}
		if !tc.want && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
	}
}

func TestBuilderSmallStillWorks(t *testing.T) {
	b := NewBuilder("OK")
	if err := b.AddFile("/A/B.TXT", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	fs, _ := buildImage(t, b)
	got, err := fs.ReadFile("/A/B.TXT")
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
}

type countReads struct {
	r *bytes.Reader
	n int
}

func (c *countReads) ReadAt(p []byte, off int64) (int, error) { c.n++; return c.r.ReadAt(p, off) }

// M3: a CE entry pointing at itself used to be re-read 16 times per record.
func TestCollectSUSPSelfReferencingCE(t *testing.T) {
	img := make([]byte, 4*sectorSize)
	ce := ceEntryBytes(2, 0, 28) // block 2, offset 0, length 28: the CE itself
	copy(img[2*sectorSize:], ce)
	cr := &countReads{r: bytes.NewReader(img)}
	fs := &FS{rs: cr, vol: &Volume{BlockSize: sectorSize}, rr: true}
	out := fs.collectSUSP(ce)
	if cr.n != 1 {
		t.Errorf("self-referencing CE read %d times, want 1", cr.n)
	}
	if len(out) > len(ce)+28 {
		t.Errorf("collected %d bytes from a self-loop", len(out))
	}
}

// M3: without an SP entry the volume is not SUSP and CE is never followed.
func TestRrForIgnoresSystemUseWithoutSP(t *testing.T) {
	ce := ceEntryBytes(2, 0, 28)
	cr := &countReads{r: bytes.NewReader(make([]byte, 4*sectorSize))}
	fs := &FS{rs: cr, vol: &Volume{BlockSize: sectorSize}}
	rec := dirRecord{sysUse: append(nmEntry("x"), ce...)}
	if rr := fs.rrFor(rec); rr.hasName || cr.n != 0 {
		t.Errorf("rrFor on a non-SUSP volume: hasName=%v reads=%d", rr.hasName, cr.n)
	}
}

// L8: names are image-controlled.
func TestSafeName(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"plain.txt", "plain.txt"},
		{"a/b", "a_b"},
		{"../etc/passwd", ".._etc_passwd"},
		{"a\x00b", "a_b"},
		{"..", "FB"},
		{".", "FB"},
		{"", "FB"},
	} {
		if got := safeName(tc.in, "FB"); got != tc.want {
			t.Errorf("safeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// A fallback that is itself a path component must not come back.
	for _, fb := range []string{"", ".", ".."} {
		if got := safeName("..", fb); got != "_" {
			t.Errorf("safeName(.., %q) = %q, want _", fb, got)
		}
	}
	for _, tc := range []struct{ in, want string }{
		{"x", "x"},
	} {
		if got := safeName(tc.in, "FB"); got != tc.want {
			t.Errorf("safeName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// L11: a block size that is not a power of two (or below 512) is corrupt.
func TestOpenRefusesBadBlockSize(t *testing.T) {
	for _, bs := range []uint16{1, 3, 511, 2047, 2049, 65535} {
		img := make([]byte, 20*sectorSize)
		pvd := img[16*sectorSize:]
		pvd[0] = vdTypePrimary
		copy(pvd[1:6], standardID)
		binary.LittleEndian.PutUint16(pvd[128:], bs)
		copy(pvd[156:], buildDirRecord(18, sectorSize, flagDirectory, []byte{0x00}))
		term := img[17*sectorSize:]
		term[0] = vdTypeTerminator
		copy(term[1:6], standardID)
		if _, err := Open(bytes.NewReader(img), int64(len(img))); !errors.Is(err, ErrCorrupt) {
			t.Errorf("block size %d: err = %v, want ErrCorrupt", bs, err)
		}
	}
}

// L8 end to end: a Rock Ridge NM of "../x" is listed and found as ".._x".
func TestListDirSanitisesRockRidgeName(t *testing.T) {
	const rootLBA, fileLBA, total = 18, 19, 20
	img := make([]byte, total*sectorSize)
	pvd := img[16*sectorSize:]
	pvd[0] = vdTypePrimary
	copy(pvd[1:6], standardID)
	binary.LittleEndian.PutUint32(pvd[80:], total)
	binary.LittleEndian.PutUint16(pvd[128:], sectorSize)
	copy(pvd[156:], buildDirRecord(rootLBA, sectorSize, flagDirectory, []byte{0x00}))
	term := img[17*sectorSize:]
	term[0] = vdTypeTerminator
	copy(term[1:6], standardID)
	root := img[rootLBA*sectorSize:]
	pos := 0
	put := func(rec []byte) { copy(root[pos:], rec); pos += len(rec) }
	put(appendSUA(buildDirRecord(rootLBA, sectorSize, flagDirectory, []byte{0x00}), spEntry()))
	put(buildDirRecord(rootLBA, sectorSize, flagDirectory, []byte{0x01}))
	put(appendSUA(buildDirRecord(fileLBA, 4, 0x00, []byte("F.TXT;1")), nmEntry("../x")))
	copy(img[fileLBA*sectorSize:], "body")
	fs, err := Open(bytes.NewReader(img), int64(len(img)))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := fs.ListDir("/")
	if err != nil || len(entries) != 1 || entries[0].Name() != ".._x" {
		t.Fatalf("ListDir = %v, %v; want one entry \".._x\"", entries, err)
	}
	if got, err := fs.ReadFile("/.._x"); err != nil || string(got) != "body" {
		t.Fatalf("ReadFile(/.._x) = %q, %v", got, err)
	}
}
