// Copyright (c) 2026, go-filesystems
// SPDX-License-Identifier: BSD-3-Clause

package iso9660

import (
	"fmt"
	"io"
	"os"
	"strings"

	filesystem "github.com/go-filesystems/interface"
	"github.com/go-volumes/safeio"
)

// Unix mode type bits used to synthesise a Stat mode (base ISO 9660 carries no
// POSIX permissions; those would come from Rock Ridge).
const (
	sIFDIR          = 0x4000
	sIFREG          = 0x8000
	modeDirDefault  = sIFDIR | 0o555
	modeFileDefault = sIFREG | 0o444
)

// FS is an opened, read-only ISO 9660 filesystem.
type FS struct {
	rs       io.ReaderAt
	size     int64
	vol      *Volume
	root     dirRecord // the directory tree actually traversed
	joliet   bool      // root is the Joliet (UCS-2) tree
	rr       bool      // the primary tree declares SUSP/Rock Ridge (SP entry)
	suspSkip int       // SUSP LEN_SKP: bytes to skip at the start of each System Use Area
	closer   io.Closer
	dirs     dirCache // parsed directories, bounded (see dircache.go)
}

var _ filesystem.Filesystem = (*FS)(nil)

// Open parses the ISO 9660 volume descriptors and returns a read-only handle.
// The caller retains ownership of rs unless it implements io.Closer. Pass
// size = -1 if unknown.
func Open(rs io.ReaderAt, size int64) (*FS, error) {
	vol, err := readVolume(rs)
	if err != nil {
		return nil, err
	}
	fs := &FS{rs: rs, size: size, vol: vol}
	if c, ok := rs.(io.Closer); ok {
		fs.closer = c
	}
	fs.chooseTree()
	return fs, nil
}

// chooseTree selects which directory tree to traverse and how to read names.
// Precedence: a Rock Ridge primary tree (POSIX names/perms/symlinks) wins;
// otherwise a Joliet (UCS-2 long names) tree; otherwise the base primary tree.
func (fs *FS) chooseTree() {
	skip, hasRR := fs.primarySUSP()
	switch {
	case hasRR:
		fs.root, fs.suspSkip, fs.joliet, fs.rr = fs.vol.pvdRoot, skip, false, true
	case fs.vol.hasJoliet:
		fs.root, fs.joliet = fs.vol.jolietRoot, true
	default:
		fs.root = fs.vol.pvdRoot
	}
}

// primarySUSP reads the primary-tree root "." entry and returns its SUSP skip
// and whether Rock Ridge (an SP entry) is present.
func (fs *FS) primarySUSP() (skip int, hasRR bool) {
	entries, err := readDirRecords(fs.rs, fs.vol, fs.vol.pvdRoot, allocCeiling(fs.size))
	if err != nil {
		return 0, false
	}
	for _, e := range entries {
		if len(e.rawName) == 1 && e.rawName[0] == 0x00 { // "." entry
			return detectSUSPSkip(e.sysUse)
		}
	}
	return 0, false
}

// rrFor parses the Rock Ridge attributes of a record, following any SUSP CE
// continuation areas so long names / symlink targets are not truncated.
func (fs *FS) rrFor(rec dirRecord) rrInfo {
	// Without an SP entry in the root "." record the volume does not use
	// SUSP; parsing system-use bytes anyway would follow CE pointers of an
	// image that never declared them.
	if !fs.rr || len(rec.sysUse) <= fs.suspSkip {
		return rrInfo{}
	}
	return parseRockRidge(fs.collectSUSP(rec.sysUse[fs.suspSkip:]))
}

// collectSUSP returns the System Use Area concatenated with every CE
// continuation area it chains to (bounded, to tolerate corrupt images).
func (fs *FS) collectSUSP(sua []byte) []byte {
	out := append([]byte(nil), sua...)
	cur := sua
	type ceKey struct{ block, offset uint32 }
	seen := map[ceKey]bool{}
	for i := 0; i < 16; i++ {
		block, offset, length, found := ceEntry(cur)
		if !found || length == 0 || length > uint32(fs.vol.BlockSize) {
			break
		}
		// A CE that points at itself (or back into the chain) would be
		// re-read 16 times per record.
		if k := (ceKey{block, offset}); seen[k] {
			break
		} else {
			seen[k] = true
		}
		area := make([]byte, length)
		off := int64(block)*int64(fs.vol.BlockSize) + int64(offset)
		if _, err := fs.rs.ReadAt(area, off); err != nil {
			break
		}
		out = append(out, area...)
		cur = area
	}
	return out
}

// effectiveName resolves the display name for a record: the Rock Ridge name
// when present, else the UCS-2 Joliet name when traversing the Joliet tree,
// else the base ISO 9660 name.
func (fs *FS) effectiveName(rec dirRecord) string {
	if rr := fs.rrFor(rec); rr.hasName {
		return rr.name
	}
	if fs.joliet {
		return jolietName(rec.rawName)
	}
	return rec.Name
}

// entryName is the name callers see and look up: effectiveName made safe to
// join to a host path.
func (fs *FS) entryName(rec dirRecord) string {
	return safeName(fs.effectiveName(rec), rec.Name)
}

// safeName makes an image-controlled entry name safe to join to a host path:
// '/' and NUL become '_', and a name that is empty, "." or ".." is replaced by
// the base ISO 9660 name fallback.
func safeName(name, fallback string) string {
	if name == "" || name == "." || name == ".." {
		name = fallback
	}
	if name == "" || name == "." || name == ".." {
		return "_" // the fallback itself can be a path component
	}
	if strings.ContainsAny(name, "/\x00") {
		name = strings.Map(func(r rune) rune {
			if r == '/' || r == 0 {
				return '_'
			}
			return r
		}, name)
	}
	return name
}

// OpenFile opens path read-only and wires it into Open.
func OpenFile(path string) (*FS, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("iso9660: open %s: %w", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("iso9660: stat %s: %w", path, err)
	}
	fs, err := Open(f, st.Size())
	if err != nil {
		f.Close()
		return nil, err
	}
	return fs, nil
}

// Volume returns the decoded Primary Volume Descriptor. Owned by FS.
func (fs *FS) Volume() *Volume { return fs.vol }

// Close releases the backing file handle if FS opened one.
func (fs *FS) Close() error {
	if fs.closer != nil {
		return fs.closer.Close()
	}
	return nil
}

// resolve walks an absolute path from the root, following Rock Ridge symlinks
// (including a final-component symlink). Use resolveNoFollow for lstat-style
// semantics where the final symlink must not be followed.
func (fs *FS) resolve(path string) (dirRecord, error) {
	return fs.resolveFrom(fs.root, splitPath(path), true, safeio.NewSymlinkBudget(0))
}

// resolveNoFollow is like resolve but does not follow a symlink that is the
// final path component (so ReadLink sees the link itself).
func (fs *FS) resolveNoFollow(path string) (dirRecord, error) {
	return fs.resolveFrom(fs.root, splitPath(path), false, safeio.NewSymlinkBudget(0))
}

// resolveFrom walks parts from start. Component matching prefers an exact match
// on the effective (Rock Ridge / Joliet / ISO) name, then case-insensitive
// (base ISO names are uppercased). Intermediate Rock Ridge symlinks are always
// followed; the final one is followed only when followFinal is set.
func (fs *FS) resolveFrom(start dirRecord, parts []string, followFinal bool, budget *safeio.SymlinkBudget) (dirRecord, error) {
	cur := start
	for i, name := range parts {
		if !cur.isDir() {
			return dirRecord{}, fmt.Errorf("%w: %q", ErrNotDirectory, name)
		}
		entries, err := fs.dirRecords(cur)
		if err != nil {
			return dirRecord{}, err
		}
		child, found := dirRecord{}, false
		for _, e := range entries {
			if !e.isSpecial() && fs.entryName(e) == name {
				child, found = e, true
				break
			}
		}
		if !found {
			for _, e := range entries {
				if !e.isSpecial() && strings.EqualFold(fs.entryName(e), name) {
					child, found = e, true
					break
				}
			}
		}
		if !found {
			return dirRecord{}, fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		last := i == len(parts)-1
		if rr := fs.rrFor(child); rr.isSymlink && (!last || followFinal) {
			if err := budget.Follow(); err != nil {
				return dirRecord{}, fmt.Errorf("%w: %w", ErrTooManyLinks, err)
			}
			base := cur // relative target resolves against the containing dir
			if strings.HasPrefix(rr.symlink, "/") {
				base = fs.root
			}
			child, err = fs.resolveFrom(base, splitPath(rr.symlink), true, budget)
			if err != nil {
				return dirRecord{}, err
			}
		}
		cur = child
	}
	return cur, nil
}

// ReadFile returns the full contents of the regular file at path.
func (fs *FS) ReadFile(path string) ([]byte, error) {
	rec, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	return readFile(fs.rs, fs.vol, rec, allocCeiling(fs.size))
}

// ListDir enumerates the directory at path, excluding the "." and ".."
// special entries.
func (fs *FS) ListDir(path string) ([]filesystem.DirEntry, error) {
	rec, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	entries, err := fs.dirRecords(rec)
	if err != nil {
		return nil, err
	}
	out := make([]filesystem.DirEntry, 0, len(entries))
	for _, e := range entries {
		if e.isSpecial() {
			continue
		}
		ftype := uint8(0)
		if e.isDir() {
			ftype = 2 // directory
		}
		out = append(out, filesystem.NewDirEntry(uint64(e.ExtentLBA), fs.entryName(e), ftype))
	}
	return out, nil
}

// Stat resolves path and returns a synthesised mode (type + default perms),
// size and a pseudo-inode (the extent LBA).
func (fs *FS) Stat(path string) (filesystem.Stat, error) {
	rec, err := fs.resolve(path)
	if err != nil {
		return nil, err
	}
	// Prefer the Rock Ridge POSIX mode; otherwise synthesise from the type.
	if rr := fs.rrFor(rec); rr.hasMode {
		return filesystem.NewStat(rr.mode, uint64(rec.Size), uint64(rec.ExtentLBA)), nil
	}
	mode := uint16(modeFileDefault)
	if rec.isDir() {
		mode = modeDirDefault
	}
	return filesystem.NewStat(mode, uint64(rec.Size), uint64(rec.ExtentLBA)), nil
}

// ReadLink returns the target of a Rock Ridge symbolic link. Base ISO 9660
// without Rock Ridge has no symlinks, so ReadLink reports ErrNotSymlink.
//
// SECURITY: the returned target is the raw, UNTRUSTED Rock Ridge SL value from
// the image. It may contain ".." components or an absolute path, so a
// malicious image can point it anywhere. In-driver path resolution
// (resolveFrom) is unaffected — it filters "."/".." and rebases absolute
// targets against the image root, and caps symlink follows with a safeio.SymlinkBudget — so
// the link can never escape the image when traversed through this package.
// Callers that interpret the returned string against the HOST filesystem (for
// example to recreate the link on disk during extraction) MUST sanitise it
// first; otherwise a "../../etc/passwd" or "/etc/passwd" target is a path
// traversal vector.
func (fs *FS) ReadLink(path string) (string, error) {
	rec, err := fs.resolveNoFollow(path)
	if err != nil {
		return "", err
	}
	if rr := fs.rrFor(rec); rr.isSymlink {
		return rr.symlink, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNotSymlink, path)
}

// --- Mutating methods: ISO 9660 is a read-only format. ---

func (fs *FS) WriteFile(string, []byte, os.FileMode) error { return ErrReadOnly }
func (fs *FS) MkDir(string, os.FileMode) error             { return ErrReadOnly }
func (fs *FS) DeleteFile(string) error                     { return ErrReadOnly }
func (fs *FS) DeleteDir(string) error                      { return ErrReadOnly }
func (fs *FS) Rename(string, string) error                 { return ErrReadOnly }

// splitPath normalises an absolute path into its non-empty, non-"." components.
func splitPath(p string) []string {
	out := make([]string, 0, 8)
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." {
			continue
		}
		out = append(out, s)
	}
	return out
}
