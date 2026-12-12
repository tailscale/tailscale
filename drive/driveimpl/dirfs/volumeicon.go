// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dirfs

import (
	"bytes"
	"encoding/binary"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/tailscale/xnet/webdav"
	"tailscale.com/drive/driveimpl/shared"
)

const (
	volumeIconPath        = "/.VolumeIcon.icns"
	volumeIconSidecarPath = "/._.VolumeIcon.icns"
	volumeRootSidecarPath = "/._."

	// AppleDouble v2 layout required by macOS webdavfs (4096 bytes).
	adMagic            = 0x00051607
	adVersion          = 0x00020000
	adFinderInfoOffset = 50
	adFinderInfoLength = 3760
	adResourceOffset   = 3810
	adResourceLength   = 286
	adAttrOffset       = 84
	adTotalSize        = 4096
)

// VolumeIcon serves the read-only macOS Finder volume icon and its AppleDouble
// v2 sidecars (/.VolumeIcon.icns, /._., /._.VolumeIcon.icns) for a dirfs.FS.
type VolumeIcon struct {
	defaultIcon     []byte
	rootSidecar     []byte
	iconFileSidecar []byte
	modTime         time.Time
}

// NewVolumeIcon returns a VolumeIcon serving the given .icns bytes, or nil if
// icns is empty.
func NewVolumeIcon(icns []byte) *VolumeIcon {
	if len(icns) == 0 {
		return nil
	}
	return &VolumeIcon{
		defaultIcon:     icns,
		rootSidecar:     encodeCustomIconFlagSidecar(),
		iconFileSidecar: encodeVolumeIconFileSidecar(),
		modTime:         time.Now(),
	}
}

func isCanonicalVolumeIconPath(p string) bool {
	switch p {
	case volumeIconPath, volumeIconSidecarPath, volumeRootSidecarPath:
		return true
	default:
		return false
	}
}

// VolumeIconKey maps rawPath to its canonical volume-icon key
// ("/.VolumeIcon.icns", "/._.", or "/._.VolumeIcon.icns") when rawPath refers
// to a volume icon file at the filesystem root or directly under staticRoot.
func VolumeIconKey(rawPath, staticRoot string) (string, bool) {
	clean := path.Clean("/" + rawPath)
	if isCanonicalVolumeIconPath(clean) {
		return clean, true
	}
	if root := strings.Trim(staticRoot, "/"); root != "" {
		if rest, ok := strings.CutPrefix(clean, "/"+root+"/"); ok {
			if candidate := "/" + rest; isCanonicalVolumeIconPath(candidate) {
				return candidate, true
			}
		}
	}
	return "", false
}

// IsVolumeIconPath reports whether rawPath is one of the three macOS volume
// icon virtual files at the filesystem root or directly under staticRoot.
func IsVolumeIconPath(rawPath, staticRoot string) bool {
	_, ok := VolumeIconKey(rawPath, staticRoot)
	return ok
}

func (v *VolumeIcon) lookup(cleanPath string) ([]byte, bool) {
	switch cleanPath {
	case volumeIconPath:
		return v.defaultIcon, true
	case volumeRootSidecarPath:
		return v.rootSidecar, true
	case volumeIconSidecarPath:
		return v.iconFileSidecar, true
	default:
		return nil, false
	}
}

func (v *VolumeIcon) fileInfo(cleanPath string, size int64) *shared.StaticFileInfo {
	return &shared.StaticFileInfo{
		Named:       path.Base(cleanPath),
		Sized:       size,
		Moded:       0o444,
		BirthedTime: v.modTime,
		ModdedTime:  v.modTime,
		Dir:         false,
	}
}

func (v *VolumeIcon) stat(cleanPath string) (fs.FileInfo, bool) {
	data, ok := v.lookup(cleanPath)
	if !ok {
		return nil, false
	}
	return v.fileInfo(cleanPath, int64(len(data))), true
}

func (v *VolumeIcon) entries() []fs.FileInfo {
	paths := [3]string{volumeIconPath, volumeRootSidecarPath, volumeIconSidecarPath}
	out := make([]fs.FileInfo, 0, len(paths))
	for _, p := range paths {
		if fi, ok := v.stat(p); ok {
			out = append(out, fi)
		}
	}
	return out
}

func (v *VolumeIcon) openRead(cleanPath string) (webdav.File, error) {
	data, ok := v.lookup(cleanPath)
	if !ok {
		return nil, &os.PathError{Op: "open", Path: cleanPath, Err: os.ErrNotExist}
	}
	return &memReadFile{
		r:    bytes.NewReader(data),
		info: v.fileInfo(cleanPath, int64(len(data))),
	}, nil
}

// encodeAppleDoubleSidecar builds a 4096-byte AppleDouble v2 file with the
// macOS ATTR xattr header and blank 286-byte resource fork expected by webdavfs.
func encodeAppleDoubleSidecar(finderInfo [32]byte, debugTag uint32) []byte {
	buf := make([]byte, adTotalSize)

	binary.BigEndian.PutUint32(buf[0:4], adMagic)
	binary.BigEndian.PutUint32(buf[4:8], adVersion)
	copy(buf[8:24], "Mac OS X        ")
	binary.BigEndian.PutUint16(buf[24:26], 2)

	// Entry 1: FinderInfo + ATTR block.
	binary.BigEndian.PutUint32(buf[26:30], 9)
	binary.BigEndian.PutUint32(buf[30:34], adFinderInfoOffset)
	binary.BigEndian.PutUint32(buf[34:38], adFinderInfoLength)

	// Entry 2: Resource Fork.
	binary.BigEndian.PutUint32(buf[38:42], 2)
	binary.BigEndian.PutUint32(buf[42:46], adResourceOffset)
	binary.BigEndian.PutUint32(buf[46:50], adResourceLength)

	copy(buf[adFinderInfoOffset:adFinderInfoOffset+32], finderInfo[:])

	// macOS extended attribute header ("ATTR").
	copy(buf[adAttrOffset:adAttrOffset+4], "ATTR")
	binary.BigEndian.PutUint32(buf[adAttrOffset+4:adAttrOffset+8], debugTag)
	binary.BigEndian.PutUint32(buf[adAttrOffset+8:adAttrOffset+12], adResourceOffset)
	binary.BigEndian.PutUint32(buf[adAttrOffset+12:adAttrOffset+16], adAttrOffset+36)

	// Blank 286-byte Mac Resource Fork stub.
	rsrc := buf[adResourceOffset : adResourceOffset+adResourceLength]
	binary.BigEndian.PutUint32(rsrc[0:4], 256)
	binary.BigEndian.PutUint32(rsrc[4:8], 256)
	binary.BigEndian.PutUint32(rsrc[8:12], 0)
	binary.BigEndian.PutUint32(rsrc[12:16], 30)
	copy(rsrc[16:], "This resource fork intentionally left blank   ")
	binary.BigEndian.PutUint32(rsrc[256:260], 256)
	binary.BigEndian.PutUint32(rsrc[260:264], 256)
	binary.BigEndian.PutUint32(rsrc[264:268], 0)
	binary.BigEndian.PutUint32(rsrc[268:272], 30)
	binary.BigEndian.PutUint16(rsrc[280:282], 28)
	binary.BigEndian.PutUint16(rsrc[282:284], 30)
	binary.BigEndian.PutUint16(rsrc[284:286], 0xffff)

	return buf
}

func encodeCustomIconFlagSidecar() []byte {
	var finderInfo [32]byte
	finderInfo[8] = 0x04 // kHasCustomIcon (0x0400)
	return encodeAppleDoubleSidecar(finderInfo, 42)
}

func encodeVolumeIconFileSidecar() []byte {
	var finderInfo [32]byte
	copy(finderInfo[0:4], "    ")
	copy(finderInfo[4:8], "    ")
	finderInfo[8] = 0x40 // kIsInvisible (0x4000)
	finderInfo[9] = 0x10 // hidden extension (0x0010), matching Finder's .VolumeIcon.icns
	return encodeAppleDoubleSidecar(finderInfo, 41)
}

type memReadFile struct {
	r    *bytes.Reader
	info *shared.StaticFileInfo
}

func (f *memReadFile) Read(p []byte) (int, error)                { return f.r.Read(p) }
func (f *memReadFile) Seek(off int64, whence int) (int64, error) { return f.r.Seek(off, whence) }
func (f *memReadFile) Stat() (fs.FileInfo, error)                { return f.info, nil }
func (f *memReadFile) Close() error                              { return nil }
func (f *memReadFile) Readdir(int) ([]fs.FileInfo, error)        { return nil, os.ErrInvalid }
func (f *memReadFile) Write([]byte) (int, error)                 { return 0, os.ErrPermission }
