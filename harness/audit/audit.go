package audit

// audit.go is the evidence pack: one zip holding everything an engagement
// produced, with a SHA256SUMS manifest so a handover can be checked rather
// than trusted. The gathering lives with the callers (the cmd wiring knows
// where the engagement's stores are); this package knows how a pack is
// written: fixed file set, deterministic manifest, zip on top.

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Entry is one file in the pack: its path inside the zip and its bytes.
type Entry struct {
	Name string
	Data []byte
}

// Pack writes the entries as a zip with a SHA256SUMS manifest covering
// every entry. The manifest is itself in the zip, hashing the files as
// they sit, sorted by name so the same evidence always packs the same way.
// It returns the manifest's text as well, so a caller can show what was
// sealed without reopening the zip.
func Pack(entries []Entry, out string) (string, error) {
	if len(entries) == 0 {
		return "", fmt.Errorf("an evidence pack needs at least one file")
	}
	seen := map[string]bool{}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimPrefix(filepath.ToSlash(e.Name), "./")
		if name == "" || strings.Contains(name, "..") {
			return "", fmt.Errorf("refusing the odd path %q", e.Name)
		}
		if seen[name] {
			return "", fmt.Errorf("two files named %s", name)
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)

	byName := map[string][]byte{}
	for _, e := range entries {
		byName[strings.TrimPrefix(filepath.ToSlash(e.Name), "./")] = e.Data
	}

	var manifest strings.Builder
	for _, name := range names {
		sum := sha256.Sum256(byName[name])
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}

	if dir := filepath.Dir(out); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	zw := zip.NewWriter(tmp)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			tmp.Close()
			return "", err
		}
		if _, err := w.Write(byName[name]); err != nil {
			tmp.Close()
			return "", err
		}
	}
	manifestBytes := []byte(manifest.String())
	mw, err := zw.Create("SHA256SUMS")
	if err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := mw.Write(manifestBytes); err != nil {
		tmp.Close()
		return "", err
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, out); err != nil {
		return "", err
	}
	return manifest.String(), nil
}

// readAll reads one zip entry whole.
func readAll(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var buf strings.Builder
	if _, err := io.Copy(&buf, rc); err != nil {
		return nil, err
	}
	return []byte(buf.String()), nil
}

// Verify reads a pack back and checks every entry against its manifest.
// A handover that cannot be checked is a story, not evidence.
func Verify(path string) (files int, err error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	var manifest []string
	bodies := map[string][]byte{}
	for _, f := range zr.File {
		data, err := readAll(f)
		if err != nil {
			return 0, err
		}
		bodies[f.Name] = data
		if f.Name == "SHA256SUMS" {
			manifest = strings.Split(strings.TrimSpace(string(data)), "\n")
		}
	}
	if len(manifest) == 0 {
		return 0, fmt.Errorf("%s carries no manifest", path)
	}
	for _, line := range manifest {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			return 0, fmt.Errorf("broken manifest line %q", line)
		}
		data, ok := bodies[parts[1]]
		if !ok {
			return 0, fmt.Errorf("the manifest names %s but the pack does not carry it", parts[1])
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != parts[0] {
			return 0, fmt.Errorf("%s does not match its manifest hash", parts[1])
		}
	}
	return len(manifest), nil
}
