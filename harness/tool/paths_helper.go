package tool

import (
	"os"
	"path/filepath"
	"strings"
)

// ResolvePath returns the absolute path, following symlinks.
func ResolvePath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(cwd, p), nil
}

// ResolvePathFrom resolves a path against an explicit base directory, falling
// back to the process working directory.
func ResolvePathFrom(base, p string) (string, error) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), nil
	}
	root := strings.TrimSpace(base)
	if root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		root = cwd
	}
	return filepath.Join(root, p), nil
}
