package recon

// object.go is the engagement object: one directory that holds an
// engagement's authorization, its rules of engagement, and everything the
// run produces under it, the ledger, the findings and the receipt trail.
//
// The bare engagement (anomis engage open) keeps the gate and nothing else;
// its artifacts scatter into the data directory's global locations. anomis
// init instead creates an object under the workspace root, and every tool
// call that runs inside it writes into that directory. One engagement is
// then one directory an operator can hand over, resume tomorrow, or archive
// when the engagement ends, which is the difference between commands and an
// engagement.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anomis/internal/logger"
	"anomis/internal/paths"
)

// objectFile is the record inside an engagement object. It carries the same
// Engagement the scope record does, so resume installs exactly what init
// wrote.
func objectFile(dir string) string {
	return filepath.Join(dir, "engagement.json")
}

// EngagementsRoot is where engagement objects live, under the workspace root.
func EngagementsRoot() string {
	return filepath.Join(paths.WorkspaceRoot(), "engagements")
}

// Create turns an engagement into an object: it validates the target, makes
// the directory, opens the engagement and writes engagement.json. The
// directory name is the target host plus a timestamp, numbered further when
// the same host is engaged twice within the minute.
func Create(e Engagement) (Engagement, error) {
	target := strings.TrimSpace(e.Target)
	if target != "" {
		parsed, err := url.Parse(target)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return Engagement{}, fmt.Errorf("%w: engagement target must be an absolute http(s) url", ErrBadURL)
		}
	}
	if target == "" && len(e.InScope) == 0 {
		return Engagement{}, errors.New("an engagement object needs a target or at least one inscope token")
	}
	host := "engagement"
	if target != "" {
		if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
			host = parsed.Hostname()
		}
	}
	base := slugFor(host, time.Now())
	root := EngagementsRoot()
	dir := filepath.Join(root, base)
	for i := 2; ; i++ {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			break
		}
		dir = filepath.Join(root, fmt.Sprintf("%s-%d", base, i))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Engagement{}, err
	}
	e.Dir = dir
	if err := SetActive(e); err != nil {
		return Engagement{}, err
	}
	stored, ok := Active()
	if !ok {
		return Engagement{}, errors.New("engagement did not stay active after creation")
	}
	writeObject(stored)
	return stored, nil
}

// List reads every engagement object under the root. The record on disk is
// the truth for each; only the Active flag is recomputed, so the listing
// marks the engagement that is open right now.
func List() ([]Engagement, error) {
	root := EngagementsRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	current, hasCurrent := Active()
	var out []Engagement
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		e, err := readObject(filepath.Join(root, entry.Name()))
		if err != nil {
			// A directory that does not carry a record is not an
			// engagement object; skip it rather than fail the listing.
			continue
		}
		e.Active = hasCurrent && current.Dir == e.Dir
		out = append(out, e)
	}
	return out, nil
}

// Resume reopens an engagement object: the record it was created with comes
// back, including its directory, so new artifacts land in the same place.
// The argument is a directory path or a directory name under the root.
func Resume(dir string) (Engagement, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return Engagement{}, errors.New("resume needs the engagement's directory")
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(EngagementsRoot(), dir)
	}
	e, err := readObject(dir)
	if err != nil {
		return Engagement{}, err
	}
	if err := SetActive(e); err != nil {
		return Engagement{}, err
	}
	stored, _ := Active()
	return stored, nil
}

// ReceiptsDir is where receipts are written and read back: the engagement's
// own receipts directory when an engagement object is active, the global
// receipt trail otherwise.
func ReceiptsDir() string {
	if e, ok := Active(); ok && e.Dir != "" {
		return filepath.Join(e.Dir, "receipts")
	}
	return filepath.Join(receiptsBase, "recon", "receipts")
}

// CoverageDir is where the coverage ledger lives: inside the engagement
// object when one is active, in the data directory otherwise.
func CoverageDir() string {
	if e, ok := Active(); ok && e.Dir != "" {
		return filepath.Join(e.Dir, "coverage")
	}
	return filepath.Join(paths.DataDir(), "coverage")
}

// FindingsDir is where findings are stored: inside the engagement object
// when one is active, in the data directory otherwise.
func FindingsDir() string {
	if e, ok := Active(); ok && e.Dir != "" {
		return filepath.Join(e.Dir, "findings")
	}
	return filepath.Join(paths.DataDir(), "findings")
}

// readObject loads and sanity-checks one engagement record.
func readObject(dir string) (Engagement, error) {
	data, err := os.ReadFile(objectFile(dir))
	if err != nil {
		return Engagement{}, fmt.Errorf("%s is not an engagement object: %w", dir, err)
	}
	var e Engagement
	if err := json.Unmarshal(data, &e); err != nil {
		return Engagement{}, fmt.Errorf("%s holds a broken engagement record: %w", dir, err)
	}
	if e.Dir == "" {
		e.Dir = dir
	}
	return e, nil
}

// writeObject records the engagement inside its own object. Failure is a
// log, never a refusal: the authorization already lives in the scope
// record, the copy here is what makes the object self-contained.
func writeObject(e Engagement) {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		logger.Warn("recon: engagement record not written: " + err.Error())
		return
	}
	if err := writeAtomic(objectFile(e.Dir), data); err != nil {
		logger.Warn("recon: engagement record not written: " + err.Error())
	}
}

// writeAtomic writes a file so a crash mid-write can never leave a partial
// record: temp file, fsync, rename.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// slugFor builds the directory base name: the host, flattened to
// alphanumerics, plus a minute-resolution timestamp so two engagements
// against one target stay apart.
func slugFor(host string, when time.Time) string {
	var b strings.Builder
	for _, r := range strings.ToLower(host) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		name = "engagement"
	}
	return name + "-" + when.UTC().Format("20060102-1504")
}
