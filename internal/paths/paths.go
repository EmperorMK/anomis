// Package paths resolves Anomis's on-disk locations.
//
// The layout is fixed: $HOME/.config/anomis for config, the encrypted credential
// store, sessions, memory, skills, and the log; $HOME/anomis/workspace as the
// default workspace root. ANOMIS_HOME overrides the data directory.
//
// XDG_CONFIG_HOME is a config read candidate only, never a write target. It is
// routinely set to unrelated directories, so honouring it for writes would
// silently relocate a live install's data.
package paths

import (
	"os"
	"path/filepath"
)

// AppName is the product name, used in user-facing text.
const AppName = "Anomis"

// DirName is the on-disk directory name. It is lowercase by convention, so it is
// kept separate from AppName: joining AppName would create ".config/Anomis".
const DirName = "anomis"

// DataDir returns the directory holding config, secrets, sessions, and logs.
func DataDir() string {
	if override := os.Getenv("ANOMIS_HOME"); override != "" {
		return override
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".config", DirName)
}

// DefaultWorkspaceRoot returns the fallback workspace root, derived from the
// installed binary's parent directory when it is unambiguous.
func DefaultWorkspaceRoot() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "workspace"
	}
	return filepath.Join(home, DirName, "workspace")
}

// WorkspaceRoot is where operator-facing objects live: engagement objects
// with their rules of engagement, findings and receipts. ANOMIS_WORKSPACE
// overrides it so tests and second installs stay hermetic; the fallback is
// the default derived from the binary's home.
func WorkspaceRoot() string {
	if override := os.Getenv("ANOMIS_WORKSPACE"); override != "" {
		return override
	}
	return DefaultWorkspaceRoot()
}

// FilesDir is where Telegram uploads land: photos, documents, voice notes.
//
// It used to be /tmp/anomis-uploads, and /tmp is wiped on reboot, so saved
// documents silently vanished along with every extraction done from them. It
// then moved to <repo>/files, which put user uploads inside the source tree
// the bot is forbidden to write to. Production pins ANOMIS_FILES_DIR to
// /workspace/anomis/files, which is data, not source, and the override is what
// tests use to stay hermetic. The exe-anchored fallback below is for shell
// and dev use only, and must never become the live bot's location again.
func FilesDir() string {
	if override := os.Getenv("ANOMIS_FILES_DIR"); override != "" {
		return override
	}
	if exe, err := os.Executable(); err == nil {
		if dir := filepath.Dir(exe); filepath.Base(dir) == "bin" {
			return filepath.Join(filepath.Dir(dir), "files")
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	return filepath.Join(cwd, "files")
}

// ConfigFile is the one place config.json is read from and written to.
//
// There is exactly one, and it is anchored to the data directory rather than to
// the environment or the working directory. The previous candidate list ended in
// "./anomis.json", so the same binary read a different file depending on where it
// was launched from: the bot runs with its working directory pinned to the repo
// and a shell run read whatever sat next to it. Nothing warned, because reading a
// file that does not exist is not an error.
func ConfigFile() string { return filepath.Join(DataDir(), "config.json") }

// LegacyConfigCandidates are the pre-consolidation read locations, in the order
// they used to win.
//
// They are consulted **only when ANOMIS_HOME is unset**. Once it is set, the data
// directory is the whole truth: that is what the variable means, and honouring
// the fallbacks anyway made ANOMIS_HOME a partial override rather than a switch.
// The concrete failure: with ANOMIS_HOME pointing at a scratch directory,
// $HOME/.config/anomis/config.json still resolved and won, so a process meant to be
// isolated read the live install's providers anyway. A test hit it, and so would
// anyone running a second install beside their first.
//
// Kept for an install that has not been moved. XDG_CONFIG_HOME is here for the
// same reason: it is routinely set to unrelated directories, so honouring it for
// writes would silently relocate a live install's data.
func LegacyConfigCandidates() []string {
	if os.Getenv("ANOMIS_HOME") != "" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	candidates := make([]string, 0, 3)
	if base := os.Getenv("XDG_CONFIG_HOME"); base != "" {
		candidates = append(candidates, filepath.Join(base, DirName, "config.json"))
	}
	return append(candidates, filepath.Join(home, ".config", DirName, "config.json"), "./"+DirName+".json")
}

// ConfigCandidates returns every location config.json may be read from, canonical
// path first.
//
// Prefer ConfigFile for anything that writes or reports a location. This exists
// so loadFile can migrate a file written before the path was fixed.
func ConfigCandidates() []string {
	return append([]string{ConfigFile()}, LegacyConfigCandidates()...)
}
