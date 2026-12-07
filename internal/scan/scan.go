// Package scan finds cryptography that needs post-quantum migration in a
// directory tree: Go source (AST), other languages and configs (patterns),
// and certificates/keys.
package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// Options control a scan.
type Options struct {
	// IncludeVendor also scans vendor/ and node_modules/.
	IncludeVendor bool
	// IncludeTests also scans *_test.go and testdata/.
	IncludeTests bool
	// MaxFileSize skips files larger than this many bytes (0 = 2 MiB).
	MaxFileSize int64
}

// Result is the outcome of a scan.
type Result struct {
	Findings     []finding.Finding
	FilesScanned int
	Errors       []string // files that could not be read or parsed
}

var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, ".idea": true, ".vscode": true,
	"dist": true, "build": true, "target": true, "__pycache__": true, ".venv": true, "venv": true,
}

// Paths scans every path (file or directory).
func Paths(paths []string, opts Options) (*Result, error) {
	if opts.MaxFileSize == 0 {
		opts.MaxFileSize = 2 << 20
	}
	res := &Result{}
	err := Walk(paths, opts, func(path, display string) {
		scanFile(path, display, opts, res)
	}, func(path string, err error) {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", path, err))
	})
	if err != nil {
		return nil, err
	}
	finding.Sort(res.Findings)
	return res, nil
}

// Walk calls fn for every regular file under paths, skipping VCS, build and
// hidden directories (and vendor/testdata unless opts says otherwise).
// display is the path shown to users. onErr receives unreadable entries.
func Walk(paths []string, opts Options, fn func(path, display string), onErr func(path string, err error)) error {
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			fn(root, filepath.ToSlash(root))
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if onErr != nil {
					onErr(path, err)
				}
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if path == root {
					return nil
				}
				if skipDirs[name] || (strings.HasPrefix(name, ".") && name != ".") {
					return filepath.SkipDir
				}
				if !opts.IncludeVendor && (name == "vendor" || name == "node_modules") {
					return filepath.SkipDir
				}
				if !opts.IncludeTests && name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			display := path
			if rel, err := filepath.Rel(root, path); err == nil {
				display = filepath.ToSlash(filepath.Join(filepath.Base(filepath.Clean(root)), rel))
				if filepath.Clean(root) == "." {
					display = filepath.ToSlash(rel)
				}
			}
			fn(path, display)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func scanFile(path, display string, opts Options, res *Result) {
	name := filepath.Base(path)
	var scanner func(string, string) ([]finding.Finding, error)
	switch {
	case strings.HasSuffix(name, ".go"):
		if !opts.IncludeTests && strings.HasSuffix(name, "_test.go") {
			return
		}
		scanner = scanGoFile
	case name == "go.mod":
		scanner = scanGoMod
	case certCandidate(name):
		scanner = scanCertFile
	case patternCandidate(name):
		scanner = scanPatterns
	default:
		return
	}
	if info, err := os.Stat(path); err != nil || info.Size() > opts.MaxFileSize {
		return
	}
	fs, err := scanner(path, display)
	res.FilesScanned++
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", display, err))
		return
	}
	res.Findings = append(res.Findings, fs...)
}
