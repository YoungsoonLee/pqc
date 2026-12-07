// Package scan finds cryptography that needs post-quantum migration in a
// directory tree: Go source (AST), other languages and configs (patterns),
// and certificates/keys.
package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/finding"
)

// Options control a scan.
type Options struct {
	// IncludeVendor also scans vendor/ and node_modules/.
	IncludeVendor bool
	// IncludeTests also scans test code and fixtures (see IsTestDir, IsTestFile).
	IncludeTests bool
	// MaxFileSize skips files larger than this many bytes (0 = 2 MiB).
	MaxFileSize int64
	// Exclude skips files and directories matching any of these patterns
	// (see Excluded).
	Exclude []string
}

// Result is the outcome of a scan.
type Result struct {
	Findings     []finding.Finding
	FilesScanned int
	Errors       []string // files that could not be read or parsed
	// Skipped counts test directories and files left out (IncludeTests=false).
	Skipped WalkStats
}

// WalkStats reports what Walk skipped.
type WalkStats struct {
	TestDirs  int `json:"test_dirs"`
	TestFiles int `json:"test_files"`
	// Excluded counts directories and files matched by Options.Exclude.
	Excluded int `json:"excluded"`
}

// Excluded reports whether a path matches one of the patterns. A pattern
// (path.Match syntax) matches either the base name ("examples", "*.pb.go")
// or the whole slash-separated path as displayed ("internal/gen/*").
func Excluded(display string, patterns []string) bool {
	display = strings.TrimPrefix(display, "./")
	base := path.Base(display)
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimPrefix(filepath.ToSlash(p), "./"), "/")
		if p == "" {
			continue
		}
		if ok, _ := path.Match(p, base); ok {
			return true
		}
		if ok, _ := path.Match(p, display); ok {
			return true
		}
	}
	return false
}

// Test directory names used across ecosystems (Go, Java/Maven, JS, Python, Ruby).
var testDirNames = map[string]bool{
	"test": true, "tests": true, "testing": true, "testdata": true, "spec": true, "specs": true,
	"__tests__": true, "__mocks__": true, "__fixtures__": true, "fixtures": true, "fixture": true,
	"e2e": true, "mocks": true,
}

// IsTestDir reports whether a directory name looks like test code or fixtures,
// e.g. "test", "__tests__", "test-fixtures", "integration_tests".
func IsTestDir(name string) bool {
	n := strings.ToLower(name)
	if testDirNames[n] {
		return true
	}
	for _, p := range []string{"test-", "test_", "tests-", "tests_"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	for _, s := range []string{"-test", "_test", "-tests", "_tests", "-fixtures", "_fixtures"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// IsTestFile reports whether a file name follows a test naming convention.
func IsTestFile(name string) bool {
	n := strings.ToLower(name)
	ext := filepath.Ext(n)
	stem := strings.TrimSuffix(n, ext)
	switch ext {
	case ".go":
		return strings.HasSuffix(stem, "_test")
	case ".py":
		return strings.HasPrefix(stem, "test_") || strings.HasSuffix(stem, "_test") || stem == "conftest"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return strings.HasSuffix(stem, ".test") || strings.HasSuffix(stem, ".spec")
	case ".rb":
		return strings.HasSuffix(stem, "_spec") || strings.HasSuffix(stem, "_test")
	case ".java", ".kt", ".scala", ".groovy":
		orig := strings.TrimSuffix(name, filepath.Ext(name)) // case-sensitive: FooTest, FooTests, FooIT
		return strings.HasSuffix(orig, "Test") || strings.HasSuffix(orig, "Tests") || strings.HasSuffix(orig, "IT")
	}
	return false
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
	stats, err := Walk(paths, opts, func(path, display string) {
		scanFile(path, display, opts, res)
	}, func(path string, err error) {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", path, err))
	})
	if err != nil {
		return nil, err
	}
	res.Skipped = stats
	finding.Sort(res.Findings)
	return res, nil
}

// Walk calls fn for every regular file under paths, skipping VCS, build and
// hidden directories, plus vendored and test code unless opts says otherwise.
// A file named explicitly in paths is always visited.
// display is the cleaned, slash-separated path shown to users. onErr receives unreadable entries.
func Walk(paths []string, opts Options, fn func(path, display string), onErr func(path string, err error)) (WalkStats, error) {
	var stats WalkStats
	for _, root := range paths {
		info, err := os.Stat(root)
		if err != nil {
			return stats, err
		}
		if !info.IsDir() {
			fn(root, filepath.ToSlash(filepath.Clean(root)))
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
			display := filepath.ToSlash(filepath.Clean(path))
			if d.IsDir() {
				if path == root {
					return nil
				}
				if Excluded(display, opts.Exclude) {
					stats.Excluded++
					return filepath.SkipDir
				}
				if skipDirs[name] || (strings.HasPrefix(name, ".") && name != ".") {
					return filepath.SkipDir
				}
				if !opts.IncludeVendor && (name == "vendor" || name == "node_modules") {
					return filepath.SkipDir
				}
				if !opts.IncludeTests && IsTestDir(name) {
					stats.TestDirs++
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if Excluded(display, opts.Exclude) {
				stats.Excluded++
				return nil
			}
			if !opts.IncludeTests && IsTestFile(name) {
				stats.TestFiles++
				return nil
			}
			// Show the path as given (relative to the working directory when the
			// root is relative), so it is clickable and valid in SARIF.
			fn(path, display)
			return nil
		})
		if err != nil {
			return stats, err
		}
	}
	return stats, nil
}

func scanFile(path, display string, opts Options, res *Result) {
	name := filepath.Base(path)
	var scanner func(string, string) ([]finding.Finding, error)
	switch {
	case strings.HasSuffix(name, ".go"):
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
