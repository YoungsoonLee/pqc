// Package fix proposes (and optionally applies) mechanical changes that turn
// on post-quantum protection: TLS settings in Go code, GODEBUG switches,
// nginx and OpenSSH configuration.
//
// Only edits that are safe to make without understanding the program are
// proposed. Replacing RSA or ECDH in application logic needs a design change
// and is left to the user (see `pqc scan`).
package fix

import (
	"bytes"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/YoungsoonLee/pqc/internal/scan"
)

// Edit replaces Old[Start:End] with New.
type Edit struct {
	Start, End int
	New        string
	// Line is the 1-based line the related scan finding points at.
	Line    int
	Rule    string
	Message string
	// Caution describes a prerequisite to check before deploying the change.
	Caution string
}

// FileFix holds all edits for one file.
type FileFix struct {
	Path    string // filesystem path
	Display string // path as shown by `pqc scan`
	Old     []byte
	New     []byte
	Edits   []Edit
	mode    os.FileMode
}

// Result is the outcome of Suggest.
type Result struct {
	Files  []*FileFix
	Errors []string
}

// Count returns the number of edits in all files.
func (r *Result) Count() int {
	n := 0
	for _, f := range r.Files {
		n += len(f.Edits)
	}
	return n
}

// Covers reports whether an edit addresses the finding at display:line.
func (r *Result) Covers(display string, line int) bool {
	for _, f := range r.Files {
		if f.Display != display {
			continue
		}
		for _, e := range f.Edits {
			if e.Line == line {
				return true
			}
		}
	}
	return false
}

const maxFileSize = 2 << 20

// Suggest walks paths and computes fixes without changing anything.
func Suggest(paths []string, opts scan.Options) (*Result, error) {
	res := &Result{}
	err := scan.Walk(paths, opts, func(path, display string) {
		ff, err := suggestFile(path, display, opts)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", display, err))
			return
		}
		if ff != nil {
			res.Files = append(res.Files, ff)
		}
	}, func(path string, err error) {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", path, err))
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Path < res.Files[j].Path })
	return res, nil
}

func suggestFile(path, display string, opts scan.Options) (*FileFix, error) {
	name := filepath.Base(path)
	if strings.HasSuffix(name, "_test.go") && !opts.IncludeTests {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxFileSize {
		return nil, err
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if isBinary(src) {
		return nil, nil
	}

	var edits []Edit
	if strings.HasSuffix(name, ".go") {
		ge, err := goEdits(path, src)
		if err != nil {
			return nil, nil // unparsable Go: leave it alone
		}
		edits = append(edits, ge...)
	}
	edits = append(edits, textEdits(name, src)...)
	if len(edits) == 0 {
		return nil, nil
	}

	edits = dedupe(edits)
	out := apply(src, edits)
	// Never hand back Go code that no longer parses.
	if strings.HasSuffix(name, ".go") {
		if _, err := parser.ParseFile(token.NewFileSet(), path, out, parser.ParseComments); err != nil {
			return nil, fmt.Errorf("proposed fix does not parse, skipped: %v", err)
		}
	}
	return &FileFix{Path: path, Display: display, Old: src, New: out, Edits: edits, mode: info.Mode().Perm()}, nil
}

func isBinary(b []byte) bool {
	if len(b) > 8000 {
		b = b[:8000]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// dedupe sorts edits and drops any that overlap an earlier one.
func dedupe(edits []Edit) []Edit {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].Start < edits[j].Start })
	var out []Edit
	end := -1
	for _, e := range edits {
		if e.Start < end || (e.Start == end && e.Start == e.End && len(out) > 0 && out[len(out)-1].Start == e.Start) {
			continue
		}
		out = append(out, e)
		end = e.End
	}
	return out
}

// apply returns src with sorted, non-overlapping edits applied.
func apply(src []byte, edits []Edit) []byte {
	var b bytes.Buffer
	last := 0
	for _, e := range edits {
		b.Write(src[last:e.Start])
		b.WriteString(e.New)
		last = e.End
	}
	b.Write(src[last:])
	return b.Bytes()
}

// Write saves the fixed file, keeping its permissions. The file is replaced
// atomically so an interrupted run never leaves it half written.
func (f *FileFix) Write() error {
	cur, err := os.ReadFile(f.Path)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, f.Old) {
		return fmt.Errorf("%s changed since it was analyzed; run pqc fix again", f.Display)
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), "."+filepath.Base(f.Path)+".pqcfix-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(f.New); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(f.mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
