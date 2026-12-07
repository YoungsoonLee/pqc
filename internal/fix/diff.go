package fix

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

const contextLines = 3

// block is a run of original lines [a, b] (0-based, inclusive) replaced by newLines.
type block struct {
	a, b     int
	newLines []string
}

// Diff renders the change as a unified diff that `git apply` and `patch -p1`
// accept. Because every edit is known exactly, hunks are built from the edit
// positions rather than by a general diff algorithm.
func (f *FileFix) Diff() string {
	src := string(f.Old)
	starts := lineStarts(src)
	oldLines := splitLines(src)
	lineOf := func(off int) int { return sort.Search(len(starts), func(i int) bool { return starts[i] > off }) - 1 }
	lineEnd := func(i int) int {
		if i+1 < len(starts) {
			return starts[i+1]
		}
		return len(src)
	}

	// Group edits on the same or adjacent lines into blocks, so the diff shows
	// "-a -b +a' +b'" rather than interleaving.
	var blocks []block
	var cur []Edit
	ca, cb := -1, -1
	flush := func() {
		if cur == nil {
			return
		}
		lo, hi := starts[ca], lineEnd(cb)
		var b strings.Builder
		last := lo
		for _, e := range cur {
			b.WriteString(src[last:e.Start])
			b.WriteString(e.New)
			last = e.End
		}
		b.WriteString(src[last:hi])
		blocks = append(blocks, block{a: ca, b: cb, newLines: splitLines(b.String())})
		cur = nil
	}
	for _, e := range f.Edits {
		a, b := lineOf(e.Start), lineOf(max(e.Start, e.End-1))
		if cur != nil && a <= cb+1 { // same or adjacent line: one block
			cur = append(cur, e)
			cb = max(cb, b)
			continue
		}
		flush()
		cur, ca, cb = []Edit{e}, a, b
	}
	flush()

	// A file without a final newline needs git's marker after its last line.
	noEOL := src != "" && !strings.HasSuffix(src, "\n")
	last := len(oldLines) - 1
	const noNL = "\\ No newline at end of file\n"

	path := filepath.ToSlash(filepath.Clean(f.Path))
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", path, path)

	// Merge blocks whose context would overlap into one hunk.
	delta := 0 // new line number minus old line number before the current hunk
	for i := 0; i < len(blocks); {
		j := i
		for j+1 < len(blocks) && blocks[j+1].a-blocks[j].b-1 <= 2*contextLines {
			j++
		}
		start := max(0, blocks[i].a-contextLines)
		end := min(len(oldLines)-1, blocks[j].b+contextLines)

		var body strings.Builder
		oldCount, newCount := 0, 0
		pos := start
		for k := i; k <= j; k++ {
			bl := blocks[k]
			for ; pos < bl.a; pos++ {
				body.WriteString(" " + oldLines[pos] + "\n")
				oldCount++
				newCount++
			}
			for l := bl.a; l <= bl.b; l++ {
				body.WriteString("-" + oldLines[l] + "\n")
				if noEOL && l == last {
					body.WriteString(noNL)
				}
				oldCount++
			}
			for n, l := range bl.newLines {
				body.WriteString("+" + l + "\n")
				if noEOL && bl.b == last && n == len(bl.newLines)-1 {
					body.WriteString(noNL)
				}
				newCount++
			}
			pos = bl.b + 1
		}
		for ; pos <= end; pos++ {
			body.WriteString(" " + oldLines[pos] + "\n")
			if noEOL && pos == last {
				body.WriteString(noNL)
			}
			oldCount++
			newCount++
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", start+1, oldCount, start+1+delta, newCount)
		out.WriteString(body.String())
		delta += newCount - oldCount
		i = j + 1
	}
	return out.String()
}

func lineStarts(s string) []int {
	starts := []int{0}
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' && i+1 < len(s) {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// splitLines splits on "\n" without a trailing empty element.
func splitLines(s string) []string {
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{""}
	}
	return strings.Split(s, "\n")
}
