package fix

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// goEdits fixes crypto/tls configuration that disables PQC key exchange.
func goEdits(path string, src []byte) ([]Edit, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	tlsName := ""
	for _, imp := range file.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == "crypto/tls" {
			tlsName = "tls"
			if imp.Name != nil {
				tlsName = imp.Name.Name
			}
		}
	}
	if tlsName == "" || tlsName == "_" || tlsName == "." {
		return nil, nil
	}

	var edits []Edit
	check := func(field string, val ast.Expr) {
		switch field {
		case "CurvePreferences":
			if e, ok := curvePrefsEdit(fset, src, tlsName, val); ok {
				edits = append(edits, e)
			}
		case "MaxVersion":
			if e, ok := maxVersionEdit(fset, tlsName, val); ok {
				edits = append(edits, e)
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			if k, ok := n.Key.(*ast.Ident); ok {
				check(k.Name, n.Value)
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok {
						check(sel.Sel.Name, n.Rhs[i])
					}
				}
			}
		}
		return true
	})
	return edits, nil
}

func isTLSSel(e ast.Expr, tlsName string) (*ast.SelectorExpr, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	id, ok := sel.X.(*ast.Ident)
	return sel, ok && id.Name == tlsName
}

// curvePrefsEdit puts X25519MLKEM768 first in a literal curve list that has no
// PQC group. The existing order of the other groups is kept.
func curvePrefsEdit(fset *token.FileSet, src []byte, tlsName string, val ast.Expr) (Edit, bool) {
	lit, ok := val.(*ast.CompositeLit)
	if !ok {
		return Edit{}, false
	}
	for _, e := range lit.Elts {
		if sel, ok := isTLSSel(e, tlsName); ok && strings.Contains(sel.Sel.Name, "MLKEM") {
			return Edit{}, false
		}
	}
	group := tlsName + ".X25519MLKEM768"
	lbrace := fset.Position(lit.Lbrace)
	e := Edit{
		Line:    fset.Position(val.Pos()).Line,
		Rule:    "go-curve-preferences",
		Message: "put " + group + " first in tls.Config.CurvePreferences",
	}
	switch {
	case len(lit.Elts) == 0:
		e.Start, e.New = lbrace.Offset+1, group
	case fset.Position(lit.Elts[0].Pos()).Line == lbrace.Line:
		e.Start, e.New = lbrace.Offset+1, group+", "
	default:
		// Multi-line literal: insert a new line with the same indentation.
		first := fset.Position(lit.Elts[0].Pos()).Offset
		ls := lineStart(src, first)
		indent := string(src[ls:first])
		if strings.TrimSpace(indent) != "" {
			e.Start, e.New = first, group+", "
		} else {
			e.Start, e.New = ls, indent+group+",\n"
		}
	}
	e.End = e.Start
	return e, true
}

// maxVersionEdit raises a MaxVersion below TLS 1.3, which PQC key exchange requires.
func maxVersionEdit(fset *token.FileSet, tlsName string, val ast.Expr) (Edit, bool) {
	sel, ok := isTLSSel(val, tlsName)
	if !ok {
		return Edit{}, false
	}
	switch sel.Sel.Name {
	case "VersionTLS10", "VersionTLS11", "VersionTLS12", "VersionSSL30":
	default:
		return Edit{}, false
	}
	return Edit{
		Start:   fset.Position(sel.Sel.Pos()).Offset,
		End:     fset.Position(sel.Sel.End()).Offset,
		New:     "VersionTLS13",
		Line:    fset.Position(val.Pos()).Line,
		Rule:    "go-max-version",
		Message: "raise tls.Config.MaxVersion to TLS 1.3",
		Caution: "Peers that only speak TLS 1.2 still work (MaxVersion is an upper bound), but check MinVersion and any pinned cipher suites.",
	}, true
}

func lineStart(src []byte, off int) int {
	for off > 0 && src[off-1] != '\n' {
		off--
	}
	return off
}
