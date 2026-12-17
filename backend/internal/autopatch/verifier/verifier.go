package verifier

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"secplatform/internal/autopatch/detector"
	"strings"
)

// Signature is the public shape of one function or type: what callers see.
type Signature struct {
	Kind      string
	Name      string
	Params    string
	Results   string
	BodyLines int
}

// Parse parses Go source into an AST. A parse error means broken code.
func Parse(src string) (*ast.File, *token.FileSet, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "input.go", src, parser.ParseComments)
	if err != nil {
		return nil, nil, fmt.Errorf("parse: %w", err)
	}
	return f, fset, nil
}

// Signatures extracts the package name plus every func and type signature.
func Signatures(f *ast.File, fset *token.FileSet) (string, map[string]Signature) {
	sigs := make(map[string]Signature)
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			bodyLines := 0
			if d.Body != nil {
				bodyLines = fset.Position(d.Body.End()).Line - fset.Position(d.Body.Pos()).Line
			}
			sigs["func "+d.Name.Name] = Signature{
				Kind:      "func",
				Name:      d.Name.Name,
				Params:    fieldListString(fset, d.Type.Params),
				Results:   fieldListString(fset, d.Type.Results),
				BodyLines: bodyLines,
			}
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				sigs["type "+ts.Name.Name] = Signature{
					Kind:   "type",
					Name:   ts.Name.Name,
					Params: exprString(fset, ts.Type),
				}
			}
		}
	}
	return f.Name.Name, sigs
}

func fieldListString(fset *token.FileSet, fl *ast.FieldList) string {
	if fl == nil {
		return ""
	}
	var parts []string
	for _, field := range fl.List {
		t := exprString(fset, field.Type)
		if len(field.Names) == 0 {
			parts = append(parts, t)
			continue
		}
		for _, name := range field.Names {
			parts = append(parts, name.Name+" "+t)
		}
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func exprString(fset *token.FileSet, e ast.Expr) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, e); err != nil {
		return fmt.Sprintf("%T", e)
	}
	return buf.String()
}

// Verify returns nil only if the patch is safe to show to the user.
func Verify(original, patched, findingID string) error {
	origFile, origFset, err := Parse(original)
	if err != nil {
		return fmt.Errorf("original code does not parse: %w", err)
	}
	patchedFile, patchedFset, err := Parse(patched)
	if err != nil {
		return fmt.Errorf("patched code does not parse (broken patch): %w", err)
	}

	origPkg, origSigs := Signatures(origFile, origFset)
	patchedPkg, patchedSigs := Signatures(patchedFile, patchedFset)

	if origPkg != patchedPkg {
		return fmt.Errorf("package name changed: %q -> %q", origPkg, patchedPkg)
	}
	for key, orig := range origSigs {
		after, ok := patchedSigs[key]
		if !ok {
			return fmt.Errorf("signature deleted: %s %s", orig.Kind, orig.Name)
		}
		if orig.Params != after.Params || orig.Results != after.Results {
			return fmt.Errorf("signature changed: %s %s: %s%s -> %s%s",
				orig.Kind, orig.Name, orig.Params, orig.Results, after.Params, after.Results)
		}
		if orig.Kind == "func" && orig.BodyLines >= 3 && after.BodyLines <= 1 {
			return fmt.Errorf("function %s was emptied (%d lines -> %d lines)",
				orig.Name, orig.BodyLines, after.BodyLines)
		}
	}

	origImports := importPaths(origFile)
	for p := range importPaths(patchedFile) {
		if origImports[p] {
			continue
		}
		if p == "os/exec" || p == "unsafe" || p == "syscall" {
			return fmt.Errorf("patch adds suspicious import %q", p)
		}
		// استيراد خارجي: أول جزء من المسار فيه نقطة، مثل golang.org/x/crypto/bcrypt
		first := p
		if i := strings.Index(p, "/"); i >= 0 {
			first = p[:i]
		}
		if strings.Contains(first, ".") {
			return fmt.Errorf("patch adds external import %q; standard library only", p)
		}
	}
	if err := checkUnusedImports(origFile, patchedFile); err != nil {
		return err
	}

	findings, err := detector.Detect(patched)
	if err != nil {
		return fmt.Errorf("could not re-check patched code: %w", err)
	}
	if findingID != "" {
		if detector.Has(findings, findingID) {
			return fmt.Errorf("finding %s is still present after the patch", findingID)
		}
	} else if len(findings) > 0 {
		parts := make([]string, 0, len(findings))
		for _, f := range findings {
			parts = append(parts, fmt.Sprintf("%s at line %d: %s", f.ID, f.Line, f.Message))
		}
		return fmt.Errorf("%d finding(s) still present after the patch: %s", len(findings), strings.Join(parts, "; "))
	}
	return nil
}

func importPaths(f *ast.File) map[string]bool {
	out := make(map[string]bool)
	for _, imp := range f.Imports {
		out[strings.Trim(imp.Path.Value, `"`)] = true
	}
	return out
}

// checkUnusedImports يرفض إصلاحاً يترك استيراداً غير مستخدم لم يكن كذلك أصلاً،
// لأن الملف عندها لا يترجم رغم أنه يبدو سليماً.
func checkUnusedImports(origFile, patchedFile *ast.File) error {
	origUnused := unusedImports(origFile)
	for path := range unusedImports(patchedFile) {
		if !origUnused[path] {
			return fmt.Errorf("patch leaves unused import %q; the file would not compile", path)
		}
	}
	return nil
}

func unusedImports(f *ast.File) map[string]bool {
	used := make(map[string]bool)
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if ident, ok := sel.X.(*ast.Ident); ok {
			used[ident.Name] = true
		}
		return true
	})
	unused := make(map[string]bool)
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, "\"")
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		}
		if name == "_" || name == "." {
			continue
		}
		if name == "" {
			name = path
			if i := strings.LastIndex(path, "/"); i >= 0 {
				name = path[i+1:]
			}
		}
		if !used[name] {
			unused[path] = true
		}
	}
	return unused
}
