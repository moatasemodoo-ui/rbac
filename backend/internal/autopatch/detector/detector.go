package detector

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
)

type Finding struct {
	ID       string `json:"id"`
	Line     int    `json:"line"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
}

func Detect(src string) ([]Finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "input.go", src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}

	var findings []Finding
	add := func(id string, pos token.Pos, msg string) {
		findings = append(findings, Finding{
			ID:       id,
			Line:     fset.Position(pos).Line,
			Message:  msg,
			Severity: "high",
		})
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			checkCall(node, add)
		case *ast.CompositeLit:
			checkCompositeLit(node, add)
		}
		return true
	})
	return findings, nil
}

var sqlMethods = map[string]bool{
	"Query": true, "QueryRow": true, "Exec": true,
}

func checkCall(call *ast.CallExpr, add func(id string, pos token.Pos, msg string)) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return
	}
	pkg, _ := sel.X.(*ast.Ident)

	// 1. SQL injection (موجودة أصلًا).
	if sqlMethods[sel.Sel.Name] && len(call.Args) > 0 {
		if isStringConcat(call.Args[0]) || isSprintf(call.Args[0]) {
			add("SQLInjection", call.Pos(),
				"SQL query built by concatenating user input; use a ? placeholder instead")
		}
		return
	}

	// 2. Command injection: exec.Command بوسيط ليس نصًا ثابتًا.
	if pkg != nil && pkg.Name == "exec" &&
		(sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
		for _, arg := range call.Args {
			if _, isLit := arg.(*ast.BasicLit); !isLit {
				add("CommandInjection", call.Pos(),
					"exec.Command called with non-literal input; use a fixed allow-list of commands")
				return
			}
		}
		return
	}

	// 3. Path traversal: os.ReadFile بمسار مبني بعلامة +.
	if pkg != nil && pkg.Name == "os" &&
		(sel.Sel.Name == "ReadFile" || sel.Sel.Name == "Open" || sel.Sel.Name == "OpenFile") &&
		len(call.Args) > 0 && isStringConcat(call.Args[0]) {
		add("PathTraversal", call.Pos(),
			"file path built by concatenating user input; check the result stays inside the allowed directory")
		return
	}

	// 4. Weak crypto: md5.New أو sha1.New أو math/rand.
	if pkg != nil && (pkg.Name == "md5" || pkg.Name == "sha1") && sel.Sel.Name == "New" {
		add("WeakCrypto", call.Pos(),
			"md5/sha1 is broken for passwords and tokens; use bcrypt / crypto/rand")
		return
	}
	if pkg != nil && pkg.Name == "rand" {
		switch sel.Sel.Name {
		case "Intn", "Int", "Int63", "Seed", "Float64":
			add("WeakCrypto", call.Pos(),
				"math/rand is predictable; use crypto/rand for secrets and tokens")
		}
		return
	}
}

func isStringConcat(e ast.Expr) bool {
	bin, ok := e.(*ast.BinaryExpr)
	return ok && bin.Op == token.ADD
}
func isSprintf(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "fmt" && sel.Sel.Name == "Sprintf"
}

func checkCompositeLit(lit *ast.CompositeLit, add func(id string, pos token.Pos, msg string)) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "InsecureSkipVerify" {
			continue
		}
		if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
			add("InsecureTLS", lit.Pos(),
				"InsecureSkipVerify: true accepts any certificate; remove it")
		}
	}
}

// Has reports whether findings contain a finding with the given ID.
func Has(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.ID == id {
			return true
		}
	}
	return false
}
