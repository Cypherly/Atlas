// Atlas finds direct, unqualified calls in the same Go package without building the target.
package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
)

type Func struct {
	Path, Package, Name string
	Start, End          int
}
type Call struct {
	Path, Package, Name string
	Line                int
}

func main() {
	var paths []string
	if json.NewDecoder(os.Stdin).Decode(&paths) != nil {
		os.Exit(2)
	}
	funcs := []Func{}
	calls := []Call{}
	for _, p := range paths {
		if !strings.HasSuffix(p, ".go") {
			continue
		}
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, p, nil, 0)
		if err != nil {
			continue
		}
		pkg := filepath.Dir(p) + ":" + f.Name.Name
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Recv == nil {
				funcs = append(funcs, Func{p, pkg, fn.Name.Name, fs.Position(fn.Pos()).Line, fs.Position(fn.End()).Line})
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := c.Fun.(*ast.Ident)
				if ok && (id.Obj == nil || id.Obj.Kind == ast.Fun) {
					calls = append(calls, Call{p, pkg, id.Name, fs.Position(id.Pos()).Line})
				}
				return true
			})
		}
	}
	json.NewEncoder(os.Stdout).Encode(struct {
		Functions []Func
		Calls     []Call
	}{funcs, calls})
}
