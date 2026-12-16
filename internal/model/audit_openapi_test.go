package model

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// auditEventConstants returns every EventType constant value declared in the
// model package (non-test files).
func auditEventConstants(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)

	var out []string
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					typed := false
					if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "EventType" {
						typed = true
					}
					for _, v := range vs.Values {
						// Untyped form: EventX = EventType("x").
						if call, ok := v.(*ast.CallExpr); ok {
							if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "EventType" && len(call.Args) == 1 {
								v = call.Args[0]
								typed = true
							}
						}
						if !typed {
							continue
						}
						lit, ok := v.(*ast.BasicLit)
						require.True(t, ok, "EventType constant must be a string literal")
						s, err := strconv.Unquote(lit.Value)
						require.NoError(t, err)
						out = append(out, s)
					}
				}
			}
		}
	}
	require.NotEmpty(t, out)
	return out
}

// TestAuditEventTypes_OpenAPIEnums_ContainEveryConstant fails when an EventType
// constant in the model package is missing from an event_type enum in docs/api/openapi.yaml
// (the AuditEntry schema and the listAudit event_type filter parameter).
func TestAuditEventTypes_OpenAPIEnums_ContainEveryConstant(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/openapi.yaml")
	require.NoError(t, err)

	// Match "enum: [A, B, ...]" lines that directly follow an event_type definition.
	re := regexp.MustCompile(`(?m)event_type:\s*\n\s+type: string\s*\n\s+enum: \[([^\]]*)\]|name: event_type\n(?:.*\n){1,6}?\s+enum: \[([^\]]*)\]`)
	matches := re.FindAllStringSubmatch(string(raw), -1)
	require.Len(t, matches, 2, "expected the AuditEntry.event_type and listAudit event_type enums")

	split := regexp.MustCompile(`\s*,\s*`)
	for _, m := range matches {
		body := m[1] + m[2]
		have := map[string]bool{}
		for _, v := range split.Split(body, -1) {
			have[v] = true
		}
		consts := map[string]bool{}
		for _, c := range auditEventConstants(t) {
			consts[c] = true
			require.True(t, have[c], "event type %q missing from an openapi.yaml event_type enum", c)
		}
		for v := range have {
			require.True(t, consts[v], "openapi.yaml event_type enum lists %q, which is not a model.EventType constant", v)
		}
	}
}
