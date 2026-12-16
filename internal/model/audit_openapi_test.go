package model

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// auditEventConstants returns every EventType constant value declared in audit.go.
func auditEventConstants(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "audit.go", nil, 0)
	require.NoError(t, err)

	var out []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			id, ok := vs.Type.(*ast.Ident)
			if !ok || id.Name != "EventType" {
				continue
			}
			for _, v := range vs.Values {
				lit, ok := v.(*ast.BasicLit)
				require.True(t, ok, "EventType constant must be a string literal")
				s, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				out = append(out, s)
			}
		}
	}
	require.NotEmpty(t, out)
	return out
}

// TestAuditEventTypes_OpenAPIEnums_ContainEveryConstant fails when an EventType
// constant in audit.go is missing from an event_type enum in docs/api/openapi.yaml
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
		for _, c := range auditEventConstants(t) {
			require.True(t, have[c], "event type %q missing from an openapi.yaml event_type enum", c)
		}
	}
}
