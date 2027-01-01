package handlers

import (
	"testing"

	"gopkg.in/yaml.v3"
)

type p3w3_10OpenAPIParamDoc struct {
	Paths map[string]map[string]struct {
		Parameters []struct {
			Name   string `yaml:"name"`
			In     string `yaml:"in"`
			Schema struct {
				Type string `yaml:"type"`
			} `yaml:"schema"`
		} `yaml:"parameters"`
	} `yaml:"paths"`
}

func p3w3_10ParseOpenAPI(t *testing.T) p3w3_10OpenAPIParamDoc {
	t.Helper()
	var doc p3w3_10OpenAPIParamDoc
	if err := yaml.Unmarshal([]byte(buildOpenAPIYAML()), &doc); err != nil {
		t.Fatalf("parse OpenAPI YAML: %v", err)
	}
	return doc
}

func p3w3_10PathParamType(doc p3w3_10OpenAPIParamDoc, path, method, name string) string {
	for _, p := range doc.Paths[path][method].Parameters {
		if p.Name == name && p.In == "path" {
			return p.Schema.Type
		}
	}
	return ""
}

func TestP3OpenAPIStringIDPathParamsUseString(t *testing.T) {
	doc := p3w3_10ParseOpenAPI(t)
	for _, tc := range []struct {
		path   string
		method string
	}{
		{"/notification/rules/{id}", "post"},
		{"/notification/rules/{id}/test", "post"},
		{"/security/mcp-sessions/{id}/disconnect", "post"},
	} {
		got := p3w3_10PathParamType(doc, tc.path, tc.method, "id")
		if got != "string" {
			t.Errorf("%s %s path param id schema.type=%q, want string (handler reads string c.Param(\"id\") such as group:证书 / daily / mcp-session-…)",
				tc.method, tc.path, got)
		}
	}
}

func TestP3OpenAPIIDPathParamTypesControl(t *testing.T) {
	doc := p3w3_10ParseOpenAPI(t)
	if got := p3w3_10PathParamType(doc, "/system/tasks/{id}/trigger", "post", "id"); got != "string" {
		t.Fatalf("task route id type=%q, want string", got)
	}
	if got := p3w3_10PathParamType(doc, "/users/{id}", "put", "id"); got != "integer" {
		t.Fatalf("numeric user route id type=%q, want integer", got)
	}
}
