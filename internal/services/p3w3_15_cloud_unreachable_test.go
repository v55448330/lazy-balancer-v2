package services

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestP3CloudUnreachableBoundaryRuntimeControl(t *testing.T) {
	cases := []struct {
		code int
		want bool
	}{
		{400, false}, {401, false}, {403, false}, {404, false}, {409, false}, {410, false}, {429, false},
		{500, true}, {502, true}, {503, true}, {504, true},
	}
	for _, tc := range cases {
		err := &LazySoftCloudError{Status: tc.code, Message: "http status"}
		if got := IsCloudUnreachableError(err); got != tc.want {
			t.Errorf("IsCloudUnreachableError(status=%d)=%v, want %v", tc.code, got, tc.want)
		}
	}
	if !IsCloudUnreachableError(&url.Error{Op: "Post", URL: "https://cloud.example", Err: errors.New("dial timeout")}) {
		t.Fatalf("transport *url.Error must be classified as unreachable")
	}
	if IsCloudUnreachableError(errors.New("plain business rejection")) {
		t.Fatalf("plain error must not be classified as unreachable")
	}
	if got := managedDefenseErrorCode(&LazySoftCloudError{Status: http.StatusConflict, Message: "conflict"}); got != "sync_failed" {
		t.Fatalf("cloud 409 rejection mapped to %q, want sync_failed (not cloud_unreachable)", got)
	}
}

func TestP3CloudUnreachableDirectUnitTestCovers4xxBoundary(t *testing.T) {
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatalf("glob test files: %v", err)
	}
	is4xxWant := map[int]bool{400: true, 401: true, 403: true, 404: true, 409: true}
	is5xxWant := map[int]bool{500: true, 502: true, 503: true, 504: true}
	statusNameToCode := map[string]int{
		"StatusBadRequest": 400, "StatusUnauthorized": 401, "StatusForbidden": 403,
		"StatusNotFound": 404, "StatusConflict": 409, "StatusGone": 410, "StatusTooManyRequests": 429,
		"StatusInternalServerError": 500, "StatusBadGateway": 502, "StatusServiceUnavailable": 503, "StatusGatewayTimeout": 504,
	}
	for _, path := range files {
		if strings.HasPrefix(path, "p3w3_15_") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			continue
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			callsDirect := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "IsCloudUnreachableError" {
						callsDirect = true
					}
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "IsCloudUnreachableError" {
						callsDirect = true
					}
				}
				return true
			})
			if !callsDirect {
				continue
			}
			seen4xx := map[int]bool{}
			seen5xx := map[int]bool{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.BasicLit:
					if v.Kind == token.INT {
						switch v.Value {
						case "400", "401", "403", "404", "409", "410", "429":
							code, _ := strconv.Atoi(v.Value)
							seen4xx[code] = true
						case "500", "502", "503", "504":
							code, _ := strconv.Atoi(v.Value)
							seen5xx[code] = true
						}
					}
				case *ast.SelectorExpr:
					if code, ok := statusNameToCode[v.Sel.Name]; ok {
						if code >= 500 {
							seen5xx[code] = true
						} else {
							seen4xx[code] = true
						}
					}
				}
				return true
			})
			count4xx := 0
			for code := range seen4xx {
				if is4xxWant[code] {
					count4xx++
				}
			}
			count5xx := 0
			for code := range seen5xx {
				if is5xxWant[code] {
					count5xx++
				}
			}
			if count4xx >= 4 && count5xx >= 2 {
				return
			}
		}
	}
	t.Fatalf("IsCloudUnreachableError has no direct unit table test pinning 4xx (false, >=4 codes) vs 5xx (true) boundary")
}
