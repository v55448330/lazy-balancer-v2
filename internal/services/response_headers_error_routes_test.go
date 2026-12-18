package services

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func sharedBlockPolicyContext(ruleIDs ...string) *securityPolicyContext {
	ctx := &securityPolicyContext{
		blockPageByID:     map[int]string{9: "<html>blocked</html>"},
		blockPageJSONByID: map[int]string{9: `{"error":"blocked"}`},
		blockPageTypeByID: map[int]string{9: "text/html; charset=utf-8"},
		policySynthetic:   map[int]int{71: 483},
		policyByRule:      map[string][]*models.SecurityPolicy{},
	}
	wafPolicy := &models.SecurityPolicy{ID: 71, PolicyType: models.PolicyTypeStage3, Enabled: true, BlockPageID: 9}
	for _, ruleID := range ruleIDs {
		ctx.policyByRule[ruleID] = []*models.SecurityPolicy{wafPolicy}
	}
	return ctx
}

func attributionRoutesByCode(t *testing.T, routes []map[string]interface{}, code string) []map[string]interface{} {
	t.Helper()
	var matched []map[string]interface{}
	for _, route := range routes {
		expr, _ := routeMatcher(t, route)["expression"].(string)
		if strings.Contains(expr, "== "+code+" &&") {
			matched = append(matched, route)
		}
	}
	return matched
}

// immediateHeaderOf 返回错误路由链首的即时响应头 handler；链首不是 headers
// 时返回 nil。
func immediateHeaderOf(t *testing.T, route map[string]interface{}) map[string]interface{} {
	t.Helper()
	handles, ok := route["handle"].([]interface{})
	if !ok || len(handles) == 0 {
		t.Fatalf("error route has no handlers: %#v", route)
	}
	if handler, ok := handles[0].(map[string]interface{}); ok && handler["handler"] == "headers" {
		return mustMap(t, handler["response"], "immediate response")
	}
	return nil
}

func TestServerErrorRoutes_attributionSharedWhenResponseHeadersIdentical(t *testing.T) {
	values := &models.SecurityHeaderValues{XContentTypeOptions: "nosniff", XFrameOptions: "SAMEORIGIN"}

	// Given one block-page policy bound to rules whose response-header policy values are identical.
	routes, err := buildServerErrorRoutes([]errorRouteRuleInput{
		{"lb_a", "a.example.test", values},
		{"lb_b", "b.example.test", values},
	}, sharedBlockPolicyContext("lb_a", "lb_b"))
	if err != nil {
		t.Fatalf("build error routes: %v", err)
	}

	// Then the attribution route is emitted once, carries the immediate headers, and needs no host.
	attribution := attributionRoutesByCode(t, routes, "483")
	if len(attribution) != 4 {
		t.Fatalf("identical response headers must keep one attribution route set (4 routes), got %d", len(attribution))
	}
	for _, route := range attribution {
		if _, hasHost := routeMatcher(t, route)["host"]; hasHost {
			t.Fatalf("identical response headers must not split attribution route by host: %#v", routeMatcher(t, route))
		}
		response := immediateHeaderOf(t, route)
		if response == nil || response["deferred"] != false {
			t.Fatalf("attribution route lacks immediate response headers: %#v", route)
		}
		set := mustMap(t, response["set"], "set")
		assertEqual(t, set["X-Content-Type-Options"], []string{"nosniff"})
		assertEqual(t, set["X-Frame-Options"], []string{"SAMEORIGIN"})
	}
}

func TestServerErrorRoutes_attributionUnchangedWithoutResponseHeaders(t *testing.T) {
	// Given one block-page policy bound to two rules, neither with a response-header policy.
	routes, err := buildServerErrorRoutes([]errorRouteRuleInput{
		{"lb_a", "a.example.test", nil},
		{"lb_b", "b.example.test", nil},
	}, sharedBlockPolicyContext("lb_a", "lb_b"))
	if err != nil {
		t.Fatalf("build error routes: %v", err)
	}

	// Then the pre-existing per-policy shape is preserved: one attribution route set, no host, no headers handler.
	attribution := attributionRoutesByCode(t, routes, "483")
	if len(attribution) != 4 {
		t.Fatalf("want one attribution route set (4 routes), got %d", len(attribution))
	}
	for _, route := range attribution {
		if _, hasHost := routeMatcher(t, route)["host"]; hasHost {
			t.Fatalf("attribution route must not carry host matcher: %#v", routeMatcher(t, route))
		}
		if response := immediateHeaderOf(t, route); response != nil {
			t.Fatalf("attribution route must not gain headers without a response policy: %#v", response)
		}
	}
	// The per-rule fallback 403 routes stay host scoped, one per rule.
	fallbackHosts := map[string]bool{}
	for _, route := range routes {
		expr, _ := routeMatcher(t, route)["expression"].(string)
		if expr != securityInterruption403Expression {
			continue
		}
		hosts, _ := routeMatcher(t, route)["host"].([]string)
		fallbackHosts[strings.Join(hosts, ",")] = true
	}
	if len(fallbackHosts) != 2 || !fallbackHosts["a.example.test"] || !fallbackHosts["b.example.test"] {
		t.Fatalf("fallback routes must stay one per rule and host scoped: %#v", fallbackHosts)
	}
}

func TestServerErrorRoutes_attributionSplitByHostWhenResponseHeadersDiffer(t *testing.T) {
	configured := &models.SecurityHeaderValues{XContentTypeOptions: "nosniff", XFrameOptions: "SAMEORIGIN"}
	other := &models.SecurityHeaderValues{XContentTypeOptions: "nosniff", XFrameOptions: "DENY"}

	for _, testCase := range []struct {
		name   string
		second *models.SecurityHeaderValues
	}{
		{"configured and none", nil},
		{"two different policies", other},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			// Given the same block-page policy bound to two rules with different response-header configs.
			routes, err := buildServerErrorRoutes([]errorRouteRuleInput{
				{"lb_a", "a.example.test", configured},
				{"lb_b", "b.example.test", testCase.second},
			}, sharedBlockPolicyContext("lb_a", "lb_b"))
			if err != nil {
				t.Fatalf("build error routes: %v", err)
			}

			// Then each host gets its own attribution route set so neither site's response headers leak to the other.
			attribution := attributionRoutesByCode(t, routes, "483")
			if len(attribution) != 8 {
				t.Fatalf("differing response headers must split attribution routes per host (8 routes), got %d", len(attribution))
			}
			seen := map[string]int{}
			for _, route := range attribution {
				hosts, _ := routeMatcher(t, route)["host"].([]string)
				key := strings.Join(hosts, ",")
				if key != "a.example.test" && key != "b.example.test" {
					t.Fatalf("split attribution route must be limited to one rule's host: %#v", routeMatcher(t, route))
				}
				response := immediateHeaderOf(t, route)
				switch key {
				case "a.example.test":
					if response == nil {
						t.Fatalf("configured host lost its response headers: %#v", route)
					}
					set := mustMap(t, response["set"], "set")
					assertEqual(t, set["X-Frame-Options"], []string{"SAMEORIGIN"})
				case "b.example.test":
					if testCase.second == nil {
						if response != nil {
							t.Fatalf("unconfigured host inherited another site's response headers: %#v", response)
						}
						break
					}
					if response == nil {
						t.Fatalf("host with its own response policy lost its headers: %#v", route)
					}
					set := mustMap(t, response["set"], "set")
					assertEqual(t, set["X-Frame-Options"], []string{"DENY"})
				}
				seen[key]++
			}
			assertEqual(t, seen["a.example.test"], 4)
			assertEqual(t, seen["b.example.test"], 4)
		})
	}
}

func TestServerErrorRoutes_singleRuleAttributionCarriesHeadersWithoutHost(t *testing.T) {
	values := &models.SecurityHeaderValues{XContentTypeOptions: "nosniff"}

	// Given the policy is bound to exactly one rule, which has a response-header policy.
	routes, err := buildServerErrorRoutes([]errorRouteRuleInput{{"lb_a", "a.example.test", values}}, sharedBlockPolicyContext("lb_a"))
	if err != nil {
		t.Fatalf("build error routes: %v", err)
	}

	// Then its custom page carries immediate headers while the route keeps the shared per-policy shape.
	attribution := attributionRoutesByCode(t, routes, "483")
	if len(attribution) != 4 {
		t.Fatalf("want one attribution route set (4 routes), got %d", len(attribution))
	}
	for _, route := range attribution {
		if _, hasHost := routeMatcher(t, route)["host"]; hasHost {
			t.Fatalf("single-rule attribution route must not carry host matcher: %#v", routeMatcher(t, route))
		}
		response := immediateHeaderOf(t, route)
		if response == nil || response["deferred"] != false {
			t.Fatalf("custom block page lacks immediate response headers: %#v", route)
		}
	}
	// The fallback 403 route of the same rule stays host scoped and carries the same headers.
	fallbacks := 0
	for _, route := range routes {
		expr, _ := routeMatcher(t, route)["expression"].(string)
		if expr != securityInterruption403Expression {
			continue
		}
		fallbacks++
		assertEqual(t, routeMatcher(t, route)["host"], []string{"a.example.test"})
		if response := immediateHeaderOf(t, route); response == nil {
			t.Fatalf("fallback route lost its response headers: %#v", route)
		}
	}
	assertEqual(t, fallbacks, 4)
}
