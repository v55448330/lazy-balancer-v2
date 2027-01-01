package services

import (
	"strings"
	"testing"
)

func TestP3GeoStaleRefsIncludeFirstOfDuplicateNamePolicies(t *testing.T) {
	database := setupIsolatedDB(t)
	for _, countries := range []string{`["Oldland"]`, `["United States"]`} {
		if _, err := database.Exec(
			`INSERT INTO security_policies (name, geoip_mode, geoip_countries, enabled) VALUES ('dup-geo', 'deny', ?, 1)`,
			countries,
		); err != nil {
			t.Fatalf("insert same-name policy (%s): %v", countries, err)
		}
	}
	tree := &IP2RegionRegionTree{Countries: []string{"United States"}}
	var found *string
	got := StaleGeoReferences(tree)
	for i := range got {
		if got[i].Entry == "Oldland" {
			found = &got[i].Entry
			if strings.TrimSpace(strings.Join(got[i].Policies, ",")) == "" {
				t.Fatalf("stale entry Oldland has no owning policy name listed: %+v", got[i])
			}
		}
	}
	if found == nil {
		t.Fatalf("first of two same-name enabled geo policies lost its stale geo entry Oldland (got entries=%+v)", got)
	}
}

func TestP3GeoStaleRefsDistinctNamesControl(t *testing.T) {
	database := setupIsolatedDB(t)
	for _, row := range [][2]string{
		{"geo-policy-a", `["Oldland"]`},
		{"geo-policy-b", `["United States"]`},
	} {
		if _, err := database.Exec(
			`INSERT INTO security_policies (name, geoip_mode, geoip_countries, enabled) VALUES (?, 'deny', ?, 1)`,
			row[0], row[1],
		); err != nil {
			t.Fatalf("insert policy %s: %v", row[0], err)
		}
	}
	got := StaleGeoReferences(&IP2RegionRegionTree{Countries: []string{"United States"}})
	for _, item := range got {
		if item.Entry == "Oldland" {
			return
		}
	}
	t.Fatalf("single-name policy stale entry Oldland must be reported, got %+v", got)
}
