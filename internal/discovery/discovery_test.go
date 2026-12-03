// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 the aboard authors

package discovery

import (
	"reflect"
	"testing"

	"github.com/tagwright/aboard/internal/config"
	"github.com/tagwright/aboard/internal/spec"
)

// traefikProxy is a minimal config with the Traefik proxy on, the default fleet.
func traefikProxy() *config.Config {
	return &config.Config{Proxy: config.ProxyTraefik}
}

// noneProxy is a minimal config with the proxy off (a Caddy or nginx fleet).
func noneProxy() *config.Config {
	return &config.Config{Proxy: config.ProxyNone}
}

// hostRule is the single-router label set that infers one host, so a table case
// that is not exercising host inference still resolves a host.
func hostRule(h string) map[string]string {
	return map[string]string{"traefik.http.routers.app.rule": "Host(`" + h + "`)"}
}

// with merges extra labels onto a base map, returning a new map.
func with(base map[string]string, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func hasCode(issues []Issue, code string) bool {
	for _, i := range issues {
		if i.Code == code {
			return true
		}
	}
	return false
}

func TestDiscoverNotEnabled(t *testing.T) {
	// Absent enable, no other aboard labels: inert, no warning.
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "svc", Labels: hostRule("svc.example.com")})
	if sp.Enable {
		t.Error("Enable should be false when aboard.enable is absent")
	}
	if len(issues) != 0 {
		t.Errorf("no aboard labels means no issues, got %v", issues)
	}
}

func TestDiscoverEnableFalseAlone(t *testing.T) {
	// A lone aboard.enable=false is a deliberate disable, not unarmed.
	_, issues := Discover(traefikProxy(), Input{ContainerName: "svc",
		Labels: with(hostRule("svc.example.com"), map[string]string{"aboard.enable": "false"})})
	if len(issues) != 0 {
		t.Errorf("lone enable=false must not warn, got %v", issues)
	}
}

func TestDiscoverUnarmed(t *testing.T) {
	// aboard.* labels present without the gate: declared-but-unarmed warning.
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "svc",
		Labels: map[string]string{"aboard.groups": "staff"}})
	if sp.Enable {
		t.Error("Enable should be false")
	}
	if !hasCode(issues, CodeUnarmed) {
		t.Errorf("want unarmed warning, got %v", issues)
	}
	if HasError(issues) {
		t.Errorf("unarmed is a warning, not an error: %v", issues)
	}
}

func TestDiscoverTable(t *testing.T) {
	base := hostRule("app.example.com")
	en := func(extra map[string]string) map[string]string {
		return with(base, with(map[string]string{"aboard.enable": "true"}, extra))
	}

	cases := []struct {
		name    string
		cfg     *config.Config
		labels  map[string]string
		wantErr string // an expected error code, "" for none
	}{
		{"minimal ok", traefikProxy(), en(nil), ""},
		{"unknown suffix", traefikProxy(), en(map[string]string{"aboard.grops": "x"}), CodeUnknownSuffix},
		{"provider invalid", traefikProxy(), en(map[string]string{"aboard.provider": "ldap"}), CodeProviderInvalid},
		{"require invalid", traefikProxy(), en(map[string]string{"aboard.require": "some"}), CodeRequireInvalid},
		{"slug invalid", traefikProxy(), en(map[string]string{"aboard.slug": "Bad_Slug"}), CodeSlugInvalid},
		{"users reserved", traefikProxy(), en(map[string]string{"aboard.users": "nate"}), CodeReserved},
		{"caddy reserved", traefikProxy(), en(map[string]string{"aboard.caddy.foo": "x"}), CodeReserved},

		// SAML: unreserved, its own required-field and enum rules.
		{"saml ok", traefikProxy(), en(map[string]string{"aboard.provider": "saml",
			"aboard.saml.acs": "https://sp.example.com/acs", "aboard.saml.audience": "https://sp.example.com"}), ""},
		{"saml ok redirect binding", traefikProxy(), en(map[string]string{"aboard.provider": "saml",
			"aboard.saml.acs": "https://sp.example.com/acs", "aboard.saml.binding": "redirect"}), ""},
		{"saml missing acs", traefikProxy(), en(map[string]string{"aboard.provider": "saml"}), CodeSAMLACSMissing},
		{"saml acs not absolute", traefikProxy(), en(map[string]string{"aboard.provider": "saml",
			"aboard.saml.acs": "/acs"}), CodeSAMLACSInvalid},
		{"saml binding invalid", traefikProxy(), en(map[string]string{"aboard.provider": "saml",
			"aboard.saml.acs": "https://sp.example.com/acs", "aboard.saml.binding": "artifact"}), CodeSAMLBindingInvalid},
		{"saml key under forwardauth", traefikProxy(), en(map[string]string{"aboard.saml.acs": "https://sp.example.com/acs"}), CodeWrongProvider},
		{"saml key under oidc", traefikProxy(), en(map[string]string{"aboard.provider": "oidc",
			"aboard.oidc.redirect": "https://app.example.com/cb", "aboard.oidc.secret": "s",
			"aboard.saml.acs": "https://sp.example.com/acs"}), CodeWrongProvider},
		{"saml unknown subkey", traefikProxy(), en(map[string]string{"aboard.provider": "saml",
			"aboard.saml.acs": "https://sp.example.com/acs", "aboard.saml.metadata": "x"}), CodeUnknownSuffix},

		// Typed sub-namespace under the wrong provider.
		{"oidc key under forwardauth", traefikProxy(),
			en(map[string]string{"aboard.oidc.redirect": "https://app.example.com/cb"}), CodeWrongProvider},
		{"outpost under oidc", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.outpost": "remote",
				"aboard.oidc.redirect": "https://app.example.com/cb", "aboard.oidc.secret": "s"}), CodeWrongProvider},
		{"traefik.routers under oidc", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.traefik.routers": "r",
				"aboard.oidc.redirect": "https://app.example.com/cb", "aboard.oidc.secret": "s"}), CodeWrongProvider},

		// proxy: none forbids aboard.traefik.*.
		{"traefik under proxy none", noneProxy(),
			en(map[string]string{"aboard.traefik.routers": "r"}), CodeProxyNoneTraefik},

		// OIDC required-field rules.
		{"oidc missing redirect", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s"}), CodeOIDCRedirectMissing},
		{"oidc confidential missing secret", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.redirect": "https://app.example.com/cb"}), CodeOIDCSecretMissing},
		{"oidc public forbids secret", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.client": "public",
				"aboard.oidc.redirect": "https://app.example.com/cb", "aboard.oidc.secret": "s"}), CodeOIDCSecretForbidden},
		{"oidc redirect not absolute", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s",
				"aboard.oidc.redirect": "/relative/path"}), CodeOIDCRedirectInvalid},
		{"oidc client invalid", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s",
				"aboard.oidc.client": "hybrid", "aboard.oidc.redirect": "https://app.example.com/cb"}), CodeClientInvalid},
		{"oidc public ok", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.client": "public",
				"aboard.oidc.redirect": "https://app.example.com/cb"}), ""},

		// aboard.forwardauth.session: Authentik timedelta form.
		{"session ok", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "hours=24"}), ""},
		{"session compound ok", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "days=1,hours=12"}), ""},
		{"session bad format", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "24h"}), CodeSessionInvalid},
		{"session bad unit", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "months=1"}), CodeSessionInvalid},
		{"session non-integer", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "hours=abc"}), CodeSessionInvalid},
		{"session zero", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "hours=0"}), CodeSessionInvalid},
		{"session negative", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": "hours=-2"}), CodeSessionInvalid},
		{"session empty", traefikProxy(), en(map[string]string{"aboard.forwardauth.session": ""}), CodeSessionInvalid},
		{"session under oidc", traefikProxy(), en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s",
			"aboard.oidc.redirect": "https://app.example.com/cb", "aboard.forwardauth.session": "hours=24"}), CodeWrongProvider},

		// csv and indexed escape both present.
		{"indexed conflict", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s",
				"aboard.oidc.redirect": "https://app.example.com/a", "aboard.oidc.redirect.0": "https://app.example.com/b"}), CodeIndexedConflict},
		{"indexed non-integer", traefikProxy(),
			en(map[string]string{"aboard.provider": "oidc", "aboard.oidc.secret": "s",
				"aboard.oidc.redirect.x": "https://app.example.com/b"}), CodeIndexedInvalid},

		// Host.
		{"explicit host scheme", traefikProxy(),
			en(map[string]string{"aboard.host": "https://app.example.com"}), CodeHostInvalid},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, issues := Discover(c.cfg, Input{ContainerName: "app", Labels: c.labels})
			if c.wantErr == "" {
				if HasError(issues) {
					t.Fatalf("want no error, got %v", issues)
				}
				return
			}
			if !hasCode(issues, c.wantErr) {
				t.Fatalf("want code %q, got %v", c.wantErr, issues)
			}
		})
	}
}

// TestDiscoverSAMLSpec proves the SAML sub-namespace parses onto the Spec and
// that a SAML container needs no Traefik host (host inference is skipped for it,
// so a SAML app carrying no router labels is not a host-missing error).
func TestDiscoverSAMLSpec(t *testing.T) {
	labels := map[string]string{
		"aboard.enable":         "true",
		"aboard.provider":       "saml",
		"aboard.title":          "Kimai",
		"aboard.saml.acs":       "https://kimai.example.com/auth/saml/acs",
		"aboard.saml.audience":  "https://kimai.example.com",
		"aboard.saml.issuer":    "https://auth.example.com/custom",
		"aboard.saml.binding":   "redirect",
		"aboard.saml.mappings":  "Kimai Roles, Kimai Teams",
		"aboard.groups":         "itest-users",
	}
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "kimai", Labels: labels})
	if HasError(issues) {
		t.Fatalf("clean SAML spec with no host must not error: %v", issues)
	}
	if sp.Provider != spec.ProviderSAML {
		t.Fatalf("provider = %q, want saml", sp.Provider)
	}
	if sp.Host != "" {
		t.Errorf("SAML host should be empty (inference skipped), got %q", sp.Host)
	}
	if sp.SAML.ACSUrl != "https://kimai.example.com/auth/saml/acs" {
		t.Errorf("acs = %q", sp.SAML.ACSUrl)
	}
	if sp.SAML.Audience != "https://kimai.example.com" {
		t.Errorf("audience = %q", sp.SAML.Audience)
	}
	if sp.SAML.Issuer != "https://auth.example.com/custom" {
		t.Errorf("issuer = %q", sp.SAML.Issuer)
	}
	if sp.SAML.Binding != spec.SAMLBindingRedirect {
		t.Errorf("binding = %q, want redirect", sp.SAML.Binding)
	}
	if len(sp.SAML.Mappings) != 2 || sp.SAML.Mappings[0] != "Kimai Roles" || sp.SAML.Mappings[1] != "Kimai Teams" {
		t.Errorf("mappings = %v", sp.SAML.Mappings)
	}
}

func TestDiscoverGroupsThreeState(t *testing.T) {
	base := with(hostRule("app.example.com"), map[string]string{"aboard.enable": "true"})

	// Unset: use the fleet default, GroupsSet false.
	sp, _ := Discover(traefikProxy(), Input{ContainerName: "app", Labels: base})
	if sp.GroupsSet {
		t.Error("groups unset must leave GroupsSet false")
	}

	// Explicit none: GroupsSet true, empty, GroupsNone true.
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app",
		Labels: with(base, map[string]string{"aboard.groups": "none"})})
	if !sp.GroupsSet || !sp.GroupsNone() || len(sp.Groups) != 0 {
		t.Errorf("groups=none: GroupsSet=%v GroupsNone=%v Groups=%v", sp.GroupsSet, sp.GroupsNone(), sp.Groups)
	}

	// A list: GroupsSet true, GroupsNone false.
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app",
		Labels: with(base, map[string]string{"aboard.groups": "admins, staff"})})
	if !sp.GroupsSet || sp.GroupsNone() || !reflect.DeepEqual(sp.Groups, []string{"admins", "staff"}) {
		t.Errorf("groups list: GroupsSet=%v GroupsNone=%v Groups=%v", sp.GroupsSet, sp.GroupsNone(), sp.Groups)
	}
}

func TestDiscoverGroupsClaimDefaultOn(t *testing.T) {
	base := with(hostRule("app.example.com"), map[string]string{"aboard.enable": "true"})

	// Absent: group-claim is DEFAULT ON.
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "app", Labels: base})
	if !sp.GroupsClaim {
		t.Error("group-claim must default on when aboard.groups.claim is absent")
	}
	if hasCode(issues, CodeGroupsClaimInvalid) {
		t.Error("absent groups.claim must not be an error")
	}

	// Explicit true: still on, no error, and not flagged an unknown suffix.
	sp, issues = Discover(traefikProxy(), Input{ContainerName: "app",
		Labels: with(base, map[string]string{"aboard.groups.claim": "true"})})
	if !sp.GroupsClaim {
		t.Error("aboard.groups.claim=true must keep claim on")
	}
	if len(issues) != 0 {
		t.Errorf("groups.claim=true must be clean, got %v", issues)
	}

	// Explicit false: opt out.
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app",
		Labels: with(base, map[string]string{"aboard.groups.claim": "false"})})
	if sp.GroupsClaim {
		t.Error("aboard.groups.claim=false must opt out")
	}

	// Malformed: a loud error, not a silent widening.
	_, issues = Discover(traefikProxy(), Input{ContainerName: "app",
		Labels: with(base, map[string]string{"aboard.groups.claim": "yes"})})
	if !hasCode(issues, CodeGroupsClaimInvalid) {
		t.Errorf("groups.claim=yes must be a groups-claim-invalid error, got %v", issues)
	}

	// Claim is independent of the provider type and of group GATING: an OIDC app
	// with no groups still gets claim on.
	oidc := with(map[string]string{
		"aboard.enable":        "true",
		"aboard.provider":      "oidc",
		"aboard.oidc.redirect": "https://app.example.com/callback",
		"aboard.oidc.secret":   "app-secret",
	}, nil)
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app", Labels: oidc})
	if !sp.GroupsClaim {
		t.Error("group-claim must default on for an OIDC provider too")
	}
}

func TestDiscoverCosmeticSetFlags(t *testing.T) {
	base := with(hostRule("app.example.com"), map[string]string{"aboard.enable": "true"})

	// Absent: untouched, no set flags.
	sp, _ := Discover(traefikProxy(), Input{ContainerName: "app", Labels: base})
	if sp.LaunchSet || sp.IconSet || sp.DescriptionSet {
		t.Error("absent cosmetic labels must leave set flags false")
	}

	// Present: managed.
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app", Labels: with(base, map[string]string{
		"aboard.launch":      "none",
		"aboard.icon":        "https://cdn.example.com/i.png",
		"aboard.description": "An app",
	})})
	if !sp.LaunchSet || !sp.LaunchNone {
		t.Errorf("launch=none: LaunchSet=%v LaunchNone=%v", sp.LaunchSet, sp.LaunchNone)
	}
	if !sp.IconSet || sp.Icon != "https://cdn.example.com/i.png" {
		t.Errorf("icon: IconSet=%v Icon=%q", sp.IconSet, sp.Icon)
	}
	if !sp.DescriptionSet || sp.Description != "An app" {
		t.Errorf("description: DescriptionSet=%v Description=%q", sp.DescriptionSet, sp.Description)
	}
}

func TestDiscoverIndexedRedirectEscape(t *testing.T) {
	// The indexed escape carries one literal value per label, even one with a
	// comma, and assembles in index order.
	labels := with(hostRule("app.example.com"), map[string]string{
		"aboard.enable":          "true",
		"aboard.provider":        "oidc",
		"aboard.oidc.secret":     "gitea-secret",
		"aboard.oidc.redirect.1": "https://app.example.com/second",
		"aboard.oidc.redirect.0": "https://app.example.com/first",
	})
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "app", Labels: labels})
	if HasError(issues) {
		t.Fatalf("unexpected error: %v", issues)
	}
	want := []string{"https://app.example.com/first", "https://app.example.com/second"}
	if !reflect.DeepEqual(sp.OIDC.Redirect, want) {
		t.Errorf("redirect = %v, want %v", sp.OIDC.Redirect, want)
	}
}

// TestDiscoverSessionLength proves the label lands on the spec verbatim and is
// empty when absent.
func TestDiscoverSessionLength(t *testing.T) {
	base := with(hostRule("app.example.com"), map[string]string{"aboard.enable": "true"})
	sp, issues := Discover(traefikProxy(), Input{ContainerName: "app", Labels: with(base, map[string]string{"aboard.forwardauth.session": "hours=24"})})
	if HasError(issues) {
		t.Fatalf("unexpected issues: %v", issues)
	}
	if sp.ForwardAuth.SessionLength != "hours=24" {
		t.Errorf("SessionLength = %q, want hours=24", sp.ForwardAuth.SessionLength)
	}
	sp, _ = Discover(traefikProxy(), Input{ContainerName: "app", Labels: base})
	if sp.ForwardAuth.SessionLength != "" {
		t.Errorf("absent label SessionLength = %q, want empty", sp.ForwardAuth.SessionLength)
	}
}
