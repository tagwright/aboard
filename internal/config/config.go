// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 the aboard authors

// Package config is the aboard.yml schema and its loader. aboard.yml holds
// structure, not secrets: the Authentik endpoint, the API token NAME, the
// default flows, the outpost default, the signing-key name, the proxy setting,
// the Traefik middleware name and major version, and the fleet default groups.
// Nothing in it is ever a secret value, so it is safe to commit. Names live in
// aboard.yml and labels, secret values live in files the resolver reads at
// deploy time (see package secret).
//
// The small surviving set of ABOARD_* environment globals is loaded alongside
// the file into Globals. These are env on the aboard daemon container, not
// fields of the committed aboard.yml, so they are read from the environment and
// not from the yaml body. See the grammar's "Globals" section.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Fleet-default constants. Every field of aboard.yml has a default so that a
// minimal file, or none at all, still produces a coherent config. These mirror
// the "aboard.yml side" section of the grammar verbatim.
const (
	// DefaultAuthorizationFlow is the flows.authorization fallback.
	DefaultAuthorizationFlow = "default-provider-authorization-implicit-consent"

	// DefaultInvalidationFlow is the flows.invalidation fallback.
	DefaultInvalidationFlow = "default-provider-invalidation-flow"

	// DefaultOutpost is the outpost fallback. The embedded outpost is found at
	// reconcile time by its managed marker, never by a hardcoded pk (Fork 4).
	DefaultOutpost = "embedded"

	// DefaultSigningKey is the oidc.signing_key fallback: Authentik's own
	// self-signed certificate pair (Fork 7).
	DefaultSigningKey = "authentik Self-signed Certificate"

	// DefaultGroupsScope is the oidc.groups_scope fallback: the NAME of the OAuth2
	// scope mapping aboard attaches to deliver group membership in OIDC tokens when
	// group-claim is on. aboard references it by name and NEVER creates it (a
	// groups scope mapping is a fleet-level identity/IaC object), the same posture
	// as a named group. aboard render --blueprint emits a ready-to-reconcile
	// definition for it, and a missing one is a loud validation error.
	DefaultGroupsScope = "groups"

	// DefaultMiddleware is the traefik.middleware fallback (Fork 6).
	DefaultMiddleware = "authentik@docker"

	// DefaultTraefikVersion is the traefik.version fallback. Traefik v2 and v3
	// spell HostRegexp differently, so render output targets this major (Fork 6).
	DefaultTraefikVersion = 3

	// ProxyTraefik and ProxyNone are the two legal proxy values. Under
	// ProxyNone the verifier is off and aboard.host must be explicit (Fork 6).
	ProxyTraefik = "traefik"
	ProxyNone    = "none"

	// DefaultProxy is the proxy fallback.
	DefaultProxy = ProxyTraefik

	// RuntimeDocker and RuntimePodman are the two legal runtime values: the
	// container engine aboard drives, read-only, to discover and watch the
	// fleet. Both talk a Docker Engine API-compatible socket through
	// github.com/tagwright/core's runtime abstraction, so the only real
	// difference is the socket path and a compose-label fallback.
	RuntimeDocker = "docker"
	RuntimePodman = "podman"

	// DefaultRuntime is the runtime fallback.
	DefaultRuntime = RuntimeDocker
)

// DefaultConfigPath is where aboard looks for aboard.yml when ABOARD_CONFIG is
// unset and no aboard.yml sits in the working directory.
const DefaultConfigPath = "/etc/aboard/aboard.yml"

// DefaultSecretsDir is the ABOARD_SECRETS_DIR fallback, the root under which
// named secret refs (the API token, OIDC client secrets) resolve file-first.
// It matches package secret's own default and the grammar's Globals section.
const DefaultSecretsDir = "/run/aboard/secrets"

// DefaultDigestSchedule is the ABOARD_DIGEST_SCHEDULE fallback for the daily
// beacon digest cadence.
const DefaultDigestSchedule = "daily"

// DefaultGoLiveTimeout is the ABOARD_GOLIVE_TIMEOUT fallback: how long a
// forward-auth reconcile polls the live embedded outpost for the host to start
// serving after the attach, before it gives up and reports the go-live stale. The
// embedded outpost reloads its config asynchronously and SLOWLY: a live e2e test
// measured ~80s from the attach to the host serving, with no server restart. So
// the default is generous (3 minutes) to cover that lag with margin, since a
// false "stale" on a reconcile that would have gone live is worse than waiting.
// Only a not-yet-serving provider polls; an already-served one probes once and
// returns fast, so a healthy reconcile never waits.
const DefaultGoLiveTimeout = 3 * time.Minute

// Authentik is the IdP endpoint block. The url is the INTERNAL endpoint aboard
// calls, because the public URL is Cloudflare-blocked for programmatic access.
// public_url composes discovery URLs in render output only. token is a secret
// NAME, resolved from a file at deploy time, never a value.
type Authentik struct {
	URL       string `yaml:"url"`
	PublicURL string `yaml:"public_url"`
	Token     string `yaml:"token"`
}

// Flows are the fleet default flow slugs every per-container reconcile starts
// from. A per-container aboard.flow overrides Authorization only.
type Flows struct {
	Authorization string `yaml:"authorization"`
	Invalidation  string `yaml:"invalidation"`
}

// OIDC is the OIDC fleet block. SigningKey is a certificate NAME, not a secret.
// GroupsScope is the NAME of the scope mapping aboard attaches to deliver group
// membership in OIDC tokens when group-claim is on, referenced by name and never
// created.
type OIDC struct {
	SigningKey  string `yaml:"signing_key"`
	GroupsScope string `yaml:"groups_scope"`
}

// SAML is the SAML fleet block. SigningKey is a certificate NAME, not a secret:
// the keypair Authentik signs outgoing SAML responses with. It defaults to
// Authentik's own self-signed pair, the same pattern as oidc.signing_key.
type SAML struct {
	SigningKey string `yaml:"signing_key"`
}

// Traefik is the proxy-audit fleet block. Middleware is the one fleet-wide
// forward-auth middleware name, and Version is the fleet's Traefik major, which
// render output targets.
type Traefik struct {
	Middleware string `yaml:"middleware"`
	Version    int    `yaml:"version"`
}

// ForwardAuth is the forward-auth fleet block. Session is the fleet default
// session length for every forward-auth provider aboard manages, in Authentik's
// timedelta string form (for example "hours=24"). Unset means aboard sends
// nothing and Authentik's own default stands. An aboard.forwardauth.session
// label overrides it for one container.
type ForwardAuth struct {
	Session string `yaml:"session"`
}

// Defaults are the fleet default access settings. Groups is the fleet default
// group list, replaced wholesale by any aboard.groups label (Fork 5, ballast
// retention-replaces-not-merges semantics).
type Defaults struct {
	Groups []string `yaml:"groups"`
}

// Globals is the small set of ABOARD_* environment globals on the aboard
// daemon container. They are env, not committed aboard.yml fields, so Load
// reads them from the environment. See the grammar's "Globals" section.
type Globals struct {
	// SecretsDir is ABOARD_SECRETS_DIR: the root under which named secret refs
	// resolve file-first. Default DefaultSecretsDir.
	SecretsDir string

	// CreateGroups is ABOARD_CREATE_GROUPS: opt in to create-empty-and-alert on
	// a missing group. Default false (Fork 5).
	CreateGroups bool

	// Proxy is ABOARD_PROXY: mirrors aboard.yml proxy:. When set it overlays the
	// yaml value (see Load). Empty means "not set in the environment".
	Proxy string

	// DigestSchedule is ABOARD_DIGEST_SCHEDULE: the daily digest cadence.
	// Default DefaultDigestSchedule.
	DigestSchedule string

	// Runtime is ABOARD_RUNTIME: mirrors aboard.yml runtime:. When set it
	// overlays the yaml value (see Load). Empty means "not set in the
	// environment".
	Runtime string

	// Socket is ABOARD_SOCKET: mirrors aboard.yml socket:. When set it overlays
	// the yaml value (see Load). Empty means "not set in the environment".
	Socket string

	// GoLiveTimeout is ABOARD_GOLIVE_TIMEOUT: how long a forward-auth reconcile
	// polls the live outpost for the host to start serving after the attach before
	// reporting the go-live stale. Parsed as a Go duration. Default
	// DefaultGoLiveTimeout (the embedded outpost's reload is asynchronous and slow,
	// ~80s measured live).
	GoLiveTimeout time.Duration
}

// Config is a parsed aboard.yml plus the loaded ABOARD_* globals.
type Config struct {
	Authentik   Authentik   `yaml:"authentik"`
	Flows       Flows       `yaml:"flows"`
	Outpost     string      `yaml:"outpost"`
	OIDC        OIDC        `yaml:"oidc"`
	SAML        SAML        `yaml:"saml"`
	Proxy       string      `yaml:"proxy"`
	Traefik     Traefik     `yaml:"traefik"`
	ForwardAuth ForwardAuth `yaml:"forwardauth"`
	Defaults    Defaults    `yaml:"defaults"`

	// Runtime selects the container engine aboard drives: "docker" (the
	// default) or "podman". Overlaid by ABOARD_RUNTIME. Both talk a
	// Docker Engine API-compatible socket through github.com/tagwright/core.
	Runtime string `yaml:"runtime"`

	// Socket is the API socket path override for the selected runtime. Empty
	// means "resolve the per-runtime conventional default" (see the daemon's
	// BuildRuntime): /var/run/docker.sock for docker, the rootful
	// /run/podman/podman.sock for podman. Overlaid by ABOARD_SOCKET, which is
	// how a rootless Podman operator points aboard at
	// $XDG_RUNTIME_DIR/podman/podman.sock.
	Socket string `yaml:"socket"`

	// Globals holds the ABOARD_* environment globals, loaded from the
	// environment, not the yaml body.
	Globals Globals `yaml:"-"`
}

// ResolveConfigPath decides which aboard.yml to load: ABOARD_CONFIG when set,
// else ./aboard.yml when it exists, else DefaultConfigPath. It mirrors berm's
// convention of an env override over a working-directory file over an /etc
// fallback.
func ResolveConfigPath() string {
	if v := os.Getenv("ABOARD_CONFIG"); v != "" {
		return v
	}
	if _, err := os.Stat("aboard.yml"); err == nil {
		return "aboard.yml"
	}
	return DefaultConfigPath
}

// Load reads and parses aboard.yml at path, overlays the ABOARD_* environment
// globals, and fills every unset field with its fleet default so a minimal
// file still yields a coherent config. A read or parse error is returned.
// Semantic validation is Validate's job, kept separate so a caller can load and
// validate in two steps.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}

	cfg.Globals = loadGlobals()

	// ABOARD_PROXY mirrors proxy:. An explicit env value overlays the yaml
	// value, before defaults fill an otherwise-empty proxy.
	if cfg.Globals.Proxy != "" {
		cfg.Proxy = cfg.Globals.Proxy
	}

	// ABOARD_RUNTIME and ABOARD_SOCKET mirror runtime: and socket:, overlaying
	// the yaml values before defaults fill an otherwise-empty runtime.
	if cfg.Globals.Runtime != "" {
		cfg.Runtime = cfg.Globals.Runtime
	}
	if cfg.Globals.Socket != "" {
		cfg.Socket = cfg.Globals.Socket
	}

	cfg.applyDefaults()
	return &cfg, nil
}

// applyDefaults fills every unset field with its fleet default. It runs after
// the env overlay so a default only lands when neither the yaml nor the
// environment supplied a value.
func (c *Config) applyDefaults() {
	if c.Flows.Authorization == "" {
		c.Flows.Authorization = DefaultAuthorizationFlow
	}
	if c.Flows.Invalidation == "" {
		c.Flows.Invalidation = DefaultInvalidationFlow
	}
	if c.Outpost == "" {
		c.Outpost = DefaultOutpost
	}
	if c.OIDC.SigningKey == "" {
		c.OIDC.SigningKey = DefaultSigningKey
	}
	if c.OIDC.GroupsScope == "" {
		c.OIDC.GroupsScope = DefaultGroupsScope
	}
	if c.SAML.SigningKey == "" {
		c.SAML.SigningKey = DefaultSigningKey
	}
	if c.Proxy == "" {
		c.Proxy = DefaultProxy
	}
	if c.Runtime == "" {
		c.Runtime = DefaultRuntime
	}
	// Socket is intentionally left empty when unset: the daemon's BuildRuntime
	// resolves the per-runtime conventional default so the fallback stays in
	// one place next to the adapter constructors.
	if c.Traefik.Middleware == "" {
		c.Traefik.Middleware = DefaultMiddleware
	}
	if c.Traefik.Version == 0 {
		c.Traefik.Version = DefaultTraefikVersion
	}
}

// Validate checks the config file's own coherence, the settled subset that is a
// config-level concern rather than a discovery-time one. Per the grammar, a
// per-container traefik label under proxy: none is a discovery-time error a
// later chunk raises, so Validate deliberately does not flag an aboard.yml
// traefik block under proxy: none.
func (c *Config) Validate() error {
	switch c.Proxy {
	case ProxyTraefik, ProxyNone:
	default:
		return fmt.Errorf("config: proxy must be %q or %q, got %q", ProxyTraefik, ProxyNone, c.Proxy)
	}

	switch c.Runtime {
	case RuntimeDocker, RuntimePodman:
	default:
		return fmt.Errorf("config: runtime must be %q or %q, got %q", RuntimeDocker, RuntimePodman, c.Runtime)
	}

	if c.Authentik.URL == "" {
		return fmt.Errorf("config: authentik.url is required (the internal endpoint, e.g. http://authentik-server:9000)")
	}
	if c.Authentik.Token == "" {
		return fmt.Errorf("config: authentik.token is required (the secret NAME of the API token, never a value)")
	}

	// The Traefik major only has meaning under proxy: traefik, and only 2 and 3
	// are spellings render output knows how to target.
	if c.Proxy == ProxyTraefik && c.Traefik.Version != 2 && c.Traefik.Version != 3 {
		return fmt.Errorf("config: traefik.version must be 2 or 3, got %d", c.Traefik.Version)
	}

	if c.ForwardAuth.Session != "" {
		if msg := CheckTimedelta(c.ForwardAuth.Session); msg != "" {
			return fmt.Errorf("config: forwardauth.session %q %s", c.ForwardAuth.Session, msg)
		}
	}

	return nil
}

// loadGlobals reads the ABOARD_* environment globals, applying defaults for the
// three that have them.
func loadGlobals() Globals {
	g := Globals{
		SecretsDir:     os.Getenv("ABOARD_SECRETS_DIR"),
		CreateGroups:   boolEnv("ABOARD_CREATE_GROUPS"),
		Proxy:          os.Getenv("ABOARD_PROXY"),
		DigestSchedule: DefaultDigestSchedule,
		Runtime:        os.Getenv("ABOARD_RUNTIME"),
		Socket:         os.Getenv("ABOARD_SOCKET"),
	}
	if g.SecretsDir == "" {
		g.SecretsDir = DefaultSecretsDir
	}
	if v := os.Getenv("ABOARD_DIGEST_SCHEDULE"); v != "" {
		g.DigestSchedule = v
	}
	// ABOARD_GOLIVE_TIMEOUT is a Go duration; an unset or unparseable value falls
	// back to the default rather than a zero window, so a typo can never disable
	// the go-live poll and turn every slow-but-fine reload into a false stale.
	g.GoLiveTimeout = DefaultGoLiveTimeout
	if v := os.Getenv("ABOARD_GOLIVE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			g.GoLiveTimeout = d
		}
	}
	return g
}

// boolEnv parses an ABOARD_* boolean the strict grammar way: only "true" opts
// in. Anything else, including an unset or malformed value, is false, because a
// security tool must never widen its write footprint on a typo.
func boolEnv(name string) bool {
	return os.Getenv(name) == "true"
}

// timedeltaUnits are the keys Authentik's timedelta string accepts.
var timedeltaUnits = map[string]bool{
	"weeks": true, "days": true, "hours": true, "minutes": true,
	"seconds": true, "milliseconds": true, "microseconds": true,
}

// CheckTimedelta validates Authentik's timedelta string form: comma-separated
// unit=integer pairs such as "hours=24" or "days=1,hours=12". It returns a
// reason when the value is not that form, or when the total is not positive,
// and "" when the value is good. A session of zero or less would lock every
// user out, so it is refused here rather than at Authentik.
func CheckTimedelta(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "is empty: use unit=integer, such as hours=24"
	}
	total := 0
	for _, part := range strings.Split(v, ",") {
		k, n, ok := strings.Cut(strings.TrimSpace(part), "=")
		k, n = strings.TrimSpace(k), strings.TrimSpace(n)
		if !ok || !timedeltaUnits[k] {
			return "is not unit=integer pairs with a unit of weeks, days, hours, minutes, seconds, milliseconds or microseconds, such as hours=24"
		}
		i, err := strconv.Atoi(n)
		if err != nil {
			return "has a non-integer amount for " + k
		}
		if i < 0 {
			return "has a negative amount for " + k
		}
		total += i
	}
	if total == 0 {
		return "totals zero: a session needs a positive length"
	}
	return ""
}
