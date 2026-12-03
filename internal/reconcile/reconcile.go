// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 the aboard authors

package reconcile

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/tagwright/aboard/internal/authentik"
	"github.com/tagwright/aboard/internal/config"
	"github.com/tagwright/aboard/internal/discovery"
	"github.com/tagwright/aboard/internal/secret"
	"github.com/tagwright/aboard/internal/spec"
)

// Issue codes the reconciler raises. Like discovery's, they are stable tokens
// the daemon routes on and tests assert against, and none ever carries a secret
// value: an OIDC client secret is named only, never surfaced.
const (
	// CodeFlowMissing is a configured authorization or invalidation flow slug
	// that does not resolve to a flow. Sticky.
	CodeFlowMissing = "flow-missing"

	// CodeGroupMissing is an aboard.groups name that does not exist, without the
	// ABOARD_CREATE_GROUPS opt-in. Sticky.
	CodeGroupMissing = "group-missing"

	// CodeGroupCreated is the create-and-warn outcome under ABOARD_CREATE_GROUPS:
	// a missing group was created empty, which is fail-closed but a wider write
	// footprint, so it warns.
	CodeGroupCreated = "group-created"

	// CodePolicyMissing is an aboard.policies name that does not exist. Always an
	// error, never created. Sticky.
	CodePolicyMissing = "policy-missing"

	// CodeSigningKeyMissing is an OIDC reconcile that finds neither the named
	// signing certificate nor any fallback signing key. Sticky.
	CodeSigningKeyMissing = "signing-key-missing"

	// CodeScopeMissing is an OIDC scope-mapping name (an always-present one or an
	// extra) that does not resolve. Sticky.
	CodeScopeMissing = "scope-missing"

	// CodeGroupsScopeMissing is a group-claim OIDC reconcile whose configured
	// groups scope mapping (oidc.groups_scope) does not exist. aboard references
	// the groups scope by name and never creates it, so a missing one is a loud
	// skip-and-alert whose message points the operator at the blueprint aboard
	// render --blueprint emits, or at opting out with aboard.groups.claim=false.
	// Sticky, the same posture as a missing group.
	CodeGroupsScopeMissing = "groups-scope-missing"

	// CodeSecretMissing is an OIDC client secret whose named reference does not
	// resolve. The error names the secret by NAME, never its value. Sticky.
	CodeSecretMissing = "oidc-secret-missing"

	// CodeSecretWeak is an OIDC client secret that resolves but is shorter than
	// the minimum. Named by NAME, never by value. Sticky.
	CodeSecretWeak = "oidc-secret-weak"

	// CodeOutpostMissing is a forward-auth attach whose target outpost (the
	// embedded one, or a named one) does not exist. Sticky.
	CodeOutpostMissing = "outpost-missing"

	// CodeAdopted is the informational, one-time notice that a pre-existing
	// object was adopted (Fork 9). Info severity, never an alert.
	CodeAdopted = "adopted"

	// CodeAdoptConflict is the sticky named-diff error: a pre-existing object
	// reconciling would change, without aboard.adopt=true. Sticky.
	CodeAdoptConflict = "adopt-conflict"

	// CodeAdoptTypeChange is a pre-existing object whose provider TYPE differs
	// from the label. Never adoptable, even with the affirmation. Sticky.
	CodeAdoptTypeChange = "adopt-type-change"

	// CodeBindingRemoved is the strict binding-ownership warning: a binding
	// present in Authentik and absent from the labels was removed on reconcile.
	CodeBindingRemoved = "binding-removed"

	// CodeSAMLMappingMissing is a SAML property-mapping name (an extra from
	// aboard.saml.mappings) that does not resolve. Sticky.
	CodeSAMLMappingMissing = "saml-mapping-missing"

	// CodeDuplicateHost is a forward-auth reconcile that would make a SECOND
	// aboard-owned provider claim an external_host another aboard-owned provider
	// already claims. Two providers on one external_host collide in the embedded
	// outpost's host-to-provider map, so the session/OAuth state issued by one is
	// validated against the other and auth 302-loops forever. aboard REFUSES to
	// create the collision: it skips the container and alerts, rather than taking
	// an app down. Sticky. A duplicated external_host across aboard-owned providers
	// is never valid.
	CodeDuplicateHost = "duplicate-host"

	// CodeGoLiveUnverified is a forward-auth attach that succeeded against the DB
	// but whose go-live could NOT be verified against the live outpost (the serve
	// probe errored). aboard does not report success it could not confirm. Sticky.
	CodeGoLiveUnverified = "go-live-unverified"

	// CodeGoLiveStale is a forward-auth provider that is in the outpost's DB
	// providers list yet the LIVE outpost does not serve its host, even after a
	// forced config reload. The provider is attached but not live (the #605 class:
	// aboard reported go-live on attach alone while the outpost served a stale
	// set). Sticky.
	CodeGoLiveStale = "go-live-stale"

	// CodeAPI is any other Authentik REST failure (a create, patch, delete, or
	// list that errored for a reason other than not-found). Sticky.
	CodeAPI = "api-error"
)

// hiddenLaunchURL is Authentik's value convention for hiding an application from
// the user library: an application whose launch URL is "blank://blank" does not
// appear in the library. It is not a schema field, so it is set here as the
// documented mechanism behind aboard.launch=none (Fork 5, "Library").
const hiddenLaunchURL = "blank://blank"

// alwaysScopes are the scope mappings every OIDC provider carries, so a provider
// can never be created that issues tokens with no scopes (Fork 7). Extras from
// aboard.oidc.scopes are added to these.
var alwaysScopes = []string{"openid", "email", "profile"}

// Error is the reconciler's typed failure. It carries the stable issue code and
// the human-readable message (the same pair recorded as a SeverityError Issue on
// the Result), so a caller can branch on the code and a test can assert it.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Result records what one Reconcile did: the converged identifiers, whether the
// object was adopted, whether the provider was attached to its outpost (the
// go-live moment), a human-readable action trail, and the Issues to route for
// alerting and status. Issues carry info, warnings, and, on failure, the
// terminal error too.
type Result struct {
	Slug       string
	Provider   spec.ProviderType
	ProviderPK int
	AppPK      string
	Adopted    bool
	Attached   bool
	Actions    []string
	Issues     []discovery.Issue
}

// Reconciler converges Authentik to match a Spec. It holds the API seam, the
// loaded config (flows, outpost, signing key, fleet default groups, and the
// create-groups global), and the secret resolver used to push an OIDC client
// secret inward. It carries no per-run state; each Reconcile is self-contained.
type Reconciler struct {
	api     API
	cfg     *config.Config
	resolve secret.Resolver

	// now and sleep are the go-live poll's clock seam. Production uses the wall
	// clock and a context-aware sleep; a test substitutes both to drive the
	// backoff deterministically without real waiting. They are never nil after New.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New builds a Reconciler over api, cfg, and resolve.
func New(api API, cfg *config.Config, resolve secret.Resolver) *Reconciler {
	return &Reconciler{
		api:     api,
		cfg:     cfg,
		resolve: resolve,
		now:     time.Now,
		sleep:   sleepCtx,
	}
}

// sleepCtx waits d, or returns early with ctx.Err() if the context is cancelled
// first, so a shutdown never leaves a reconcile blocked in the go-live poll.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Go-live poll cadence. After the forced reload the embedded outpost serves the
// host only after an asynchronous reload (~80s measured live), so the reconcile
// polls with exponential backoff from goLivePollInitial up to goLivePollMax,
// bounded by the configured timeout. The interval caps so a long window does not
// stretch to sparse probes late in the wait.
const (
	goLivePollInitial = 3 * time.Second
	goLivePollMax     = 15 * time.Second
)

// desiredBinding is one resolved access binding aboard means the Application to
// carry: a group or an existing policy, addressed by its resolved Authentik pk.
// name is kept only for messages.
type desiredBinding struct {
	isGroup bool
	pk      string
	name    string
}

// key is the identity of a binding for set comparison: the kind plus the pk. A
// desired binding and an existing PolicyBinding with the same key are the same
// binding.
func (d desiredBinding) key() string {
	if d.isGroup {
		return "g:" + d.pk
	}
	return "p:" + d.pk
}

// Reconcile converges Authentik to match s and returns what it did. The steps
// run in a fixed order that is a correctness requirement, not a style choice:
//
//	a. resolve inputs (flows, effective groups, effective outpost) and the
//	   desired access bindings.
//	b. converge the provider (create or PATCH the aboard-named provider).
//	c. converge the application (adopting a pre-existing object per Fork 9).
//	d. converge bindings STRICTLY (Fork 5): create the desired, remove the
//	   stray, before the attach.
//	e. attach the provider to the outpost, LAST, the moment the app goes live.
//
// Any failure in steps a-d returns before the attach, so a failed reconcile
// never attaches the provider and nothing goes live (Fork 4; architecture "Must
// verify empirically" item 2). The adoption GATE is evaluated read-only up
// front, before any write, so a refused adoption also leaves nothing behind.
func (r *Reconciler) Reconcile(ctx context.Context, s spec.Spec) (*Result, error) {
	res := &Result{Slug: s.Slug, Provider: s.Provider}

	slug := s.Slug
	markerName := providerMarkerName(slug)

	// adoptPK, when set, is the pk of a pre-existing provider an adopted
	// application points at, which the provider convergence PATCHes in place
	// (renaming it to the marker AND pushing the desired shape in one validated
	// call) rather than creating a fresh aboard-named provider and re-pointing.
	var adoptPK *int

	// Step a: resolve the effective flows, groups, outpost, and bindings.
	authzSlug := s.Flow
	if authzSlug == "" {
		authzSlug = r.cfg.Flows.Authorization
	}
	authz, err := r.api.GetFlowBySlug(ctx, authzSlug)
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			return res, r.fail(res, CodeFlowMissing, "authorization flow "+authzSlug+" does not exist")
		}
		return res, r.fail(res, CodeAPI, "look up authorization flow "+authzSlug+": "+err.Error())
	}
	inval, err := r.api.GetFlowBySlug(ctx, r.cfg.Flows.Invalidation)
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			return res, r.fail(res, CodeFlowMissing, "invalidation flow "+r.cfg.Flows.Invalidation+" does not exist")
		}
		return res, r.fail(res, CodeAPI, "look up invalidation flow "+r.cfg.Flows.Invalidation+": "+err.Error())
	}

	effOutpost := s.Outpost
	if effOutpost == "" {
		effOutpost = r.cfg.Outpost
	}

	desired, err := r.resolveBindings(ctx, res, effectiveGroups(s, r.cfg), s.Policies)
	if err != nil {
		return res, err
	}

	// Prelude: read the existing application and, if present and not already an
	// aboard-owned object of the desired type, run the adoption gate. This is
	// read-only and happens before any provider or application write.
	app, err := r.api.GetApplicationBySlug(ctx, slug)
	appExists := true
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			appExists = false
			app = nil
		} else {
			return res, r.fail(res, CodeAPI, "look up application "+slug+": "+err.Error())
		}
	}
	if appExists {
		own, oerr := r.resolveOwnership(ctx, *app)
		if oerr != nil {
			return res, r.fail(res, CodeAPI, "resolve ownership of application "+slug+": "+oerr.Error())
		}
		ownedByDesired := own.owned && own.kind == s.Provider
		if !ownedByDesired {
			if aerr := r.adoptionGate(ctx, res, s, slug, app, own, desired); aerr != nil {
				return res, aerr
			}
			// Adoption was granted (the gate returned no error). Take over the
			// pre-existing provider the app points at by PATCHing it IN PLACE below,
			// rather than creating a fresh aboard-named provider and re-pointing the
			// app. Verified empirically against Authentik 2025.6.4: a
			// create-and-repoint leaves the old provider attached to the embedded
			// outpost with the SAME external_host, and aboard's app-based orphan scan
			// can never see it (it is not aboard-named and no application points at
			// it), so prune can never clean it and it lingers forever. Forward-auth
			// still RESOLVES with the duplicate (the outpost picks one deterministically
			// and returns a correct 302-to-login), so this is a cleanliness and
			// prunability fix, not a resolution fix. The single full-body PATCH the
			// converge step does both renames and reconfigures the provider, which
			// also sidesteps Authentik's proxy-provider validator rejecting a
			// name-only PATCH ("internal_host cannot be empty ...") on a partial
			// update that omits mode.
			if app != nil && app.Provider != nil {
				adoptPK = app.Provider
			}
		}
	}

	// External-host collision refusal (forward-auth only), BEFORE any provider
	// write. A second aboard-owned provider on an external_host another aboard
	// provider already claims collides in the embedded outpost and 302-loops
	// forever, so aboard refuses to create it rather than take an app down. The
	// provider this reconcile will own (the marker-named one on a re-run, or the
	// adopted provider being renamed in place) is excluded, so a re-run of the same
	// slug never collides with itself.
	if s.Provider == spec.ProviderForwardAuth {
		if err := r.checkExternalHostCollision(ctx, res, s, markerName, adoptPK); err != nil {
			return res, err
		}
	}

	// Step b: provider convergence. The provider is always named "<slug>
	// (aboard)", the ownership marker (Fork 2).
	var providerPK int
	switch s.Provider {
	case spec.ProviderForwardAuth:
		providerPK, err = r.convergeProxyProvider(ctx, res, s, markerName, authz.PK, inval.PK, adoptPK)
	case spec.ProviderOIDC:
		providerPK, err = r.convergeOAuth2Provider(ctx, res, s, slug, markerName, authz.PK, inval.PK, adoptPK)
	case spec.ProviderSAML:
		providerPK, err = r.convergeSAMLProvider(ctx, res, s, markerName, authz.PK, inval.PK, adoptPK)
	default:
		return res, r.fail(res, CodeProviderUnknown, "unknown provider type "+string(s.Provider))
	}
	if err != nil {
		return res, err
	}
	res.ProviderPK = providerPK

	// Step c: application convergence.
	appPK, err := r.convergeApplication(ctx, res, s, slug, providerPK, appExists)
	if err != nil {
		return res, err
	}
	res.AppPK = appPK

	// Step d: bindings, STRICT, BEFORE the attach.
	if err := r.convergeBindings(ctx, res, appPK, desired); err != nil {
		return res, err
	}

	// Step e: outpost attach, LAST. This is the go-live moment for a forward-auth
	// provider, and it is reachable only when every step above succeeded: each
	// returns its error before this point, so a failed reconcile leaves the
	// provider unattached and nothing live (Fork 4; "Must verify empirically"
	// item 2). OIDC has no outpost step.
	if s.Provider == spec.ProviderForwardAuth {
		if err := r.attachOutpost(ctx, res, effOutpost, providerPK, s.Host); err != nil {
			return res, err
		}
	}

	return res, nil
}

// checkExternalHostCollision refuses a forward-auth reconcile that would leave two
// aboard-owned providers claiming the same external_host. It lists every proxy
// provider, and if any OTHER aboard-owned one (not the marker-named provider this
// slug owns, and not the provider being adopted in place) already carries
// external_host "https://<host>", it fails with CodeDuplicateHost BEFORE any
// write, so the collision is never created. This is the direct guard against the
// redirect-loop outage a duplicate external_host caused.
func (r *Reconciler) checkExternalHostCollision(ctx context.Context, res *Result, s spec.Spec, markerName string, adoptPK *int) error {
	provs, err := r.api.ListProxyProviders(ctx, orphanListPageSize)
	if err != nil {
		return r.fail(res, CodeAPI, "list proxy providers for external-host collision check: "+err.Error())
	}
	want := "https://" + s.Host
	for _, p := range provs {
		if !isAboardProviderName(p.Name) {
			continue
		}
		if p.Name == markerName {
			continue // the provider this slug already owns, not a collision
		}
		if adoptPK != nil && p.PK == *adoptPK {
			continue // the provider being adopted (renamed) in place
		}
		if p.ExternalHost == want {
			return r.fail(res, CodeDuplicateHost,
				"external_host "+want+" is already claimed by aboard-owned provider "+p.Name+
					"; two providers on one host collide in the embedded outpost and auth-loop forever. "+
					"Resolve the duplicate (prune the orphaned/renamed app) before this app can go live")
		}
	}
	return nil
}

// CodeProviderUnknown is an unrecognized provider type reaching the reconciler.
// Defense in depth; discovery validates the enum first.
const CodeProviderUnknown = "provider-unknown"

// fail records a SeverityError Issue on res and returns the matching typed
// Error, so the terminal failure is both routable (in res.Issues) and returnable
// (for control flow). It never carries a secret value.
func (r *Reconciler) fail(res *Result, code, msg string) error {
	res.Issues = append(res.Issues, discovery.Issue{
		Severity: discovery.SeverityError,
		Code:     code,
		Message:  msg,
	})
	return &Error{Code: code, Message: msg}
}

// warn records a SeverityWarning Issue on res.
func (r *Reconciler) warn(res *Result, code, msg string) {
	res.Issues = append(res.Issues, discovery.Issue{
		Severity: discovery.SeverityWarning,
		Code:     code,
		Message:  msg,
	})
}

// info records a SeverityInfo Issue on res.
func (r *Reconciler) info(res *Result, code, msg string) {
	res.Issues = append(res.Issues, discovery.Issue{
		Severity: discovery.SeverityInfo,
		Code:     code,
		Message:  msg,
	})
}

// effectiveGroups applies the three-state Groups convention (Fork 5): unset uses
// the fleet default, the none sentinel is an empty gate (any authenticated
// user), and an explicit list replaces the fleet default wholesale.
func effectiveGroups(s spec.Spec, cfg *config.Config) []string {
	if !s.GroupsSet {
		return cfg.Defaults.Groups
	}
	if s.GroupsNone() {
		return nil
	}
	return s.Groups
}

// effectiveSession is the session length to send: the container's
// aboard.forwardauth.session label when set, else the fleet default
// forwardauth.session, else empty (nothing is sent).
func effectiveSession(s spec.Spec, cfg *config.Config) string {
	if s.ForwardAuth.SessionLength != "" {
		return s.ForwardAuth.SessionLength
	}
	return strings.TrimSpace(cfg.ForwardAuth.Session)
}

// groupsScopeName is the configured OIDC groups scope-mapping name aboard
// attaches when group-claim is on. It falls back to the fleet default when the
// config was built without Load's defaulting (a test config), so the reconciler
// never resolves an empty scope name.
func (r *Reconciler) groupsScopeName() string {
	if r.cfg.OIDC.GroupsScope != "" {
		return r.cfg.OIDC.GroupsScope
	}
	return config.DefaultGroupsScope
}

// policyEngineMode maps the require mode to Authentik's policy-engine mode.
func policyEngineMode(req spec.Require) string {
	if req == spec.RequireAll {
		return authentik.PolicyEngineModeAll
	}
	return authentik.PolicyEngineModeAny
}

// containsInt reports whether xs contains x.
func containsInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// dedupe returns xs with duplicates removed, preserving first-seen order. It
// keeps the always-present OIDC scopes from being requested twice if an operator
// also lists one in aboard.oidc.scopes.
func dedupe(xs []string) []string {
	seen := make(map[string]bool, len(xs))
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		if seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// resolveBindings turns the effective group and policy names into resolved
// desiredBindings. A missing group is a sticky error unless ABOARD_CREATE_GROUPS
// is set, in which case it is created empty and warned. A missing policy is
// always an error, never created (Fork 5).
func (r *Reconciler) resolveBindings(ctx context.Context, res *Result, groups, policies []string) ([]desiredBinding, error) {
	var out []desiredBinding

	for _, name := range groups {
		grp, err := r.api.GetGroupByName(ctx, name)
		if err == nil {
			out = append(out, desiredBinding{isGroup: true, pk: grp.PK, name: name})
			continue
		}
		if !errors.Is(err, authentik.ErrNotFound) {
			return nil, r.fail(res, CodeAPI, "look up group "+name+": "+err.Error())
		}
		if !r.cfg.Globals.CreateGroups {
			return nil, r.fail(res, CodeGroupMissing, groupMissingMessage(ctx, r.api, name))
		}
		created, cerr := r.api.CreateGroup(ctx, name)
		if cerr != nil {
			return nil, r.fail(res, CodeAPI, "create group "+name+": "+cerr.Error())
		}
		r.warn(res, CodeGroupCreated, "created missing group "+name+" (empty) under ABOARD_CREATE_GROUPS")
		out = append(out, desiredBinding{isGroup: true, pk: created.PK, name: name})
	}

	for _, name := range policies {
		pol, err := r.api.GetPolicyByName(ctx, name)
		if err != nil {
			if errors.Is(err, authentik.ErrNotFound) {
				return nil, r.fail(res, CodePolicyMissing, "policy "+name+" does not exist (policies are bound, never created)")
			}
			return nil, r.fail(res, CodeAPI, "look up policy "+name+": "+err.Error())
		}
		out = append(out, desiredBinding{isGroup: false, pk: pol.PK, name: name})
	}

	return out, nil
}

// groupMissingMessage builds the CodeGroupMissing error text: the missing
// group name, plus the available Authentik group namespace, so the operator
// sees which groups actually exist at the point of the typo instead of having
// to leave aboard and read Authentik directly.
//
// The available-groups lookup is BEST-EFFORT and never masks the primary
// failure: the caller always gets a CodeGroupMissing error naming the missing
// group, whether or not ListGroups succeeds. A failed lookup is reported
// inline (with its own error text) rather than silently dropped, so a broken
// enrichment path is itself visible instead of quietly degrading to the old
// bare message.
func groupMissingMessage(ctx context.Context, api API, name string) string {
	msg := "group " + name + " does not exist (set ABOARD_CREATE_GROUPS=true to create it empty)"

	groups, err := api.ListGroups(ctx)
	if err != nil {
		return msg + "; available groups could not be listed: " + err.Error()
	}
	if len(groups) == 0 {
		return msg + "; no groups exist in Authentik"
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.Name
	}
	sort.Strings(names)
	return msg + "; available groups: " + strings.Join(names, ", ")
}

// convergeProxyProvider creates or PATCHes the aboard-named proxy provider for a
// forward-auth spec and returns its pk.
func (r *Reconciler) convergeProxyProvider(ctx context.Context, res *Result, s spec.Spec, name, authzPK, invalPK string, adoptPK *int) (int, error) {
	body := authentik.ProxyProviderRequest{
		Name:              name,
		AuthorizationFlow: authzPK,
		InvalidationFlow:  invalPK,
		ExternalHost:      "https://" + s.Host,
		Mode:              authentik.ProxyModeForwardSingle,
		SkipPathRegex:     strings.Join(s.ForwardAuth.PublicPaths, "\n"),
		// Empty unless the label or the fleet default is set, which omits the
		// field and leaves Authentik's own default in place.
		AccessTokenValidity: effectiveSession(s, r.cfg),
	}

	// Adoption: PATCH the pre-existing provider the app points at, in place. This
	// single full-body PATCH both renames it to the marker and pushes the desired
	// shape, taking ownership without creating a duplicate.
	if adoptPK != nil {
		patched, perr := r.api.PatchProxyProvider(ctx, *adoptPK, body)
		if perr != nil {
			return 0, r.fail(res, CodeAPI, "adopt forward-auth provider as "+name+": "+perr.Error())
		}
		res.Actions = append(res.Actions, "adopted forward-auth provider as "+name)
		return patched.PK, nil
	}

	existing, err := r.api.GetProxyProviderByName(ctx, name)
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			created, cerr := r.api.CreateProxyProvider(ctx, body)
			if cerr != nil {
				return 0, r.fail(res, CodeAPI, "create forward-auth provider "+name+": "+cerr.Error())
			}
			res.Actions = append(res.Actions, "created forward-auth provider "+name)
			return created.PK, nil
		}
		return 0, r.fail(res, CodeAPI, "look up forward-auth provider "+name+": "+err.Error())
	}
	patched, perr := r.api.PatchProxyProvider(ctx, existing.PK, body)
	if perr != nil {
		return 0, r.fail(res, CodeAPI, "patch forward-auth provider "+name+": "+perr.Error())
	}
	res.Actions = append(res.Actions, "patched forward-auth provider "+name)
	return patched.PK, nil
}

// convergeOAuth2Provider creates or PATCHes the aboard-named OAuth2 provider for
// an OIDC spec and returns its pk. It resolves the client secret inward (by
// NAME, length-checked, never logged), the signing key, and the always-present
// plus extra scope mappings.
func (r *Reconciler) convergeOAuth2Provider(ctx context.Context, res *Result, s spec.Spec, slug, name, authzPK, invalPK string, adoptPK *int) (int, error) {
	clientType := authentik.ClientTypeConfidential
	if s.OIDC.ClientKind == spec.ClientPublic {
		clientType = authentik.ClientTypePublic
	}

	var clientSecret string
	if clientType == authentik.ClientTypeConfidential {
		val, err := r.resolve(s.OIDC.SecretName)
		if err != nil {
			// The resolver names the secret by NAME, never its value.
			return 0, r.fail(res, CodeSecretMissing, "resolve OIDC client secret "+s.OIDC.SecretName+": "+err.Error())
		}
		if lerr := secret.CheckOIDCLength(s.OIDC.SecretName, val); lerr != nil {
			return 0, r.fail(res, CodeSecretWeak, lerr.Error())
		}
		clientSecret = val
	}

	signingKey, err := r.resolveSigningKey(ctx, res, r.cfg.OIDC.SigningKey)
	if err != nil {
		return 0, err
	}

	// The scope mappings: the always-present openid, email, profile, then any
	// extras from aboard.oidc.scopes, then the groups scope when group-claim is on
	// (default). dedupe keeps the groups scope from being requested twice if the
	// operator also lists it in aboard.oidc.scopes. A missing groups scope is its
	// own loud error pointing at the blueprint, distinct from a generic missing
	// scope, because aboard references it by name and never creates it.
	groupsScope := r.groupsScopeName()
	scopeNames := append(append([]string{}, alwaysScopes...), s.OIDC.Scopes...)
	if s.GroupsClaim {
		scopeNames = append(scopeNames, groupsScope)
	}
	var mappingPKs []string
	for _, scopeName := range dedupe(scopeNames) {
		m, merr := r.api.GetScopeMappingByName(ctx, scopeName)
		if merr != nil {
			if errors.Is(merr, authentik.ErrNotFound) {
				if s.GroupsClaim && scopeName == groupsScope {
					return 0, r.fail(res, CodeGroupsScopeMissing,
						"groups scope mapping "+groupsScope+" does not exist: group-claim is on but the OIDC groups scope is not defined. "+
							"Add it as IaC (aboard render --blueprint emits an authentik_providers_oauth2.scopemapping named "+groupsScope+
							"), or set aboard.groups.claim=false to opt out")
				}
				return 0, r.fail(res, CodeScopeMissing, "scope mapping "+scopeName+" does not exist")
			}
			return 0, r.fail(res, CodeAPI, "look up scope mapping "+scopeName+": "+merr.Error())
		}
		mappingPKs = append(mappingPKs, m.PK)
	}

	clientID := s.OIDC.ClientID
	if clientID == "" {
		clientID = slug
	}

	redirects := make([]authentik.RedirectURI, 0, len(s.OIDC.Redirect))
	for _, u := range s.OIDC.Redirect {
		redirects = append(redirects, authentik.RedirectURI{MatchingMode: authentik.MatchingModeStrict, URL: u})
	}

	body := authentik.OAuth2ProviderRequest{
		Name:              name,
		AuthorizationFlow: authzPK,
		InvalidationFlow:  invalPK,
		RedirectURIs:      redirects,
		ClientType:        clientType,
		ClientID:          clientID,
		SigningKey:        signingKey,
		PropertyMappings:  mappingPKs,
	}
	if clientType == authentik.ClientTypeConfidential {
		body.ClientSecret = clientSecret
	}

	// Adoption: PATCH the pre-existing OIDC provider the app points at, in place,
	// renaming and reconfiguring it in one call rather than creating a duplicate.
	if adoptPK != nil {
		patched, perr := r.api.PatchOAuth2Provider(ctx, *adoptPK, body)
		if perr != nil {
			return 0, r.fail(res, CodeAPI, "adopt OIDC provider as "+name+": "+perr.Error())
		}
		res.Actions = append(res.Actions, "adopted OIDC provider as "+name)
		return patched.PK, nil
	}

	existing, err := r.api.GetOAuth2ProviderByName(ctx, name)
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			created, cerr := r.api.CreateOAuth2Provider(ctx, body)
			if cerr != nil {
				return 0, r.fail(res, CodeAPI, "create OIDC provider "+name+": "+cerr.Error())
			}
			res.Actions = append(res.Actions, "created OIDC provider "+name)
			return created.PK, nil
		}
		return 0, r.fail(res, CodeAPI, "look up OIDC provider "+name+": "+err.Error())
	}
	patched, perr := r.api.PatchOAuth2Provider(ctx, existing.PK, body)
	if perr != nil {
		return 0, r.fail(res, CodeAPI, "patch OIDC provider "+name+": "+perr.Error())
	}
	res.Actions = append(res.Actions, "patched OIDC provider "+name)
	return patched.PK, nil
}

// resolveSigningKey resolves a provider signing key: the certificate named by
// keyName (the fleet oidc.signing_key or saml.signing_key), else the first
// available signing key. Neither present is a sticky error. It is shared by the
// OIDC and SAML convergence, which both sign with a keypair Authentik holds.
func (r *Reconciler) resolveSigningKey(ctx context.Context, res *Result, keyName string) (string, error) {
	cert, err := r.api.GetCertificateByName(ctx, keyName)
	if err == nil {
		return cert.PK, nil
	}
	if !errors.Is(err, authentik.ErrNotFound) {
		return "", r.fail(res, CodeAPI, "look up signing key "+keyName+": "+err.Error())
	}
	first, ferr := r.api.GetFirstSigningKey(ctx)
	if ferr != nil {
		if errors.Is(ferr, authentik.ErrNotFound) {
			return "", r.fail(res, CodeSigningKeyMissing,
				"no signing key: neither "+keyName+" nor any fallback certificate with a private key exists")
		}
		return "", r.fail(res, CodeAPI, "look up fallback signing key: "+ferr.Error())
	}
	return first.PK, nil
}

// convergeSAMLProvider creates or PATCHes the aboard-named SAML provider for a
// SAML spec and returns its pk. It resolves the signing keypair (the fleet
// saml.signing_key, else the first available), and the property mappings: the
// managed default attribute mappings ALWAYS, plus any extras named in
// aboard.saml.mappings, so the assertion always carries attributes. SAML has no
// outpost step and no client secret.
func (r *Reconciler) convergeSAMLProvider(ctx context.Context, res *Result, s spec.Spec, name, authzPK, invalPK string, adoptPK *int) (int, error) {
	signingKey, err := r.resolveSigningKey(ctx, res, r.cfg.SAML.SigningKey)
	if err != nil {
		return 0, err
	}

	// Managed default attribute mappings, always attached, plus the named extras.
	mappingPKs, err := r.api.GetSAMLPropertyMappings(ctx)
	if err != nil {
		return 0, r.fail(res, CodeAPI, "list managed SAML property mappings: "+err.Error())
	}
	for _, mName := range s.SAML.Mappings {
		m, merr := r.api.GetSAMLPropertyMappingByName(ctx, mName)
		if merr != nil {
			if errors.Is(merr, authentik.ErrNotFound) {
				return 0, r.fail(res, CodeSAMLMappingMissing, "SAML property mapping "+mName+" does not exist")
			}
			return 0, r.fail(res, CodeAPI, "look up SAML property mapping "+mName+": "+merr.Error())
		}
		mappingPKs = append(mappingPKs, m.PK)
	}
	mappingPKs = dedupe(mappingPKs)

	binding := authentik.SpBindingPost
	if s.SAML.Binding == spec.SAMLBindingRedirect {
		binding = authentik.SpBindingRedirect
	}

	body := authentik.SAMLProviderRequest{
		Name:              name,
		AuthorizationFlow: authzPK,
		InvalidationFlow:  invalPK,
		ACSUrl:            s.SAML.ACSUrl,
		Audience:          s.SAML.Audience,
		Issuer:            s.SAML.Issuer,
		SpBinding:         binding,
		SigningKp:         signingKey,
		// A signing keypair is always resolved, and Authentik requires at least one
		// sign flag when one is set. aboard signs the assertion (Authentik's own
		// model default), which is what SPs most commonly verify.
		SignAssertion:    boolPtr(true),
		SignResponse:     boolPtr(false),
		PropertyMappings: mappingPKs,
	}

	// Adoption: PATCH the pre-existing SAML provider the app points at, in place,
	// renaming and reconfiguring it in one call rather than creating a duplicate.
	if adoptPK != nil {
		patched, perr := r.api.PatchSAMLProvider(ctx, *adoptPK, body)
		if perr != nil {
			return 0, r.fail(res, CodeAPI, "adopt SAML provider as "+name+": "+perr.Error())
		}
		res.Actions = append(res.Actions, "adopted SAML provider as "+name)
		return patched.PK, nil
	}

	existing, err := r.api.GetSAMLProviderByName(ctx, name)
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			created, cerr := r.api.CreateSAMLProvider(ctx, body)
			if cerr != nil {
				return 0, r.fail(res, CodeAPI, "create SAML provider "+name+": "+cerr.Error())
			}
			res.Actions = append(res.Actions, "created SAML provider "+name)
			return created.PK, nil
		}
		return 0, r.fail(res, CodeAPI, "look up SAML provider "+name+": "+err.Error())
	}
	patched, perr := r.api.PatchSAMLProvider(ctx, existing.PK, body)
	if perr != nil {
		return 0, r.fail(res, CodeAPI, "patch SAML provider "+name+": "+perr.Error())
	}
	res.Actions = append(res.Actions, "patched SAML provider "+name)
	return patched.PK, nil
}

// convergeApplication creates or PATCHes the Application by slug and returns its
// pk. Security-relevant fields (provider, policy engine mode) are always sent;
// cosmetic fields (launch, description, icon) are sent only when the label
// declared them, so a UI-set value survives (Fork 5, "Field ownership"). The
// icon rides its own set_icon_url action because meta_icon is read-only on the
// normal request body.
func (r *Reconciler) convergeApplication(ctx context.Context, res *Result, s spec.Spec, slug string, providerPK int, appExists bool) (string, error) {
	pk := providerPK
	body := authentik.ApplicationRequest{
		Name:             s.Title,
		Slug:             slug,
		Provider:         &pk,
		PolicyEngineMode: policyEngineMode(s.Require),
	}
	if s.LaunchSet {
		if s.LaunchNone {
			body.MetaLaunchURL = hiddenLaunchURL
		} else {
			body.MetaLaunchURL = s.Launch
		}
	}
	if s.DescriptionSet {
		body.MetaDescription = s.Description
	}

	var app *authentik.Application
	var err error
	if appExists {
		app, err = r.api.PatchApplication(ctx, slug, body)
		if err != nil {
			return "", r.fail(res, CodeAPI, "patch application "+slug+": "+err.Error())
		}
		res.Actions = append(res.Actions, "patched application "+slug)
	} else {
		app, err = r.api.CreateApplication(ctx, body)
		if err != nil {
			return "", r.fail(res, CodeAPI, "create application "+slug+": "+err.Error())
		}
		res.Actions = append(res.Actions, "created application "+slug)
	}

	if s.IconSet {
		if err := r.api.SetApplicationIconURL(ctx, slug, s.Icon); err != nil {
			return "", r.fail(res, CodeAPI, "set icon on application "+slug+": "+err.Error())
		}
		res.Actions = append(res.Actions, "set application icon "+slug)
	}

	return app.PK, nil
}

// convergeBindings enforces strict binding ownership on the aboard-owned
// Application (Fork 5): the desired set IS the binding set. It creates the
// desired bindings that are missing and DELETES every existing binding not in
// the desired set (group, policy, or any other kind), warning what it removed.
// An empty desired set (groups=none and no policies) means any authenticated
// user, and strict still removes any stray binding.
func (r *Reconciler) convergeBindings(ctx context.Context, res *Result, appPK string, desired []desiredBinding) error {
	existing, err := r.api.ListBindingsForTarget(ctx, appPK)
	if err != nil {
		return r.fail(res, CodeAPI, "list bindings for application "+appPK+": "+err.Error())
	}

	desiredByKey := make(map[string]desiredBinding, len(desired))
	for _, d := range desired {
		desiredByKey[d.key()] = d
	}

	// Remove stray bindings first so the app is never momentarily wider than the
	// labels declare, then add the desired ones that are missing.
	present := make(map[string]bool, len(existing))
	var removed []string
	for _, b := range existing {
		k := existingBindingKey(b)
		if k != "" {
			if _, want := desiredByKey[k]; want {
				present[k] = true
				continue
			}
		}
		if derr := r.api.DeleteBinding(ctx, b.PK); derr != nil {
			return r.fail(res, CodeAPI, "delete stray binding "+b.PK+": "+derr.Error())
		}
		removed = append(removed, describeExistingBinding(b))
	}

	for i, d := range desired {
		if present[d.key()] {
			continue
		}
		body := authentik.PolicyBindingRequest{
			Target:  appPK,
			Order:   i,
			Enabled: boolPtr(true),
			Negate:  boolPtr(false),
		}
		if d.isGroup {
			gpk := d.pk
			body.Group = &gpk
		} else {
			ppk := d.pk
			body.Policy = &ppk
		}
		if _, cerr := r.api.CreateBinding(ctx, body); cerr != nil {
			return r.fail(res, CodeAPI, "create binding for "+d.name+": "+cerr.Error())
		}
		res.Actions = append(res.Actions, "bound "+d.name)
	}

	if len(removed) > 0 {
		r.warn(res, CodeBindingRemoved,
			"strict binding ownership removed bindings absent from the labels: "+strings.Join(removed, ", "))
	}
	return nil
}

// attachOutpost is the go-live step (forward-auth only). It reads the target
// outpost, and if the provider is not already in its providers list, adds it and
// PATCHes the whole list back, read-modify-write, never dropping a provider it
// does not own (Fork 4). "embedded" resolves by the managed marker, any other
// name by exact name.
//
// Membership in the DB list is NOT go-live: the live outpost can serve a stale
// provider set while the list reads correct (the #605 incident, where aboard
// reported success on the attach alone and the app 404'd). So after the attach,
// for the embedded outpost, it VERIFIES the live outpost actually serves the host,
// forces a config reload if it does not, and surfaces a loud finding (leaving
// Attached false) if it still cannot confirm, rather than reporting a go-live it
// could not verify.
func (r *Reconciler) attachOutpost(ctx context.Context, res *Result, outpostName string, providerPK int, host string) error {
	var outpost *authentik.Outpost
	var err error
	if outpostName == config.DefaultOutpost {
		outpost, err = r.api.GetEmbeddedOutpost(ctx)
	} else {
		outpost, err = r.api.GetOutpostByName(ctx, outpostName)
	}
	if err != nil {
		if errors.Is(err, authentik.ErrNotFound) {
			return r.fail(res, CodeOutpostMissing, "outpost "+outpostName+" does not exist (aboard never creates outposts)")
		}
		return r.fail(res, CodeAPI, "look up outpost "+outpostName+": "+err.Error())
	}

	if !containsInt(outpost.Providers, providerPK) {
		merged := append(append([]int{}, outpost.Providers...), providerPK)
		if _, perr := r.api.PatchOutpostProviders(ctx, outpost.PK, merged); perr != nil {
			return r.fail(res, CodeAPI, "attach provider to outpost "+outpostName+": "+perr.Error())
		}
		res.Actions = append(res.Actions, "attached provider to outpost "+outpostName)
	}

	// Verify go-live against the LIVE embedded outpost. A named (non-embedded)
	// outpost has its own address aboard cannot reach, so the live probe is only
	// meaningful for the embedded one; for a named outpost the DB attach is the
	// best aboard can attest, and the residual is documented in docs/TESTING.md.
	if outpostName == config.DefaultOutpost {
		if err := r.verifyGoLive(ctx, res, outpost, providerPK, host); err != nil {
			return err
		}
	}

	res.Attached = true
	return nil
}

// verifyGoLive confirms the live embedded outpost actually serves host, not merely
// that the provider is in the DB list. It probes ONCE first: an already-served
// host returns immediately, so a healthy reconcile never waits. Only when the host
// is not yet served does it force a reload and POLL: the embedded outpost reloads
// its config asynchronously and slowly (~80s measured live, no server restart), so
// a single immediate re-probe false-reports stale, the exact bug the b2 e2e test
// caught. It polls with backoff up to the configured window, reporting live the
// moment the host serves and CodeGoLiveStale only after the whole window elapses
// unserved. A probe error is CodeGoLiveUnverified. All failures leave Attached
// false, because aboard must never report a go-live it could not confirm.
func (r *Reconciler) verifyGoLive(ctx context.Context, res *Result, outpost *authentik.Outpost, providerPK int, host string) error {
	serves, err := r.api.OutpostServesHost(ctx, host)
	if err != nil {
		return r.fail(res, CodeGoLiveUnverified, "could not verify the outpost serves host "+host+": "+err.Error())
	}
	if serves {
		return nil
	}

	// Attached in the DB but not served live: force a reload by re-PATCHing the
	// providers list (with the provider present), which re-triggers the outpost's
	// config push, then poll for the asynchronous reload to take effect.
	merged := append([]int{}, outpost.Providers...)
	if !containsInt(merged, providerPK) {
		merged = append(merged, providerPK)
	}
	if _, perr := r.api.PatchOutpostProviders(ctx, outpost.PK, merged); perr != nil {
		return r.fail(res, CodeAPI, "force outpost reload for host "+host+": "+perr.Error())
	}
	res.Actions = append(res.Actions, "forced outpost config reload for host "+host)

	return r.pollGoLive(ctx, res, host)
}

// pollGoLive waits for the embedded outpost to start serving host, polling with
// exponential backoff until it does (live) or the configured timeout elapses
// (CodeGoLiveStale). A probe error along the way is CodeGoLiveUnverified, and a
// cancelled context (a daemon shutdown) surfaces as unverified rather than a
// spurious stale. It is only reached for a not-yet-serving host, so a healthy
// reconcile never enters it.
func (r *Reconciler) pollGoLive(ctx context.Context, res *Result, host string) error {
	timeout := r.goLiveTimeout()
	deadline := r.now().Add(timeout)
	interval := goLivePollInitial
	for {
		if err := r.sleep(ctx, interval); err != nil {
			return r.fail(res, CodeGoLiveUnverified,
				"go-live poll for host "+host+" interrupted before the outpost served it: "+err.Error())
		}
		serves, err := r.api.OutpostServesHost(ctx, host)
		if err != nil {
			return r.fail(res, CodeGoLiveUnverified,
				"could not verify the outpost serves host "+host+" while polling after the reload: "+err.Error())
		}
		if serves {
			res.Actions = append(res.Actions, "outpost began serving host "+host+" after the reload")
			return nil
		}
		if !r.now().Before(deadline) {
			return r.fail(res, CodeGoLiveStale,
				"provider is in the outpost's providers list but the live outpost did not serve host "+host+
					" within "+timeout.String()+" of the forced reload: the outpost is attached but stale, the app is not live")
		}
		if interval < goLivePollMax {
			interval *= 2
			if interval > goLivePollMax {
				interval = goLivePollMax
			}
		}
	}
}

// goLiveTimeout is the configured go-live poll window, falling back to the default
// when the config was built without Load's defaulting (a test config), so the poll
// never runs with a zero window.
func (r *Reconciler) goLiveTimeout() time.Duration {
	if r.cfg != nil && r.cfg.Globals.GoLiveTimeout > 0 {
		return r.cfg.Globals.GoLiveTimeout
	}
	return config.DefaultGoLiveTimeout
}

// boolPtr returns a pointer to b, for the binding request's pointer bools where
// an explicit false is meaningful.
func boolPtr(b bool) *bool { return &b }

// existingBindingKey is the set-comparison identity of an existing PolicyBinding:
// its group or policy pk. A binding that is neither (a user binding, which
// aboard does not manage) has no key, so strict ownership treats it as stray.
func existingBindingKey(b authentik.PolicyBinding) string {
	if b.Group != nil && *b.Group != "" {
		return "g:" + *b.Group
	}
	if b.Policy != nil && *b.Policy != "" {
		return "p:" + *b.Policy
	}
	return ""
}

// describeExistingBinding names an existing binding for a removal warning, by pk
// (no name lookup, and never a secret).
func describeExistingBinding(b authentik.PolicyBinding) string {
	if b.Group != nil && *b.Group != "" {
		return "group " + *b.Group
	}
	if b.Policy != nil && *b.Policy != "" {
		return "policy " + *b.Policy
	}
	return "binding " + b.PK
}
