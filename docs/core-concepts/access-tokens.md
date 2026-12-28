---
title: Access token reference
description: Every claim on an access token, when it is present, and how the audience is chosen
weight: 18
---

# Access token reference

Access tokens are JWTs (RFC 9068) signed by the environment's active key and published at
`/.well-known/jwks.json`. The JOSE header carries `typ: at+jwt`, so a resource server can
refuse an ID Token presented in its place. Every grant — authorization code, refresh,
client credentials, device, CIBA and token exchange — mints through the same
`TokenIssuer`, so the shape below does not depend on how the token was obtained.

## Claims

| Claim | Present | Value |
|---|---|---|
| `iss` | always | The environment's issuer URL (matches discovery). |
| `sub` | always | The user's subject id; for `client_credentials`, the client id. |
| `client_id` | always | The client the token was issued to. |
| `aud` | always | See [Audience](#audience). |
| `scope` | always | Space-separated granted scopes (may be empty). |
| `jti` | always | Unique id; recorded so the token can be revoked and introspected. |
| `iat`, `exp` | always | Issued-at and expiry. Lifetime is the client's `access_token_ttl`, else `cbox-id.oauth.access_token_ttl` (900 s); a token whose scopes exactly match a `cbox-id.oauth.scope_token_ttls` entry (by default `account:apps:read`, 12 h) gets that entry's lifetime instead. Always capped by `max_access_token_ttl`. |
| `org` | always | The organization the grant is bound to, or `null`. |
| `org_name` | when `org` is set | The organization's display name. |
| `roles`, `permissions` | user tokens with any grant | The person's roles and their permissions for one app — the API's linked app when the token is for a [registered API](apis-and-scopes.md) that names one, otherwise the requesting client's. Environment-wide grants count when no organization is bound. Absent on `client_credentials`. |
| `feature_flags` | with the `feature_flags` scope | The sorted keys of every [feature flag](feature-flags.md) on for the subject in `org`; an empty list when none is. A `client_credentials` token is evaluated for its organization. |
| `ent`, `ent_ver` | when the org has Claims-mode entitlements | Embedded capability gates and the highest version among them. |
| `cnf.jkt` | DPoP-bound tokens | RFC 9449 key thumbprint; `token_type` is then `DPoP`. |
| `auth_time`, `acr` | user grants with a recorded login | RFC 9470 §6.1: when the person signed in, and the class reached (`urn:cbox-id:aal1`/`aal2`, derived from the login's `amr`). Authorization code and its refreshes carry both, always the original login's values. CIBA carries `auth_time` only. Device, token exchange, support-session and `client_credentials` tokens carry neither. See [Require step-up authentication](../cookbook/require-step-up-authentication.md). |
| custom | when a `TokenMinting` hook adds them | Hooks can add claims but never overwrite the ones above. |

## Audience

`aud` is decided once per token by the audience resolver:

| Situation | `aud` |
|---|---|
| No `resource`, no registered API scope | the issuer (RFC 9068 §2.2 requires an audience) |
| `resource` that is not a registered API | that URI, verbatim; registered API scopes are dropped from the token |
| `resource` naming a registered API, or no `resource` and the scopes belong to exactly one API | the API's identifier — or `[identifier, issuer]` when the token carries `openid`, so UserInfo still accepts it |
| No `resource` and scopes of more than one API | refused: `invalid_target` |

When a token is for a registered API its `scope` holds only that API's scopes plus the
protocol scopes (`openid`, `profile`, `email`, `offline_access`, `organizations`,
`groups`, `feature_flags`). The rules and the ownership model are in [APIs and scopes](apis-and-scopes.md).

A refresh re-mints the scopes and audience the original token was granted. Only one of the
environment's own apps can gain a scope on a refresh; see [Gaining a scope on refresh](#gaining-a-scope-on-refresh).

## Switching organization on refresh

A first-party app can move the person to another of their organizations without a browser
round trip. This matters most for native apps, where every trip to `/authorize` shows a
system sign-in sheet. The app adds `organization` to an ordinary refresh:

```http
POST /oauth/token
grant_type=refresh_token&client_id=…&refresh_token=…&organization=<organization id>
```

The response has the same shape as any refresh: a new `access_token`, `id_token` (with
`openid`), `refresh_token`, `expires_in` and `scope`. The new tokens carry the named
organization's `org`, `org_name` and `org_role`, plus the app's roles and permissions there.
Scopes, audience, DPoP binding, `auth_time`, `amr` and `sid` are carried over unchanged.
The new refresh token stays bound to the new organization, so later refreshes need no
parameter.

Switching is off until `cbox-id.oauth.organization_switch.enabled` (`CBOX_ID_ORGANIZATION_SWITCH`)
is on. Discovery says whether it is with `refresh_token_organization_switch_supported`.

| Request | Answer |
|---|---|
| `organization` empty or not a string, or switching off | `invalid_request`, token kept |
| client not first-party, or owned by an organization | `unauthorized_client`, token kept |
| organization unknown, closed, not the person's through an active membership, or refused by `OrganizationSwitchPolicy` | `invalid_grant`, token kept (one wording for all) |
| `organization` equal to the token's own | a plain rotation |

**Same family.** The switched token stays in the rotation family of the token it replaced.
Reuse detection, the 10-second grace window and revocation therefore cover both
organizations: replaying the old token after the window revokes the switched one too. If a
switch started a new family, someone who stole a refresh token and switched it first would
hold a lineage the real holder's replay could no longer revoke. A within-grace replay of the
same switch returns the same successor. A replay naming another organization is refused,
because a token has one successor.

Revocation follows the token's current organization. Removing the person from the
organization they switched into (`withdrawAccess`, or a role change through `revokeForUser`)
revokes the switched grant. `revoke()` (RFC 7009) revokes the access tokens of every
organization the family went through.

Bind your own `OrganizationSwitchPolicy` to enforce whatever else your `/authorize` requires
to enter an organization, such as an SSO mandate. The default adds no conditions.

## Gaining a scope on refresh

When an app is given a new scope after the person signed in, a first-party, platform-owned
app gets it on its next refresh instead of a new login. The app names its scopes on the
refresh, as RFC 6749 §6 allows:

```http
POST /oauth/token
grant_type=refresh_token&client_id=…&refresh_token=…&scope=openid offline_access plates:read
```

A scope the grant holds changes nothing. A scope it lacks is added when the client is
first-party and owned by no organization, the grant has a person behind it, and the client
is registered for the scope. Such an app skips the consent screen, so a new login would grant
the same scope without asking. The new refresh token carries the added scopes, so later
refreshes keep them without naming them. `scope` and `organization` can go in one request.

Upgrade is off until `cbox-id.oauth.refresh_scope_upgrade.enabled` (`CBOX_ID_REFRESH_SCOPE_UPGRADE`)
is on. Discovery says whether it is with `refresh_token_scope_upgrade_supported`.

| Request | Answer |
|---|---|
| only scopes the grant holds | a plain rotation |
| a scope the grant lacks, while upgrade is off, or from a client that is not first-party and platform-owned | `invalid_scope`, token kept |
| a scope the client is not registered for | `invalid_scope`, token kept |

## The organizations claim per app

With the `organizations` scope, the claim lists the person's active memberships. A host can
narrow that list per app by binding `ClientOrganizations`: a product's switcher then shows
the organizations that are its customers, not every company the person belongs to. The
organization the grant is bound to is always in the list. The default shows every
membership.

## Verifying one

A resource server should check `iss`, the signature against the JWKS, `typ: at+jwt`, `exp`,
that its own identifier is in `aud`, and the scopes or permissions it needs. A string `aud`
and an array `aud` are both valid JWT; compare by membership.

Every token an app holds carries that app's `client_id`, including one issued to a person
signed in through it. Do not treat `client_id` as the caller's identity on its own. Only a
machine token (`client_credentials`) acts as the app: active, `sub` equal to `client_id`,
and no `act` claim. `Introspection::isMachine()` checks all three:

```php
if ($token->isMachine()) {
    // The app itself: its own secrets, its own grants, service-to-service questions.
} else {
    // A person ($token->subject), through that app. Hold them to their own access.
}
```

## Resource-server introspection

A confidential client can introspect its own tokens at `/oauth/introspect`. A resource
server accepting tokens minted to another client needs an explicit host-side grant:

```php
// config/cbox-id.php, within oauth.introspection:
'resource_servers' => [
    'registered-resource-client-id' => ['https://api.example.com'],
],
```

The default is an empty map. Register the API audience and confidential client normally;
then an operator grants only the exact audience that server owns. API-to-app RBAC linkage
(`oauth_apis.client_id`) does not grant introspection access. This map is not a dynamic
client-registration field. No wildcard, URI-prefix, issuer-audience or multi-audience
matching is performed.

The caller authenticates using its own confidential-client credentials and sends the
original access token as `token`. A valid grant returns the normal introspection response,
including the original `client_id`, subject, audience, token type and authentication
context. The resource server must still check its audience, required scopes, caller
integration delegation and current application permissions. A DPoP token's `cnf` must
be enforced; an introspection grant does not convert it into an ordinary bearer.

Cross-client introspection also checks current organization status and, for user tokens
bound to an organization, active membership. Removed or suspended members and inactive
organizations return only `{"active": false}`. Organization-owned resource clients cannot
inspect another organization's token. Environment scoping and token revocation remain
in force. Removing a configured grant stops subsequent cross-client introspection without
revoking the original client's token. Own-token introspection behavior is unchanged.

The `ResourceIntrospectionAccess` contract can be rebound by hosts that keep these
explicit grants in another authoritative store.
