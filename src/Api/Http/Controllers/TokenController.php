<?php

declare(strict_types=1);

namespace Cbox\Id\Api\Http\Controllers;

use Cbox\Id\AccessControl\Contracts\AccessChecker;
use Cbox\Id\Api\Support\ClientAuthenticator;
use Cbox\Id\Api\Support\IdentityClaims;
use Cbox\Id\Api\Support\ServerMetadata;
use Cbox\Id\ExternalActions\Exceptions\ActionDenied;
use Cbox\Id\FeatureFlags\Support\FeatureFlagClaim;
use Cbox\Id\Identity\Contracts\Subjects;
use Cbox\Id\Kernel\Crypto\Contracts\TokenSigner;
use Cbox\Id\Kernel\Crypto\Enums\SigningAlg;
use Cbox\Id\Kernel\Crypto\Support\Base64Url;
use Cbox\Id\OAuthServer\Contracts\AuthenticationAwareTokenIssuer;
use Cbox\Id\OAuthServer\Contracts\AuthorizationCodes;
use Cbox\Id\OAuthServer\Contracts\BackchannelAuthentication;
use Cbox\Id\OAuthServer\Contracts\DeviceAuthorization;
use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchingRefreshTokens;
use Cbox\Id\OAuthServer\Contracts\RefreshTokens;
use Cbox\Id\OAuthServer\Contracts\ScopeUpgradingRefreshTokens;
use Cbox\Id\OAuthServer\Contracts\SupportSessions;
use Cbox\Id\OAuthServer\Contracts\TokenExchange;
use Cbox\Id\OAuthServer\Contracts\TokenIssuer;
use Cbox\Id\OAuthServer\Dpop\DpopProofValidator;
use Cbox\Id\OAuthServer\Enums\AuthenticationContextClass;
use Cbox\Id\OAuthServer\Enums\ProtocolScope;
use Cbox\Id\OAuthServer\Exceptions\CibaAccessDenied;
use Cbox\Id\OAuthServer\Exceptions\CibaAuthorizationPending;
use Cbox\Id\OAuthServer\Exceptions\CibaExpired;
use Cbox\Id\OAuthServer\Exceptions\CibaSlowDown;
use Cbox\Id\OAuthServer\Exceptions\DeviceAccessDenied;
use Cbox\Id\OAuthServer\Exceptions\DeviceAuthorizationPending;
use Cbox\Id\OAuthServer\Exceptions\DeviceExpired;
use Cbox\Id\OAuthServer\Exceptions\DeviceSlowDown;
use Cbox\Id\OAuthServer\Exceptions\InvalidAudience;
use Cbox\Id\OAuthServer\Exceptions\InvalidDpopProof;
use Cbox\Id\OAuthServer\Exceptions\InvalidGrant;
use Cbox\Id\OAuthServer\Exceptions\InvalidTokenExchange;
use Cbox\Id\OAuthServer\Exceptions\OrganizationSwitchRefused;
use Cbox\Id\OAuthServer\Exceptions\ScopeNotGranted;
use Cbox\Id\OAuthServer\Models\Client;
use Cbox\Id\OAuthServer\Support\AccessTokenLifetime;
use Cbox\Id\OAuthServer\Support\DynamicGrantPolicy;
use Cbox\Id\OAuthServer\Support\GrantPolicy;
use Cbox\Id\OAuthServer\Support\ResourceParameter;
use Cbox\Id\OAuthServer\ValueObjects\ActingParty;
use Cbox\Id\OAuthServer\ValueObjects\AuthenticationEvent;
use Cbox\Id\OAuthServer\ValueObjects\AuthorizationDetails;
use Cbox\Id\OAuthServer\ValueObjects\AuthorizedGrant;
use Cbox\Id\OAuthServer\ValueObjects\IdTokenGrant;
use Cbox\Id\OAuthServer\ValueObjects\IssuedToken;
use Cbox\Id\OAuthServer\ValueObjects\RefreshGrant;
use Cbox\Id\OAuthServer\ValueObjects\TokenExchangeRequest;
use Cbox\Id\Organization\Contracts\Memberships;
use Cbox\Id\Organization\Contracts\Organizations;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * `POST /oauth/token` — the token endpoint. Supports `client_credentials` (M2M),
 * `authorization_code` with mandatory PKCE (S256), and `refresh_token` with
 * rotation + reuse detection. Access tokens and the id_token are RS256 JWTs
 * signed by the Crypto kernel. Tokens can be audience-bound via the RFC 8707
 * `resource` parameter.
 */
class TokenController
{
    /**
     * The algorithm id_tokens are signed with. Named once so the signature and the
     * at_hash digest are derived from the same source and cannot diverge.
     */
    public const ID_TOKEN_ALG = SigningAlg::RS256;

    private readonly IdentityClaims $identity;

    public function __construct(
        private readonly ClientAuthenticator $clientAuth,
        private readonly AuthorizationCodes $codes,
        private readonly TokenIssuer $issuer,
        private readonly TokenSigner $signer,
        private readonly RefreshTokens $refreshTokens,
        private readonly DpopProofValidator $dpop,
        private readonly DeviceAuthorization $device,
        private readonly BackchannelAuthentication $ciba,
        Organizations $organizations,
        private readonly TokenExchange $exchange,
        private readonly AccessChecker $access,
        Memberships $memberships,
        private readonly SupportSessions $supportSessions,
        // Trailing and optional so existing constructions keep compiling.
        ?FeatureFlagClaim $featureFlags,
        private readonly ?DynamicGrantPolicy $dynamicGrants = null,
        ?IdentityClaims $identity = null,
    ) {
        $this->identity = $identity ?? new IdentityClaims(
            app(Subjects::class),
            $organizations,
            $memberships,
            $access,
            $featureFlags ?? app(FeatureFlagClaim::class),
        );
    }

    public function __invoke(Request $request): JsonResponse
    {
        // RFC 9449: a DPoP header sender-constrains the issued token to the client's
        // key. Validate it once (against this method+URL) and thread the thumbprint
        // into whichever grant runs.
        try {
            $jkt = $this->dpopBinding($request);
        } catch (InvalidDpopProof $e) {
            return $this->error('invalid_dpop_proof', 400, $e->getMessage());
        }

        // RFC 8707 §2: a present-but-malformed `resource` is an error, not a token
        // silently issued unbound (which would over-scope it to every audience) — and so
        // is a repeated one, which PHP's parser would otherwise collapse to its last
        // value. See ResourceParameter for why one token names one audience.
        try {
            $resource = ResourceParameter::fromRequest($request);
        } catch (InvalidAudience $e) {
            return $this->error($e->error, 400, $e->getMessage());
        }

        try {
            return match ($request->string('grant_type')->toString()) {
                'client_credentials' => $this->clientCredentials($request, $jkt, $resource),
                'authorization_code' => $this->authorizationCode($request, $jkt, $resource),
                'refresh_token' => $this->refreshToken($request, $jkt, $resource),
                'urn:ietf:params:oauth:grant-type:device_code' => $this->deviceCode($request, $jkt, $resource),
                'urn:openid:params:grant-type:ciba' => $this->ciba($request, $jkt, $resource),
                'urn:ietf:params:oauth:grant-type:token-exchange' => $this->tokenExchange($request, $jkt, $resource),
                default => $this->error('unsupported_grant_type', 400),
            };
        } catch (InvalidGrant $e) {
            return $this->error('invalid_grant', 400, $e->getMessage());
        } catch (ActionDenied) {
            // A TokenMinting inline hook vetoed issuance (fires on every grant).
            return $this->error('access_denied', 400);
        } catch (InvalidAudience $e) {
            // The requested scopes and `resource` do not fit the registered APIs (fires on
            // every grant — the issuer resolves the audience for all of them).
            return $this->error($e->error, 400, $e->getMessage());
        }
    }

    private function dpopBinding(Request $request): ?string
    {
        $proof = $request->header('DPoP');

        if (! is_string($proof) || $proof === '') {
            return null;
        }

        return $this->dpop->verify($proof, $request->method(), $request->url());
    }

    private function clientCredentials(Request $request, ?string $dpopJkt, ?string $resource): JsonResponse
    {
        $client = $this->clientAuth->authenticateConfidential($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'client_credentials')) {
            return $this->error('unauthorized_client', 400);
        }

        $requested = $this->scopes($request);

        // Down-scoping a request to what the client registered for is deliberate and
        // correct — RFC 6749 §5.1 permits a granted set that differs from the request,
        // provided the response says so, and tokenResponse() echoes it.
        //
        // Granting NOTHING is a different thing wearing the same clothes. §5.1's ABNF has
        // no empty production for `scope`, so the echo cannot be sent and the response
        // becomes indistinguishable from "you got everything you asked for" — the client
        // proceeds on authority it does not hold and finds out at the resource server.
        // A request where nothing survives the filter is a refusal, and §5.2 has the
        // error for it.
        if ($requested !== [] && array_filter($requested, fn (string $scope): bool => $client->allows($scope)) === []) {
            return $this->error(
                'invalid_scope',
                400,
                'the client is registered for none of the requested scopes',
            );
        }

        return $this->tokenResponse(
            $this->issuer->issueClientCredentials($client, $requested, $resource, $dpopJkt),
            null,
            requestedScopes: $requested,
        );
    }

    private function authorizationCode(Request $request, ?string $dpopJkt, ?string $requested): JsonResponse
    {
        // Confidential clients must authenticate with their secret in addition to
        // PKCE (RFC 6749 §4.1.3). PKCE alone is the guard for public clients, which
        // hold no secret. Secrets are verified in constant time by the registry.
        $client = $this->clientAuth->authenticate($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'authorization_code')) {
            return $this->error('unauthorized_client', 400);
        }

        try {
            $grant = $this->codes->exchange(
                $client->client_id,
                $request->string('code')->toString(),
                $request->string('redirect_uri')->toString(),
                $request->string('code_verifier')->toString(),
            );
        } catch (InvalidGrant $e) {
            // The reason already exists on the exception; discarding it collapsed
            // expired-code, wrong-redirect_uri, PKCE-mismatch, replayed-code and
            // unknown-refresh-token into one five-word body with no signal.
            return $this->error('invalid_grant', 400, $e->getMessage());
        }

        // RFC 8707 §2.2: the token request's resource must be the one the authorization
        // was granted for.
        //
        // Until this check existed the `resource` parameter was read here, validated as an
        // absolute URI, and stamped verbatim into the access token's `aud` — while nothing
        // recorded what the user had actually authorized. So any client holding a valid
        // code could name any audience at redemption and receive a token asserting it,
        // signed by us. That is a confused deputy against every resource server that
        // trusts this issuer and checks `aud`, which is precisely the check RFC 9068 tells
        // it to make.
        //
        // A code carrying no resource is unchanged: there is nothing to contradict, and
        // codes issued before the column existed must not be retroactively bound.
        if ($grant->resource !== null && $requested !== null && $requested !== $grant->resource) {
            return $this->error('invalid_target', 400, 'the requested resource is not the one this authorization was granted for');
        }

        $resource = $grant->resource ?? $requested;

        if ($grant->actor !== null) {
            return $this->actedAuthorizationCode($client, $grant, $grant->actor, $resource, $dpopJkt);
        }

        $access = $this->issueForUser($client, $grant->userId, $grant->organizationId, $grant->scopes, $resource, $dpopJkt, AuthenticationEvent::fromAuthorization($grant));

        // A refresh token is issued only when the client asked for offline access.
        // If this token exchange was DPoP-bound, bind the refresh token to the same
        // key (RFC 9449 §5) so rotation demands proof of possession.
        //
        // It records what the access token was GRANTED — its scopes and resolved audience
        // — not what was asked for, so a refresh re-mints exactly that and never more.
        $refresh = $this->mayHoldRefreshToken($client, $grant->scopes)
            ? $this->refreshTokens->issue(
                $client, $grant->userId, $grant->organizationId, $access->scopes, $access->audience, $dpopJkt,
                // The login this family descends from, so a refreshed ID Token can
                // describe THAT authentication rather than the refresh — and the
                // session, so it carries the same `sid`.
                $grant->authTime, $grant->amr, $grant->sessionId,
            )
            : null;

        return $this->tokenResponse(
            $access,
            $this->idTokenIfOpenId($client, IdTokenGrant::fromAuthorization($grant), $access),
            $refresh,
            $grant->scopes,
        );
    }

    /**
     * A support session's code (RFC 8693 `act`): somebody else is holding this person's
     * tokens. Kept apart from the ordinary branch above so its three differences are in
     * one place and none of them can be lost in an edit to the common path.
     *
     * 1. The SESSION IS RE-READ, not trusted from the code. A code minted a minute ago
     *    names a session that may have ended since, and the session must still match the
     *    code's actor, subject and client — a code is a pointer to the authority, never
     *    the authority itself.
     * 2. NO REFRESH TOKEN, whatever the scopes say. A refresh token is how access outlives
     *    the moment it was granted in, which is exactly what a support session must not.
     * 3. NOTHING OUTLIVES THE SESSION: the access token and the ID Token both expire no
     *    later than it does, and both carry `act`.
     */
    private function actedAuthorizationCode(Client $client, AuthorizedGrant $grant, ActingParty $actor, ?string $resource, ?string $dpopJkt): JsonResponse
    {
        $session = $this->supportSessions->active($actor->supportSessionId);

        if ($session === null
            || ! hash_equals($session->actor_id, $actor->subject)
            || ! hash_equals($session->target_user_id, $grant->userId)
            || ! hash_equals($session->client_id, $client->client_id)
            || $session->organization_id !== $grant->organizationId) {
            return $this->error('invalid_grant', 400, 'the support session this code was issued for has ended');
        }

        $scopes = array_values(array_filter($grant->scopes, fn (string $scope): bool => $scope !== 'offline_access'));

        $access = $this->issuer->issueActing($client, $grant->userId, $grant->organizationId, $scopes, $actor, $session->expires_at, $resource, $dpopJkt);

        return $this->tokenResponse(
            $access,
            $this->idTokenIfOpenId($client, IdTokenGrant::fromAuthorization($grant, $session->expires_at->getTimestamp()), $access),
            null,
            $grant->scopes,
        );
    }

    private function deviceCode(Request $request, ?string $dpopJkt, ?string $resource): JsonResponse
    {
        $client = $this->clientAuth->authenticate($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'urn:ietf:params:oauth:grant-type:device_code')) {
            return $this->error('unauthorized_client', 400);
        }

        // A self-registered client's token is for a resource that opened the device grant
        // to it, named again here (RFC 8628 has the device name it on this request).
        ($this->dynamicGrants ?? app(DynamicGrantPolicy::class))->resourceFor($client, 'urn:ietf:params:oauth:grant-type:device_code', $resource);

        try {
            $grant = $this->device->redeem($client->client_id, $request->string('device_code')->toString());
        } catch (DeviceAuthorizationPending) {
            return $this->error('authorization_pending', 400);
        } catch (DeviceSlowDown) {
            return $this->error('slow_down', 400);
        } catch (DeviceAccessDenied) {
            return $this->error('access_denied', 400);
        } catch (DeviceExpired) {
            return $this->error('expired_token', 400);
        } catch (InvalidGrant $e) {
            // The reason already exists on the exception; discarding it collapsed
            // expired-code, wrong-redirect_uri, PKCE-mismatch, replayed-code and
            // unknown-refresh-token into one five-word body with no signal.
            return $this->error('invalid_grant', 400, $e->getMessage());
        }

        // RFC 8707 on the device grant: the resource is named on the token request, the
        // only request the device itself makes after the person approved. It was read for
        // every other grant and dropped here, so a CLI asking for an MCP server's audience
        // got a token for the issuer. The audience resolver still decides what it may be.
        $access = $this->issueForUser(
            $client, $grant->userId, $grant->organizationId, $grant->scopes, $resource, $dpopJkt,
            new AuthenticationEvent($grant->authTime, $grant->amr),
        );

        // A refresh token when the client asked for offline access — the same rule,
        // and the same call, as the authorization-code branch above.
        //
        // THIS BRANCH DID NOT DO IT, and the device grant is the one that needs it
        // most: RFC 8628 exists for CLIs, TVs and headless devices — clients with no
        // browser to bounce through when an access token expires. `offline_access`
        // was accepted at the device-authorization endpoint, stored on the grant and
        // then silently dropped here, so every such client was signed out an hour
        // later with no way back but a fresh user_code. Found by a CLI reporting
        // "no refresh token" against a client that had been granted the scope.
        //
        // Preserve the approving session, not the approval or refresh time. Legacy
        // grants have no evidence and remain contextless throughout their refresh family.
        $refresh = $this->mayHoldRefreshToken($client, $grant->scopes)
            ? $this->refreshTokens->issue(
                $client, $grant->userId, $grant->organizationId, $access->scopes, $access->audience, $dpopJkt,
                $grant->authTime, $grant->amr,
            )
            : null;

        return $this->tokenResponse(
            $access,
            // An ID Token, as every other user-present grant here returns. Its absence
            // meant an OIDC client completing a device flow received no assertion about
            // WHO signed in — only a bearer token — and had to call UserInfo to find out.
            $this->idTokenIfOpenId($client, new IdTokenGrant(
                userId: $grant->userId,
                organizationId: $grant->organizationId,
                scopes: $grant->scopes,
                authTime: $grant->authTime,
                amr: $grant->amr,
            ), $access),
            $refresh,
            requestedScopes: $grant->scopes,
        );
    }

    private function ciba(Request $request, ?string $dpopJkt, ?string $requested): JsonResponse
    {
        $client = $this->clientAuth->authenticate($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'urn:openid:params:grant-type:ciba')) {
            return $this->error('unauthorized_client', 400);
        }

        try {
            $grant = $this->ciba->redeem($client->client_id, $request->string('auth_req_id')->toString());
        } catch (CibaAuthorizationPending) {
            return $this->error('authorization_pending', 400);
        } catch (CibaSlowDown) {
            return $this->error('slow_down', 400);
        } catch (CibaAccessDenied) {
            return $this->error('access_denied', 400);
        } catch (CibaExpired) {
            return $this->error('expired_token', 400);
        } catch (InvalidGrant $e) {
            // The reason already exists on the exception; discarding it collapsed
            // expired-code, wrong-redirect_uri, PKCE-mismatch, replayed-code and
            // unknown-refresh-token into one five-word body with no signal.
            return $this->error('invalid_grant', 400, $e->getMessage());
        }

        // CIBA is OpenID Connect: the token response carries an id_token bound to
        // the approving user (with auth_time and the request nonce).
        // With `auth_time` on the access token too (RFC 9470 §6.1) — the approval time; no
        // `acr`, because a CIBA approval records no authentication methods.
        // RFC 8707 §2.2, as on the authorization-code branch: the poll may repeat the
        // resource the request named, never name another. The request's resource wins, so a
        // token is bound to exactly what the person saw when approving.
        if ($grant->resource !== null && $requested !== null && $requested !== $grant->resource) {
            return $this->error('invalid_target', 400, 'the requested resource is not the one this backchannel request was approved for');
        }

        $resource = $grant->resource ?? $requested;

        $access = $this->issueForUser($client, $grant->userId, $grant->organizationId, $grant->scopes, $resource, $dpopJkt, AuthenticationEvent::fromAuthorization($grant));

        // AND A REFRESH TOKEN WHEN `offline_access` WAS GRANTED — the same fix the device
        // grant needed, in the branch directly above, and the reasoning carries over
        // unchanged. CIBA is the decoupled flow: the client that started it has no browser
        // to bounce the person through when the access token expires, which is the whole
        // reason it exists. Accepting `offline_access` at the backchannel endpoint and then
        // dropping it here left an approved agent dead at first expiry, with no way back
        // but a second approval from the person it was acting for.
        //
        // `authTime` and `amr` are carried through, unlike the device grant: CIBA DOES
        // record how the person approved it, and a refreshed ID Token that kept them is
        // strictly more honest than one that omits them.
        $refresh = $this->mayHoldRefreshToken($client, $grant->scopes)
            ? $this->refreshTokens->issue(
                $client, $grant->userId, $grant->organizationId, $access->scopes, $access->audience, $dpopJkt,
                $grant->authTime, $grant->amr,
            )
            : null;

        return $this->tokenResponse($access, $this->idTokenIfOpenId($client, IdTokenGrant::fromAuthorization($grant), $access), $refresh, $grant->scopes);
    }

    private function refreshToken(Request $request, ?string $dpopJkt, ?string $resource): JsonResponse
    {
        $client = $this->clientAuth->authenticate($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'refresh_token')) {
            return $this->error('unauthorized_client', 400);
        }

        // `organization`: switch the grant into another of the person's organizations — the
        // same parameter, and the same id (`org`), /authorize takes. Present means meant: an
        // empty or non-string value, or a server that does not switch, is refused rather than
        // answered with a token for the organization the client is trying to leave.
        $organization = $request->input('organization');

        if ($request->exists('organization')) {
            if (! is_string($organization) || $organization === '') {
                return $this->error('invalid_request', 400, 'The organization parameter must name an organization.');
            }

            if (! ServerMetadata::organizationSwitchSupported() || ! $this->refreshTokens instanceof OrganizationSwitchingRefreshTokens) {
                return $this->error('invalid_request', 400, 'This server does not switch organizations on refresh.');
            }
        }

        try {
            // The requested resource goes IN, so a refresh naming another audience is refused
            // before the presented token is consumed — refusing after rotation would cost
            // the client its only refresh token for asking a question. The organization goes
            // in for the same reason.
            $presented = $request->string('refresh_token')->toString();
            $organization = is_string($organization) ? $organization : null;

            // `scope` (RFC 6749 §6): scopes the grant holds change nothing, and one of the
            // environment's own apps may name a scope it was given since the person signed
            // in. A store without the capability ignores `scope`, as before.
            $rotated = match (true) {
                $request->exists('scope') && $this->refreshTokens instanceof ScopeUpgradingRefreshTokens => $this->refreshTokens->rotateWithScopes($client->client_id, $presented, $this->scopes($request), $organization, $dpopJkt, $resource),
                $organization !== null && $this->refreshTokens instanceof OrganizationSwitchingRefreshTokens => $this->refreshTokens->rotateIntoOrganization($client->client_id, $presented, $organization, $dpopJkt, $resource),
                default => $this->refreshTokens->rotate($client->client_id, $presented, $dpopJkt, $resource),
            };
        } catch (OrganizationSwitchRefused $e) {
            return $this->error($e->error, 400, $e->getMessage());
        } catch (ScopeNotGranted $e) {
            return $this->error('invalid_scope', 400, $e->getMessage());
        } catch (InvalidGrant $e) {
            // The reason already exists on the exception; discarding it collapsed
            // expired-code, wrong-redirect_uri, PKCE-mismatch, replayed-code and
            // unknown-refresh-token into one five-word body with no signal.
            return $this->error('invalid_grant', 400, $e->getMessage());
        }

        $access = $this->accessFromRefresh($client, $rotated, $dpopJkt);

        // A REFRESH RENEWS THE ID TOKEN TOO (OIDC Core §12.2).
        //
        // It did not, and the omission is only invisible while every relying
        // party authenticates the ACCESS token. One that authenticates the ID
        // Token — `kubectl oidc-login` presents it, and so do Grafana and Vault
        // in this mode — could not renew the credential it actually holds: the
        // refresh succeeded, returned no id_token, and the client was left with
        // nothing to present but an expired one. Measured against a live
        // deployment: a 300-second client meant a browser window every five
        // minutes, which is the behaviour `offline_access` exists to prevent and
        // the reason somebody then asks for a longer lifetime instead.
        //
        // Minted on the same condition as the authorization-code path — a grant
        // with a user behind it — rather than on a second rule of its own. Two
        // rules is how the two paths drifted apart in the first place.
        $identity = IdTokenGrant::fromRefresh($rotated);

        return $this->tokenResponse(
            $access,
            $identity !== null ? $this->idToken($client, $identity, $access) : null,
            $rotated->refreshToken,
            $rotated->scopes,
        );
    }

    private function accessFromRefresh(Client $client, RefreshGrant $grant, ?string $dpopJkt): IssuedToken
    {
        // The ORIGINAL login's `auth_time` and `acr`, carried by the rotation family (RFC
        // 9470 §6.1: established at authentication, unchanged by renewal) — the same values
        // the refreshed ID Token keeps under OIDC Core §12.2.
        return $grant->userId !== null
            ? $this->issueForUser($client, $grant->userId, $grant->organizationId, $grant->scopes, $grant->audience, $dpopJkt, AuthenticationEvent::fromRefresh($grant))
            : $this->issuer->issueClientCredentials($client, $grant->scopes, $grant->audience, $dpopJkt);
    }

    /**
     * A user's access token, carrying the authentication it descends from when the bound
     * issuer can stamp it (RFC 9470 §6.1).
     *
     * An issuer that is not an {@see AuthenticationAwareTokenIssuer} — a host's own
     * {@see TokenIssuer} written before the contract existed — is called exactly as before;
     * its tokens carry no `acr`/`auth_time`, and a resource server requiring them refuses
     * the token rather than assuming the login was good enough. A grant with no recorded
     * authentication (a legacy device code or refresh family) goes the same way, by the
     * same rule: nothing is invented.
     *
     * @param  list<string>  $scopes
     */
    private function issueForUser(Client $client, string $userId, ?string $organizationId, array $scopes, ?string $resource, ?string $dpopJkt, AuthenticationEvent $authentication): IssuedToken
    {
        return $this->issuer instanceof AuthenticationAwareTokenIssuer && ! $authentication->isEmpty()
            ? $this->issuer->issueForAuthenticatedUser($client, $userId, $organizationId, $scopes, $authentication, $resource, $dpopJkt)
            : $this->issuer->issueForUser($client, $userId, $organizationId, $scopes, $resource, $dpopJkt);
    }

    /**
     * An ID Token, but only for a grant that actually asked to be told who this is.
     *
     * OIDC Core §3.1.3.3 ties the ID Token to the `openid` scope, and every branch here
     * minted one regardless — so a client that requested `api.read` and nothing else got
     * back a signed assertion carrying `sub` and `org`. That is a subject identifier and
     * a tenant handed to an OAuth-only client that never asked for identity and may have
     * no business holding one; UserInfo has always refused the same client for the same
     * reason (`UserInfoController` requires `openid`), so the endpoint was contradicting
     * itself about who is entitled to an identity claim.
     */
    private function idTokenIfOpenId(Client $client, IdTokenGrant $grant, IssuedToken $access): ?string
    {
        return in_array('openid', $grant->scopes, true)
            ? $this->idToken($client, $grant, $access)
            : null;
    }

    private function idToken(Client $client, IdTokenGrant $grant, IssuedToken $access): string
    {
        $now = time();
        $clientId = $client->client_id;

        $claims = [
            // Per-environment issuer — matches discovery + the access-token `iss`.
            'iss' => ServerMetadata::issuer(),
            'sub' => $grant->userId,
            'aud' => $clientId,
            'org' => $grant->organizationId,
            'iat' => $now,
            // THE SAME LIFETIME AS THE ACCESS TOKEN, including a client's own.
            //
            // This was a hardcoded 900 seconds, and the gap it left is not
            // theoretical: a relying party that authenticates the ID TOKEN never
            // sees the access token at all, so setting a client's TTL to 300
            // shortened a credential that client does not present and left the
            // one it does at fifteen minutes. Kubernetes is exactly that case —
            // `kubectl oidc-login` presents the id_token as its bearer, the API
            // server validates `exp` offline and never calls back, so the TTL IS
            // the revocation window.
            //
            // Deployments that set nothing keep the same 900 they had, because
            // that is what the deployment default already is.
            'exp' => $this->idTokenExpiry($now, $client, $grant),
            // OIDC Core 3.1.3.6: binds the id_token to the issued access token.
            'at_hash' => $this->atHash($access->token),
        ];

        // What describes the person and the bound organization, from the one source
        // UserInfo reads (IdentityClaims). For a grant that holds the `identity_claims`
        // scope that is EVERYTHING UserInfo answers (`email`, `name`, `org_slug`, `roles`,
        // `permissions`, `organizations`), so the relying party does not have to call
        // UserInfo after the code exchange. Without the scope it is what the ID Token said
        // before: the bound organization and `feature_flags`.
        //
        // OPT-IN BECAUSE THE ID TOKEN TRAVELS: it comes back as `id_token_hint` at logout,
        // usually in a URL. And ALL OF IT OR NONE OF IT: a client that skips UserInfo takes
        // everything from here, so `email` without `roles` would sign people in without
        // their roles. IdTokenUserInfoParityTest holds both.
        $claims = [
            ...$claims,
            ...$this->identity->forIdToken(
                $grant->userId,
                $grant->organizationId,
                $clientId,
                // The opt-in is the CLIENT'S: the scope counts only when it is registered
                // on the client, whatever the grant that reached this endpoint says.
                $client->allows(ProtocolScope::IdentityClaims->value)
                    ? $grant->scopes
                    : array_values(array_diff($grant->scopes, [ProtocolScope::IdentityClaims->value])),
            ),
        ];

        // Group membership, for relying parties that authenticate the ID TOKEN rather
        // than the access token.
        //
        // Kubernetes is the case that forced this. `kubectl oidc-login` presents the
        // id_token as its bearer, and the API server maps a claim to groups — but our
        // roles lived only on the access token, so a cluster could authenticate a person
        // and then have nothing to bind a RoleBinding to. The data is the same federated
        // RBAC the access token carries: this app's declared roles plus org-wide ones,
        // never another app's.
        //
        // Behind a scope, so no existing client's id_token changes shape. `groups` rather
        // than `roles` because that is the name every consumer of an ID token already
        // looks for — Kubernetes, Grafana, Vault — and the claim exists for them.
        // `userId` is non-nullable on the grant; only the organization can be absent,
        // and without one there is no RBAC to read.
        // Same as the access token: an absent organization means "what they hold
        // environment-wide", not "nothing".
        //
        // The same list as `roles` above when the grant has identity claims, read here when
        // it does not, under the name those consumers read.
        if (in_array('groups', $grant->scopes, true)) {
            $roles = is_array($claims['roles'] ?? null)
                ? $claims['roles']
                : $this->access->forToken($grant->userId, $grant->organizationId, $clientId)->roles;

            if ($roles !== []) {
                $claims['groups'] = $roles;
            }
        }

        // RFC 8693 §4.1: a support session's ID Token names who is really holding it, the
        // same `act` the access token carries — an app that authenticates the ID Token
        // must be able to see it too.
        if ($grant->actor !== null) {
            $claims['act'] = $grant->actor->claim();
        }

        // OIDC Core 3.1.3.6: echo the request nonce so the client can bind the
        // id_token to its authorization request and detect replay.
        if ($grant->nonce !== null) {
            $claims['nonce'] = $grant->nonce;
        }

        // OIDC Back-Channel Logout 1.0 §2.1: the sign-in session, so the relying party
        // can match a later logout token to the session it created. Only when the host
        // said which session the person approved from; a grant with none carries no `sid`
        // rather than an invented one no logout could ever match.
        $sid = $grant->sid();

        if ($sid !== null) {
            $claims['sid'] = $sid;
        }

        // What a CIBA approval was for, the same two claims the access token carries, so a
        // client that authenticates the ID Token can check the binding too.
        if ($grant->backchannel !== null) {
            $claims = [...$claims, ...$grant->backchannel->claims()];
        }

        // Authentication context, for the client's step-up / re-auth decisions.
        if ($grant->authTime !== null) {
            $claims['auth_time'] = $grant->authTime;
        }

        if ($grant->amr !== []) {
            $claims['amr'] = $grant->amr;
            // acr: derived from the amr through the SAME enum that advertises
            // acr_values_supported and gates a requested acr_values at /authorize, so
            // the level we assert here is the level that was actually demanded.
            $claims['acr'] = AuthenticationContextClass::assertedFor($grant->amr)->value;
        }

        return $this->signer->sign($claims, self::ID_TOKEN_ALG);
    }

    /**
     * OIDC `at_hash` (Core §3.1.3.6): base64url of the LEFT HALF of the access token's
     * hash, using the hash of the id_token's own signing algorithm — not a fixed SHA-256.
     *
     * Both this and the signing call above derive from {@see ID_TOKEN_ALG}, so the digest
     * cannot drift from the algorithm actually used: an EdDSA id_token carrying a
     * SHA-256 at_hash is rejected by a strict relying party.
     */

    /**
     * How long an id_token lives, in seconds.
     *
     * The same rule the access token uses (JwtTokenIssuer::ttlFor): a client's
     * own lifetime when it has asked for one, the deployment default otherwise.
     * One rule rather than two, because a client that asked for a short-lived
     * credential asked about the credential it presents — and which of the two
     * that is depends on the relying party, not on us.
     */
    private function idTokenTtl(Client $client): int
    {
        return AccessTokenLifetime::for($client);
    }

    /**
     * The ID Token's `exp`: the client's lifetime, cut short at a support session's end.
     */
    private function idTokenExpiry(int $now, Client $client, IdTokenGrant $grant): int
    {
        $expiry = $now + $this->idTokenTtl($client);

        return $grant->notAfter === null ? $expiry : min($expiry, $grant->notAfter);
    }

    private function atHash(string $accessToken): string
    {
        $digest = hash(self::ID_TOKEN_ALG->hashAlgorithm(), $accessToken, true);

        return Base64Url::encode(substr($digest, 0, intdiv(strlen($digest), 2)));
    }

    /**
     * @return list<string>
     */
    private function scopes(Request $request): array
    {
        $scope = $request->string('scope')->toString();

        return $scope === '' ? [] : array_values(array_filter(explode(' ', $scope), fn (string $s): bool => $s !== ''));
    }

    /**
     * RFC 8693 token exchange — exchange a valid subject access token for a new,
     * down-scoped and/or re-audienced access token. Requires client authentication.
     */
    private function tokenExchange(Request $request, ?string $dpopJkt, ?string $resource): JsonResponse
    {
        $client = $this->clientAuth->authenticateConfidential($request);

        if ($client === null) {
            return $this->error('invalid_client', 401);
        }

        // RFC 6749 §5.2: a client may only use the grants it registered for.
        if (! $this->grantAllowed($client, 'urn:ietf:params:oauth:grant-type:token-exchange')) {
            return $this->error('unauthorized_client', 400);
        }

        $subjectToken = $request->string('subject_token')->toString();
        $subjectTokenType = $request->string('subject_token_type')->toString();

        if ($subjectToken === '' || $subjectTokenType === '') {
            return $this->error('invalid_request', 400);
        }

        try {
            // RFC 9396 §6: optional; parsed here so a malformed value is the client's
            // `invalid_authorization_details`, not a 500.
            $details = $request->has('authorization_details')
                ? AuthorizationDetails::fromRequest($request->input('authorization_details'))
                : null;

            $result = $this->exchange->exchange($client, new TokenExchangeRequest(
                subjectToken: $subjectToken,
                subjectTokenType: $subjectTokenType,
                requestedScopes: $this->scopes($request),
                resource: $resource,
                dpopJkt: $dpopJkt,
                requestedTokenType: $request->string('requested_token_type')->toString() ?: null,
                authorizationDetails: $details,
            ));
        } catch (InvalidTokenExchange $e) {
            // e.g. "The requested scope exceeds the subject token scope." — already
            // written, previously discarded.
            return $this->error($e->error, 400, $e->getMessage());
        }

        return self::noStore(new JsonResponse([
            'access_token' => $result->token->token,
            'issued_token_type' => TokenExchangeRequest::ACCESS_TOKEN_TYPE,
            'token_type' => $result->token->tokenType,
            'expires_in' => $result->token->expiresIn,
            // RFC 8693 §2.2.1: echo the granted scope (REQUIRED when it differs from
            // the request — e.g. an empty request that inherited the subject scopes).
            'scope' => implode(' ', $result->scopes),
            // RFC 9396 §7: what the token was granted for.
            ...($result->authorizationDetails === null ? [] : ['authorization_details' => $result->authorizationDetails->claim()]),
        ]));
    }

    /**
     * @param  list<string>|null  $requestedScopes  what the client asked for, so the granted set
     *                                              can be echoed when it differs (null = the grant carries no scope request)
     */
    private function tokenResponse(IssuedToken $token, ?string $idToken, ?string $refreshToken = null, ?array $requestedScopes = null): JsonResponse
    {
        $body = [
            'access_token' => $token->token,
            'token_type' => $token->tokenType,
            'expires_in' => $token->expiresIn,
        ];

        // RFC 6749 §5.1: `scope` is OPTIONAL only when it is IDENTICAL to the request —
        // otherwise it is REQUIRED. The issuer silently filters a request down to the
        // client's registered set, so without this a client asking for
        // `openid profile organizations offline_access` got a 200 carrying a narrower
        // token and nothing in the response to say so; its next API call 403'd with no
        // way to diagnose it, because every conformant library (AppAuth,
        // node-openid-client, Spring Security) assumes the full request was granted
        // when `scope` is absent. The token-exchange path below has always echoed it
        // (RFC 8693 §2.2.1); this makes the rest of the endpoint consistent.
        //
        // An EMPTY granted set omits the key rather than sending `"scope": ""`. RFC 6749
        // §5.1 defines the value as `scope-token *( SP scope-token )` — one token minimum,
        // no empty production — so a no-scope client was being handed a response its own
        // ABNF does not admit.
        if ($requestedScopes !== null && $token->scopes !== $requestedScopes && $token->scopes !== []) {
            $body['scope'] = implode(' ', $token->scopes);
        }

        if ($idToken !== null) {
            $body['id_token'] = $idToken;
        }

        if ($refreshToken !== null) {
            $body['refresh_token'] = $refreshToken;
        }

        // RFC 6749 §5.1 makes these a MUST on any response carrying credentials: a
        // shared proxy, a CDN that caches POSTs, or a browser back-button replay could
        // otherwise serve someone else's access/refresh token.
        return self::noStore(new JsonResponse($body));
    }

    /** RFC 6749 §5.1 / RFC 7662 §2.2: never let a credential-bearing response be cached. */
    public static function noStore(JsonResponse $response): JsonResponse
    {
        return $response->withHeaders([
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ]);
    }

    /**
     * Whether to mint a refresh token alongside this grant's access token: the person
     * granted `offline_access` AND the client may actually redeem one.
     *
     * The second half did not exist. Every branch minted on `offline_access` alone, so a
     * device-only or CIBA-only client — one whose registration never named
     * `refresh_token` — was handed a long-lived credential that `refreshToken()` would
     * then refuse with `unauthorized_client`. A credential its holder can never use is
     * pure exposure: it sits in the client's storage and logs, and is a live row in
     * ours, for nothing. Asking {@see GrantPolicy} keeps minting and redemption on ONE
     * rule, so they cannot disagree again; that rule still treats `refresh_token` as
     * implied by `authorization_code`, so code-flow clients are unaffected.
     *
     * @param  list<string>  $scopes
     */
    private function mayHoldRefreshToken(Client $client, array $scopes): bool
    {
        return in_array('offline_access', $scopes, true) && $this->grantAllowed($client, 'refresh_token');
    }

    /** @see GrantPolicy — shared with the flow-initiation endpoints. */
    private function grantAllowed(Client $client, string $grantType): bool
    {
        return GrantPolicy::allows($client, $grantType);
    }

    /**
     * An RFC 6749 §5.2 error response.
     *
     * `$description` is free text for a human debugging an integration; the `error` code
     * itself stays strictly spec-valued. Never put anything in the description that
     * distinguishes "no such client" from "wrong secret" — that turns the endpoint into
     * a client-enumeration oracle.
     */
    private function error(string $error, int $status, ?string $description = null): JsonResponse
    {
        $body = ['error' => $error];

        if ($description !== null && $description !== '') {
            $body['error_description'] = $description;
        }

        $response = self::noStore(new JsonResponse($body, $status));

        // RFC 6749 §5.2: when the client attempted to authenticate via the Authorization
        // header, a 401 MUST carry a challenge. Clients that drive re-authentication off
        // it (curl --anyauth, several Java/Go OAuth libraries) treat a bare 401 as fatal.
        if ($status === 401 && request()->getUser() !== null) {
            $response->headers->set('WWW-Authenticate', 'Basic realm="token"');
        }

        return $response;
    }
}
