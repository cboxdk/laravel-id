<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer;

use Carbon\CarbonInterface;
use Cbox\Id\Identity\Contracts\Subjects;
use Cbox\Id\Kernel\Crypto\SecretPrefix;
use Cbox\Id\Kernel\Tenancy\Contracts\IssuerResolver;
use Cbox\Id\OAuthServer\Contracts\BackchannelLogout;
use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchingRefreshTokens;
use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchPolicy;
use Cbox\Id\OAuthServer\Contracts\ScopeUpgradingRefreshTokens;
use Cbox\Id\OAuthServer\Exceptions\InvalidAudience;
use Cbox\Id\OAuthServer\Exceptions\InvalidGrant;
use Cbox\Id\OAuthServer\Exceptions\OrganizationSwitchRefused;
use Cbox\Id\OAuthServer\Exceptions\RefreshTokenReuse;
use Cbox\Id\OAuthServer\Exceptions\ScopeNotGranted;
use Cbox\Id\OAuthServer\Models\AccessToken;
use Cbox\Id\OAuthServer\Models\Client;
use Cbox\Id\OAuthServer\Models\RefreshToken;
use Cbox\Id\OAuthServer\ValueObjects\AccessWithdrawal;
use Cbox\Id\OAuthServer\ValueObjects\ConnectedApplication;
use Cbox\Id\OAuthServer\ValueObjects\RefreshGrant;
use Cbox\Id\OAuthServer\ValueObjects\SessionParticipation;
use Cbox\Id\Organization\Contracts\Memberships;
use Cbox\Id\Organization\Contracts\Organizations;
use Cbox\Id\Organization\Enums\OrganizationStatus;
use Cbox\Id\Organization\Support\OrganizationStanding;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Rotating refresh tokens with reuse detection (OAuth 2.0 Security BCP §4.13.2).
 * Each token is single-use: rotation consumes it and issues a successor sharing a
 * family id. Re-presenting a consumed token means the token leaked and both the
 * legitimate client and the attacker are racing on it — the safe response is to
 * revoke the entire family, forcing re-authentication.
 *
 * A switch into another organization ({@see rotateIntoOrganization()}) is a rotation like any
 * other and keeps the family. A new family would hand whoever stole a token and switched it
 * first a lineage the real holder's replay could no longer revoke.
 *
 * A refresh that names scopes ({@see rotateWithScopes()}) may add scopes the client was
 * registered for after the person signed in, for the environment's own apps only. The
 * successor carries them, so the family keeps them from then on.
 */
class RefreshTokenService implements OrganizationSwitchingRefreshTokens, ScopeUpgradingRefreshTokens
{
    private const TTL_DAYS = 30;

    /**
     * Grace window for a re-presented, already-rotated refresh token. A token seen
     * again within this many seconds is treated as benign concurrency (parallel
     * requests refreshing the same token near expiry — SSR fan-out, multiple tabs)
     * and gets its own successor; only a later replay is treated as theft and revokes
     * the family. This is the standard rotation-overlap mitigation for the
     * refresh-on-read pattern.
     */
    private const REUSE_GRACE_SECONDS = 10;

    public function __construct(
        private readonly BackchannelLogout $logout,
        private readonly ?IssuerResolver $issuers = null,
    ) {}

    public function issue(Client $client, ?string $userId, ?string $organizationId, array $scopes, ?string $audience = null, ?string $dpopJkt = null, ?int $authTime = null, array $amr = [], ?string $sessionId = null): string
    {
        return $this->mint((string) Str::ulid(), $client->client_id, $userId, $organizationId, $scopes, $audience, $dpopJkt, $authTime, $amr, $sessionId);
    }

    public function rotate(string $clientId, string $rawToken, ?string $presentedJkt = null, ?string $resource = null): RefreshGrant
    {
        return $this->rotateGrant($clientId, $rawToken, $presentedJkt, $resource, null, null);
    }

    public function rotateIntoOrganization(string $clientId, string $rawToken, string $organizationId, ?string $presentedJkt = null, ?string $resource = null): RefreshGrant
    {
        return $this->rotateGrant($clientId, $rawToken, $presentedJkt, $resource, $organizationId, null);
    }

    public function rotateWithScopes(string $clientId, string $rawToken, array $scopes, ?string $organizationId = null, ?string $presentedJkt = null, ?string $resource = null): RefreshGrant
    {
        return $this->rotateGrant($clientId, $rawToken, $presentedJkt, $resource, $organizationId, $scopes);
    }

    /**
     * `$switchTo` names the organization the successor is bound to; null keeps the presented
     * token's own. `$requestedScopes` are the scopes the refresh named; null names none.
     *
     * @param  list<string>|null  $requestedScopes
     */
    private function rotateGrant(string $clientId, string $rawToken, ?string $presentedJkt, ?string $resource, ?string $switchTo, ?array $requestedScopes): RefreshGrant
    {
        try {
            return DB::transaction(function () use ($clientId, $rawToken, $presentedJkt, $resource, $switchTo, $requestedScopes): RefreshGrant {
                // Match deactivation's subject-before-grant lock order. The locked
                // read below still decides revocation, consumption and reuse.
                $candidate = RefreshToken::query()->where('token_hash', hash('sha256', $rawToken))->first();
                if ($candidate === null || ($candidate->user_id !== null && ! app(Subjects::class)->isActive($candidate->user_id))) {
                    throw InvalidGrant::make('refresh token invalid, expired or revoked');
                }

                // A closed organization's family is refused BEFORE anything is consumed, so
                // the client still holds a token that works once the organization is
                // reactivated. The issuer refuses it too; this is the early, lossless no.
                if (OrganizationStanding::isClosed($candidate->organization_id)) {
                    throw InvalidGrant::make('refresh token invalid, expired or revoked');
                }

                $token = RefreshToken::query()
                    ->where('token_hash', hash('sha256', $rawToken))
                    ->lockForUpdate()
                    ->first();

                if ($token === null || $token->revoked_at !== null || $token->expires_at->isPast()) {
                    throw InvalidGrant::make('refresh token invalid, expired or revoked');
                }

                // Reuse of an already-rotated token PAST the grace window means it
                // leaked. Signal the family up so it can be revoked *after* this
                // transaction — doing it here would be rolled back by the exception
                // below. Checked before client/DPoP so ANY late replay revokes the
                // family, even one presenting the wrong client.
                if ($token->consumed_at !== null && $token->consumed_at->diffInSeconds(now()) > self::REUSE_GRACE_SECONDS) {
                    throw new RefreshTokenReuse($token->family_id);
                }

                if (! hash_equals($token->client_id, $clientId)) {
                    throw InvalidGrant::make('client mismatch');
                }

                // RFC 9449 §5: a DPoP-bound refresh token may only be rotated by a
                // holder proving the same key. A stolen bound token presented with
                // the attacker's own (or no) key is refused.
                if ($token->jkt !== null && ($presentedJkt === null || ! hash_equals($token->jkt, $presentedJkt))) {
                    throw InvalidGrant::make('DPoP key does not match the refresh token binding');
                }

                // RFC 8707 §2.2: the refresh stays bound to the audience the grant was
                // made for. Checked BEFORE anything is consumed, so a client that names
                // another resource keeps its refresh token and learns why it was refused.
                if ($resource !== null && ! $this->sameAudience($token->audience, $resource)) {
                    throw InvalidAudience::boundToAnotherResource();
                }

                // A switch is judged here: after the token is proven to be this client's
                // (and this key's), so nobody else learns anything from the answer, and
                // before anything is consumed, so a refused switch leaves the client its
                // token. Asked again on a within-grace replay of the same switch.
                $organizationId = $switchTo ?? $token->organization_id;

                if ($organizationId !== $token->organization_id) {
                    $this->assertMaySwitch($token, (string) $organizationId);
                }

                // Scopes are judged the same way: after the token is proven, before anything
                // is consumed. Only scopes the grant does not hold need judging.
                $scopes = array_values($token->scopes);
                $added = array_values(array_diff($requestedScopes ?? [], $scopes));

                if ($added !== []) {
                    $this->assertMayAddScopes($token, $added);
                    $scopes = [...$scopes, ...$added];
                }

                // Within-grace replay by a verified presenter (concurrent double
                // refresh — SSR fan-out, multiple tabs): return the SAME successor,
                // not a new sibling. This is true idempotency — the grace window can
                // never yield two independent live tokens, so a stolen token cannot be
                // laundered into its own lineage during the window.
                if ($token->consumed_at !== null) {
                    if ($token->successor_token !== null) {
                        // The successor's organization, not the presented token's: after a
                        // switch they differ. A replay that asks for another organization
                        // than the one the token was rotated into gets nothing — the same
                        // token cannot have two successors.
                        $successor = RefreshToken::query()
                            ->where('token_hash', hash('sha256', $token->successor_token))
                            ->first();
                        $successorOrganizationId = $successor !== null ? $successor->organization_id : $token->organization_id;

                        if ($successorOrganizationId !== $organizationId) {
                            throw InvalidGrant::make('refresh token already rotated into another organization');
                        }

                        // The successor's scopes too: a replay of an upgrading refresh gets the
                        // scopes the first one added, never a second, different answer.
                        return $this->grantFor($token, $token->successor_token, $successorOrganizationId, $successor !== null ? array_values($successor->scopes) : $scopes);
                    }

                    // Consumed but no recorded successor (a pre-migration row, or an
                    // anomaly): fail closed — treat as reuse and revoke the family.
                    throw new RefreshTokenReuse($token->family_id);
                }

                $raw = $this->mint(
                    $token->family_id,
                    $token->client_id,
                    $token->user_id,
                    $organizationId,
                    $scopes,
                    $token->audience,
                    $token->jkt,
                    // Carried, never re-stamped: every token in the family
                    // describes the one login it descends from.
                    $token->auth_time,
                    array_values($token->amr ?? []),
                    $token->session_id,
                );

                // Consume and record the successor atomically, so a racing replay in
                // the same window returns this exact token rather than minting another.
                $token->forceFill(['consumed_at' => now(), 'successor_token' => $raw])->save();

                return $this->grantFor($token, $raw, $organizationId, $scopes);
            });
        } catch (RefreshTokenReuse $reuse) {
            // Now that the read transaction has unwound, revoke the whole family.
            $this->revokeFamily($reuse->familyId);

            throw InvalidGrant::make('refresh token reuse detected');
        }
    }

    /**
     * Whether this grant may move into `$organizationId`. The client must be one of the
     * environment's own apps (first-party AND platform-owned: an organization's own
     * first-party client is trusted inside that organization only), the grant must have a
     * person behind it, and the organization must be open and theirs through an active
     * membership. The host's {@see OrganizationSwitchPolicy} has the last word.
     *
     * One answer for every organization-side refusal, so the token's holder learns nothing
     * about an organization it may not enter — not even whether it exists.
     *
     * @throws OrganizationSwitchRefused
     * @throws InvalidGrant
     */
    private function assertMaySwitch(RefreshToken $token, string $organizationId): void
    {
        $client = Client::query()->where('client_id', $token->client_id)->first();

        if ($client === null || ! $client->first_party || $client->organization_id !== null) {
            throw OrganizationSwitchRefused::clientNotEligible();
        }

        if ($token->user_id === null
            || app(Organizations::class)->find($organizationId)?->status !== OrganizationStatus::Active
            || app(Memberships::class)->activeRole($organizationId, $token->user_id) === null
            || ! app(OrganizationSwitchPolicy::class)->allows($client, $token->user_id, $token->session_id, $organizationId)) {
            throw InvalidGrant::make('the refresh token cannot be switched to the requested organization');
        }
    }

    /**
     * Whether this grant may gain `$scopes`, which it does not hold. Only one of the
     * environment's own apps (first-party and platform-owned), for a grant with a person
     * behind it, and only scopes the client is registered for today: the same scopes a new
     * login would grant it without a consent screen. Off unless the server switched it on.
     *
     * @param  non-empty-list<string>  $scopes
     *
     * @throws ScopeNotGranted
     */
    private function assertMayAddScopes(RefreshToken $token, array $scopes): void
    {
        $client = Client::query()->where('client_id', $token->client_id)->first();

        $eligible = filter_var(config('cbox-id.oauth.refresh_scope_upgrade.enabled', false), FILTER_VALIDATE_BOOL)
            && $client !== null && $client->first_party && $client->organization_id === null
            && $token->user_id !== null;

        if (! $eligible) {
            throw ScopeNotGranted::onRefresh($token->client_id, $scopes);
        }

        $refused = array_values(array_filter($scopes, fn (string $scope): bool => ! $client->allows($scope)));

        if ($refused !== []) {
            throw ScopeNotGranted::forClient($token->client_id, $refused);
        }
    }

    /**
     * A grant with no recorded audience was audienced to the issuer, so naming the issuer
     * on refresh asks for exactly what it already has.
     */
    private function sameAudience(?string $bound, string $requested): bool
    {
        if ($bound !== null) {
            return $bound === $requested;
        }

        return $this->issuers !== null && rtrim($requested, '/') === rtrim($this->issuers->issuer(), '/');
    }

    public function revoke(string $rawToken, ?string $clientId = null): void
    {
        $token = RefreshToken::query()->where('token_hash', hash('sha256', $rawToken))->first();

        if ($token === null) {
            return;
        }

        // Ownership (RFC 7009 §2.1): only the issuing client may revoke the family.
        if ($clientId !== null && ! hash_equals($token->client_id, $clientId)) {
            return;
        }

        $this->revokeFamily($token->family_id);

        // RFC 7009 §2.1: revoking a refresh token SHOULD invalidate the access tokens issued
        // from the same grant. They record no family, so it goes by (person, client, org) —
        // for every organization the family was switched through, not only the last.
        if ($token->user_id !== null) {
            $organizationIds = RefreshToken::query()->where('family_id', $token->family_id)->distinct()->pluck('organization_id');

            foreach ($organizationIds as $organizationId) {
                $this->revokeAccessTokens($token->user_id, $token->client_id, is_string($organizationId) ? $organizationId : null, true);
            }
        }
    }

    public function revokeForUser(string $userId, ?string $organizationId = null): int
    {
        // Revocation only: see the contract. A role change must not sign anybody out.
        return $this->liveForUser($userId, $organizationId)->update(['revoked_at' => now()]);
    }

    public function withdrawAccess(string $userId, ?string $organizationId = null): int
    {
        $live = $this->liveForUser($userId, $organizationId);

        $held = $this->grantsHeld($userId, (clone $live)->get(['client_id', 'session_id', 'organization_id']));
        $revoked = $live->update(['revoked_at' => now()]);

        // AND THE ACCESS TOKENS THEY MINTED. Left valid, a client with the token-exchange
        // grant exchanged one for a fresh one before each expiry, and the withdrawal never
        // landed. Not on revokeForUser(): that is the role-change verb, and a role change
        // signs nobody out.
        $this->revokeAccessTokens($userId, null, $organizationId, $organizationId !== null);

        // AND THE APPLICATIONS HOLDING THEM. Revoking the refresh token stops the next
        // refresh; an application that signed the person in keeps its own session, and
        // that session is the one the person is actually using. Told even when nothing was
        // revoked here, because a client that never asked for `offline_access` holds no
        // refresh token at all and still signed the person in.
        $this->logout->accessWithdrawn(new AccessWithdrawal(
            userId: $userId,
            organizationId: $organizationId,
            grants: $held,
        ));

        return $revoked;
    }

    public function connectedApplications(string $userId): array
    {
        $tokens = RefreshToken::query()
            ->where('user_id', $userId)
            ->whereNull('revoked_at')
            ->orderBy('created_at')
            ->get();

        if ($tokens->isEmpty()) {
            return [];
        }

        // Names in one query. A client id is not a thing to show somebody — "the CLI"
        // is — and asking per row would be a query per application on a page whose
        // entire job is to be readable.
        $names = Client::query()
            ->whereIn('client_id', $tokens->pluck('client_id')->unique()->all())
            ->pluck('name', 'client_id');

        $applications = [];

        foreach ($tokens as $token) {
            $existing = $applications[$token->client_id] ?? null;

            // `created_at` is Eloquent's own and is not declared on the model, so it is
            // read off the attribute bag and narrowed here rather than trusted.
            $issuedAt = $token->getAttribute('created_at');
            $issuedAt = $issuedAt instanceof CarbonInterface ? $issuedAt : null;

            // `consumed_at` is when the grant was last exchanged, which is the honest
            // answer to "when did this last act as me". A never-consumed grant has only
            // ever been issued, so it falls back to that.
            $lastUsed = $token->consumed_at ?? $issuedAt;

            // The UNION of scopes across live grants: a client that asked for `openid`
            // once and `offline_access` later can do both, and showing only the newest
            // grant would understate what it may do.
            $scopes = array_values(array_unique([
                ...($existing instanceof ConnectedApplication ? $existing->scopes : []),
                ...array_values($token->scopes),
            ]));

            $firstAuthorized = $existing instanceof ConnectedApplication
                ? ($existing->firstAuthorizedAt ?? $issuedAt)
                : $issuedAt;

            $latest = $existing instanceof ConnectedApplication ? $existing->lastUsedAt : null;

            if ($latest !== null && $lastUsed !== null && $latest->greaterThan($lastUsed)) {
                $lastUsed = $latest;
            }

            $applications[$token->client_id] = new ConnectedApplication(
                clientId: $token->client_id,
                name: is_string($names[$token->client_id] ?? null) ? $names[$token->client_id] : $token->client_id,
                scopes: $scopes,
                organizationId: $token->organization_id,
                firstAuthorizedAt: $firstAuthorized,
                lastUsedAt: $lastUsed ?? $latest,
            );
        }

        return array_values($applications);
    }

    public function revokeForUserAndClient(string $userId, string $clientId): int
    {
        $live = RefreshToken::query()
            ->where('user_id', $userId)
            ->where('client_id', $clientId)
            ->whereNull('revoked_at');

        $held = $this->grantsHeld($userId, (clone $live)->get(['client_id', 'session_id', 'organization_id']));
        $revoked = $live->update(['revoked_at' => now()]);
        $this->revokeAccessTokens($userId, $clientId, null, false);

        // Only this application is told — the whole point of withdrawing ONE.
        $this->logout->accessWithdrawn(new AccessWithdrawal(
            userId: $userId,
            clientId: $clientId,
            grants: $held,
        ));

        return $revoked;
    }

    private function revokeAccessTokens(string $userId, ?string $clientId, ?string $organizationId, bool $scopedToOrganization): void
    {
        AccessToken::query()
            ->where('user_id', $userId)
            ->when($clientId !== null, fn (Builder $query) => $query->where('client_id', $clientId))
            ->when($scopedToOrganization, fn (Builder $query) => $organizationId === null
                ? $query->whereNull('organization_id')
                : $query->where('organization_id', $organizationId))
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);
    }

    /**
     * @return Builder<RefreshToken>
     */
    private function liveForUser(string $userId, ?string $organizationId): Builder
    {
        return RefreshToken::query()
            ->where('user_id', $userId)
            ->when($organizationId !== null, fn (Builder $query) => $query->where('organization_id', $organizationId))
            ->whereNull('revoked_at');
    }

    /**
     * The (client, session) pairs a set of live refresh tokens stands for — one per pair,
     * since rotation leaves a row per use.
     *
     * @param  iterable<RefreshToken>  $tokens
     * @return list<SessionParticipation>
     */
    private function grantsHeld(string $userId, iterable $tokens): array
    {
        $held = [];

        foreach ($tokens as $token) {
            $held[$token->client_id.'|'.$token->session_id] = new SessionParticipation(
                clientId: $token->client_id,
                userId: $userId,
                sessionId: $token->session_id,
                organizationId: $token->organization_id,
            );
        }

        return array_values($held);
    }

    /**
     * Build the grant returned to the caller from the consumed token and the raw
     * successor — shared by a fresh rotation and an idempotent within-grace replay
     * so both hand back an identical successor with identical binding.
     */
    /**
     * @param  list<string>  $scopes  the successor's scopes
     */
    private function grantFor(RefreshToken $token, string $rawSuccessor, ?string $organizationId, array $scopes): RefreshGrant
    {
        return new RefreshGrant(
            refreshToken: $rawSuccessor,
            clientId: $token->client_id,
            userId: $token->user_id,
            organizationId: $organizationId,
            scopes: $scopes,
            audience: $token->audience,
            authTime: $token->auth_time,
            amr: array_values($token->amr ?? []),
            sessionId: $token->session_id,
        );
    }

    /**
     * @param  list<string>  $scopes
     * @param  list<string>  $amr
     */
    private function mint(string $familyId, string $clientId, ?string $userId, ?string $organizationId, array $scopes, ?string $audience, ?string $dpopJkt = null, ?int $authTime = null, array $amr = [], ?string $sessionId = null): string
    {
        return DB::transaction(function () use ($familyId, $clientId, $userId, $organizationId, $scopes, $audience, $dpopJkt, $authTime, $amr, $sessionId): string {
            if ($userId !== null && ! app(Subjects::class)->isActive($userId)) {
                throw InvalidGrant::make('the subject is no longer active');
            }

            $raw = SecretPrefix::RefreshToken->mint();

            RefreshToken::query()->create([
                'token_hash' => hash('sha256', $raw),
                'family_id' => $familyId,
                'client_id' => $clientId,
                'user_id' => $userId,
                'organization_id' => $organizationId,
                'scopes' => $scopes,
                'audience' => $audience,
                'auth_time' => $authTime,
                'amr' => $amr === [] ? null : $amr,
                'jkt' => $dpopJkt,
                'session_id' => $sessionId,
                'expires_at' => now()->addDays(self::TTL_DAYS),
            ]);

            return $raw;
        });
    }

    private function revokeFamily(string $familyId): void
    {
        RefreshToken::query()
            ->where('family_id', $familyId)
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);
    }
}
