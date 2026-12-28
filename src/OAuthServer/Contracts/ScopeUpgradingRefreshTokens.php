<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer\Contracts;

use Cbox\Id\OAuthServer\Exceptions\InvalidAudience;
use Cbox\Id\OAuthServer\Exceptions\InvalidGrant;
use Cbox\Id\OAuthServer\Exceptions\OrganizationSwitchRefused;
use Cbox\Id\OAuthServer\Exceptions\ScopeNotGranted;
use Cbox\Id\OAuthServer\ValueObjects\RefreshGrant;

/**
 * Optional capability: older {@see RefreshTokens} implementations remain valid, and the token
 * endpoint keeps ignoring `scope` on a refresh while the bound store lacks it.
 */
interface ScopeUpgradingRefreshTokens extends RefreshTokens
{
    /**
     * {@see RefreshTokens::rotate()} for a refresh that names `scope`, optionally moving into
     * `$organizationId` as {@see OrganizationSwitchingRefreshTokens::rotateIntoOrganization()}
     * does.
     *
     * Scopes the grant already holds change nothing: the successor keeps every scope of the
     * presented token, as a plain rotation does. A scope it does not hold is ADDED when the
     * client is first-party and platform-owned, the grant has a person behind it, the
     * client is registered for the scope, and the server has scope upgrade switched on. That
     * is how one of the environment's own apps gains a scope it was given after the person
     * signed in, without sending them through /authorize again: for such an app a new login
     * would grant it without asking anyway.
     *
     * Every refusal happens before the presented token is consumed:
     * {@see ScopeNotGranted} (`invalid_scope`, RFC 6749 §6) for a scope the grant does not
     * hold and may not gain, {@see OrganizationSwitchRefused} and {@see InvalidGrant} as for a
     * switch.
     *
     * @param  list<string>  $scopes  the scopes the refresh names
     *
     * @throws InvalidGrant
     * @throws InvalidAudience
     * @throws OrganizationSwitchRefused
     * @throws ScopeNotGranted
     */
    public function rotateWithScopes(string $clientId, string $rawToken, array $scopes, ?string $organizationId = null, ?string $presentedJkt = null, ?string $resource = null): RefreshGrant;
}
