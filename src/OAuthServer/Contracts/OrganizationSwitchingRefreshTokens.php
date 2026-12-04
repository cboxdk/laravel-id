<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer\Contracts;

use Cbox\Id\OAuthServer\Exceptions\InvalidAudience;
use Cbox\Id\OAuthServer\Exceptions\InvalidGrant;
use Cbox\Id\OAuthServer\Exceptions\OrganizationSwitchRefused;
use Cbox\Id\OAuthServer\ValueObjects\RefreshGrant;

/**
 * Optional capability: older {@see RefreshTokens} implementations remain valid, and the token
 * endpoint refuses the `organization` refresh parameter while the bound store lacks it.
 */
interface OrganizationSwitchingRefreshTokens extends RefreshTokens
{
    /**
     * {@see RefreshTokens::rotate()}, with the successor bound to `$organizationId` instead of
     * the presented token's organization: the way a first-party app moves the person it signed
     * in to another of their organizations without a new authorization.
     *
     * The successor stays in the presented token's family, so reuse detection and revocation
     * cover both organizations. Scopes, audience, DPoP binding, `auth_time`, `amr` and the
     * session carry over unchanged. Naming the presented token's own organization is a plain
     * rotation.
     *
     * Every refusal happens before the presented token is consumed:
     * {@see OrganizationSwitchRefused} (`unauthorized_client`) for a client that is not
     * first-party and platform-owned, {@see InvalidGrant} for a grant with no person, an
     * organization that is unknown, closed or not the person's through an active membership,
     * or one {@see OrganizationSwitchPolicy} refuses.
     *
     * @throws InvalidGrant
     * @throws InvalidAudience
     * @throws OrganizationSwitchRefused
     */
    public function rotateIntoOrganization(string $clientId, string $rawToken, string $organizationId, ?string $presentedJkt = null, ?string $resource = null): RefreshGrant;
}
