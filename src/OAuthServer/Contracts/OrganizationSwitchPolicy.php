<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer\Contracts;

use Cbox\Id\OAuthServer\Models\Client;

/**
 * The host's own conditions for switching a refresh grant into another organization, asked
 * after the framework's: a first-party, platform-owned client, an active person, an open
 * organization and an active membership in it.
 *
 * A host that gates entry into an organization beyond membership — an SSO mandate, a
 * product admission — refuses here, so a refresh cannot reach an organization the
 * authorization endpoint would have sent the person somewhere else for first. `$sessionId`
 * is the sign-in session the grant descends from, when it recorded one.
 */
interface OrganizationSwitchPolicy
{
    public function allows(Client $client, string $userId, ?string $sessionId, string $organizationId): bool;
}
