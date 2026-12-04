<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer;

use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchPolicy;
use Cbox\Id\OAuthServer\Models\Client;

/**
 * The default: no conditions beyond the framework's own. Switching itself stays off until
 * `cbox-id.oauth.organization_switch.enabled` turns it on.
 */
class PermitOrganizationSwitch implements OrganizationSwitchPolicy
{
    public function allows(Client $client, string $userId, ?string $sessionId, string $organizationId): bool
    {
        return true;
    }
}
