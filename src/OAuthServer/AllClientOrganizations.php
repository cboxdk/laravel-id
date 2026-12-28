<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer;

use Cbox\Id\OAuthServer\Contracts\ClientOrganizations;

/** Every client is shown every organization the person belongs to. */
final class AllClientOrganizations implements ClientOrganizations
{
    public function shownTo(string $clientId, string $subjectId, array $organizationIds): array
    {
        return $organizationIds;
    }
}
