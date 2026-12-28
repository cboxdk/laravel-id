<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer\Contracts;

/**
 * Which of a person's organizations an app is shown in the `organizations` claim.
 *
 * Every active membership is not every organization a product serves: a person in five
 * companies who uses one app for one family should see that family in the app's switcher,
 * not the five companies. The host answers from what it knows about the app's customers (a
 * product's enrollments, say). The bound organization is always kept by the caller, so a
 * grant never names an organization its own list leaves out.
 *
 * The default keeps every organization, which is what the claim said before.
 */
interface ClientOrganizations
{
    /**
     * @param  list<string>  $organizationIds  the person's active memberships
     * @return list<string> the ones `$clientId` is shown, a subset of `$organizationIds`
     */
    public function shownTo(string $clientId, string $subjectId, array $organizationIds): array;
}
