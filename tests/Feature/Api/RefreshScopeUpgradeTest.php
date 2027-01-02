<?php

declare(strict_types=1);

use Cbox\Id\Identity\Enums\UserStatus;
use Cbox\Id\Identity\Models\User;
use Cbox\Id\Kernel\Crypto\Support\Base64Url;
use Cbox\Id\OAuthServer\Contracts\AuthorizationCodes;
use Cbox\Id\OAuthServer\Contracts\ClientOrganizations;
use Cbox\Id\OAuthServer\Enums\ClientType;
use Cbox\Id\OAuthServer\Models\Client;
use Cbox\Id\Organization\Contracts\Memberships;
use Cbox\Id\Organization\Enums\MembershipRole;
use Cbox\Id\Organization\Enums\OrganizationStatus;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;

uses(RefreshDatabase::class);

/*
 * A NEW SCOPE WITHOUT A NEW LOGIN, AND AN ORGANIZATION LIST PER APP.
 *
 * One of the environment's own apps is given a scope after the person signed in. A new
 * login would grant it without a consent screen, so the app names it on its next refresh
 * and gets it. Anyone else is refused before the refresh token is spent. And the
 * `organizations` claim is the host's view of the app's customers, never without the
 * organization the grant is bound to.
 */

const UPGRADE_VERIFIER = 'a-sufficiently-long-code-verifier-for-scope-upgrade-12';

beforeEach(function (): void {
    config(['cbox-id.oauth.refresh_scope_upgrade.enabled' => true]);
    User::query()->create(['id' => 'bob', 'email' => 'bob@upgrade.test', 'status' => UserStatus::Active]);

    $this->home = $this->makeOrganization('Home');
    $this->family = $this->makeOrganization('Family');
    $this->company = $this->makeOrganization('Company');
    foreach ([$this->home, $this->family, $this->company] as $organization) {
        app(Memberships::class)->add($organization->id, 'bob', MembershipRole::Owner);
    }

    $this->client = $this->makeClient(['openid', 'offline_access', 'organizations', 'plates:read'], ClientType::Public, grantTypes: ['authorization_code', 'refresh_token'])->client;
    $this->client->forceFill(['first_party' => true, 'organization_id' => null])->save();
});

/** @return array<string, mixed> */
function upgradeClaims(string $jwt): array
{
    return (array) json_decode((string) JWT::urlsafeB64Decode(explode('.', $jwt)[1]), true);
}

/** @param list<string> $scopes */
function upgradeSignIn(object $test, Client $client, string $organizationId, array $scopes = ['openid', 'offline_access']): TestResponse
{
    $code = app(AuthorizationCodes::class)->issue(
        $client->client_id, 'bob', $organizationId, 'https://app.test/cb', $scopes,
        Base64Url::encode(hash('sha256', UPGRADE_VERIFIER, true)), 'S256', null, 1_700_000_000, ['pwd'], null, 'ses_up',
    );

    return $test->postJson('/oauth/token', [
        'grant_type' => 'authorization_code', 'client_id' => $client->client_id, 'code' => $code,
        'redirect_uri' => 'https://app.test/cb', 'code_verifier' => UPGRADE_VERIFIER,
    ])->assertOk();
}

function upgradeRefresh(object $test, Client $client, string $token, ?string $scope = null): TestResponse
{
    return $test->postJson('/oauth/token', array_filter([
        'grant_type' => 'refresh_token', 'client_id' => $client->client_id,
        'refresh_token' => $token, 'scope' => $scope,
    ], fn ($v) => $v !== null));
}

it('adds a scope the app was registered for after sign-in, and keeps it', function (): void {
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    $upgraded = upgradeRefresh($this, $this->client, $first->json('refresh_token'), 'openid offline_access plates:read')->assertOk();

    expect(explode(' ', upgradeClaims($upgraded->json('access_token'))['scope']))->toContain('plates:read', 'openid', 'offline_access');

    // The family holds it now: a plain refresh keeps it without naming it.
    $plain = upgradeRefresh($this, $this->client, $upgraded->json('refresh_token'))->assertOk();
    expect(explode(' ', upgradeClaims($plain->json('access_token'))['scope']))->toContain('plates:read');
});

it('names only what it holds and changes nothing, even for a third-party client', function (): void {
    $this->client->forceFill(['first_party' => false])->save();
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    $same = upgradeRefresh($this, $this->client, $first->json('refresh_token'), 'openid')->assertOk();

    expect(upgradeClaims($same->json('access_token'))['scope'])->toBe(upgradeClaims($first->json('access_token'))['scope']);
});

/**
 * Every refusal: `invalid_scope`, and the presented token still refreshes afterwards.
 */
function expectScopeRefusedAndKept(object $test, Client $client, string $token, string $scope): void
{
    upgradeRefresh($test, $client, $token, $scope)->assertStatus(400)->assertJsonPath('error', 'invalid_scope');
    upgradeRefresh($test, $client, $token)->assertOk();
}

it('refuses a scope the app is not registered for', function (): void {
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    expectScopeRefusedAndKept($this, $this->client, $first->json('refresh_token'), 'openid plates:write');
});

it('refuses a third-party client', function (): void {
    $this->client->forceFill(['first_party' => false])->save();
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    expectScopeRefusedAndKept($this, $this->client, $first->json('refresh_token'), 'plates:read');
});

it('refuses an organization\'s own first-party client', function (): void {
    $this->client->forceFill(['organization_id' => $this->home->id])->save();
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    expectScopeRefusedAndKept($this, $this->client, $first->json('refresh_token'), 'plates:read');
});

it('refuses while upgrade is off, and says so in discovery', function (): void {
    config(['cbox-id.oauth.refresh_scope_upgrade.enabled' => false]);
    $first = upgradeSignIn($this, $this->client, $this->home->id);

    expectScopeRefusedAndKept($this, $this->client, $first->json('refresh_token'), 'plates:read');
    $this->getJson('/.well-known/openid-configuration')->assertJsonPath('refresh_token_scope_upgrade_supported', false);

    config(['cbox-id.oauth.refresh_scope_upgrade.enabled' => true]);
    $this->getJson('/.well-known/openid-configuration')->assertJsonPath('refresh_token_scope_upgrade_supported', true);
});

it('shows the app only the organizations the host gives it, and always the bound one', function (): void {
    $family = $this->family->id;
    app()->instance(ClientOrganizations::class, new class($family) implements ClientOrganizations
    {
        public function __construct(private readonly string $family) {}

        public function shownTo(string $clientId, string $subjectId, array $organizationIds): array
        {
            return array_values(array_intersect($organizationIds, [$this->family]));
        }
    });

    $signedIn = upgradeSignIn($this, $this->client, $this->home->id, ['openid', 'offline_access', 'organizations']);

    $listed = fn (TestResponse $response): array => collect($this->withToken($response->json('access_token'))->getJson('/oauth/userinfo')->assertOk()->json('organizations'))
        ->pluck('id')->sort()->values()->all();

    // The family the host shows, and Home because the grant is bound to it. Not Company.
    expect($listed($signedIn))->toBe(collect([$this->home->id, $family])->sort()->values()->all());
});

it('offers the organizations the person owns that the app is not shown, and only those they own', function (): void {
    $family = $this->family->id;
    $club = $this->makeOrganization('Club');
    app(Memberships::class)->add($club->id, 'bob', MembershipRole::Admin);
    app()->instance(ClientOrganizations::class, new class($family) implements ClientOrganizations
    {
        public function __construct(private readonly string $family) {}

        public function shownTo(string $clientId, string $subjectId, array $organizationIds): array
        {
            return array_values(array_intersect($organizationIds, [$this->family]));
        }
    });

    $signedIn = upgradeSignIn($this, $this->client, $this->home->id, ['openid', 'offline_access', 'organizations']);
    $claims = $this->withToken($signedIn->json('access_token'))->getJson('/oauth/userinfo')->assertOk();

    // Company: owned and not shown. Not Home (bound), not Family (shown), not Club (only an admin there).
    expect(collect($claims->json('addable_organizations'))->pluck('id')->all())->toBe([$this->company->id])
        ->and($claims->json('addable_organizations.0.name'))->toBe('Company');
});

it('offers nothing to add when the app is shown every organization', function (): void {
    $signedIn = upgradeSignIn($this, $this->client, $this->home->id, ['openid', 'offline_access', 'organizations']);

    expect($this->withToken($signedIn->json('access_token'))->getJson('/oauth/userinfo')->assertOk()->json('addable_organizations'))->toBe([]);
});

it('shows every organization by default', function (): void {
    $signedIn = upgradeSignIn($this, $this->client, $this->home->id, ['openid', 'offline_access', 'organizations']);

    $organizations = $this->withToken($signedIn->json('access_token'))->getJson('/oauth/userinfo')->assertOk()->json('organizations');

    expect($organizations)->toHaveCount(3);
});

it('lists no organization that sign-in refuses: a suspended or deleted one is neither shown nor offered', function (): void {
    $family = $this->family->id;
    $this->company->forceFill(['status' => OrganizationStatus::Suspended])->save();
    $old = $this->makeOrganization('Old');
    app(Memberships::class)->add($old->id, 'bob', MembershipRole::Owner);
    $old->forceFill(['status' => OrganizationStatus::Deleted])->save();
    $gone = $this->makeOrganization('Gone');
    app(Memberships::class)->add($gone->id, 'bob', MembershipRole::Owner);
    $gone->forceFill(['status' => OrganizationStatus::Suspended])->save();
    app()->instance(ClientOrganizations::class, new class($family, $gone->id) implements ClientOrganizations
    {
        public function __construct(private readonly string $family, private readonly string $gone) {}

        public function shownTo(string $clientId, string $subjectId, array $organizationIds): array
        {
            return array_values(array_intersect($organizationIds, [$this->family, $this->gone]));
        }
    });

    $signedIn = upgradeSignIn($this, $this->client, $this->home->id, ['openid', 'offline_access', 'organizations']);
    $claims = $this->withToken($signedIn->json('access_token'))->getJson('/oauth/userinfo')->assertOk();

    // Company (suspended) and Old (deleted) are owned and not shown, yet not offered; Gone is shown, yet suspended.
    expect(collect($claims->json('organizations'))->pluck('id')->sort()->values()->all())->toBe(collect([$this->home->id, $family])->sort()->values()->all())
        ->and($claims->json('addable_organizations'))->toBe([]);
});
