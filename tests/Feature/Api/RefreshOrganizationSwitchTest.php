<?php

declare(strict_types=1);

use Cbox\Id\AccessControl\Contracts\Roles;
use Cbox\Id\Identity\Enums\UserStatus;
use Cbox\Id\Identity\Models\User;
use Cbox\Id\Kernel\Crypto\Support\Base64Url;
use Cbox\Id\Kernel\Events\Contracts\EventBus;
use Cbox\Id\OAuthServer\Contracts\AuthorizationCodes;
use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchPolicy;
use Cbox\Id\OAuthServer\Contracts\RefreshTokens;
use Cbox\Id\OAuthServer\Enums\ClientType;
use Cbox\Id\OAuthServer\Models\AccessToken;
use Cbox\Id\OAuthServer\Models\Client;
use Cbox\Id\OAuthServer\Models\RefreshToken;
use Cbox\Id\Organization\Contracts\Memberships;
use Cbox\Id\Organization\Contracts\Organizations;
use Cbox\Id\Organization\Enums\MembershipRole;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Testing\TestResponse;

uses(RefreshDatabase::class);

/*
 * A FIRST-PARTY APP MOVES THE PERSON TO ANOTHER OF THEIR ORGANIZATIONS WITHOUT A BROWSER.
 *
 * A native app's every trip to /authorize shows the system "wants to use … to sign in"
 * sheet, even with prompt=none and a live session. `organization` on the refresh grant
 * re-binds the next tokens instead — for the environment's own apps only, into an open
 * organization the person is an active member of, and never consuming the presented token
 * when it says no.
 */

const SWITCH_VERIFIER = 'a-sufficiently-long-code-verifier-for-org-switch-1234';

beforeEach(function (): void {
    config(['cbox-id.oauth.organization_switch.enabled' => true]);
    User::query()->create(['id' => 'alice', 'email' => 'alice@switch.test', 'status' => UserStatus::Active]);

    $this->home = $this->makeOrganization('Home');
    $this->away = $this->makeOrganization('Away');
    app(Memberships::class)->add($this->home->id, 'alice', MembershipRole::Owner);
    app(Memberships::class)->add($this->away->id, 'alice', MembershipRole::Member);

    $this->client = switchClient($this->makeClient(['openid', 'offline_access'], ClientType::Public, grantTypes: ['authorization_code', 'refresh_token'])->client);
});

function switchClient(Client $client, bool $firstParty = true, ?string $organizationId = null): Client
{
    $client->forceFill(['first_party' => $firstParty, 'organization_id' => $organizationId])->save();

    return $client;
}

/** @return array<string, mixed> */
function switchClaims(string $jwt): array
{
    return (array) json_decode((string) JWT::urlsafeB64Decode(explode('.', $jwt)[1]), true);
}

function signIn(object $test, Client $client, string $organizationId): TestResponse
{
    $code = app(AuthorizationCodes::class)->issue(
        $client->client_id, 'alice', $organizationId, 'https://app.test/cb', ['openid', 'offline_access'],
        Base64Url::encode(hash('sha256', SWITCH_VERIFIER, true)), 'S256', null, 1_700_000_000, ['pwd', 'mfa'], null, 'ses_1',
    );

    return $test->postJson('/oauth/token', [
        'grant_type' => 'authorization_code', 'client_id' => $client->client_id, 'code' => $code,
        'redirect_uri' => 'https://app.test/cb', 'code_verifier' => SWITCH_VERIFIER,
    ])->assertOk();
}

function refresh(object $test, Client $client, string $token, ?string $organization = null): TestResponse
{
    return $test->postJson('/oauth/token', array_filter([
        'grant_type' => 'refresh_token', 'client_id' => $client->client_id,
        'refresh_token' => $token, 'organization' => $organization,
    ], fn ($v) => $v !== null));
}

it('re-binds the next tokens to the named organization and keeps everything else', function (): void {
    $role = app(Roles::class)->define($this->away->id, 'editor', null, $this->client->client_id);
    app(Roles::class)->assign($this->away->id, 'alice', $role->id);

    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();

    $access = switchClaims($switched->json('access_token'));
    $id = switchClaims($switched->json('id_token'));

    expect($access['org'])->toBe($this->away->id)
        ->and($access['org_name'])->toBe('Away')
        ->and($access['org_role'])->toBe('member')
        ->and($access['roles'])->toBe(['editor'])
        ->and($access['scope'])->toBe(switchClaims($first->json('access_token'))['scope'])
        ->and($id['org'])->toBe($this->away->id)
        ->and($id['auth_time'])->toBe(1_700_000_000)
        ->and($id['amr'])->toBe(['pwd', 'mfa'])
        ->and($id['sid'] ?? null)->toBe(switchClaims($first->json('id_token'))['sid'] ?? null)
        ->and($switched->json('scope'))->toBe($first->json('scope'));

    // ONE FAMILY: the switched token descends from the one it replaced.
    $old = RefreshToken::query()->where('token_hash', hash('sha256', $first->json('refresh_token')))->firstOrFail();
    $new = RefreshToken::query()->where('token_hash', hash('sha256', $switched->json('refresh_token')))->firstOrFail();
    expect($new->family_id)->toBe($old->family_id)
        ->and($new->organization_id)->toBe($this->away->id)
        ->and($old->consumed_at)->not->toBeNull();

    // And it keeps refreshing in its new organization without being asked again.
    $again = refresh($this, $this->client, $switched->json('refresh_token'))->assertOk();
    expect(switchClaims($again->json('access_token'))['org'])->toBe($this->away->id);
});

it('switches back and forth', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $away = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();
    $home = refresh($this, $this->client, $away->json('refresh_token'), $this->home->id)->assertOk();

    expect(switchClaims($home->json('access_token'))['org'])->toBe($this->home->id)
        ->and(switchClaims($home->json('access_token'))['org_role'])->toBe('owner');
});

it('treats naming the token\'s own organization as a plain rotation, even for a third-party client', function (): void {
    switchClient($this->client, firstParty: false);
    $first = signIn($this, $this->client, $this->home->id);

    $same = refresh($this, $this->client, $first->json('refresh_token'), $this->home->id)->assertOk();
    expect(switchClaims($same->json('access_token'))['org'])->toBe($this->home->id);
});

/**
 * Every refusal: the right error, and the presented token still refreshes afterwards.
 */
function expectRefusedAndKept(object $test, Client $client, string $token, ?string $organization, string $error): void
{
    refresh($test, $client, $token, $organization)->assertStatus(400)->assertJsonPath('error', $error);
    refresh($test, $client, $token)->assertOk();
}

it('refuses a third-party client', function (): void {
    switchClient($this->client, firstParty: false);
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'unauthorized_client');
});

it('refuses an organization\'s own first-party client, which is trusted inside that organization only', function (): void {
    switchClient($this->client, firstParty: true, organizationId: $this->home->id);
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'unauthorized_client');
});

it('refuses an organization the person is not a member of', function (): void {
    $stranger = $this->makeOrganization('Stranger');
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $stranger->id, 'invalid_grant');
});

it('refuses an organization the person is suspended in', function (): void {
    app(Memberships::class)->of($this->away->id, 'alice')?->update(['status' => 'suspended']);
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'invalid_grant');
});

it('refuses a closed organization', function (): void {
    app(Organizations::class)->suspend($this->away->id, 'operator');
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'invalid_grant');
});

it('refuses an organization that does not exist, in the same words as one the person may not enter', function (): void {
    $first = signIn($this, $this->client, $this->home->id);

    $unknown = refresh($this, $this->client, $first->json('refresh_token'), 'org_does_not_exist')->assertStatus(400);
    $stranger = refresh($this, $this->client, $first->json('refresh_token'), $this->makeOrganization('Other')->id)->assertStatus(400);

    expect($unknown->json())->toBe($stranger->json());
    refresh($this, $this->client, $first->json('refresh_token'))->assertOk();
});

it('lets the host policy refuse', function (): void {
    app()->instance(OrganizationSwitchPolicy::class, new class implements OrganizationSwitchPolicy
    {
        public function allows(Client $client, string $userId, ?string $sessionId, string $organizationId): bool
        {
            return $sessionId !== 'ses_1';
        }
    });
    $first = signIn($this, $this->client, $this->home->id);

    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'invalid_grant');
});

it('refuses an empty organization rather than staying where it is', function (mixed $organization): void {
    $first = signIn($this, $this->client, $this->home->id);

    $this->postJson('/oauth/token', [
        'grant_type' => 'refresh_token', 'client_id' => $this->client->client_id,
        'refresh_token' => $first->json('refresh_token'), 'organization' => $organization,
    ])->assertStatus(400)->assertJsonPath('error', 'invalid_request');

    refresh($this, $this->client, $first->json('refresh_token'))->assertOk();
})->with(['empty' => [''], 'a list' => [['a', 'b']]]);

it('refuses the parameter while switching is off, and says so in discovery', function (): void {
    config(['cbox-id.oauth.organization_switch.enabled' => false]);
    $this->getJson('/.well-known/openid-configuration')->assertJsonPath('refresh_token_organization_switch_supported', false);

    $first = signIn($this, $this->client, $this->home->id);
    expectRefusedAndKept($this, $this->client, $first->json('refresh_token'), $this->away->id, 'invalid_request');
});

it('advertises switching when it is on', function (): void {
    $this->getJson('/.well-known/openid-configuration')->assertJsonPath('refresh_token_organization_switch_supported', true);
    $this->getJson('/.well-known/oauth-authorization-server')->assertJsonPath('refresh_token_organization_switch_supported', true);
});

it('revokes the whole family, both organizations, when the old token is replayed after the grace window', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();

    $this->travel(11)->seconds();

    refresh($this, $this->client, $first->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    refresh($this, $this->client, $switched->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

it('answers a within-grace replay of the same switch with the same successor, and refuses a different one', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $other = $this->makeOrganization('Third');
    app(Memberships::class)->add($other->id, 'alice', MembershipRole::Member);

    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();
    $replayed = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();
    expect($replayed->json('refresh_token'))->toBe($switched->json('refresh_token'));

    // The token already has its successor, in Away: it cannot get a second one elsewhere.
    refresh($this, $this->client, $first->json('refresh_token'), $other->id)->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    refresh($this, $this->client, $first->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');

    // Neither refusal is treated as theft: the successor still works.
    refresh($this, $this->client, $switched->json('refresh_token'))->assertOk();
});

it('withdraws the switched grant when the person is removed from the organization they switched into', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();
    $jti = switchClaims($switched->json('access_token'))['jti'];

    app(Memberships::class)->remove($this->away->id, 'alice');
    app(EventBus::class)->flushPending();

    refresh($this, $this->client, $switched->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
    expect(AccessToken::query()->where('jti', $jti)->value('revoked_at'))->not->toBeNull();
});

it('leaves the switched grant alone when the person is removed from the organization they left', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();

    app(RefreshTokens::class)->withdrawAccess('alice', $this->home->id);

    refresh($this, $this->client, $switched->json('refresh_token'))->assertOk();
});

it('revokes the switched grant on a role change in its new organization', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();

    app(RefreshTokens::class)->revokeForUser('alice', $this->away->id);

    refresh($this, $this->client, $switched->json('refresh_token'))->assertStatus(400)->assertJsonPath('error', 'invalid_grant');
});

it('revokes access tokens of every organization in the family at /oauth/revoke', function (): void {
    $first = signIn($this, $this->client, $this->home->id);
    $switched = refresh($this, $this->client, $first->json('refresh_token'), $this->away->id)->assertOk();

    app(RefreshTokens::class)->revoke($switched->json('refresh_token'), $this->client->client_id);

    expect(AccessToken::query()->where('user_id', 'alice')->whereNull('revoked_at')->count())->toBe(0);
});
