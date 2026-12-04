<?php

declare(strict_types=1);

use Cbox\Id\Api\Contracts\ResourceIntrospectionAccess;
use Cbox\Id\Identity\Enums\UserStatus;
use Cbox\Id\Identity\Models\User;
use Cbox\Id\Kernel\Tenancy\Contracts\EnvironmentContext;
use Cbox\Id\Kernel\Tenancy\Contracts\IssuerResolver;
use Cbox\Id\OAuthServer\Contracts\TokenIntrospector;
use Cbox\Id\OAuthServer\Contracts\TokenIssuer;
use Cbox\Id\OAuthServer\ValueObjects\Introspection;
use Cbox\Id\Organization\Contracts\Memberships;
use Cbox\Id\Organization\Enums\MembershipRole;
use Cbox\Id\Organization\Enums\MembershipStatus;
use Cbox\Id\Organization\Enums\OrganizationStatus;
use Cbox\Id\Organization\Models\Environment;
use Illuminate\Foundation\Testing\RefreshDatabase;

uses(RefreshDatabase::class);

// Token issuance requires an existing, active subject, not just an opaque fixture id.
beforeEach(function (): void {
    User::query()->create(['id' => 'user-one', 'email' => 'user-one@tokens.test', 'status' => UserStatus::Active]);
});

beforeEach(function (): void {
    $this->resource = 'https://domains.example.test/api';
    $this->makeApi($this->resource, ['domains:read']);
    $this->product = $this->makeClient(['domains:read']);
    $this->server = $this->makeClient();
    $this->org = $this->makeOrganization();
    $this->membership = app(Memberships::class)->add($this->org->id, 'user-one', MembershipRole::Admin);
    $this->issued = app(TokenIssuer::class)->issueForUser(
        $this->product->client, 'user-one', $this->org->id, ['domains:read'], $this->resource,
    );
    $this->requestBody = [
        'token' => $this->issued->token,
        'client_id' => $this->server->client->client_id,
        'client_secret' => $this->server->secret,
    ];
    config(['cbox-id.oauth.introspection.resource_servers' => [
        $this->server->client->client_id => [$this->resource],
    ]]);
});

it('permits only the explicitly granted resource server to introspect another clients token', function (): void {
    $this->postJson('/oauth/introspect', $this->requestBody)
        ->assertOk()->assertJsonPath('active', true)
        ->assertJsonPath('sub', 'user-one')
        ->assertJsonPath('client_id', $this->product->client->client_id)
        ->assertJsonPath('aud', $this->resource);
});

it('defaults to own tokens only', function (): void {
    config(['cbox-id.oauth.introspection.resource_servers' => []]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
    $this->postJson('/oauth/introspect', array_replace($this->requestBody, [
        'client_id' => $this->product->client->client_id, 'client_secret' => $this->product->secret,
    ]))->assertJsonPath('active', true);
});

it('does not lend another clients grant to an unrelated caller', function (): void {
    $other = $this->makeClient();
    $this->postJson('/oauth/introspect', array_replace($this->requestBody, [
        'client_id' => $other->client->client_id, 'client_secret' => $other->secret,
    ]))->assertExactJson(['active' => false]);
});

it('requires an exact audience without prefix or wildcard matching', function (): void {
    config(['cbox-id.oauth.introspection.resource_servers' => [
        $this->server->client->client_id => ['https://domains.example.test/*', 'https://domains.example.test'],
    ]]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('does not accept issuer audience even if it was configured accidentally', function (): void {
    $token = app(TokenIssuer::class)->issueForUser($this->product->client, 'user-one', $this->org->id);
    $issuer = app(IssuerResolver::class)->issuer();
    config(['cbox-id.oauth.introspection.resource_servers' => [$this->server->client->client_id => [$issuer]]]);
    $this->postJson('/oauth/introspect', array_replace($this->requestBody, ['token' => $token->token]))
        ->assertExactJson(['active' => false]);
});

it('does not expose revoked tokens to a granted resource server', function (): void {
    app(TokenIntrospector::class)->revoke($this->issued->jti);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('observes membership removal immediately', function (): void {
    $this->postJson('/oauth/introspect', $this->requestBody)->assertJsonPath('active', true);
    app(Memberships::class)->remove($this->org->id, 'user-one');
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('observes membership suspension immediately', function (): void {
    $this->membership->update(['status' => MembershipStatus::Suspended]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('does not expose suspended organization tokens', function (): void {
    $this->org->update(['status' => OrganizationStatus::Suspended]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('bounds organization owned resource callers even with an audience grant', function (): void {
    $otherOrg = $this->makeOrganization('Another customer');
    $this->server->client->update(['organization_id' => $otherOrg->id]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
});

it('removes the resource grant immediately without revoking the original client token', function (): void {
    $this->postJson('/oauth/introspect', $this->requestBody)->assertJsonPath('active', true);
    config(['cbox-id.oauth.introspection.resource_servers' => []]);
    $this->postJson('/oauth/introspect', $this->requestBody)->assertExactJson(['active' => false]);
    expect(app(TokenIntrospector::class)->introspect($this->issued->token)->active)->toBeTrue();
});

it('does not let a resource grant cross the environment boundary', function (): void {
    $other = Environment::query()->create([
        'name' => 'Other environment', 'slug' => 'other-resource-test', 'type' => 'sandbox', 'status' => 'active',
    ]);
    $foreign = app(EnvironmentContext::class)->runAs($other, function (): string {
        $this->makeApi($this->resource, ['domains:read']);
        $client = $this->makeClient(['domains:read']);

        return app(TokenIssuer::class)->issueClientCredentials($client->client, ['domains:read'], $this->resource)->token;
    });
    $this->postJson('/oauth/introspect', array_replace($this->requestBody, ['token' => $foreign]))
        ->assertExactJson(['active' => false]);
});

/*
 * AN OIDC CLIENT'S API TOKEN IS READABLE BY ITS OWN RESOURCE SERVER.
 *
 * A grant that carries `openid` is audienced to the API AND the issuer, so UserInfo accepts
 * the same token. The policy only read a single-string `aud`, so every API token held by
 * a sign-in client — Cbox Sites iOS calling api.cboxsites.com — introspected as inactive
 * to the one server it was minted for.
 */
it('lets the granted resource server read a token minted with openid and an API scope', function (): void {
    $product = $this->makeClient(['openid', 'domains:read']);
    $issued = app(TokenIssuer::class)->issueForUser(
        $product->client, 'user-one', $this->org->id, ['openid', 'domains:read'], $this->resource,
    );
    $issuer = app(IssuerResolver::class)->issuer();

    $this->postJson('/oauth/introspect', array_replace($this->requestBody, ['token' => $issued->token]))
        ->assertOk()->assertJsonPath('active', true)
        ->assertJsonPath('sub', 'user-one')
        ->assertJsonPath('aud', [$this->resource, $issuer]);

    // Still only the server granted that resource.
    $other = $this->makeClient();
    config(['cbox-id.oauth.introspection.resource_servers' => [
        $this->server->client->client_id => [$this->resource],
        $other->client->client_id => ['https://elsewhere.example.test/api', $issuer],
    ]]);
    $this->postJson('/oauth/introspect', array_replace($this->requestBody, [
        'token' => $issued->token, 'client_id' => $other->client->client_id, 'client_secret' => $other->secret,
    ]))->assertExactJson(['active' => false]);
});

it('accepts only the audience shapes the issuer mints', function (mixed $audience, bool $readable): void {
    $issuer = app(IssuerResolver::class)->issuer();
    $audience = is_callable($audience) ? $audience($this->resource, $issuer) : $audience;
    config(['cbox-id.oauth.introspection.resource_servers' => [
        $this->server->client->client_id => [$this->resource, 'https://other.example.test/api', $issuer],
    ]]);

    $token = Introspection::active('user-one', $this->product->client->client_id, ['domains:read'], [
        'aud' => $audience, 'org' => $this->org->id,
    ]);

    expect(app(ResourceIntrospectionAccess::class)->allows($this->server->client, $token))->toBe($readable);
})->with([
    'the resource alone' => [fn (string $r, string $i): string => $r, true],
    'the resource and this issuer' => [fn (string $r, string $i): array => [$r, $i], true],
    'this issuer first' => [fn (string $r, string $i): array => [$i, $r], false],
    'the issuer alone' => [fn (string $r, string $i): string => $i, false],
    'the issuer alone in a list' => [fn (string $r, string $i): array => [$i], false],
    'the issuer twice' => [fn (string $r, string $i): array => [$i, $i], false],
    'the resource alone in a list' => [fn (string $r, string $i): array => [$r], false],
    'two APIs' => [fn (string $r, string $i): array => [$r, 'https://other.example.test/api'], false],
    'two APIs and the issuer' => [fn (string $r, string $i): array => [$r, 'https://other.example.test/api', $i], false],
    'the resource and another issuer' => [fn (string $r, string $i): array => [$r, 'https://login.elsewhere.test'], false],
    'a keyed array' => [fn (string $r, string $i): array => ['a' => $r, 'b' => $i], false],
    'no audience' => [null, false],
]);
