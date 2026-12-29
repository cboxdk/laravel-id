<?php

declare(strict_types=1);

use Cbox\Id\AccessControl\Contracts\AppManifests;
use Cbox\Id\AccessControl\Exceptions\InvalidManifest;
use Cbox\Id\AccessControl\Manifest\ManifestParser;
use Cbox\Id\AccessControl\Manifest\ManifestSyncResult;
use Cbox\Id\OAuthServer\Contracts\ProtectedResources;
use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;

uses(RefreshDatabase::class);

/*
 * cbox-id ADR 0004: an app declares its API and the scopes a token for it may carry in its
 * manifest (`resource`), and Cbox ID serves that as a protected resource. The clients made
 * here sign in at https://app.test, so https://api.app.test is theirs to declare.
 */

const MR_API = 'https://api.app.test';

/**
 * @param  array<string, mixed>|null  $resource
 */
function mrSync(string $clientId, ?array $resource, string $version = '1'): ManifestSyncResult
{
    return app(AppManifests::class)->sync($clientId, app(ManifestParser::class)->parse(array_filter([
        'version' => $version,
        'permissions' => [['key' => 'shop:orders:read', 'description' => null]],
        'roles' => [['key' => 'viewer', 'name' => 'Viewer', 'permissions' => ['shop:orders:read']]],
        'resource' => $resource,
    ], static fn (mixed $value): bool => $value !== null)));
}

/**
 * @return list<string>
 */
function mrServedScopes(): array
{
    return app(ProtectedResources::class)->find(MR_API)?->scopes ?? [];
}

it('serves the API an app declares, with exactly its scopes, sorted', function (): void {
    $web = $this->makeClient();

    expect(app(ProtectedResources::class)->find(MR_API))->toBeNull();

    mrSync($web->client->client_id, ['identifier' => MR_API, 'name' => 'Shop', 'scopes' => ['shop:orders:write', 'shop:orders:read']]);

    $resource = app(ProtectedResources::class)->find(MR_API);
    expect($resource?->scopes)->toBe(['shop:orders:read', 'shop:orders:write'])
        ->and($resource?->name)->toBe('Shop')
        ->and($resource?->dynamicClients)->toBeFalse()
        ->and(collect(app(ProtectedResources::class)->all())->pluck('identifier')->all())->toContain(MR_API);
});

it('lets a token for the API carry exactly the declared scopes, like a configured resource', function (): void {
    $web = $this->makeClient();
    $app = $this->makeClient(['shop:orders:read', 'shop:stock:read']);

    mrSync($web->client->client_id, ['identifier' => MR_API, 'scopes' => ['shop:orders:read']]);

    $response = $this->postJson('/oauth/token', [
        'grant_type' => 'client_credentials',
        'client_id' => $app->client->client_id,
        'client_secret' => $app->secret,
        'scope' => 'shop:orders:read shop:stock:read',
        'resource' => MR_API,
    ])->assertOk();

    // The client holds both; the API takes one. That is the whole point of declaring it:
    // the scope list a token for the API may carry is the product's, not the client's.
    $claims = (array) json_decode((string) JWT::urlsafeB64Decode(explode('.', (string) $response->json('access_token'))[1]), true);
    expect($claims['aud'])->toBe(MR_API)
        ->and(explode(' ', (string) $claims['scope']))->toContain('shop:orders:read')
        ->not->toContain('shop:stock:read');
});

it('applies a scope change even when roles and permissions did not change, and audits it', function (): void {
    $web = $this->makeClient();
    $clientId = $web->client->client_id;

    mrSync($clientId, ['identifier' => MR_API, 'scopes' => ['shop:orders:read', 'shop:orders:write']]);
    $again = mrSync($clientId, ['identifier' => MR_API, 'scopes' => ['shop:orders:read', 'shop:stock:read']]);

    expect($again->unchanged)->toBeFalse()
        ->and($again->rolesDeclared)->toBe(1)
        ->and(mrServedScopes())->toBe(['shop:orders:read', 'shop:stock:read'])
        ->and(mrSync($clientId, ['identifier' => MR_API, 'scopes' => ['shop:stock:read', 'shop:orders:read']])->unchanged)->toBeTrue();

    $entries = DB::table('audit_logs')->where('action', 'app.resource_declared')->orderBy('sequence')->get();
    $last = json_decode((string) $entries->last()->context, true);
    expect($entries)->toHaveCount(2)
        ->and($last['added'])->toBe(['shop:stock:read'])
        ->and($last['removed'])->toBe(['shop:orders:write']);
});

it('keeps a declared API when a manifest without one is published', function (): void {
    $web = $this->makeClient();

    mrSync($web->client->client_id, ['identifier' => MR_API, 'scopes' => ['shop:orders:read']]);
    mrSync($web->client->client_id, null, version: '2');

    expect(mrServedScopes())->toBe(['shop:orders:read']);
});

it("refuses another app's API, a console API and a domain the app does not sign in on", function (): void {
    $web = $this->makeClient();
    $other = $this->makeClient();
    mrSync($web->client->client_id, ['identifier' => MR_API, 'scopes' => ['shop:orders:read']]);

    expect(fn () => mrSync($other->client->client_id, ['identifier' => MR_API, 'scopes' => ['shop:everything']]))
        ->toThrow(InvalidManifest::class, 'declared by another app');

    expect(fn () => mrSync($other->client->client_id, ['identifier' => 'https://api.billing.test', 'scopes' => ['billing:api']]))
        ->toThrow(InvalidManifest::class, 'redirect URIs');

    $this->makeApi('https://tax.app.test', ['tax:read']);
    expect(fn () => mrSync($other->client->client_id, ['identifier' => 'https://tax.app.test', 'scopes' => ['tax:read']]))
        ->toThrow(InvalidManifest::class, 'registered in the console');

    // Nothing of a refused manifest is applied.
    expect(mrServedScopes())->toBe(['shop:orders:read']);
});

it('lets a configured resource win until the operator removes it', function (): void {
    $web = $this->makeClient();
    $this->declareProtectedResource(identifier: MR_API, scopes: ['shop:orders:read'], dynamicClients: false);

    mrSync($web->client->client_id, ['identifier' => MR_API, 'scopes' => ['shop:orders:read', 'shop:stock:read']]);
    expect(mrServedScopes())->toBe(['shop:orders:read'])
        ->and(collect(app(ProtectedResources::class)->all())->where('identifier', MR_API)->count())->toBe(1);

    config(['cbox-id.oauth.protected_resources' => []]);
    expect(mrServedScopes())->toBe(['shop:orders:read', 'shop:stock:read']);
});

it('refuses a malformed resource whole', function (array $resource, string $reason): void {
    $web = $this->makeClient();

    expect(fn () => mrSync($web->client->client_id, $resource))->toThrow(InvalidManifest::class, $reason);
})->with([
    'plain http' => [['identifier' => 'http://api.app.test', 'scopes' => ['shop:orders:read']], 'https URL'],
    'no scopes' => [['identifier' => MR_API, 'scopes' => []], 'non-empty list'],
    'a protocol scope' => [['identifier' => MR_API, 'scopes' => ['openid']], 'openid'],
    'a duplicate' => [['identifier' => MR_API, 'scopes' => ['a:b', 'a:b']], 'twice'],
]);
