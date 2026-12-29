<?php

declare(strict_types=1);

namespace Cbox\Id\AccessControl;

use Cbox\Id\AccessControl\Models\AppManifest;
use Cbox\Id\Kernel\Tenancy\Contracts\EnvironmentContext;
use Cbox\Id\Kernel\Tenancy\Scopes\EnvironmentScope;
use Cbox\Id\OAuthServer\Contracts\ProtectedResources;
use Cbox\Id\OAuthServer\Models\Client;
use Cbox\Id\OAuthServer\ValueObjects\ProtectedResource;

/**
 * The host's protected resources plus the APIs apps declare in their manifests
 * (`resource`, cbox-id ADR 0004), so a product's scopes reach Cbox ID with the product's
 * release instead of an operator's config change.
 *
 * A configured resource wins over a declared one with the same identifier. That is what
 * lets an operator move a product off `cbox-id.oauth.protected_resources` safely: the app
 * publishes first, the stored declaration is checked against the config entry, and the
 * entry is removed after.
 *
 * Declared resources take no self-registered clients and name no app's catalog; they are
 * exactly what `{identifier, name, scopes}` in config would be.
 *
 * Read per call for the current environment, like the contract asks: the binding is a
 * singleton. An app whose client is gone serves nothing.
 */
class ManifestProtectedResources implements ProtectedResources
{
    public function __construct(private readonly ProtectedResources $configured) {}

    public function all(): array
    {
        $resources = $this->configured->all();
        $identifiers = array_map(static fn (ProtectedResource $resource): string => $resource->identifier, $resources);

        foreach ($this->declared() as $resource) {
            if (! in_array($resource->identifier, $identifiers, true)) {
                $resources[] = $resource;
            }
        }

        return $resources;
    }

    public function find(string $identifier): ?ProtectedResource
    {
        if (($configured = $this->configured->find($identifier)) !== null) {
            return $configured;
        }

        foreach ($this->declared($identifier) as $resource) {
            return $resource;
        }

        return null;
    }

    public function forMetadataPath(string $path): ?ProtectedResource
    {
        if (($configured = $this->configured->forMetadataPath($path)) !== null) {
            return $configured;
        }

        $path = '/'.trim($path, '/');

        foreach ($this->declared() as $resource) {
            if ($resource->metadataPath() === $path) {
                return $resource;
            }
        }

        return null;
    }

    public function issuerScopes(): array
    {
        return $this->configured->issuerScopes();
    }

    /**
     * @return list<ProtectedResource>
     */
    private function declared(?string $identifier = null): array
    {
        $environment = app(EnvironmentContext::class)->current();

        if ($environment === null) {
            return [];
        }

        $environmentId = $environment->environmentKey();

        $manifests = AppManifest::query()
            ->withoutGlobalScope(EnvironmentScope::class)
            ->where('environment_id', $environmentId)
            ->whereNotNull('resource_identifier')
            ->when($identifier !== null, fn ($query) => $query->where('resource_identifier', $identifier))
            ->whereIn('client_id', Client::query()
                ->withoutGlobalScope(EnvironmentScope::class)
                ->where('environment_id', $environmentId)
                ->select('client_id'))
            ->orderBy('resource_identifier')
            ->get();

        $resources = [];

        foreach ($manifests as $manifest) {
            $declared = $manifest->declaredResource();

            if ($declared !== null) {
                $resources[] = $declared->toProtectedResource();
            }
        }

        return $resources;
    }
}
