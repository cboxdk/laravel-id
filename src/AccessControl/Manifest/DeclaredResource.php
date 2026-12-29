<?php

declare(strict_types=1);

namespace Cbox\Id\AccessControl\Manifest;

use Cbox\Id\AccessControl\ManifestProtectedResources;
use Cbox\Id\OAuthServer\ValueObjects\ProtectedResource;

/**
 * The API an app serves, as its manifest declares it: the resource identifier and every
 * scope a token for it may carry. Cbox ID serves it as a protected resource
 * ({@see ManifestProtectedResources}), so a product's scopes come
 * from the product's own repository instead of a list kept by hand on the issuer.
 */
readonly class DeclaredResource
{
    /**
     * @param  list<string>  $scopes  sorted and de-duplicated
     */
    public function __construct(
        public string $identifier,
        public array $scopes,
        public ?string $name = null,
    ) {}

    public function toProtectedResource(): ProtectedResource
    {
        return new ProtectedResource(identifier: $this->identifier, scopes: $this->scopes, name: $this->name);
    }

    public function sameAs(?self $other): bool
    {
        return $other !== null
            && $other->identifier === $this->identifier
            && $other->scopes === $this->scopes
            && $other->name === $this->name;
    }
}
