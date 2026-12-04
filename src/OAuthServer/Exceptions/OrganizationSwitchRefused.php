<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer\Exceptions;

use RuntimeException;

/**
 * A client that may not switch a refresh grant into another organization asked to. Carries
 * the OAuth error code the token endpoint returns verbatim.
 */
class OrganizationSwitchRefused extends RuntimeException
{
    public function __construct(public readonly string $error, string $message)
    {
        parent::__construct($message);
    }

    /**
     * RFC 6749 §5.2 `unauthorized_client`: the parameter is reserved for the environment's
     * own first-party apps, and this client is not one.
     */
    public static function clientNotEligible(): self
    {
        return new self('unauthorized_client', 'Only a first-party, platform-owned client may switch a refresh token to another organization.');
    }
}
