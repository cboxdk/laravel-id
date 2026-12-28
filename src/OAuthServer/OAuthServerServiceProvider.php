<?php

declare(strict_types=1);

namespace Cbox\Id\OAuthServer;

use Cbox\Id\Identity\Contracts\ErasureSteps;
use Cbox\Id\Identity\Contracts\LogoutPropagator;
use Cbox\Id\Identity\Contracts\SubjectGrantRevoker;
use Cbox\Id\Identity\Contracts\Subjects;
use Cbox\Id\Kernel\Crypto\Contracts\TokenSigner;
use Cbox\Id\Kernel\Events\EventDelivered;
use Cbox\Id\OAuthServer\ClientAssertion\ClientAssertionValidator;
use Cbox\Id\OAuthServer\Contracts\ActionApprovals;
use Cbox\Id\OAuthServer\Contracts\Apis;
use Cbox\Id\OAuthServer\Contracts\AudienceResolver;
use Cbox\Id\OAuthServer\Contracts\AuthorizationClients;
use Cbox\Id\OAuthServer\Contracts\AuthorizationCodes;
use Cbox\Id\OAuthServer\Contracts\BackchannelAuthentication;
use Cbox\Id\OAuthServer\Contracts\BackchannelLogout;
use Cbox\Id\OAuthServer\Contracts\BackchannelLogoutDelivery;
use Cbox\Id\OAuthServer\Contracts\CibaClientNotifications;
use Cbox\Id\OAuthServer\Contracts\CibaOrganizationPolicy;
use Cbox\Id\OAuthServer\Contracts\ClientAssertion;
use Cbox\Id\OAuthServer\Contracts\ClientIdMetadataDocuments;
use Cbox\Id\OAuthServer\Contracts\ClientOrganizations;
use Cbox\Id\OAuthServer\Contracts\ClientRegistry;
use Cbox\Id\OAuthServer\Contracts\DeviceAuthorization;
use Cbox\Id\OAuthServer\Contracts\DynamicClientRegistration;
use Cbox\Id\OAuthServer\Contracts\EndSession;
use Cbox\Id\OAuthServer\Contracts\LogoutTokenIssuer;
use Cbox\Id\OAuthServer\Contracts\MetadataDocumentFetcher;
use Cbox\Id\OAuthServer\Contracts\OrganizationSwitchPolicy;
use Cbox\Id\OAuthServer\Contracts\ProtectedResources;
use Cbox\Id\OAuthServer\Contracts\PushedAuthorizationRequests;
use Cbox\Id\OAuthServer\Contracts\RefreshTokens;
use Cbox\Id\OAuthServer\Contracts\ServiceAccounts;
use Cbox\Id\OAuthServer\Contracts\SupportSessions;
use Cbox\Id\OAuthServer\Contracts\TokenExchange;
use Cbox\Id\OAuthServer\Contracts\TokenIntrospector;
use Cbox\Id\OAuthServer\Contracts\TokenIssuer;
use Cbox\Id\OAuthServer\Erasure\OAuthGrantsErasureStep;
use Cbox\Id\OAuthServer\Listeners\WithdrawAccessOnMembershipRemoval;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class OAuthServerServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // This module's share of a GDPR erasure (see SubjectEraser): the personal data it
        // owns is erased by the module that owns it.
        $this->callAfterResolving(ErasureSteps::class, static function (ErasureSteps $steps, Application $app): void {
            $steps->register($app->make(OAuthGrantsErasureStep::class));
        });

        // Identity declares this; OAuthServer (which already depends on Identity)
        // supplies it, so a credential change can cut long-lived grants without
        // Identity importing OAuth.
        $this->app->singleton(SubjectGrantRevoker::class, RefreshTokenGrantRevoker::class);

        $this->app->singleton(ClientRegistry::class, ClientRegistryService::class);
        $this->app->singleton(ServiceAccounts::class, ServiceAccountService::class);
        $this->app->singleton(TokenIssuer::class, JwtTokenIssuer::class);

        // APIs (resource servers) and the scopes they own. The resolver is the one place
        // every grant asks what a token is for — its scopes, `aud`, and whose RBAC it
        // carries — so the grant types cannot drift apart on it.
        $this->app->singleton(Apis::class, DatabaseApis::class);
        $this->app->singleton(AudienceResolver::class, RegisteredApiAudienceResolver::class);

        // The resource servers the HOST serves itself (an MCP endpoint, say), declared in
        // code beside the API rows — what the resolver, the RFC 9728 metadata routes and
        // the self-registration paths all ask about.
        $this->app->singleton(ProtectedResources::class, ConfiguredProtectedResources::class);

        // Client ID Metadata Documents: an https `client_id` whose document IS the
        // registration. The fetcher is its own contract because its URL is chosen by
        // whoever loads /authorize — it is the SSRF surface, and tests replace it.
        $this->app->singleton(MetadataDocumentFetcher::class, HttpMetadataDocumentFetcher::class);
        $this->app->singleton(ClientIdMetadataDocuments::class, CachedClientIdMetadataDocuments::class);
        $this->app->singleton(AuthorizationClients::class, DefaultAuthorizationClients::class);

        // Access-token lifetime is operator-tunable. A short TTL is the standard way
        // stateless roles/permissions claims stay fresh — the token self-expires
        // rather than requiring a per-request revocation check.
        $this->app->when(JwtTokenIssuer::class)
            ->needs('$accessTokenTtl')
            ->give(static fn (): int => is_numeric($ttl = config('cbox-id.oauth.access_token_ttl', 900)) ? (int) $ttl : 900);
        // The subject resolver is passed as a CLOSURE, not an instance: this is a
        // singleton and `Subjects` is environment-scoped, so a captured instance would
        // answer for whichever environment the process saw first. See the constructor.
        $this->app->singleton(TokenIntrospector::class, fn (Application $app): TokenIntrospector => new JwtTokenIntrospector(
            $app->make(TokenSigner::class),
            fn (): Subjects => $app->make(Subjects::class),
        ));
        $this->app->singleton(TokenExchange::class, TokenExchangeService::class);
        $this->app->singleton(AuthorizationCodes::class, AuthorizationCodeService::class);
        $this->app->singleton(SupportSessions::class, SupportSessionService::class);
        $this->app->singleton(DynamicClientRegistration::class, DynamicClientRegistrar::class);
        $this->app->singleton(RefreshTokens::class, RefreshTokenService::class);
        $this->app->singleton(OrganizationSwitchPolicy::class, PermitOrganizationSwitch::class);
        $this->app->singleton(ClientOrganizations::class, AllClientOrganizations::class);
        $this->app->singleton(PushedAuthorizationRequests::class, PushedAuthorizationService::class);
        $this->app->singleton(DeviceAuthorization::class, DeviceAuthorizationService::class);
        $this->app->singleton(BackchannelAuthentication::class, CibaAuthenticationService::class);
        $this->app->singleton(CibaOrganizationPolicy::class, DenyOrganizationBoundCiba::class);
        $this->app->singleton(CibaClientNotifications::class, QueuedCibaClientNotifications::class);
        // A person approving ONE action, on the same request store and approval surfaces.
        $this->app->singleton(ActionApprovals::class, CibaActionApprovals::class);
        $this->app->singleton(EndSession::class, EndSessionService::class);
        $this->app->singleton(ClientAssertion::class, ClientAssertionValidator::class);

        // OIDC Back-Channel Logout. Identity declares LogoutPropagator and its session
        // manager calls it on every revocation; this module is the one that knows which
        // applications a session reached, so it supplies it — one instance behind both
        // names, so a host that rebinds BackchannelLogout rebinds what sign-out calls.
        $this->app->singleton(BackchannelLogout::class, BackchannelLogoutService::class);
        $this->app->singleton(LogoutPropagator::class, fn (Application $app): LogoutPropagator => $app->make(BackchannelLogout::class));
        $this->app->singleton(LogoutTokenIssuer::class, JwtLogoutTokenIssuer::class);
        $this->app->singleton(BackchannelLogoutDelivery::class, HttpBackchannelLogoutDelivery::class);

        // The /oauth/token endpoint (authorization_code + PKCE, client_credentials)
        // lives in the Api layer. The browser consent screen lands with the SaaS app.
    }

    public function boot(): void
    {
        // Removing a person from an organization withdraws what they were granted there,
        // applications included — see the listener.
        Event::listen(EventDelivered::class, function (EventDelivered $delivered): void {
            $this->app->make(WithdrawAccessOnMembershipRemoval::class)->handle($delivered);
        });
    }
}
