<?php

declare(strict_types=1);

namespace Cbox\Id\AccessControl;

use Cbox\Id\AccessControl\Contracts\AppManifests;
use Cbox\Id\AccessControl\Contracts\RoleDefinitions;
use Cbox\Id\AccessControl\Enums\RoleSource;
use Cbox\Id\AccessControl\Exceptions\InvalidManifest;
use Cbox\Id\AccessControl\Manifest\DeclaredResource;
use Cbox\Id\AccessControl\Manifest\Manifest;
use Cbox\Id\AccessControl\Manifest\ManifestSyncResult;
use Cbox\Id\AccessControl\Models\AppManifest;
use Cbox\Id\AccessControl\Models\Permission;
use Cbox\Id\AccessControl\Models\Role;
use Cbox\Id\Kernel\Audit\Contracts\AuditLog;
use Cbox\Id\Kernel\Audit\Enums\ActorType;
use Cbox\Id\Kernel\Audit\ValueObjects\AuditEvent;
use Cbox\Id\Kernel\Crypto\Contracts\SecretBox;
use Cbox\Id\Kernel\Events\Contracts\EventBus;
use Cbox\Id\Kernel\Events\ValueObjects\DomainEvent;
use Cbox\Id\Kernel\Presentation\ValueObjects\SourceMessage;
use Cbox\Id\Kernel\Tenancy\Contracts\EnvironmentContext;
use Cbox\Id\Migration\Enums\LegacyLoginChange;
use Cbox\Id\Migration\Models\LegacyLoginDeclarationRecord;
use Cbox\Id\OAuthServer\Contracts\Apis;
use Cbox\Id\OAuthServer\Models\Client;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Reconciles an app's declared catalog (roles + permissions) to match its manifest.
 * The reconciliation is idempotent and safe by construction: it only ever touches
 * rows scoped to the declaring app (client_id), never an assignment, and it flags —
 * rather than deletes — anything the app stops declaring, so a bad deploy can't
 * silently revoke someone's access.
 */
class ManifestSyncService implements AppManifests
{
    public function __construct(
        private readonly EventBus $events,
        private readonly AuditLog $audit,
        // Sealing the legacy-login secret an app declares. See recordLegacyLogin().
        private readonly SecretBox $secrets,
        private readonly RoleDefinitions $definitions,
    ) {}

    public function sync(string $clientId, Manifest $manifest): ManifestSyncResult
    {
        $checksum = $manifest->checksum();
        $existing = $this->current($clientId);

        // Checked before anything is written, and before the unchanged short-cut, so a
        // manifest naming somebody else's API fails the deploy every time, not once.
        if ($manifest->resource !== null) {
            $this->assertMayDeclare($clientId, $manifest->resource);
        }

        // Compared on its own, like the legacy login: the checksum is the catalog's.
        // A manifest without `resource` leaves a declared one alone; an older SDK, or a
        // rollback to one, must not strip every token of the API's scopes.
        $previousResource = $existing?->declaredResource();
        $resourceChanged = $manifest->resource !== null && ! $manifest->resource->sameAs($previousResource);

        // Unchanged manifest → cheap no-op; pull/push/SDK can call this freely.
        //
        // The checksum covers the CATALOG only — permissions and roles — because it is a
        // cross-SDK contract: id-js, id-python and id-go canonicalize the same bytes, and
        // ManifestChecksumFixtureTest exists to stop the four drifting. So a legacy-login
        // declaration cannot be folded into it, and is compared on its own instead. Without
        // this, a manifest that changed ONLY where passwords go would look unchanged and be
        // skipped.
        if ($existing !== null && $existing->checksum === $checksum && ! $this->legacyLoginChanged($manifest) && ! $resourceChanged) {
            return ManifestSyncResult::unchanged();
        }

        $legacyLogin = LegacyLoginChange::None;

        $result = DB::transaction(function () use ($clientId, $manifest, $checksum, &$legacyLogin): ManifestSyncResult {
            $this->syncPermissions($clientId, $manifest);
            $this->syncRoles($clientId, $manifest);
            $legacyLogin = $this->recordLegacyLogin($clientId, $manifest);

            $orphanedPermissions = $this->flagOrphanedPermissions($clientId, $manifest->permissionKeys());
            $orphanedRoles = $this->flagOrphanedRoles($clientId, $manifest->roleKeys());

            AppManifest::query()->updateOrCreate(
                ['client_id' => $clientId],
                ['version' => $manifest->version, 'checksum' => $checksum, 'synced_at' => now()] + ($manifest->resource === null ? [] : [
                    'resource_identifier' => $manifest->resource->identifier,
                    'resource_scopes' => $manifest->resource->scopes,
                    'resource_name' => $manifest->resource->name,
                ]),
            );

            return new ManifestSyncResult(
                unchanged: false,
                permissionsDeclared: count($manifest->permissions),
                rolesDeclared: count($manifest->roles),
                orphanedRoleKeys: $orphanedRoles,
                orphanedPermissionKeys: $orphanedPermissions,
            );
        });

        $this->events->emit(new DomainEvent('app.manifest_synced', [
            'client_id' => $clientId,
            'version' => $manifest->version,
            'permissions' => $result->permissionsDeclared,
            'roles' => $result->rolesDeclared,
            'orphaned_roles' => $result->orphanedRoleKeys,
        ]));

        $this->audit->record(new AuditEvent(
            action: 'app.manifest_synced',
            actorType: ActorType::System,
            targetType: 'client',
            targetId: $clientId,
            context: [
                'version' => $manifest->version,
                'roles' => $result->rolesDeclared,
                'permissions' => $result->permissionsDeclared,
                'orphaned_roles' => $result->orphanedRoleKeys,
                'orphaned_permissions' => $result->orphanedPermissionKeys,
            ],
        ));

        if ($resourceChanged && $manifest->resource !== null) {
            // Its own entry: a scope removed here is removed from every token for the API,
            // so the trail names what was added and what was taken away.
            $before = $previousResource !== null && $previousResource->identifier === $manifest->resource->identifier ? $previousResource->scopes : [];
            $this->audit->record(new AuditEvent(
                action: 'app.resource_declared',
                actorType: ActorType::System,
                targetType: 'client',
                targetId: $clientId,
                context: [
                    'resource' => $manifest->resource->identifier,
                    'previous_resource' => $previousResource?->identifier,
                    'scopes' => $manifest->resource->scopes,
                    'added' => array_values(array_diff($manifest->resource->scopes, $before)),
                    'removed' => array_values(array_diff($before, $manifest->resource->scopes)),
                ],
            ));
        }

        if ($legacyLogin !== LegacyLoginChange::None) {
            // ITS OWN ENTRY, not a field on the sync above. "An app changed where the
            // passwords of everybody who has not migrated yet are sent" is the one thing
            // in a manifest that is not about that app alone, and an operator searching
            // the trail for it should not have to know that it rides inside a routine
            // `app.manifest_synced` that looks identical to one renaming a role.
            $this->audit->record(new AuditEvent(
                action: 'app.legacy_login_declared',
                actorType: ActorType::System,
                targetType: 'client',
                targetId: $clientId,
                context: [
                    'change' => $legacyLogin->value,
                    'url' => $manifest->legacyLogin?->url,
                    // Stated because it is the consequence, and because the console's
                    // approval button is the only thing that undoes it.
                    'approval_dropped' => $legacyLogin === LegacyLoginChange::Moved,
                ],
            ));
        }

        return $result;
    }

    /**
     * Whether this app may serve $resource. An app holding `apps.manifest` could otherwise
     * name another product's API and hand tokens for it whatever scopes it likes, so:
     *
     *  - the first app to declare an identifier holds it in the environment;
     *  - an API an operator registered in the console stays the operator's;
     *  - the identifier's domain must be the domain of one of the app's redirect URIs
     *    (`api.foderplan.app` for an app signing in at `foderplan.app`). A machine-only
     *    client has none and declares no API.
     *
     * A resource the host configures (`cbox-id.oauth.protected_resources`) is not refused:
     * the configured entry wins while it exists ({@see ManifestProtectedResources}), which is
     * what lets an operator move a product from config to its manifest without a gap.
     */
    private function assertMayDeclare(string $clientId, DeclaredResource $resource): void
    {
        $refuse = static fn (string $reason): InvalidManifest => InvalidManifest::make($reason)
            ->withSourceMessage(new SourceMessage('Invalid app manifest: :reason', ['reason' => $reason]));

        $heldByAnother = AppManifest::query()
            ->where('resource_identifier', $resource->identifier)
            ->where('client_id', '!=', $clientId)
            ->exists();

        if ($heldByAnother) {
            throw $refuse("resource \"{$resource->identifier}\" is declared by another app.");
        }

        if (app(Apis::class)->identifiedBy($resource->identifier) !== null) {
            throw $refuse("resource \"{$resource->identifier}\" is an API registered in the console.");
        }

        $client = Client::query()->where('client_id', $clientId)->first();
        $domain = self::domain(parse_url($resource->identifier, PHP_URL_HOST));

        foreach ($client === null ? [] : $client->redirect_uris as $uri) {
            if ($domain !== null && self::domain(parse_url($uri, PHP_URL_HOST)) === $domain) {
                return;
            }
        }

        throw $refuse("resource \"{$resource->identifier}\" is not on the domain of any of this app's redirect URIs.");
    }

    /** The last two labels of a host: `foderplan.app` for `api.foderplan.app`. */
    private static function domain(mixed $host): ?string
    {
        if (! is_string($host) || $host === '') {
            return null;
        }

        return implode('.', array_slice(explode('.', strtolower($host)), -2));
    }

    public function current(string $clientId): ?AppManifest
    {
        return AppManifest::query()->where('client_id', $clientId)->first();
    }

    public function declaredRoles(string $clientId): array
    {
        return array_values(Role::query()
            ->where('client_id', $clientId)
            ->whereNull('orphaned_at')
            ->orderBy('name')
            ->get()
            ->all());
    }

    private function syncPermissions(string $clientId, Manifest $manifest): void
    {
        // A declared permission is scoped to its declaring app's environment. Derive
        // it from the CLIENT, not ambient context: the sync may run under a suspended
        // (or otherwise mismatched) tenancy scope, so resolve the client across the
        // boundary and stamp its environment on every declared row.
        $environmentId = $this->environmentForClient($clientId);

        foreach ($manifest->permissions as $permission) {
            Permission::query()->updateOrCreate(
                ['client_id' => $clientId, 'name' => $permission->key],
                [
                    'environment_id' => $environmentId,
                    'description' => $permission->description,
                    'tenant_assignable' => $permission->tenantAssignable,
                    'orphaned_at' => null,
                ],
            );
        }
    }

    /**
     * The environment of the declaring client, resolved across the environment scope
     * (the sync may run with tenancy scoping suspended). Null when the client is
     * unknown — the permission then stays platform-global, matching manual creation.
     */
    private function environmentForClient(string $clientId): ?string
    {
        $environmentId = app(EnvironmentContext::class)->withoutScope(
            fn (): mixed => Client::query()->where('client_id', $clientId)->value('environment_id'),
        );

        return is_string($environmentId) ? $environmentId : null;
    }

    private function syncRoles(string $clientId, Manifest $manifest): void
    {
        foreach ($manifest->roles as $role) {
            $model = Role::query()->updateOrCreate(
                ['client_id' => $clientId, 'key' => $role->key],
                [
                    'organization_id' => null,
                    'name' => $role->name,
                    'description' => $role->description,
                    'source' => RoleSource::Manifest->value,
                    'orphaned_at' => null,
                ],
            );

            $this->definitions->stage($model, $role);
        }
    }

    /**
     * @param  list<string>  $declaredKeys
     * @return list<string> the keys flagged orphaned
     */
    private function flagOrphanedRoles(string $clientId, array $declaredKeys): array
    {
        return $this->flagOrphaned(
            Role::query()->where('client_id', $clientId)->whereNull('orphaned_at'),
            'key',
            $declaredKeys,
        );
    }

    /**
     * @param  list<string>  $declaredKeys
     * @return list<string>
     */
    private function flagOrphanedPermissions(string $clientId, array $declaredKeys): array
    {
        return $this->flagOrphaned(
            Permission::query()->where('client_id', $clientId)->whereNull('orphaned_at'),
            'name',
            $declaredKeys,
        );
    }

    /**
     * Mark every currently-declared row whose key is absent from the new manifest as
     * orphaned (kept, not deleted). Returns the affected keys.
     *
     * @param  Builder<covariant \Illuminate\Database\Eloquent\Model>  $query
     * @param  list<string>  $declaredKeys
     * @return list<string>
     */
    private function flagOrphaned($query, string $keyColumn, array $declaredKeys): array
    {
        $orphans = (clone $query)
            ->when($declaredKeys !== [], fn ($q) => $q->whereNotIn($keyColumn, $declaredKeys))
            ->get();

        $keys = [];
        foreach ($orphans as $orphan) {
            $value = $orphan->getAttribute($keyColumn);
            if (is_string($value)) {
                $keys[] = $value;
            }
        }

        if ($keys !== []) {
            (clone $query)->whereIn($keyColumn, $keys)->update(['orphaned_at' => now()]);
        }

        return $keys;
    }

    /**
     * Record where the app says its old login lives — INERT until a person approves it.
     *
     * Everything else this service writes is the app's own business: its roles, its
     * permissions, affecting only what that app can express. This one names a URL that
     * every unknown email and the password typed with it will be offered to, on the
     * environment's sign-in path. A client holding `apps.manifest` that could switch that
     * on by itself would be a credential harvester with a scope for the purpose.
     *
     * So the declaration is stored and does nothing. And a declaration whose URL DIFFERS
     * from the approved one drops the approval, because "the app changed where passwords
     * go" is precisely the event that must not pass unnoticed — a compromised deploy
     * pipeline is otherwise one manifest push away from redirecting the login path.
     *
     * A manifest that declares nothing leaves an existing row alone rather than deleting
     * it: an app that stops declaring has not asked for the migration to be torn down
     * mid-flight, and an operator revoking is the way that ends.
     */
    private function recordLegacyLogin(string $clientId, Manifest $manifest): LegacyLoginChange
    {
        $declaration = $manifest->legacyLogin;

        if ($declaration === null) {
            return LegacyLoginChange::None;
        }

        $existing = LegacyLoginDeclarationRecord::query()->first();

        // Same URL FROM THE SAME CLIENT: a routine redeploy republishing an unchanged
        // manifest, and the approval survives it. The client has to match as well —
        // matching on the URL alone would let any other client in the environment holding
        // `apps.manifest` re-seal an approved row with its own secret. The declaring app's
        // handler would then fail every signature check, and because this path is
        // fail-closed, every un-migrated user in the environment stops being able to sign
        // in, silently, while `client_id` names the wrong app to whoever investigates.
        if ($existing instanceof LegacyLoginDeclarationRecord
            && $existing->url === $declaration->url
            && $existing->client_id === $clientId
        ) {
            $existing->update([
                'secret_encrypted' => $this->secrets->seal($declaration->secret, $existing->secretContext()),
            ]);

            return LegacyLoginChange::None;
        }

        $change = $existing instanceof LegacyLoginDeclarationRecord
            ? LegacyLoginChange::Moved
            : LegacyLoginChange::Declared;

        $existing?->delete();

        $record = LegacyLoginDeclarationRecord::query()->create([
            'client_id' => $clientId,
            'url' => $declaration->url,
            // Sealed with a context derived from the row's own id, so a ciphertext lifted
            // from one row cannot be opened as another.
            'secret_encrypted' => '',
        ]);

        $record->update([
            'secret_encrypted' => $this->secrets->seal($declaration->secret, $record->secretContext()),
        ]);

        return $change;
    }

    /**
     * Whether this manifest names a legacy login we do not already have on file.
     *
     * Deliberately compares the URL only. A rotated secret is re-sealed by
     * {@see recordLegacyLogin()} on any sync that runs, and treating a rotation as a
     * change here would drag the whole catalog through a rewrite for a credential nobody
     * needs to re-approve.
     */
    private function legacyLoginChanged(Manifest $manifest): bool
    {
        $declared = $manifest->legacyLogin?->url;

        if ($declared === null) {
            return false;
        }

        return LegacyLoginDeclarationRecord::query()->where('url', $declared)->doesntExist();
    }
}
