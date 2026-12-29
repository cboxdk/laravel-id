<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The API an app declares in its manifest (`resource`): served as a protected resource,
 * so the scopes a token for it may carry come from the app's own release.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('app_manifests', function (Blueprint $table): void {
            $table->string('resource_identifier')->nullable();
            $table->json('resource_scopes')->nullable();
            $table->string('resource_name', 120)->nullable();

            // One app per resource in an environment: the first to declare it holds it.
            $table->unique(['environment_id', 'resource_identifier']);
        });
    }

    public function down(): void
    {
        Schema::table('app_manifests', function (Blueprint $table): void {
            $table->dropUnique(['environment_id', 'resource_identifier']);
            $table->dropColumn(['resource_identifier', 'resource_scopes', 'resource_name']);
        });
    }
};
