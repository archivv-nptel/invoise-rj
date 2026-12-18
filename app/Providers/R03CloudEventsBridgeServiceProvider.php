<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\CloudEventsOutboxF13Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Integrations\N8n\CloudEventSigner;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeAdapter;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeSchema;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeService;
use Integrations\N8n\TransactionalOutboxPoller;

class R03CloudEventsBridgeServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/r03_cloudevents_bridge.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'r03_cloudevents_bridge');
        }

        $this->app->singleton(CloudEventSigner::class, function (): CloudEventSigner {
            $secret = config('r03_cloudevents_bridge.signing_secret', 'r20-f13-default-signing-secret');
            $keyId = config('r03_cloudevents_bridge.signing_key_id', 'r20-f13-k1');

            return new CloudEventSigner(
                is_string($secret) && trim($secret) !== '' ? $secret : 'r20-f13-default-signing-secret',
                is_string($keyId) && trim($keyId) !== '' ? $keyId : 'r20-f13-k1'
            );
        });

        $this->app->singleton(R03CloudEventsDurableWorkflowBridgeSchema::class, function (Application $app): R03CloudEventsDurableWorkflowBridgeSchema {
            /** @var CloudEventSigner $signer */
            $signer = $app->make(CloudEventSigner::class);

            return new R03CloudEventsDurableWorkflowBridgeSchema($signer);
        });

        $this->app->singleton(R03CloudEventsDurableWorkflowBridgeAdapter::class, function (): R03CloudEventsDurableWorkflowBridgeAdapter {
            $config = config('r03_cloudevents_bridge', []);

            return new R03CloudEventsDurableWorkflowBridgeAdapter(is_array($config) ? $config : []);
        });

        $this->app->singleton(TransactionalOutboxPoller::class, function (Application $app): TransactionalOutboxPoller {
            /** @var CloudEventSigner $signer */
            $signer = $app->make(CloudEventSigner::class);
            $maxAttempts = config('r03_cloudevents_bridge.max_attempts', TransactionalOutboxPoller::DEFAULT_MAX_ATTEMPTS);
            $baseBackoffMs = config('r03_cloudevents_bridge.base_backoff_ms', TransactionalOutboxPoller::DEFAULT_BASE_BACKOFF_MS);
            $maxBackoffMs = config('r03_cloudevents_bridge.max_backoff_ms', TransactionalOutboxPoller::DEFAULT_MAX_BACKOFF_MS);

            return new TransactionalOutboxPoller(
                $signer,
                is_int($maxAttempts) ? $maxAttempts : TransactionalOutboxPoller::DEFAULT_MAX_ATTEMPTS,
                is_int($baseBackoffMs) ? $baseBackoffMs : TransactionalOutboxPoller::DEFAULT_BASE_BACKOFF_MS,
                is_int($maxBackoffMs) ? $maxBackoffMs : TransactionalOutboxPoller::DEFAULT_MAX_BACKOFF_MS
            );
        });

        $this->app->singleton(CloudEventsOutboxF13Repository::class, function (): CloudEventsOutboxF13Repository {
            return new CloudEventsOutboxF13Repository();
        });

        $this->app->singleton(R03CloudEventsDurableWorkflowBridgeService::class, function (Application $app): R03CloudEventsDurableWorkflowBridgeService {
            /** @var R03CloudEventsDurableWorkflowBridgeSchema $schema */
            $schema = $app->make(R03CloudEventsDurableWorkflowBridgeSchema::class);
            /** @var R03CloudEventsDurableWorkflowBridgeAdapter $adapter */
            $adapter = $app->make(R03CloudEventsDurableWorkflowBridgeAdapter::class);
            /** @var CloudEventSigner $signer */
            $signer = $app->make(CloudEventSigner::class);
            /** @var TransactionalOutboxPoller $poller */
            $poller = $app->make(TransactionalOutboxPoller::class);
            /** @var CloudEventsOutboxF13Repository $repository */
            $repository = $app->make(CloudEventsOutboxF13Repository::class);

            return new R03CloudEventsDurableWorkflowBridgeService(
                $schema,
                $adapter,
                $signer,
                $poller,
                $repository
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f13.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
