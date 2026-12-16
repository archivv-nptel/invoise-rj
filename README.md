# Invoise RJ

[![PHPUnit](https://github.com/archivv-nptel/invoise-rj/actions/workflows/phpunit.yml/badge.svg?branch=main)](https://github.com/archivv-nptel/invoise-rj/actions/workflows/phpunit.yml)
[![Standalone verification](https://github.com/archivv-nptel/invoise-rj/actions/workflows/ci-standalone-verify.yml/badge.svg?branch=main)](https://github.com/archivv-nptel/invoise-rj/actions/workflows/ci-standalone-verify.yml)

Invoise RJ is a standalone, self-hosted fork of [Invoice Ninja](https://github.com/invoiceninja/invoiceninja) for invoices, quotes, expenses, and time tracking. See the [upstream documentation](https://invoiceninja.github.io/en/user-guide/) for application features.

## Run with Docker Compose

Install Docker with the Compose plugin and run these commands from the checkout. The password is used to initialize the MariaDB volume.

```sh
git clone --depth 1 --branch main https://github.com/archivv-nptel/invoise-rj.git
cd invoise-rj
(umask 077 && printf 'INVOISE_RJ_DB_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env)
docker compose -f docker-compose.local.yml up -d --build
```

Open `http://localhost:8080/setup` to create the first administrator. The database is preconfigured. The stack builds the PHP application and Nginx locally and runs MariaDB, Redis, a queue worker, and the scheduler. PHP uses system Chromium for PDF rendering. Set `INVOISE_RJ_PORT` and `INVOISE_RJ_URL` in the Compose `.env` together if you change the port. The app stores its encryption key and writable configuration in the shared storage volume. Back up that volume and the MariaDB volume before upgrades. The upstream in-app updater is disabled by default. Update the checkout and rebuild the Compose images to deploy a new snapshot.

To check the running stack, request `http://localhost:8080/health`.

## Run directly for development

Use PHP 8.4 with the extensions listed in `Dockerfile.local`, Composer 2, Node 24, MariaDB, and Chromium. Copy `.env.example` to `.env`, configure the database and browser path, and run:

```sh
composer install --no-interaction
npm ci
npm run build
php artisan key:generate
php artisan serve --host=127.0.0.1 --port=8002
```

Open `http://127.0.0.1:8002/setup` after setting `APP_URL=http://127.0.0.1:8002`. For another PDF backend, change `PDF_GENERATOR` in Laravel's `.env`. Sentry and browser analytics are opt-in through `SENTRY_LARAVEL_DSN` and `TRACKING_ID`.

Composer installs the two local companion packages from [packages/](packages/MANIFEST.md), and resolves the remaining dependencies through Packagist.

## Developers Guide

In addition to the official [Invoice Ninja - Developer Guide](https://invoiceninja.github.io/en/developer-guide/) we've got your back with some insights.

### App Design

The API and client portal have been developed using [Laravel](https://laravel.com) if you wish to contribute to this project familiarity with Laravel is essential.

When inspecting functionality of the API, the best place to start would be in the routes/api.php file which describes all of the availabe API endpoints. The controller methods then describe all the entry points into each domain of the application, ie InvoiceController / QuoteController

The average API request follows this path into the application.

* Middleware processes the request initially inspecting the domain being requested + provides the authentication layer.
* The request then passes into a Form Request (Type hinted in the controller methods) which is used to provide authorization and also validation of the request. If successful, the request is then passed into the controller method where it is digested, here is an example:

```php
public function store(StoreInvoiceRequest $request)
{

    $invoice = $this->invoice_repo->save($request->all(), InvoiceFactory::create(auth()->user()->company()->id, auth()->user()->id));

    $invoice = $invoice->service()
                        ->fillDefaults()
                        ->triggeredActions($request)
                        ->adjustInventory()
                        ->save();

    event(new InvoiceWasCreated($invoice, $invoice->company, Ninja::eventVars(auth()->user() ? auth()->user()->id : null)));

    return $this->itemResponse($invoice);

}
```

Here for example we are storing a new invoice, we pass the validated request along with a factory into the invoice repository where it is processed and saved.

The returned invoice then passes through its service class (app/Services/Invoice) where various actions are performed.

A event is then fired which notifies listeners in the application (app/Providers/EventServiceProvider) which perform non blocking sub tasks 

Finally the invoice is transformed (app/Transformers/) and returned as a response via Fractal.

## Credits
* [Hillel Coren](https://hillelcoren.com/)
* [David Bomba](https://github.com/turbo124)
* [Benjamin Beganović](https://github.com/beganovich)
* [All Contributors](https://github.com/invoiceninja/invoiceninja/graphs/contributors)


## Security

Report security issues privately to the maintainers. Upstream's disclosure contact remains documented in [SECURITY.md](SECURITY.md).

## License

Invoise RJ is derived from Invoice Ninja, which is released under the Elastic License. See [LICENSE](LICENSE) and the companion notices in [packages/MANIFEST.md](packages/MANIFEST.md).

