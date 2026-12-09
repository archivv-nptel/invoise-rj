#!/bin/sh
set -eu

# The app starts first and shares this file with the worker and scheduler.
if [ "${1:-}" = php-fpm ] && [ ! -f /app/storage/.env ]; then
    config=$(mktemp /app/storage/.env.XXXXXX)
    trap 'rm -f "$config"' EXIT
    cp /app/.env.example "$config"
    key=$(php -r 'echo base64_encode(random_bytes(32));')
    sed -i "s|^APP_KEY=.*|APP_KEY=base64:$key|" "$config"
    chown www-data:www-data "$config"
    chmod 600 "$config"
    mv "$config" /app/storage/.env
    trap - EXIT
fi

exec docker-php-entrypoint "$@"
