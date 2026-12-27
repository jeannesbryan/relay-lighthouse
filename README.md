# Relay Lighthouse

Public opt-in directory for Relay Station nodes.

## Requirements

- PHP 8.1+ with `pdo_sqlite`, `sqlite3`, `curl`, and `mbstring`
- HTTPS on the hub hostname
- Apache with `.htaccess`, or nginx with `nginx.conf.example`

## Install

1. Upload this repository to the hub host.
2. From the hub directory, run:

   ```
   php setup_lighthouse.php
   ```

   Setup refuses HTTP requests. After it succeeds, delete `setup_lighthouse.php`.

3. Create the admin token used by the `kill` action:

   ```
   cp lighthouse_config.example.php lighthouse_config.php
   php -r 'echo bin2hex(random_bytes(32)), PHP_EOL;'
   ```

   Put that value in `lighthouse_config.php`. The live file is gitignored.

4. Confirm `data/.htaccess` is present. On nginx, install the rules from `nginx.conf.example`.

## How listing works

A station that opts in POSTs `{ "action": "ping", "planet_url": "https://…" }` to `api_register.php`. The hub then:

1. Rate-limits the caller and the URL
2. Fetches `planet_url/api_ping.php` and requires `software=relay_station`
3. Fetches `planet_url/api_lighthouse_attest.php` when that endpoint exists
4. Stores the name, bio, and version the station itself reports

A caller cannot rename somebody else's listing: the hub reads identity from the station. Stations that have not yet shipped the attest endpoint still register after a successful `api_ping.php`, using the posted name and bio. Once a listing has been attested, later legacy pings cannot overwrite it.

Bunker mode and lighthouse opt-out make the attest endpoint answer `listed: false`. The station also POSTs `{ "action": "delist", "planet_url": "https://…" }`. The hub callbacks again and removes the row only when the station confirms it should not be listed.

`kill` remains an operator action. Send `Authorization: Bearer <token>` or `admin_token` in the JSON body. Kill matches the stored URL and does not require the station DNS to be alive.

## Public APIs

- `POST /api_register.php` — `ping`, `delist`, or `kill`
- `GET /api_directory.php` — current listings, capped and rate-limited

## Tests

```
php tests/version_test.php
php tests/hub_test.php
```
