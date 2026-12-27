<?php
// ==========================================================================
// RELAY LIGHTHOUSE — HUB HELPERS
// ==========================================================================
// URL normalisation, payload limits, version policy, station attestation and
// the SQLite handle used by the public APIs.

if (defined('RELAY_LIGHTHOUSE_LOADED')) {
    return;
}
define('RELAY_LIGHTHOUSE_LOADED', true);

require_once __DIR__ . '/security.php';

const LIGHTHOUSE_MAX_BODY_BYTES = 8192;
const LIGHTHOUSE_MAX_URL_CHARS  = 2048;
const LIGHTHOUSE_MAX_NAME_CHARS = 100;
const LIGHTHOUSE_MAX_BIO_CHARS  = 500;
const LIGHTHOUSE_DIR_MAX_NODES  = 200;
const LIGHTHOUSE_IP_PING_LIMIT  = 30;
const LIGHTHOUSE_URL_PING_LIMIT = 5;
const LIGHTHOUSE_DIR_IP_LIMIT   = 120;

function lighthouse_test_loopback()
{
    return getenv('LIGHTHOUSE_ALLOW_HTTP_LOOPBACK') === '1';
}

function lighthouse_strlen($value)
{
    $value = (string) $value;
    return function_exists('mb_strlen') ? mb_strlen($value) : strlen($value);
}

function lighthouse_substr($value, $start, $length)
{
    $value = (string) $value;
    return function_exists('mb_substr') ? mb_substr($value, $start, $length) : substr($value, $start, $length);
}

function lighthouse_request_is_https()
{
    if (relay_is_https()) {
        return true;
    }
    if (!lighthouse_test_loopback()) {
        return false;
    }
    $host = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
    $host = preg_replace('/:\d+$/', '', $host);
    return in_array($host, ['127.0.0.1', 'localhost'], true);
}

function lighthouse_require_https($as_json = true)
{
    relay_send_security_headers();
    if (lighthouse_request_is_https()) {
        return;
    }
    if ($as_json) {
        header('Content-Type: application/json; charset=UTF-8');
        http_response_code(403);
        echo json_encode([
            'status' => 'error',
            'message' => 'HTTPS is required.',
        ]);
        exit;
    }
    http_response_code(403);
    echo 'HTTPS is required.';
    exit;
}

function lighthouse_read_body($max_bytes = LIGHTHOUSE_MAX_BODY_BYTES)
{
    $raw = file_get_contents('php://input', false, null, 0, $max_bytes + 1);
    if ($raw === false) {
        return [null, 'Unable to read request body.'];
    }
    if (strlen($raw) > $max_bytes) {
        return [null, 'Payload too large.'];
    }
    return [$raw, null];
}

/**
 * Canonical planet URL: HTTPS, lowercase host, no credentials, query,
 * fragment, or non-443 port, trailing slash removed.
 *
 * @return string|null
 */
function lighthouse_normalize_planet_url($url)
{
    if (!is_string($url)) {
        return null;
    }
    $url = trim($url);
    if ($url === '' || lighthouse_strlen($url) > LIGHTHOUSE_MAX_URL_CHARS) {
        return null;
    }

    $parts = parse_url($url);
    if ($parts === false || !is_array($parts)) {
        return null;
    }
    if (isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
        return null;
    }

    $scheme = strtolower($parts['scheme'] ?? '');
    $host = strtolower($parts['host'] ?? '');
    if ($host === '') {
        return null;
    }

    $loopback = lighthouse_test_loopback()
        && in_array($host, ['127.0.0.1', 'localhost'], true)
        && in_array($scheme, ['http', 'https'], true);

    if (!$loopback && $scheme !== 'https') {
        return null;
    }

    $port = isset($parts['port']) ? (int) $parts['port'] : (($scheme === 'http') ? 80 : 443);
    if (!$loopback && $port !== 443) {
        return null;
    }

    $path = $parts['path'] ?? '';
    $path = '/' . ltrim($path, '/');
    if ($path !== '/') {
        $path = rtrim($path, '/');
    } else {
        $path = '';
    }

    $authority = $host;
    if ($loopback && isset($parts['port'])) {
        $authority .= ':' . $port;
    }

    return $scheme . '://' . $authority . $path;
}

function lighthouse_url_allowed($url, &$resolved = null)
{
    $resolved = [];
    $parts = parse_url($url);
    $host = strtolower($parts['host'] ?? '');
    $scheme = strtolower($parts['scheme'] ?? '');

    if (lighthouse_test_loopback()
        && in_array($host, ['127.0.0.1', 'localhost'], true)
        && in_array($scheme, ['http', 'https'], true)
    ) {
        $resolved = ['127.0.0.1'];
        return true;
    }

    return relay_url_is_safe($url, $resolved) === true;
}

function lighthouse_http_get($url, $timeout = 5)
{
    $resolved = [];
    if (!lighthouse_url_allowed($url, $resolved)) {
        return ['ok' => false, 'status' => 0, 'body' => false, 'error' => 'url rejected'];
    }

    $parts = parse_url($url);
    $host = strtolower($parts['host'] ?? '');
    $scheme = strtolower($parts['scheme'] ?? '');
    $loopback = lighthouse_test_loopback()
        && in_array($host, ['127.0.0.1', 'localhost'], true)
        && $scheme === 'http';

    if (!$loopback) {
        return relay_http_get($url, $timeout);
    }

    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, false);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 3);
    curl_setopt($ch, CURLOPT_TIMEOUT, $timeout);
    curl_setopt($ch, CURLOPT_USERAGENT, 'RelayLighthouse/8.2');
    $body = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);

    if ($body === false) {
        return ['ok' => false, 'status' => $status, 'body' => false, 'error' => $err ?: 'request failed'];
    }
    return ['ok' => ($status >= 200 && $status < 300), 'status' => $status, 'body' => $body, 'error' => ''];
}

function lighthouse_normalize_version($raw)
{
    $version_raw = trim((string) $raw);
    $version_raw = preg_replace('/^[vV](?=[0-9])/', '', $version_raw);
    if ($version_raw === '' || strlen($version_raw) > 32) {
        return null;
    }
    if (!preg_match('/^(\d{1,2})\.(\d{1,3})\.(\d{1,3})(?:-[0-9A-Za-z.-]{1,16})?$/', $version_raw)) {
        return null;
    }
    return $version_raw;
}

function lighthouse_clip_text($value, $max)
{
    $value = trim((string) $value);
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $value);
    if (lighthouse_strlen($value) > $max) {
        $value = lighthouse_substr($value, 0, $max);
    }
    return $value;
}

function lighthouse_token_equals($known, $given)
{
    if (!is_string($known) || $known === '' || !is_string($given) || $given === '') {
        return false;
    }
    return hash_equals(hash('sha256', $known), hash('sha256', $given));
}

function lighthouse_admin_token_from_request(array $signal)
{
    $header = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
    if (preg_match('/^Bearer\s+(\S+)$/i', $header, $m)) {
        return $m[1];
    }
    return (string) ($signal['admin_token'] ?? '');
}

function lighthouse_db()
{
    $db_path = dirname(__DIR__) . '/data/lighthouse.sqlite';
    if (!file_exists($db_path)) {
        return null;
    }
    $db = new PDO('sqlite:' . $db_path);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec('PRAGMA busy_timeout = 3000;');
    $db->exec('PRAGMA journal_mode = WAL;');
    return $db;
}

function lighthouse_ensure_column(PDO $db, $column, $ddl)
{
    foreach ($db->query('PRAGMA table_info(registry)') as $col) {
        if (isset($col['name']) && $col['name'] === $column) {
            return;
        }
    }
    $db->exec('ALTER TABLE registry ADD COLUMN ' . $ddl);
}

function lighthouse_maybe_sweep(PDO $db)
{
    if (random_int(1, 20) !== 1) {
        return;
    }
    $db->exec("DELETE FROM registry WHERE last_seen < datetime('now', '-7 days')");
}

function lighthouse_iso_utc($sqlite_datetime)
{
    $raw = trim((string) $sqlite_datetime);
    if ($raw === '') {
        return null;
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}T/', $raw)) {
        return $raw;
    }
    $ts = strtotime($raw . ' UTC');
    if ($ts === false) {
        return null;
    }
    return gmdate('Y-m-d\TH:i:s\Z', $ts);
}

/**
 * Ask the station to prove it is a Relay node and to state whether it wants
 * to be listed. Identity fields come from the station, not from the caller.
 *
 * @return array{ok:bool, listed:bool, legacy:bool, name:?string, bio:?string, version:?string, error:string}
 */
function lighthouse_attest_station($planet_url)
{
    $ping = lighthouse_http_get(rtrim($planet_url, '/') . '/api_ping.php', 5);
    if (!$ping['ok'] || !is_string($ping['body'])) {
        return ['ok' => false, 'listed' => false, 'legacy' => false, 'name' => null, 'bio' => null, 'version' => null, 'error' => 'station ping failed'];
    }
    $ping_json = json_decode($ping['body'], true);
    if (!is_array($ping_json) || (($ping_json['software'] ?? '') !== 'relay_station')) {
        return ['ok' => false, 'listed' => false, 'legacy' => false, 'name' => null, 'bio' => null, 'version' => null, 'error' => 'not a relay station'];
    }

    $attest = lighthouse_http_get(rtrim($planet_url, '/') . '/api_lighthouse_attest.php', 5);
    if ($attest['status'] === 404) {
        $version = lighthouse_normalize_version($ping_json['version'] ?? '');
        $private = !empty($ping_json['private_node']);
        return [
            'ok' => true,
            'listed' => !$private,
            'legacy' => true,
            'name' => null,
            'bio' => null,
            'version' => $version,
            'error' => '',
        ];
    }
    if (!$attest['ok'] || !is_string($attest['body'])) {
        return ['ok' => false, 'listed' => false, 'legacy' => false, 'name' => null, 'bio' => null, 'version' => null, 'error' => 'station attest failed'];
    }
    $data = json_decode($attest['body'], true);
    if (!is_array($data) || (($data['software'] ?? '') !== 'relay_station')) {
        return ['ok' => false, 'listed' => false, 'legacy' => false, 'name' => null, 'bio' => null, 'version' => null, 'error' => 'invalid attest payload'];
    }

    $listed = !empty($data['listed']);
    $name = lighthouse_clip_text($data['station_name'] ?? '', LIGHTHOUSE_MAX_NAME_CHARS);
    $bio = lighthouse_clip_text($data['station_bio'] ?? '', LIGHTHOUSE_MAX_BIO_CHARS);
    $version = lighthouse_normalize_version($data['version'] ?? ($ping_json['version'] ?? ''));

    return [
        'ok' => true,
        'listed' => $listed,
        'legacy' => false,
        'name' => $name,
        'bio' => $bio,
        'version' => $version,
        'error' => '',
    ];
}
