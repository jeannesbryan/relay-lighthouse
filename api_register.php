<?php
require_once __DIR__ . '/core/lighthouse.php';
ob_start();
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('Content-Type: application/json; charset=UTF-8');
date_default_timezone_set('UTC');
lighthouse_require_https(true);

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405); echo json_encode(['status' => 'error', 'message' => 'Use POST.']); exit;
}

$user_ip = relay_client_ip();

try {
    $db = lighthouse_db();
    if (!$db) {
        ob_end_clean();
        http_response_code(503);
        echo json_encode(['status' => 'error', 'message' => 'Lighthouse is not installed.']);
        exit;
    }

    // Rate-limit before JSON parsing, URL normalisation work, and DNS.
    if (!relay_rate_limit($db, 'lighthouse-register-ip:' . $user_ip, LIGHTHOUSE_IP_PING_LIMIT, 60)) {
        ob_end_clean();
        http_response_code(429);
        echo json_encode(['status' => 'error', 'message' => 'Rate limit exceeded. Tactical shield engaged.']);
        exit;
    }
} catch (PDOException $e) {
    ob_end_clean();
    http_response_code(500);
    error_log('[RELAY] lighthouse register bootstrap failed: ' . $e->getMessage());
    echo json_encode(['status' => 'error', 'message' => 'Database error.']);
    exit;
}

[$raw_payload, $body_error] = lighthouse_read_body();
if ($body_error !== null) {
    http_response_code(413);
    echo json_encode(['status' => 'error', 'message' => $body_error]);
    exit;
}

$signal = json_decode($raw_payload, true);
if (!is_array($signal) || $signal === [] || array_is_list($signal)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Incomplete data.']);
    exit;
}

$action = $signal['action'] ?? 'ping';
if (!in_array($action, ['ping', 'kill', 'delist'], true)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Unknown action.']);
    exit;
}

if (empty($signal['planet_url']) || !is_string($signal['planet_url'])) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Incomplete data.']);
    exit;
}

$planet_url = lighthouse_normalize_planet_url($signal['planet_url']);
if ($planet_url === null) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid planet_url.']);
    exit;
}

try {
    if (!relay_rate_limit($db, 'lighthouse-register-url:' . $planet_url, LIGHTHOUSE_URL_PING_LIMIT, 60)) {
        ob_end_clean();
        http_response_code(429);
        echo json_encode(['status' => 'error', 'message' => 'Rate limit exceeded. Tactical shield engaged.']);
        exit;
    }

    lighthouse_maybe_sweep($db);
    lighthouse_ensure_column($db, 'version', 'version TEXT DEFAULT NULL');
    lighthouse_ensure_column($db, 'attested', 'attested INTEGER DEFAULT 0');

    if ($action === 'kill') {
        $config_file = __DIR__ . '/lighthouse_config.php';
        $configured_token = null;
        if (file_exists($config_file)) {
            require_once $config_file;
            if (defined('LIGHTHOUSE_ADMIN_TOKEN')) {
                $configured_token = (string) LIGHTHOUSE_ADMIN_TOKEN;
            }
        }

        $supplied_token = lighthouse_admin_token_from_request($signal);

        if ($configured_token === null || $configured_token === '') {
            error_log('[RELAY][SECURITY] kill refused: no LIGHTHOUSE_ADMIN_TOKEN configured');
            ob_end_clean();
            http_response_code(503);
            echo json_encode(['status' => 'error', 'message' => 'Node removal is not enabled on this lighthouse.']);
            exit;
        }

        if (!lighthouse_token_equals($configured_token, $supplied_token)) {
            error_log('[RELAY][SECURITY] kill refused: bad or missing admin token from ' . $user_ip);
            ob_end_clean();
            http_response_code(403);
            echo json_encode(['status' => 'error', 'message' => '[ SHIELD REFLECTED ] Authorisation required.']);
            exit;
        }

        $stmt_kill = $db->prepare('DELETE FROM registry WHERE planet_url = :url');
        $stmt_kill->execute([':url' => $planet_url]);

        ob_end_clean();
        http_response_code(200);
        echo json_encode([
            'status' => 'success',
            'message' => 'Node vaporized from directory.',
            'url' => $planet_url,
        ]);
        exit;
    }

    // ping and delist both prove control by asking the station itself.
    if (!lighthouse_url_allowed($planet_url)) {
        ob_end_clean();
        http_response_code(400);
        echo json_encode(['status' => 'error', 'message' => 'Invalid planet_url.']);
        exit;
    }

    $attest = lighthouse_attest_station($planet_url);
    if (!$attest['ok']) {
        ob_end_clean();
        http_response_code(400);
        echo json_encode(['status' => 'error', 'message' => 'Station could not be verified.']);
        exit;
    }

    if ($action === 'delist' || !$attest['listed']) {
        $stmt_kill = $db->prepare('DELETE FROM registry WHERE planet_url = :url');
        $stmt_kill->execute([':url' => $planet_url]);
        ob_end_clean();
        http_response_code(200);
        echo json_encode([
            'status' => 'success',
            'message' => 'Node delisted.',
            'url' => $planet_url,
        ]);
        exit;
    }

    $existing = $db->prepare('SELECT attested FROM registry WHERE planet_url = :url');
    $existing->execute([':url' => $planet_url]);
    $row = $existing->fetch(PDO::FETCH_ASSOC);
    $was_attested = $row && (int) $row['attested'] === 1;

    if ($attest['legacy']) {
        if ($was_attested) {
            ob_end_clean();
            http_response_code(409);
            echo json_encode(['status' => 'error', 'message' => 'This listing requires station attestation.']);
            exit;
        }
        $station_name = lighthouse_clip_text($signal['station_name'] ?? '', LIGHTHOUSE_MAX_NAME_CHARS);
        $station_bio = lighthouse_clip_text($signal['station_bio'] ?? '', LIGHTHOUSE_MAX_BIO_CHARS);
        $version = lighthouse_normalize_version($signal['version'] ?? '') ?: $attest['version'];
        $attested = 0;
        if ($station_name === '') {
            ob_end_clean();
            http_response_code(400);
            echo json_encode(['status' => 'error', 'message' => 'Station name required.']);
            exit;
        }
    } else {
        $station_name = $attest['name'];
        $station_bio = $attest['bio'];
        $version = $attest['version'];
        $attested = 1;
        if ($station_name === '') {
            $station_name = 'RELAY_STATION';
        }
    }

    $upsert_sql = "
        INSERT INTO registry (planet_url, station_name, station_bio, version, attested, last_seen)
        VALUES (:url, :name, :bio, :version, :attested, CURRENT_TIMESTAMP)
        ON CONFLICT(planet_url) DO UPDATE SET
            station_name = excluded.station_name,
            station_bio = excluded.station_bio,
            version = COALESCE(excluded.version, registry.version),
            attested = CASE WHEN excluded.attested = 1 THEN 1 ELSE registry.attested END,
            last_seen = CURRENT_TIMESTAMP
    ";
    $params = [
        ':url' => $planet_url,
        ':name' => $station_name,
        ':bio' => $station_bio,
        ':version' => $version,
        ':attested' => $attested,
    ];

    try {
        $db->prepare($upsert_sql)->execute($params);
    } catch (PDOException $e) {
        $msg = $e->getMessage();
        $missing_column = stripos($msg, 'no such column') !== false
                       || stripos($msg, 'has no column named') !== false;
        if (!$missing_column) {
            throw $e;
        }
        lighthouse_ensure_column($db, 'version', 'version TEXT DEFAULT NULL');
        lighthouse_ensure_column($db, 'attested', 'attested INTEGER DEFAULT 0');
        error_log('[RELAY] lighthouse registry upgraded: added missing column');
        $db->prepare($upsert_sql)->execute($params);
    }

    ob_end_clean();
    http_response_code(200);
    echo json_encode([
        'status' => 'success',
        'message' => 'Docked.',
        'url' => $planet_url,
    ]);
} catch (PDOException $e) {
    ob_end_clean();
    http_response_code(500);
    error_log('[RELAY] lighthouse register failed: ' . $e->getMessage());
    echo json_encode(['status' => 'error', 'message' => 'Database error.']);
}
