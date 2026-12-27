<?php
require_once __DIR__ . '/core/lighthouse.php';
ob_start();
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('Content-Type: application/json; charset=UTF-8');
date_default_timezone_set('UTC');
lighthouse_require_https(true);

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(200); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['status' => 'error', 'message' => 'Use GET.']);
    exit;
}

$db_path = __DIR__ . '/data/lighthouse.sqlite';

if (!file_exists($db_path)) {
    ob_end_clean();
    echo json_encode(['status' => 'success', 'count' => 0, 'nodes' => [], 'fleet_version' => null, 'message' => 'Empty']);
    exit;
}

try {
    $db = lighthouse_db();
    $user_ip = relay_client_ip();
    if (!relay_rate_limit($db, 'lighthouse-directory-ip:' . $user_ip, LIGHTHOUSE_DIR_IP_LIMIT, 60)) {
        ob_end_clean();
        http_response_code(429);
        echo json_encode(['status' => 'error', 'message' => 'Rate limit exceeded.']);
        exit;
    }

    $has_version = false;
    foreach ($db->query('PRAGMA table_info(registry)') as $col) {
        if (isset($col['name']) && $col['name'] === 'version') { $has_version = true; break; }
    }

    $columns = $has_version
        ? 'planet_url, station_name, station_bio, version, last_seen'
        : 'planet_url, station_name, station_bio, last_seen';

    $limit = LIGHTHOUSE_DIR_MAX_NODES;
    $stmt = $db->query("SELECT $columns FROM registry ORDER BY last_seen DESC LIMIT $limit");
    $nodes = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $fleet_version = null;
    if ($has_version) {
        foreach ($nodes as $n) {
            $v = lighthouse_normalize_version($n['version'] ?? '');
            if ($v !== null && ($fleet_version === null || version_compare($v, $fleet_version, '>'))) {
                $fleet_version = $v;
            }
        }
    }

    foreach ($nodes as &$node) {
        $node['planet_url']   = (string) $node['planet_url'];
        $node['station_name'] = (string) $node['station_name'];
        $node['station_bio']  = (string) ($node['station_bio'] ?? '');
        $node['version']      = isset($node['version']) && $node['version'] !== null && $node['version'] !== ''
            ? (string) $node['version']
            : null;
        $node['last_seen']    = lighthouse_iso_utc($node['last_seen'] ?? '');
    }
    unset($node);

    ob_end_clean();
    echo json_encode([
        'status' => 'success',
        'count' => count($nodes),
        'fleet_version' => $fleet_version,
        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        'nodes' => $nodes
    ], JSON_UNESCAPED_SLASHES);

} catch (PDOException $e) {
    ob_end_clean();
    http_response_code(500);
    error_log('[RELAY] lighthouse directory failed: ' . $e->getMessage());
    echo json_encode(['error' => 'Database error.']);
}
