<?php
// Hub control-plane tests: HTTPS, attestation, kill, delist, URL policy,
// payload limits, unknown actions, and directory method checks.
//
// Run: php tests/hub_test.php

$ROOT = dirname(__DIR__);
$pass = 0; $fail = 0;
function check($label, $cond, $extra = '')
{
    global $pass, $fail;
    if ($cond) { $pass++; echo "  PASS  $label\n"; }
    else { $fail++; echo "  FAIL  $label" . ($extra !== '' ? "   [$extra]" : '') . "\n"; }
}

$tmp = sys_get_temp_dir() . '/relay_hubctl_' . getmypid();
$hubPort = 18021;
$plainPort = 18022;
$stationPort = 18180;
$legacyPort = 18181;
$bunkerPort = 18182;

function rrmdir($path)
{
    if (is_dir($path)) {
        foreach (scandir($path) as $e) {
            if ($e === '.' || $e === '..') { continue; }
            rrmdir($path . '/' . $e);
        }
        @rmdir($path);
    } else {
        @unlink($path);
    }
}

function httpJson($url, $method = 'GET', $body = null, $headers = [])
{
    $cmd = 'curl -sS -o - -w "\n%{http_code}" --max-time 8 -X ' . escapeshellarg($method);
    foreach ($headers as $h) {
        $cmd .= ' -H ' . escapeshellarg($h);
    }
    if ($body !== null) {
        $cmd .= ' -H ' . escapeshellarg('Content-Type: application/json')
              . ' --data-binary ' . escapeshellarg($body);
    }
    $cmd .= ' ' . escapeshellarg($url) . ' 2>/dev/null';
    $out = (string) shell_exec($cmd);
    $nl = strrpos($out, "\n");
    if ($nl === false) { return ['__http' => 0]; }
    $decoded = json_decode(substr($out, 0, $nl), true);
    if (!is_array($decoded)) { $decoded = []; }
    $decoded['__http'] = (int) substr($out, $nl + 1);
    return $decoded;
}

function startServer($dir, $port, $env = [])
{
    $prefix = '';
    foreach ($env as $k => $v) {
        $prefix .= $k . '=' . escapeshellarg($v) . ' ';
    }
    exec(sprintf('%sphp -S 127.0.0.1:%d -t %s > /dev/null 2>&1 &', $prefix, $port, escapeshellarg($dir)));
    usleep(400000);
}

function writeStation($dir, $name, $bio, $version, $listed = true, $withAttest = true)
{
    @mkdir($dir, 0777, true);
    $ping = [
        'status' => 'online',
        'software' => 'relay_station',
        'version' => $version,
        'private_node' => !$listed,
    ];
    file_put_contents($dir . '/api_ping.php', "<?php\nheader('Content-Type: application/json');\necho " . var_export(json_encode($ping), true) . ";\n");
    if ($withAttest) {
        $attest = [
            'status' => 'online',
            'software' => 'relay_station',
            'listed' => $listed,
            'station_name' => $listed ? $name : '',
            'station_bio' => $listed ? $bio : '',
            'version' => $version,
            'private_node' => !$listed,
        ];
        file_put_contents($dir . '/api_lighthouse_attest.php', "<?php\nheader('Content-Type: application/json');\necho " . var_export(json_encode($attest), true) . ";\n");
    }
}

function clearRateLimit($dbFile)
{
    try {
        $d = new PDO('sqlite:' . $dbFile);
        @$d->exec('DELETE FROM relay_rate_limits');
    } catch (Exception $e) {}
}

rrmdir($tmp);
@mkdir("$tmp/hub/data", 0777, true);
@mkdir("$tmp/plain/data", 0777, true);
foreach (['hub', 'plain'] as $sub) {
    copy("$ROOT/api_register.php", "$tmp/$sub/api_register.php");
    copy("$ROOT/api_directory.php", "$tmp/$sub/api_directory.php");
    @mkdir("$tmp/$sub/core", 0777, true);
    copy("$ROOT/core/security.php", "$tmp/$sub/core/security.php");
    copy("$ROOT/core/lighthouse.php", "$tmp/$sub/core/lighthouse.php");
    $db = new PDO('sqlite:' . "$tmp/$sub/data/lighthouse.sqlite");
    $db->exec("CREATE TABLE registry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        planet_url TEXT UNIQUE NOT NULL,
        station_name TEXT NOT NULL,
        station_bio TEXT,
        version TEXT DEFAULT NULL,
        attested INTEGER DEFAULT 0,
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
    )");
    $db = null;
}
file_put_contents("$tmp/hub/lighthouse_config.php", "<?php define('LIGHTHOUSE_ADMIN_TOKEN', 'test-admin-token-value');");

writeStation("$tmp/station", 'REALNODE', 'attested bio', '8.2.0', true, true);
writeStation("$tmp/legacy", 'LEGACY', 'legacy bio', '8.0.3', true, false);
writeStation("$tmp/bunker", 'HIDDEN', 'nope', '8.2.0', false, true);
startServer("$tmp/station", $stationPort);
startServer("$tmp/legacy", $legacyPort);
startServer("$tmp/bunker", $bunkerPort);
startServer("$tmp/hub", $hubPort, ['LIGHTHOUSE_ALLOW_HTTP_LOOPBACK' => '1']);
startServer("$tmp/plain", $plainPort);

$reg = "http://127.0.0.1:$hubPort/api_register.php";
$dir = "http://127.0.0.1:$hubPort/api_directory.php";
$plainReg = "http://127.0.0.1:$plainPort/api_register.php";
$stationUrl = "http://127.0.0.1:$stationPort";
$legacyUrl = "http://127.0.0.1:$legacyPort";
$bunkerUrl = "http://127.0.0.1:$bunkerPort";
$dbFile = "$tmp/hub/data/lighthouse.sqlite";

echo "== HTTPS is required unless the loopback test flag is set ==\n";
$https = httpJson($plainReg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $stationUrl]));
check('plain HTTP register is refused', ($https['__http'] ?? 0) === 403, json_encode($https));

echo "\n== unknown actions and malformed URLs are rejected ==\n";
clearRateLimit($dbFile);
$badAction = httpJson($reg, 'POST', json_encode(['action' => 'explode', 'planet_url' => $stationUrl, 'station_name' => 'X']));
check('unknown action is 400', ($badAction['__http'] ?? 0) === 400, json_encode($badAction));

clearRateLimit($dbFile);
$query = httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $stationUrl . '/?x=1', 'station_name' => 'X']));
check('query strings are rejected', ($query['__http'] ?? 0) === 400, json_encode($query));

clearRateLimit($dbFile);
$notStation = httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => 'https://github.com/relay', 'station_name' => 'X']));
check('a URL that is not a Relay Station is rejected', ($notStation['__http'] ?? 0) === 400, json_encode($notStation));

echo "\n== attested registration ignores posted identity ==\n";
clearRateLimit($dbFile);
$ok = httpJson($reg, 'POST', json_encode([
    'action' => 'ping',
    'planet_url' => $stationUrl,
    'station_name' => 'ATTACKER',
    'station_bio' => 'pwned',
    'version' => '9.9.9',
]));
check('attested ping succeeds', ($ok['status'] ?? '') === 'success', json_encode($ok));
$d = httpJson($dir);
$node = null;
foreach (($d['nodes'] ?? []) as $n) { if ($n['planet_url'] === $stationUrl) { $node = $n; } }
check('directory stores the attested name', $node !== null && $node['station_name'] === 'REALNODE', json_encode($node));
check('directory stores the attested bio', $node !== null && $node['station_bio'] === 'attested bio', json_encode($node));
check('posted version cannot inflate the fleet', ($d['fleet_version'] ?? null) === '8.2.0', json_encode($d['fleet_version'] ?? null));

echo "\n== bunker / opt-out stations are not listed ==\n";
clearRateLimit($dbFile);
$hidden = httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $bunkerUrl, 'station_name' => 'HIDDEN']));
check('unlisted station ping does not dock', ($hidden['message'] ?? '') === 'Node delisted.', json_encode($hidden));
$d = httpJson($dir);
$found = false;
foreach (($d['nodes'] ?? []) as $n) { if ($n['planet_url'] === $bunkerUrl) { $found = true; } }
check('bunker station is absent from the directory', !$found);

echo "\n== delist requires the station to confirm ==\n";
clearRateLimit($dbFile);
httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $stationUrl]));
writeStation("$tmp/station", 'REALNODE', 'attested bio', '8.2.0', false, true);
clearRateLimit($dbFile);
$del = httpJson($reg, 'POST', json_encode(['action' => 'delist', 'planet_url' => $stationUrl]));
check('delist succeeds after the station opts out', ($del['status'] ?? '') === 'success', json_encode($del));
$d = httpJson($dir);
$found = false;
foreach (($d['nodes'] ?? []) as $n) { if ($n['planet_url'] === $stationUrl) { $found = true; } }
check('delisted station is gone', !$found);
writeStation("$tmp/station", 'REALNODE', 'attested bio', '8.2.0', true, true);

echo "\n== kill uses the admin token and does not need live DNS ==\n";
clearRateLimit($dbFile);
httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $stationUrl]));
clearRateLimit($dbFile);
$noToken = httpJson($reg, 'POST', json_encode(['action' => 'kill', 'planet_url' => $stationUrl]));
check('kill without a token is 403', ($noToken['__http'] ?? 0) === 403, json_encode($noToken));
clearRateLimit($dbFile);
$badToken = httpJson($reg, 'POST', json_encode(['action' => 'kill', 'planet_url' => $stationUrl, 'admin_token' => 'wrong']));
check('kill with the wrong token is 403', ($badToken['__http'] ?? 0) === 403, json_encode($badToken));
clearRateLimit($dbFile);
$killed = httpJson($reg, 'POST', json_encode(['action' => 'kill', 'planet_url' => 'http://127.0.0.1:9']), ['Authorization: Bearer test-admin-token-value']);
check('kill of an unknown URL still authorises', ($killed['__http'] ?? 0) === 200, json_encode($killed));
clearRateLimit($dbFile);
$killed = httpJson($reg, 'POST', json_encode(['action' => 'kill', 'planet_url' => $stationUrl]), ['Authorization: Bearer test-admin-token-value']);
check('kill with a bearer token succeeds', ($killed['status'] ?? '') === 'success', json_encode($killed));

echo "\n== payload cap, directory method, rate limit ==\n";
clearRateLimit($dbFile);
$huge = json_encode(['action' => 'ping', 'planet_url' => $stationUrl, 'station_bio' => str_repeat('A', 9000)]);
$tooBig = httpJson($reg, 'POST', $huge);
check('oversized payload is 413', ($tooBig['__http'] ?? 0) === 413, json_encode($tooBig));

$postDir = httpJson($dir, 'POST', json_encode(['x' => 1]));
check('directory rejects POST', ($postDir['__http'] ?? 0) === 405, json_encode($postDir));

clearRateLimit($dbFile);
$limited = null;
for ($i = 0; $i < 6; $i++) {
    $limited = httpJson($reg, 'POST', json_encode(['action' => 'ping', 'planet_url' => $stationUrl]));
}
check('sixth ping for the same URL is 429', ($limited['__http'] ?? 0) === 429, json_encode($limited));

echo "\n== setup refuses the web ==\n";
$setupHttp = httpJson("http://127.0.0.1:$hubPort/setup_lighthouse.php");
check('setup is not a public page', in_array(($setupHttp['__http'] ?? 0), [403, 404], true), json_encode($setupHttp));

exec("pkill -f " . escapeshellarg("php -S 127.0.0.1:1802"));
exec("pkill -f " . escapeshellarg("php -S 127.0.0.1:1818"));
usleep(300000);
rrmdir($tmp);
check('the test directory was cleaned up', !is_dir($tmp), $tmp);

echo "\n==================================================================\n";
printf(" HUB CONTROL: %d passed, %d failed\n", $pass, $fail);
echo "==================================================================\n";
exit($fail === 0 ? 0 : 1);
