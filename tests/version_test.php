<?php
// Version reporting test: does the hub accept, sanitise and store the version a
// station reports, and does it tally the fleet version correctly?
//
// Run: php tests/version_test.php

$ROOT = dirname(__DIR__);

$pass = 0; $fail = 0;
function check($label, $cond, $extra = '')
{
    global $pass, $fail;
    if ($cond) { $pass++; echo "  PASS  $label\n"; }
    else { $fail++; echo "  FAIL  $label" . ($extra !== '' ? "   [$extra]" : '') . "\n"; }
}

$tmp = sys_get_temp_dir() . '/relay_hub_' . getmypid();
$portLegacy = 18011;
$portFresh  = 18012;
$stationBase = 18100;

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

function buildHub($dir, $withVersion)
{
    @mkdir($dir . '/data', 0777, true);
    $dbFile = $dir . '/data/lighthouse.sqlite';
    foreach ([$dbFile, $dbFile . '-wal', $dbFile . '-shm'] as $f) { @unlink($f); }

    $db = new PDO('sqlite:' . $dbFile);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $cols = "id INTEGER PRIMARY KEY AUTOINCREMENT, planet_url TEXT UNIQUE NOT NULL,
             station_name TEXT NOT NULL, station_bio TEXT,"
          . ($withVersion ? " version TEXT DEFAULT NULL, attested INTEGER DEFAULT 0," : "")
          . " last_seen DATETIME DEFAULT CURRENT_TIMESTAMP";
    $db->exec("CREATE TABLE IF NOT EXISTS registry ($cols)");
    if (!$withVersion) {
        $db->exec("INSERT INTO registry (planet_url, station_name, station_bio)
                   VALUES ('https://pre-existing.example/relay','PREEXISTING','there before the upgrade')");
    }
    $db = null;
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

function httpJson($url, $method = 'GET', $body = null, $headers = [])
{
    $cmd = 'curl -sS -o - -w "\n%{http_code}" --max-time 8 -X ' . escapeshellarg($method);
    foreach ($headers as $h) {
        $cmd .= ' -H ' . escapeshellarg($h);
    }
    if ($body !== null) {
        $cmd .= ' -H ' . escapeshellarg('Content-Type: application/json')
              . ' -d ' . escapeshellarg($body);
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
    $cmd = sprintf('%sphp -S 127.0.0.1:%d -t %s > /dev/null 2>&1 &', $prefix, $port, escapeshellarg($dir));
    exec($cmd);
    usleep(400000);
}

function storedVersion($dbFile, $stationName)
{
    $db = new PDO('sqlite:' . $dbFile);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec('PRAGMA busy_timeout = 3000;');
    $st = $db->prepare('SELECT version FROM registry WHERE station_name = ?');
    $st->execute([$stationName]);
    $value = $st->fetchColumn();
    $st->closeCursor();
    $db = null;
    return $value;
}

function registryColumns($dbFile)
{
    $db = new PDO('sqlite:' . $dbFile);
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $cols = [];
    $st = $db->query('PRAGMA table_info(registry)');
    foreach ($st as $c) { $cols[] = $c['name']; }
    $st->closeCursor();
    $db = null;
    return $cols;
}

function clearRateLimit($dbFile)
{
    try {
        $d = new PDO('sqlite:' . $dbFile);
        @$d->exec('DELETE FROM relay_rate_limits');
    } catch (Exception $e) { /* table may not exist yet */ }
}

rrmdir($tmp);
foreach ([['fresh', true], ['legacy', false]] as [$sub, $withVersion]) {
    buildHub("$tmp/$sub", $withVersion);
    $src = $ROOT;
    foreach (['api_register.php', 'api_directory.php'] as $f) {
        copy("$src/$f", "$tmp/$sub/$f");
    }
    @mkdir("$tmp/$sub/core", 0777, true);
    copy("$src/core/security.php", "$tmp/$sub/core/security.php");
    copy("$src/core/lighthouse.php", "$tmp/$sub/core/lighthouse.php");
}

$hubEnv = ['LIGHTHOUSE_ALLOW_HTTP_LOOPBACK' => '1'];
startServer("$tmp/legacy", $portLegacy, $hubEnv);
startServer("$tmp/fresh", $portFresh, $hubEnv);

$regL = "http://127.0.0.1:$portLegacy/api_register.php";
$dirL = "http://127.0.0.1:$portLegacy/api_directory.php";
$regF = "http://127.0.0.1:$portFresh/api_register.php";
$dirF = "http://127.0.0.1:$portFresh/api_directory.php";

echo "== legacy hub: read path before the column exists ==\n";
$d = httpJson($dirL);
check('directory still responds on a hub without the version column',
      is_array($d) && ($d['status'] ?? '') === 'success', json_encode($d));
check('fleet_version is null rather than a crash', array_key_exists('fleet_version', $d) && $d['fleet_version'] === null);

echo "\n== legacy hub: self-healing migration ==\n";
$stationPort = $stationBase + 1;
writeStation("$tmp/station_main", 'MYNODE', 'test', '8.0.4');
startServer("$tmp/station_main", $stationPort);
$mainUrl = "http://127.0.0.1:$stationPort";

clearRateLimit("$tmp/legacy/data/lighthouse.sqlite");
$r = httpJson($regL, 'POST', json_encode([
    'action' => 'ping', 'planet_url' => $mainUrl,
    'station_name' => 'SPOOFED', 'station_bio' => 'attacker', 'version' => '9.9.9',
]));
check('registration succeeds on a pre-v8.0.4 hub', ($r['status'] ?? '') === 'success', json_encode($r));

$cols = registryColumns("$tmp/legacy/data/lighthouse.sqlite");
check('the version column was added on demand', in_array('version', $cols, true), implode(',', $cols));

$d = httpJson($dirL);
check('the reported version is stored and served',
      ($d['fleet_version'] ?? null) === '8.0.4', json_encode($d['fleet_version'] ?? null));
check('the pre-existing row survived the migration',
      count(array_filter($d['nodes'], fn($n) => $n['station_name'] === 'PREEXISTING')) === 1);
$mine = null;
foreach ($d['nodes'] as $n) { if (($n['planet_url'] ?? '') === $mainUrl) { $mine = $n; } }
check('attested identity wins over the posted name',
      $mine !== null && $mine['station_name'] === 'MYNODE', json_encode($mine));

echo "\n== a station that reports no version must not erase a known one ==\n";
writeStation("$tmp/station_main", 'MYNODE', 'older build re-registered', '');
clearRateLimit("$tmp/legacy/data/lighthouse.sqlite");
httpJson($regL, 'POST', json_encode([
    'action' => 'ping', 'planet_url' => $mainUrl,
]));
$d = httpJson($dirL);
$mine = null;
foreach ($d['nodes'] as $n) { if ($n['station_name'] === 'MYNODE') { $mine = $n; } }
check('COALESCE kept the version a newer registration recorded',
      $mine !== null && $mine['version'] === '8.0.4', json_encode($mine['version'] ?? null));
check('the rest of the row was still updated',
      $mine !== null && strpos($mine['station_bio'], 'older build') === 0);

echo "\n== untrusted version input ==\n";
$cases = [
    ['<script>alert(1)</script>', null, 'markup is rejected'],
    ['x; DROP TABLE registry;--',  null, 'an injection attempt is rejected'],
    [str_repeat('A', 60),          null, 'an over-long value is rejected'],
    ['v8.0.5',                  '8.0.5', 'a leading v is normalised away'],
    ['8.0.5-rc1',             '8.0.5-rc1', 'a pre-release suffix is allowed'],
    ['9999.0.0',                  null, 'an implausible major version is rejected'],
];
$i = 0;
foreach ($cases as [$input, $expected, $label]) {
    $i++;
    $port = $stationBase + 10 + $i;
    writeStation("$tmp/case$i", "CASE$i", 'x', $input);
    startServer("$tmp/case$i", $port);
    clearRateLimit("$tmp/legacy/data/lighthouse.sqlite");
    $url = "http://127.0.0.1:$port";
    $resp = httpJson($regL, 'POST', json_encode([
        'action' => 'ping', 'planet_url' => $url,
        'station_name' => "CASE$i", 'station_bio' => 'x', 'version' => $input,
    ]));

    $stored = storedVersion("$tmp/legacy/data/lighthouse.sqlite", "CASE$i");
    $ok = ($expected === null) ? ($stored === null || $stored === false) : ($stored === $expected);
    $detail = 'stored=' . var_export($stored, true)
            . ' http=' . ($resp['__http'] ?? '?')
            . ' said=' . ($resp['status'] ?? '-') . '/' . ($resp['message'] ?? '-');
    check($label, $ok, $detail);
}

echo "\n== the directory carries raw values, not HTML entities ==\n";
$trickyBio  = "not somebody else's server <b>&\"quoted\"</b>";
$trickyName = "O'Brien <script>alert(1)</script>";
writeStation("$tmp/tricky", $trickyName, $trickyBio, '8.0.6');
startServer("$tmp/tricky", $stationBase + 30);
$trickyUrl = 'http://127.0.0.1:' . ($stationBase + 30);

clearRateLimit("$tmp/legacy/data/lighthouse.sqlite");
httpJson($regL, 'POST', json_encode([
    'action' => 'ping', 'planet_url' => $trickyUrl,
    'station_name' => 'ignored', 'station_bio' => 'ignored', 'version' => '8.0.6',
]));

$d = httpJson($dirL);
$t = null;
foreach ($d['nodes'] as $n) {
    if ($n['planet_url'] === $trickyUrl) { $t = $n; }
}

check('the station with tricky text was stored', $t !== null);
check('the bio round-trips byte for byte',
      $t !== null && $t['station_bio'] === $trickyBio,
      $t === null ? 'no row' : var_export($t['station_bio'], true));
check('the station name round-trips byte for byte',
      $t !== null && $t['station_name'] === $trickyName,
      $t === null ? 'no row' : var_export($t['station_name'], true));
check('an apostrophe is not turned into an entity',
      $t !== null && strpos($t['station_bio'], "'") !== false
                 && strpos($t['station_bio'], '&#039;') === false);
check('no HTML entity at all leaked into the payload',
      $t !== null && strpos($t['station_bio'], '&#') === false
                 && strpos($t['station_name'], '&#') === false);
check('the planet_url is not escaped either',
      $t !== null && $t['planet_url'] === $trickyUrl);
check('last_seen is ISO-8601 UTC',
      $t !== null && is_string($t['last_seen']) && substr($t['last_seen'], -1) === 'Z',
      $t === null ? 'no row' : var_export($t['last_seen'], true));

echo "\n== the fleet tally takes the highest reported version ==\n";
clearRateLimit("$tmp/fresh/data/lighthouse.sqlite");
$fleet = [
    ['NODE_A', '8.0.3', true],
    ['NODE_B', '8.0.5', true],
    ['NODE_C', '8.0.4', true],
    ['NODE_OLD', '', true],
];
$n = 0;
foreach ($fleet as [$name, $ver, $listed]) {
    $n++;
    $port = $stationBase + 40 + $n;
    writeStation("$tmp/fleet$n", $name, 'x', $ver, $listed, $ver !== '');
    startServer("$tmp/fleet$n", $port);
    $payload = [
        'action' => 'ping',
        'planet_url' => "http://127.0.0.1:$port",
        'station_name' => $name,
        'station_bio' => 'x',
    ];
    if ($ver !== '') { $payload['version'] = $ver; }
    httpJson($regF, 'POST', json_encode($payload));
    clearRateLimit("$tmp/fresh/data/lighthouse.sqlite");
}
$d = httpJson($dirF);
check('four stations registered', ($d['count'] ?? 0) === 4, (string) ($d['count'] ?? 0));
check('fleet_version is the highest, not the newest or the first',
      ($d['fleet_version'] ?? null) === '8.0.5', json_encode($d['fleet_version'] ?? null));

echo "\n== a node older than the field is still listed ==\n";
$old = null;
foreach ($d['nodes'] as $n) { if ($n['station_name'] === 'NODE_OLD') { $old = $n; } }
check('a station that reports no version still appears in the directory', $old !== null);
check('its version is null, not an empty string', $old !== null && $old['version'] === null,
      json_encode($old['version'] ?? 'missing'));

exec("pkill -f " . escapeshellarg("php -S 127.0.0.1:1801"));
exec("pkill -f " . escapeshellarg("php -S 127.0.0.1:181"));
usleep(300000);

$leftover = (int) trim((string) shell_exec(
    "pgrep -fc 'php -S 127.0.0.1:180[1]' 2>/dev/null"
));
check('no test server left running', $leftover === 0, "still running: $leftover");

rrmdir($tmp);
check('the test directory was cleaned up', !is_dir($tmp), $tmp);

echo "\n==================================================================\n";
printf(" HUB VERSION: %d passed, %d failed\n", $pass, $fail);
echo "==================================================================\n";
exit($fail === 0 ? 0 : 1);
