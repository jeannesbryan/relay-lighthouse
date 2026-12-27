<?php
// ==========================================
// THE LIGHTHOUSE PROTOCOL: DISPOSABLE SETUP
// Run once from the CLI, then DELETE this file.
//   php setup_lighthouse.php
// ==========================================

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    header('Content-Type: text/plain; charset=UTF-8');
    echo "[ STOP ] Setup hanya boleh dijalankan dari CLI:\n";
    echo "  php setup_lighthouse.php\n";
    exit;
}

echo "Relay Lighthouse setup\n";

$db_dir = __DIR__ . '/data';
$db_file = $db_dir . '/lighthouse.sqlite';

if (file_exists($db_file)) {
    fwrite(STDERR, "[ STOP ] Lighthouse sudah terpasang.\n");
    fwrite(STDERR, "Hapus berkas setup_lighthouse.php setelah instalasi.\n");
    exit(1);
}

if (!is_dir($db_dir)) {
    if (mkdir($db_dir, 0755, true)) {
        echo "[ OK ] Folder 'data/' berhasil diciptakan.\n";
    } else {
        fwrite(STDERR, "[ GAGAL ] Tidak bisa membuat folder 'data/'. Cek hak akses (chmod).\n");
        exit(1);
    }
}

try {
    $db = new PDO('sqlite:' . $db_dir . '/lighthouse.sqlite');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    $db->exec('PRAGMA journal_mode = WAL;');
    echo "[ OK ] Mode WAL (Write-Ahead Logging) diaktifkan.\n";

    $db->exec("CREATE TABLE IF NOT EXISTS registry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        planet_url TEXT UNIQUE NOT NULL,
        station_name TEXT NOT NULL,
        station_bio TEXT,
        version TEXT DEFAULT NULL,
        attested INTEGER DEFAULT 0,
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
    )");

    $htaccess = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
              . "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n";
    @file_put_contents($db_dir . '/.htaccess', $htaccess);

    echo "[ OK ] Tabel 'registry' siap menerima pendaratan sinyal.\n";
    echo "[ OK ] Akses langsung ke folder data/ diblokir.\n\n";
    echo "[ PERHATIAN ] Hapus setup_lighthouse.php dari peladen setelah langkah ini.\n";
    echo "Buat lighthouse_config.php dari lighthouse_config.example.php sebelum memakai aksi kill.\n";
} catch (PDOException $e) {
    error_log('[RELAY] lighthouse setup failed: ' . $e->getMessage());
    fwrite(STDERR, "[ ERROR ] Reaktor gagal dibangun. Periksa log peladen.\n");
    exit(1);
}
