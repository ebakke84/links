<?php
// Link Portal – full backup av datamappa
//
// Lager en tar.gz med alt som trengs for å gjenopprette portalen: lenker, innstillinger, Security
// (funn, enheter, agenter), overvåking, FortiGate, DNS-oppsett og historikk. Cache, sesjoner og låser tas ikke med.
// Valgfritt kryptert med passfrase, i samme format som
//   openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -in FIL -out backup.tar.gz
// så den kan åpnes uten portalen. Gjenopprett med: sudo ./install.sh --restore FIL
//
// Ukryptert backup inneholder hemmeligheter (SNMP-passord, agent-tokens, webhook-adresser, passordhash).
declare(strict_types=1);

const FULLBK_ITER   = 200000;
const FULLBK_PREFIX = 'linkportal-backup-';
// Hoppes over (relativ sti i datamappa): cache, sesjoner, låser, triggere og midlertidige filer,
// og oui.csv (IEEE-lista, ~4 MB – lastes ned på nytt av install.sh / Admin → Data)
const FULLBK_SKIP = '#(^|/)(sessions|osv|tmp)(/|$)|\.(lock|trigger|tmp|new)$|^login_attempts\.json$|^fgt-cache-|^oui\.csv$|\.(db|sqlite)-(wal|shm|journal)$#';
const FULLBK_CHUNK = 1048576;   // krypteres i biter på 1 MiB, så minnebruken er den samme uansett størrelse

/** Innstillinger for automatisk backup, skrevet av install.sh (backup.json i datamappa) */
function fullbk_conf(): array {
    $c = read_json('backup.json', []);
    return ['dir' => (string)($c['dir'] ?? ''), 'keep' => max(1, (int)($c['keep'] ?? 14)), 'enabled' => !empty($c['enabled']),
            'encrypted' => !empty($c['encrypted']), 'pass_file' => (string)($c['pass_file'] ?? '')];
}

/** Passfrasen for de automatiske backupene (fil fra install.sh --backup-pass-file), eller null */
function fullbk_auto_pass(): ?string {
    $f = getenv('LINKPORTAL_BACKUP_PASS_FILE') ?: fullbk_conf()['pass_file'];
    if ($f === '' || !is_readable($f)) return null;
    $p = trim((string)file_get_contents($f));
    return $p !== '' ? $p : null;
}

/**
 * Bygg backupen i en midlertidig fil og returner stien. Kalleren sletter filen.
 * Med passfrase: kryptert (.tar.gz.enc), ellers .tar.gz.
 */
function fullbk_build(?string $pass = null, string $tmpDir = ''): string {
    if (!class_exists('PharData')) throw new RuntimeException('The PHP extension phar is missing.');
    @set_time_limit(600);
    $dir = rtrim(data_dir(), '/');
    // Standard: tmp/ i datamappa – PHP-FPM har open_basedir uten /tmp, og mappa er unntatt fra backupen
    if ($tmpDir === '') {
        $tmpDir = data_file('tmp');
        if (!is_dir($tmpDir) && !@mkdir($tmpDir, 0700, true) && !is_dir($tmpDir)) throw new RuntimeException('Could not create ' . $tmpDir);
    }
    $tmpDir = rtrim($tmpDir, '/');
    $base = $tmpDir . '/' . FULLBK_PREFIX . date('Ymd-His') . '-' . bin2hex(random_bytes(3));
    $tar = $base . '.tar';
    $cleanup = [];
    try {
        $ph = new PharData($tar);
        $n = 0; $bytes = 0;
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            if (!$f->isFile()) continue;
            $rel = substr($f->getPathname(), strlen($dir) + 1);
            if (preg_match(FULLBK_SKIP, $rel)) continue;
            $src = $f->getPathname();
            // SQLite-databaser kopieres konsistent (VACUUM INTO), ikke filen rett fra disk mens den kan skrives
            if (preg_match('/\.(db|sqlite)$/', $rel) && class_exists('PDO')) {
                $copy = $base . '-' . md5($rel) . '.db';
                $db = new PDO('sqlite:' . $src, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
                $db->exec('VACUUM INTO ' . $db->quote($copy));
                $db = null;
                $cleanup[] = $copy;
                $src = $copy;
            }
            $ph->addFile($src, $rel);
            $n++; $bytes += (int)filesize($src);
        }
        $ph->addFromString('manifest.json', json_encode([
            'app' => 'linkportal', 'created' => time(), 'version' => function_exists('news_latest') ? news_latest() : '',
            'host' => gethostname(), 'files' => $n, 'bytes' => $bytes, 'data_dir' => $dir,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
        $ph->compress(Phar::GZ);
        unset($ph);
        @unlink($tar);
        $gz = $tar . '.gz';
        if (!is_file($gz)) throw new RuntimeException('Could not compress the backup.');
        if ($pass === null || $pass === '') return $gz;
        $enc = $gz . '.enc';
        fullbk_encrypt($gz, $enc, $pass);
        @unlink($gz);
        return $enc;
    } finally {
        foreach ($cleanup as $c) @unlink($c);
        if (is_file($tar)) @unlink($tar);
    }
}

/**
 * Krypter som «openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -md sha256» (Salted__ + salt + AES-256-CBC).
 * Strømmes i biter: CBC uten padding per bit (IV = siste chifferblokk), PKCS#7 på slutten – samme resultat
 * som å kryptere alt på én gang, men med fast minnebruk (PHP-FPM har memory_limit 64M).
 */
function fullbk_encrypt(string $in, string $out, string $pass): void {
    $salt = random_bytes(8);
    $km = hash_pbkdf2('sha256', $pass, $salt, FULLBK_ITER, 48, true);
    $key = substr($km, 0, 32); $iv = substr($km, 32, 16);
    $fi = fopen($in, 'rb');
    if (!$fi) throw new RuntimeException('Could not read the backup.');
    $fo = fopen($out, 'xb');
    if (!$fo) { fclose($fi); throw new RuntimeException('Could not write the encrypted backup.'); }
    try {
        if (fwrite($fo, 'Salted__' . $salt) !== 16) throw new RuntimeException('Could not write the encrypted backup.');
        $buf = '';
        while (true) {
            $chunk = fread($fi, FULLBK_CHUNK);
            if ($chunk === false) throw new RuntimeException('Could not read the backup.');
            $buf .= $chunk;
            $eof = feof($fi) || $chunk === '';
            if ($eof) {
                $pad = 16 - strlen($buf) % 16;          // PKCS#7: alltid 1–16 byte, også når lengden går opp
                $buf .= str_repeat(chr($pad), $pad);
                $n = strlen($buf);
            } else {
                $n = strlen($buf) - strlen($buf) % 16;   // hele blokker nå, resten venter på neste bit
            }
            if ($n > 0) {
                $ct = openssl_encrypt(substr($buf, 0, $n), 'aes-256-cbc', $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
                if ($ct === false || strlen($ct) !== $n) throw new RuntimeException('Encryption failed.');
                if (fwrite($fo, $ct) !== $n) throw new RuntimeException('Could not write the encrypted backup.');
                $iv = substr($ct, -16);
                $buf = substr($buf, $n);
            }
            if ($eof) break;
        }
    } catch (Throwable $e) {
        fclose($fo); @unlink($out);
        throw $e;
    } finally {
        fclose($fi);
        if (is_resource($fo)) fclose($fo);
    }
}

/** Dekrypter til fil (til tester og CLI) – samme format og samme biter som over */
function fullbk_decrypt(string $in, string $pass, string $out): void {
    $fi = fopen($in, 'rb');
    if (!$fi) throw new RuntimeException('Could not read the backup.');
    try {
        $head = (string)fread($fi, 16);
        if (!str_starts_with($head, 'Salted__') || strlen($head) !== 16) throw new RuntimeException('Not an encrypted backup.');
        $km = hash_pbkdf2('sha256', $pass, substr($head, 8, 8), FULLBK_ITER, 48, true);
        $key = substr($km, 0, 32); $iv = substr($km, 32, 16);
        $fo = fopen($out, 'xb');
        if (!$fo) throw new RuntimeException('Could not write ' . $out);
        $prev = '';
        try {
        while (!feof($fi)) {
            $chunk = (string)fread($fi, FULLBK_CHUNK);
            if ($chunk === '') break;
            if (strlen($chunk) % 16 !== 0) throw new RuntimeException('Damaged file.');
            $pt = openssl_decrypt($chunk, 'aes-256-cbc', $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
            if ($pt === false) throw new RuntimeException('Wrong passphrase or damaged file.');
            $iv = substr($chunk, -16);
            fwrite($fo, $prev);
            $prev = $pt;
        }
        $pad = ord(substr($prev, -1));
        if ($prev === '' || $pad < 1 || $pad > 16 || substr($prev, -$pad) !== str_repeat(chr($pad), $pad)) throw new RuntimeException('Wrong passphrase or damaged file.');
        fwrite($fo, substr($prev, 0, -$pad));
        fclose($fo);
        } catch (Throwable $e) {
            if (is_resource($fo)) fclose($fo);
            @unlink($out);
            throw $e;
        }
    } finally {
        fclose($fi);
    }
}

/** Automatiske backuper i backupmappa, nyeste først: [['file','size','mtime','enc']] */
function fullbk_list(): array {
    $c = fullbk_conf();
    if ($c['dir'] === '' || !is_dir($c['dir'])) return [];
    $out = [];
    foreach ((array)glob($c['dir'] . '/' . FULLBK_PREFIX . '*.tar.gz*') as $f) {
        if (!preg_match('/^' . FULLBK_PREFIX . '\d{8}-\d{6}-[a-f0-9]{6}\.tar\.gz(\.enc)?$/', basename($f))) continue;
        $out[] = ['file' => basename($f), 'size' => (int)filesize($f), 'mtime' => (int)filemtime($f), 'enc' => str_ends_with($f, '.enc')];
    }
    usort($out, fn($a, $b) => $b['mtime'] <=> $a['mtime']);
    return $out;
}

/** Sti til en automatisk backup ut fra filnavnet, eller null (beskytter mot ../) */
function fullbk_path(string $file): ?string {
    foreach (fullbk_list() as $b) if ($b['file'] === $file) return fullbk_conf()['dir'] . '/' . $b['file'];
    return null;
}

/** Send filen til nettleseren og slett den etterpå hvis $delete */
function fullbk_send(string $path, bool $delete): void {
    while (ob_get_level()) ob_end_clean();
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . basename($path) . '"');
    header('Content-Length: ' . filesize($path));
    header('Cache-Control: no-store');
    readfile($path);
    if ($delete) @unlink($path);
    exit;
}
