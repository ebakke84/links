<?php
// Link Portal – kopi av backupen på en annen maskin (f.eks. Synology) over SFTP
//
// Oppsett i Admin → Data. Jobben kjøres av bin/offsite.php (linkportal-offsite.timer hver natt, og med en gang når
// admin skriver offsite.trigger) som portalbrukeren – aldri fra en nettforespørsel. Kopien er alltid kryptert.
// Etter opplasting hentes den tilbake, sammenlignes, dekrypteres og pakkes ut, så vi vet at den kan brukes.
//
// Vertsnøkkelen til serveren huskes første gang (offsite_known_hosts). Endres den, stopper jobben.
declare(strict_types=1);
require_once __DIR__ . '/backup.php';

const OFFSITE_FILE  = 'offsite.json';         // oppsett med passord og passfrase (0600)
const OFFSITE_STATE = 'offsite-state.json';   // resultatet av siste kjøring
const OFFSITE_RE    = '/^' . FULLBK_PREFIX . '\d{8}-\d{6}-[a-f0-9]{6}\.tar\.gz\.enc$/';

function offsite_conf(): array {
    $c = read_json(OFFSITE_FILE, []);
    return array_merge(['enabled' => false, 'host' => '', 'port' => 22, 'user' => '', 'pass' => '', 'dir' => '', 'keep' => 14, 'phrase' => ''], is_array($c) ? $c : []);
}
function offsite_state(): array { return (array)read_json(OFFSITE_STATE, []); }
/** Passfrasen kopien krypteres med: den fra install.sh hvis de lokale backupene er kryptert, ellers den i oppsettet */
function offsite_phrase(?array $c = null): string { return fullbk_auto_pass() ?? (string)(($c ?? offsite_conf())['phrase']); }

function offsite_save(array $in): void {
    $c = offsite_conf();
    $host = strtolower(trim((string)($in['host'] ?? '')));
    $user = trim((string)($in['user'] ?? ''));
    $dir = rtrim(trim((string)($in['dir'] ?? '')), '/');
    $port = (int)($in['port'] ?? 22) ?: 22;
    if ($host !== '' && !filter_var($host, FILTER_VALIDATE_IP) && !preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $host)) throw new RuntimeException('Invalid address.');
    if ($port < 1 || $port > 65535) throw new RuntimeException('Invalid port.');
    if ($user !== '' && !preg_match('/^[A-Za-z0-9_][A-Za-z0-9_.@\\\\-]{0,63}$/', $user)) throw new RuntimeException('Invalid user name.');
    if ($dir !== '' && (!preg_match('#^/?[A-Za-z0-9_][A-Za-z0-9 ._/-]{0,200}$#', $dir) || str_contains($dir, '..'))) throw new RuntimeException('The folder can only have letters, numbers, space, . _ - and / (e.g. /backup/linkportal).');
    $same = $host === $c['host'] && $port === (int)$c['port'];
    $pass = (string)($in['pass'] ?? '');
    // Passordet følger ikke med til en annen server
    if (!empty($in['clear_pass'])) $pass = ''; elseif ($pass === '' && $same) $pass = (string)$c['pass'];
    if (strlen($pass) > 200 || preg_match('/[\r\n\0]/', $pass)) throw new RuntimeException('Invalid password.');
    $phrase = (string)($in['phrase'] ?? '') !== '' ? (string)$in['phrase'] : (string)$c['phrase'];
    if ((string)($in['phrase'] ?? '') !== '' && (strlen($phrase) < 12 || $phrase !== trim($phrase))) throw new RuntimeException('The passphrase must have at least 12 characters, and not start or end with a space.');
    $new = ['enabled' => !empty($in['enabled']), 'host' => $host, 'port' => $port, 'user' => $user, 'pass' => $pass, 'dir' => $dir,
            'keep' => max(1, min(365, (int)($in['keep'] ?? 14))), 'phrase' => $phrase];
    if ($new['enabled']) {
        if ($host === '' || $user === '' || $dir === '') throw new RuntimeException('Fill in the address, user and folder – or turn it off.');
        if (offsite_phrase($new) === '') throw new RuntimeException('Choose a passphrase – the copy is always encrypted.');
    }
    write_json(OFFSITE_FILE, $new);
    if (!$same) offsite_forget_host();
}
function offsite_forget_host(): void { @unlink(data_file('offsite_known_hosts')); }
/** Fingeravtrykket til vertsnøkkelen vi husker */
function offsite_hostkey(): string {
    foreach (file(data_file('offsite_known_hosts'), FILE_IGNORE_NEW_LINES) ?: [] as $l) {
        $p = explode(' ', $l);
        if (count($p) >= 3 && ($b = base64_decode($p[2], true))) return $p[1] . ' SHA256:' . rtrim(base64_encode(hash('sha256', $b, true)), '=');
    }
    return '';
}
function offsite_trigger(): void { @file_put_contents(data_file('offsite.trigger'), date('c') . "\n"); }
/** SSH-nøkkelen til portalen (lages av jobben), for servere uten passordinnlogging */
function offsite_pubkey(): string { return trim((string)@file_get_contents(data_file('offsite_key.pub'))); }

/** Kjør sftp-kommandoer. Kaster unntak med en forståelig feil. Bare CLI. */
function offsite_sftp(array $c, array $cmds, int $timeout = 900): string {
    $dir = data_file('tmp');
    if (!is_dir($dir)) mkdir($dir, 0700, true);
    $key = data_file('offsite_key');
    if (!is_file($key)) {
        run_parallel(['k' => ['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'linkportal@' . gethostname(), '-f', $key]], 1, 20);
        if (!is_file($key)) throw new RuntimeException('ssh-keygen is missing – run sudo ./install.sh again.');
    }
    $id = bin2hex(random_bytes(6)); $batch = "$dir/sftp-$id"; $ask = "$dir/ask-$id";
    file_put_contents($batch, implode("\n", $cmds) . "\n");
    // ssh spør et lite program om passordet; det leser bare miljøvariabelen, så passordet står aldri på kommandolinjen
    file_put_contents($ask, "#!/bin/sh\nprintf '%s\\n' \"\$LP_OFFSITE_PASS\"\n"); chmod($ask, 0700);
    putenv('LP_OFFSITE_PASS=' . $c['pass']); putenv("SSH_ASKPASS=$ask"); putenv('SSH_ASKPASS_REQUIRE=force'); putenv('DISPLAY=:0');
    $opt = ['BatchMode=no', 'StrictHostKeyChecking=accept-new', 'UserKnownHostsFile="' . data_file('offsite_known_hosts') . '"', 'GlobalKnownHostsFile=/dev/null', 'HashKnownHosts=no',
            'UpdateHostKeys=no', 'IdentityFile="' . $key . '"', 'IdentitiesOnly=yes', 'NumberOfPasswordPrompts=1', 'ConnectTimeout=15', 'ServerAliveInterval=20', 'ServerAliveCountMax=3',
            'PreferredAuthentications=' . ($c['pass'] !== '' ? 'publickey,password,keyboard-interactive' : 'publickey')];
    $cmd = ['sftp', '-F', '/dev/null', '-o', 'LogLevel=ERROR'];
    foreach ($opt as $o) array_push($cmd, '-o', $o);
    array_push($cmd, '-P', (string)$c['port'], '-b', $batch, $c['user'] . '@' . (str_contains($c['host'], ':') ? "[{$c['host']}]" : $c['host']));
    try { $r = run_parallel(['x' => $cmd], 1, $timeout)['x']; }
    finally { @unlink($batch); @unlink($ask); putenv('LP_OFFSITE_PASS'); putenv('SSH_ASKPASS'); putenv('SSH_ASKPASS_REQUIRE'); putenv('DISPLAY'); }
    if ($r['killed']) throw new RuntimeException("The transfer took more than $timeout seconds and was stopped.");
    if ($r['code'] === 0) return $r['out'];
    $e = trim($r['err']);
    if (str_contains($e, 'IDENTIFICATION HAS CHANGED') || str_contains($e, 'Host key verification failed')) throw new RuntimeException('The host key of the server has changed – nothing was sent. If you replaced or reinstalled it, forget the old key in Admin → Data.');
    if (preg_match('/Permission denied \((publickey|password|keyboard)/', $e)) throw new RuntimeException('The server refused the login – check the user and password, and that the user may use SFTP.');
    if (preg_match('/(Connection refused|Connection timed out|No route to host|Could not resolve hostname|Connection closed|Connection reset|Network is unreachable)/', $e, $m)) throw new RuntimeException("Could not connect to {$c['host']}:{$c['port']} – {$m[1]}. Is SFTP turned on?");
    if (preg_match('/(dest open|remote open|realpath|stat remote).*(Permission denied|No such file)/i', $e, $m) || preg_match("/(Couldn't|Can't).*(Permission denied|No such file)/i", $e, $m)) throw new RuntimeException("The folder “{$c['dir']}” cannot be used: " . ($m[2] === 'Permission denied' ? 'the user has no write access' : 'it does not exist and could not be created') . '. Write it as SFTP shows it, starting with the shared folder.');
    if ($e === 'could not start') throw new RuntimeException('sftp is missing – run sudo ./install.sh again.');
    $lines = array_values(array_filter(array_map('trim', explode("\n", $e)), fn($l) => $l !== '' && !str_starts_with($l, 'Warning: Permanently added')));
    throw new RuntimeException('SFTP: ' . str_cut(end($lines) ?: 'exit code ' . $r['code'], 200));
}

/** Motstykket til fullbk_encrypt(), også strømmet i biter */
function offsite_decrypt(string $in, string $out, string $pass): void {
    $fi = fopen($in, 'rb'); $fo = fopen($out, 'xb');
    if (!$fi || !$fo) throw new RuntimeException('Could not open the backup for testing.');
    try {
        $head = (string)fread($fi, 16);
        if (strlen($head) !== 16 || !str_starts_with($head, 'Salted__')) throw new RuntimeException('The copy is not a valid encrypted backup.');
        $km = hash_pbkdf2('sha256', $pass, substr($head, 8), FULLBK_ITER, 48, true);
        $key = substr($km, 0, 32); $iv = substr($km, 32, 16); $prev = null;
        while (true) {
            $ct = (string)stream_get_contents($fi, FULLBK_CHUNK);
            if ($ct === '') break;
            if (strlen($ct) % 16) throw new RuntimeException('The copy is cut off.');
            $pt = openssl_decrypt($ct, 'aes-256-cbc', $key, OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING, $iv);
            if ($pt === false) throw new RuntimeException('Could not decrypt the copy.');
            $iv = substr($ct, -16);
            if ($prev !== null) fwrite($fo, $prev);
            $prev = $pt;
        }
        $pad = $prev === null || $prev === '' ? 0 : ord($prev[-1]);
        if ($pad < 1 || $pad > 16 || substr($prev, -$pad) !== str_repeat(chr($pad), $pad)) throw new RuntimeException('The passphrase does not fit the copy, or it is damaged.');
        fwrite($fo, substr($prev, 0, -$pad));
    } finally { fclose($fi); fclose($fo); }
}

/** Pakk ut og sjekk at innholdet kan brukes: manifest, all JSON kan leses, databasene er hele. Returnerer antall filer. */
function offsite_check(string $tgz, string $work): int {
    try { $ph = new PharData($tgz); mkdir($work, 0700); $ph->extractTo($work, null, true); unset($ph); }
    catch (Throwable $e) { throw new RuntimeException('The copy could not be unpacked: ' . $e->getMessage()); }
    if (!is_array(json_decode((string)@file_get_contents("$work/manifest.json"), true))) throw new RuntimeException('The copy has no valid manifest.json.');
    $n = 0;
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS)) as $f) {
        if (!$f->isFile()) continue;
        $n++; $p = $f->getPathname(); $rel = substr($p, strlen($work) + 1);
        if (dirname($rel) === '.' && str_ends_with($rel, '.json') && json_decode((string)file_get_contents($p)) === null && json_last_error() !== JSON_ERROR_NONE) throw new RuntimeException("$rel in the copy cannot be read.");
        if (preg_match('/\.(db|sqlite)$/', $rel) && class_exists('PDO')) {
            $db = new PDO('sqlite:' . $p, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            if ($db->query('PRAGMA integrity_check')->fetchColumn() !== 'ok') throw new RuntimeException("The database $rel in the copy is damaged.");
        }
    }
    return $n;
}
function offsite_rm(string $dir): void {
    if (!is_dir($dir)) { @unlink($dir); return; }
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $f) $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
    @rmdir($dir);
}

/** Send siste backup, les den tilbake og test den, og rydd bort de eldste. Skriver OFFSITE_STATE. */
function offsite_run(): array {
    $c = offsite_conf(); $t0 = microtime(true);
    $work = data_file('tmp') . '/offsite-' . bin2hex(random_bytes(6));
    @mkdir(data_file('tmp'), 0700, true); mkdir($work, 0700);
    try {
        $phrase = offsite_phrase($c);
        if ($c['host'] === '' || $c['user'] === '' || $c['dir'] === '' || $phrase === '') throw new RuntimeException('Not completely set up.');
        // Siste automatiske backup hvis den er fersk, ellers en ny
        $last = fullbk_list()[0] ?? null;
        if ($last && $last['mtime'] > time() - 20 * 3600) {
            $src = fullbk_conf()['dir'] . '/' . $last['file']; $name = $last['file'];
            if (!$last['enc']) { $name .= '.enc'; fullbk_encrypt($src, "$work/$name", $phrase); $src = "$work/$name"; }
        } else { $src = fullbk_build($phrase, $work); $name = basename($src); }
        if (!preg_match(OFFSITE_RE, $name)) throw new RuntimeException('Unexpected file name: ' . $name);
        // Opp under midlertidig navn, og så riktig navn: en avbrutt overføring ser aldri ut som en ferdig backup
        $q = fn(string $s) => '"' . $s . '"'; $dir = $c['dir'];
        offsite_sftp($c, ['-mkdir ' . $q($dir), 'cd ' . $q($dir), '-rm ' . $q("$name.part"), 'put ' . $q($src) . ' ' . $q("$name.part"), '-rm ' . $q($name), 'rename ' . $q("$name.part") . ' ' . $q($name)]);
        $back = "$work/back.tar.gz.enc";
        offsite_sftp($c, ['cd ' . $q($dir), 'get ' . $q($name) . ' ' . $q($back)]);
        if (!is_file($back) || !hash_equals((string)hash_file('sha256', $src), (string)hash_file('sha256', $back))) throw new RuntimeException('The copy on the server is not the same as the one that was sent.');
        offsite_decrypt($back, "$work/back.tar.gz", $phrase);
        $files = offsite_check("$work/back.tar.gz", "$work/x");
        // Rydd: bare våre egne filnavn, eldste først
        $ls = offsite_sftp($c, ['cd ' . $q($dir), 'ls -1']);
        $all = array_values(array_filter(array_map(fn($l) => basename(trim($l)), explode("\n", $ls)), fn($l) => (bool)preg_match(OFFSITE_RE, $l)));
        rsort($all);
        $old = array_slice($all, (int)$c['keep']);
        // … og rester etter overføringer som ble avbrutt
        $part = array_filter(array_map(fn($l) => basename(trim($l)), explode("\n", $ls)), fn($l) => str_ends_with($l, '.part') && preg_match(OFFSITE_RE, substr($l, 0, -5)));
        if ($old || $part) offsite_sftp($c, array_merge(['cd ' . $q($dir)], array_map(fn($f) => '-rm ' . $q($f), array_merge($old, array_values($part)))));
        $st = ['t' => time(), 'ok' => true, 'msg' => '', 'file' => $name, 'size' => (int)filesize($src), 'files' => $files, 'copies' => count($all) - count($old), 'sec' => round(microtime(true) - $t0, 1), 'last_ok' => time()];
        lplog('system', 'ok', "Off-site backup: $name sent to {$c['host']} and tested ($files files)");
    } catch (Throwable $e) {
        $st = ['t' => time(), 'ok' => false, 'msg' => $e->getMessage()] + offsite_state();
        lplog('system', 'err', 'Off-site backup failed: ' . $e->getMessage());
    } finally { offsite_rm($work); }
    write_json(OFFSITE_STATE, $st);
    return $st;
}
