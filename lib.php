<?php
// Link Portal – felles funksjoner: sikkerhetsheadere, datafiler, tekster, admin-innlogging og layout
declare(strict_types=1);

$cfg = require __DIR__ . '/config.php';

const ADMIN_IDLE_SECONDS = 7200;   // admin logges ut etter 2 t uten aktivitet
const BACKUP_KEEP        = 10;     // antall backups per datafil
const LOGIN_MAX_FAILS    = 5;      // maks feilede innlogginger per IP …
const LOGIN_WINDOW       = 900;    // … per 15 min

if (PHP_SAPI !== 'cli') {
    // Streng CSP: alt JavaScript og CSS ligger i egne filer, ingen inline-skript eller -stil
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'");
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: same-origin');
    header_remove('X-Powered-By');
}

function cfg(string $k, $default = null) { global $cfg; return $cfg[$k] ?? $default; }
function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

// ---------------------------------------------------------------------
//  Datafiler (JSON i datamappen, utenfor webroot)
// ---------------------------------------------------------------------

function data_dir(): string {
    $d = rtrim((string)cfg('data_dir'), '/');
    if (!is_dir($d)) @mkdir($d, 0750, true);
    return $d;
}
function data_file(string $name): string { return data_dir() . '/' . $name; }

function read_json(string $name, $default = []) {
    $f = data_file($name);
    if (!is_file($f)) return $default;
    $d = json_decode((string)@file_get_contents($f), true);
    return is_array($d) ? $d : $default;
}

/** Kjør $fn med eksklusiv lås på datamappen. Kan nøstes (låsen tas bare én gang per prosess). */
function with_lock(callable $fn) {
    static $depth = 0, $lock = null;
    if ($depth === 0) { $lock = @fopen(data_file('.lock'), 'c'); if ($lock) flock($lock, LOCK_EX); }
    $depth++;
    try { return $fn(); }
    finally { if (--$depth === 0 && $lock) { flock($lock, LOCK_UN); fclose($lock); $lock = null; } }
}

/** Les–endre–skriv under én lås, så to samtidige endringer ikke overskriver hverandre */
function update_json(string $name, callable $fn, bool $backup = false): array {
    return with_lock(function () use ($name, $fn, $backup) {
        $data = $fn(json_recover($name) ?? read_json($name, []));
        write_json($name, $data, $backup);
        return $data;
    });
}

/** Datafiler med passord, nøkler eller tokens: bare portalens egen bruker kan lese dem */
const SECRET_JSON = ['fortigate.json', 'unifi.json', 'meraki.json', 'snmphosts.json', 'mail.json', 'nvd.json', 'agents.json', 'push.json', 'offsite.json'];

/**
 * Er filen ødelagt (tom eller ugyldig JSON), må den ikke bare overskrives: den legges til side som
 * <fil>.broken-<tid>, og siste gyldige backup brukes hvis det finnes en. null = filen er i orden eller finnes ikke.
 */
function json_recover(string $name): ?array {
    $file = data_file($name);
    if (!is_file($file)) return null;
    $raw = @file_get_contents($file);
    if ($raw === false) throw new RuntimeException('Could not read ' . $name . ' – nothing was changed');
    if (is_array(json_decode($raw, true))) return null;
    if ($raw !== '') {
        $keep = $file . '.broken-' . date('Ymd-His');
        if (@copy($file, $keep)) @chmod($keep, 0600);
        $old = glob($file . '.broken-*') ?: []; sort($old);
        foreach (array_slice($old, 0, -3) as $f) @unlink($f);
    }
    $data = []; $from = '';
    foreach (list_backups($name) as $f) {
        $d = json_decode((string)@file_get_contents($f), true);
        if (is_array($d)) { $data = $d; $from = basename($f); break; }
    }
    lplog('system', 'err', "$name was damaged" . ($raw !== '' ? ' and is kept as ' . basename($keep) : ' (empty)') . ($from !== '' ? " – restored from $from" : ' – started with an empty one'));
    return $data;
}

/** Versjon av en datafil (brukes til å oppdage at lenkene er endret i en annen fane) */
function json_rev(string $name): string {
    $f = data_file($name);
    return is_file($f) ? substr(sha1((string)@file_get_contents($f)), 0, 16) : '';
}

/** Skriver atomisk (tmp + rename) under lås. Med $backup tas en kopi av forrige versjon først. */
function write_json(string $name, array $data, bool $backup = false): void {
    with_lock(function () use ($name, $data, $backup) {
        $file = data_file($name);
        // Lag teksten først: kan den ikke lages, skal den gamle filen stå urørt (ugyldige tegn erstattes)
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        if ($json === false) throw new RuntimeException("Could not save $name: " . json_last_error_msg() . ' – nothing was changed');
        if ($backup && is_file($file) && filesize($file) > 0) {
            $dir = data_file('backups');
            if (is_dir($dir) || @mkdir($dir, 0750)) {
                $base = basename($name, '.json');
                @copy($file, sprintf('%s/%s-%s.json', $dir, $base, date('Ymd-His')));
                $old = glob("$dir/$base-*.json") ?: [];
                sort($old);
                foreach (array_slice($old, 0, max(0, count($old) - BACKUP_KEEP)) as $f) @unlink($f);
            }
        }
        $tmp = $file . '.tmp.' . getmypid();
        // Rettighetene settes før filen får sitt navn, så hemmeligheter aldri er lesbare for andre
        if (@file_put_contents($tmp, $json) !== strlen($json) || !@chmod($tmp, in_array($name, SECRET_JSON, true) ? 0600 : 0640) || !@rename($tmp, $file)) {
            @unlink($tmp);
            throw new RuntimeException('Could not write ' . $name . ' – check the permissions on ' . data_dir());
        }
    });
    if ($name === 'settings.json') settings(true);
}

/** Backup-filer for en datafil, nyeste først */
function list_backups(string $name): array {
    $base = basename($name, '.json');
    $files = glob(data_file('backups') . "/$base-*.json") ?: [];
    rsort($files);
    return $files;
}

// ---------------------------------------------------------------------
//  Lenker
// ---------------------------------------------------------------------

function is_list_array(array $a): bool { return $a === [] || array_keys($a) === range(0, count($a) - 1); }

/** Godtar både dagens format {links:[…]} og eldre filer (ren liste) */
function load_links(): array {
    $d = read_json('links.json', []);
    if (isset($d['links']) && is_array($d['links'])) $d = $d['links'];
    if (!is_list_array($d)) return [];
    return array_values(array_filter($d, 'is_array'));
}

// Sjekker om hostnavnet matcher SAN/CN (inkl. wildcard *.domene.no)
function cert_name_match(string $host, array $names): bool {
    $h = strtolower($host);
    foreach ($names as $n) {
        $n = strtolower($n);
        if ($n === $h) return true;
        if (strpos($n, '*.') === 0) {
            $suffix = substr($n, 1);
            if (strlen($h) > strlen($suffix) && substr($h, -strlen($suffix)) === $suffix
                && strpos(substr($h, 0, -strlen($suffix)), '.') === false) return true;
        }
    }
    return false;
}

/** Kutter en UTF-8-streng til maks $max tegn (uten å kreve mbstring) */
function str_cut(string $s, int $max): string {
    return preg_match('/^.{0,' . $max . '}/us', $s, $m) ? $m[0] : substr($s, 0, $max);
}

/** Rydder én lenke: bare kjente felt, strenger, fornuftig lengde */
function clean_link(array $l): ?array {
    $s = fn($k, $max) => str_cut(trim(is_scalar($l[$k] ?? null) ? (string)$l[$k] : ''), $max);
    $out = [
        'id'       => $s('id', 40) ?: bin2hex(random_bytes(6)),   // unik også når mange lenker importeres samtidig
        'client'   => $s('client', 120),
        'title'    => $s('title', 200),
        'url'      => $s('url', 2000),
        'category' => $s('category', 80),
    ];
    if (!empty($l['fav'])) $out['fav'] = true;
    $chk = strtolower($s('check', 10));
    if (in_array($chk, ['ping', 'tcp', 'http', 'https', 'none'], true)) {
        $out['check'] = $chk;
        if (in_array($chk, ['tcp', 'http', 'https'], true)) {
            $cp = (int)($l['check_port'] ?? 0);
            if ($cp >= 1 && $cp <= 65535) $out['check_port'] = $cp;
        }
    }
    return ($out['title'] === '' || $out['url'] === '') ? null : $out;
}

// ---------------------------------------------------------------------
//  Innstillinger og tekster
// ---------------------------------------------------------------------

function settings(bool $reload = false): array {
    static $s = null;
    if ($s === null || $reload) $s = read_json('settings.json', []);
    return $s;
}
function setting(string $k, $default = null) { return settings()[$k] ?? $default; }

/** Forsidens widget-oppsett: rekkefølge, bredde (2–12 av 12 kolonner), høyde (px eller auto), kompakt og skjult. null = standardoppsett. */
const FRONT_PARTS = ['att', 'btn', 'ql', 'cards'];
/** Forsiden: items = kortene (null = standard), front = rekkefølgen på delene, hva som er skjult, og hurtigknappene (nøkler fra hurtigsøket). */
function dash_clean($in): ?array {
    if (!is_array($in) || (!is_array($in['items'] ?? null) && !is_array($in['front'] ?? null))) return null;
    $out = []; $seen = [];
    foreach (array_slice((array)($in['items'] ?? []), 0, 300) as $it) {
        if (!is_array($it) || !is_string($it['id'] ?? null)) continue;
        $id = str_cut(trim($it['id']), 160);
        if ($id === '' || isset($seen[$id]) || !preg_match('/^(fgt|unifi|meraki|snmp|grp|status|vpn)(:|$)/', $id)) continue;
        $seen[$id] = true;
        $w = (int)($it['w'] ?? 6);
        $hgt = isset($it['hgt']) && $it['hgt'] !== null ? max(80, min(2000, (int)$it['hgt'])) : null;
        $out[] = ['id' => $id, 'w' => $w >= 2 && $w <= 12 ? $w : 6, 'c' => !empty($it['c']), 'h' => !empty($it['h']), 'hgt' => $hgt];
    }
    $r = ['items' => is_array($in['items'] ?? null) ? $out : null];
    if (is_array($f = $in['front'] ?? null)) {
        $parts = fn($l) => array_values(array_unique(array_intersect(array_filter((array)$l, 'is_string'), FRONT_PARTS)));
        $order = $parts($f['order'] ?? []);
        $r['front'] = ['order' => array_merge($order, array_values(array_diff(FRONT_PARTS, $order))), 'off' => array_values(array_diff($parts($f['off'] ?? []), ['cards']))];
        if (is_array($f['btn'] ?? null)) $r['front']['btn'] = array_slice(array_values(array_unique(array_filter($f['btn'],
            fn($k) => is_string($k) && strlen($k) <= 200 && preg_match('/^(p|s|a|tool|ag|do|fl|mon|web|ln|site):[^\x00-\x1f<>"]*$/', $k)))), 0, 12);
    }
    return $r;
}
function save_settings(array $changes): void {
    update_json('settings.json', fn($s) => array_merge($s, $changes));
}

/** Alle tekster på forsiden som kan endres i admin, gruppert. Nøkkel => standardtekst (forsiden er kun på engelsk). */
function label_groups(): array {
    return [
        'Menu and top bar' => [
            'nav.links'        => 'Links',
            'nav.monitor'      => 'Monitor',
            'nav.tools'        => 'Tools',
            'top.locked'       => 'Locked – unlock to edit links',
            'top.unlocked'     => 'Unlocked – lock again',
            'top.status'       => 'Live status on the links',
            'top.theme'        => 'Toggle light/dark',
            'top.admin'        => 'Admin',
        ],
        'Links' => [
            'links.search'     => 'Search links …',
            'links.add'        => 'New link',
            'links.empty'      => 'No links yet. Unlock and press “New link”.',
            'links.nohits'     => 'No links match the search.',
            'links.group'      => 'Internal',
            'links.copy'       => 'Copy address',
            'links.edit'       => 'Edit',
            'links.delete'     => 'Delete',
            'links.confirm'    => 'Delete “{title}”?',
            'modal.add'        => 'New link',
            'modal.edit'       => 'Edit link',
            'field.client'     => 'Customer / site',
            'field.title'      => 'Title',
            'field.url'        => 'URL / target',
            'field.category'   => 'Category',
            'btn.save'         => 'Save',
            'btn.cancel'       => 'Cancel',
        ],
        'Front page: status and firewalls' => [
            'dash.edit'        => 'Customize',
            'dash.done'        => 'Done',
            'dash.reset'       => 'Reset',
            'dash.hidden'      => 'Hidden widgets',
            'dash.hint'        => 'Drag the cards to move them. Choose width, compact view or hide.',
            'status.title'     => 'Services',
            'kpi.up'           => 'Up',
            'kpi.warn'         => 'Service down',
            'kpi.warn_sub'     => 'host answers ping',
            'kpi.down'         => 'Fully down',
            'kpi.down_sub'     => 'click to filter',
            'kpi.lat'          => 'Response time',
            'kpi.filter'       => 'Filter',
            'fgt.sessions'     => 'Sessions',
            'fgt.traffic'      => 'Traffic',
            'fgt.offline'      => 'Not responding to SNMP',
            'vuln.none'        => 'No findings',
            'vuln.never'       => 'Not scanned yet',
            'cmd.placeholder'  => 'Search machines, links, IPs, pages or actions …',
        ],
        'Monitor' => [
            'mon.status'       => 'Status',
            'mon.latency'      => 'Response time',
            'mon.name'         => 'Service',
            'mon.target'       => 'Target',
            'mon.uptime'       => 'Uptime',
            'mon.since'        => 'Since',
            'mon.empty'        => 'No checks yet. Links are monitored automatically – add services from the network scan under Manage.',
        ],
        'Tools – menu and descriptions' => [
            'tools.find'       => 'Find tool …',
            'tools.g.net'      => 'Network',
            'tools.g.calc'     => 'Calculators',
            'tools.g.mail'     => 'E-mail and certificates',
            'tools.g.other'    => 'Other',
            'tools.diff'       => 'Config-diff',
            'tools.d.scan'     => 'Open TCP ports on a host or network',
            'tools.d.ping'     => 'Response time, packet loss and jitter',
            'tools.d.agent'    => 'Test the network from a machine with an agent',
            'tools.d.dns'      => 'Look up A, MX, TXT, PTR …',
            'tools.d.vlsm'     => 'Subnets, splitting and addresses',
            'tools.d.agg'      => 'Which network an IP is in, and summarisation',
            'tools.d.mask'     => 'Mask, wildcard, Cisco ACL and FortiGate',
            'tools.d.mac'      => 'Format MAC addresses and find the vendor',
            'tools.d.mail'     => 'MX, SPF, DMARC and DKIM for a domain',
            'tools.d.ssl'      => 'Certificate, chain and expiry for one host',
            'tools.d.sslall'   => 'Expiry for all HTTPS links',
            'tools.d.pw'       => 'Passwords and WPA keys',
            'tools.d.diff'     => 'Compare two configurations (FortiOS filter)',
        ],
        'Calculators' => [
            'calc.vlsm'        => 'VLSM',
            'calc.agg'         => 'IP lookup and summarisation',
            'calc.mask'        => 'Mask / wildcard / ACL',
            'calc.mac'         => 'MAC addresses',
            'calc.pw'          => 'Password / PSK',
        ],
        'Tools' => [
            'tools.scan'       => 'Port scanner',
            'tools.ping'       => 'Ping',
            'tools.agent'      => 'Ping & traceroute via agent',
            'tools.dns'        => 'DNS lookup',
            'tools.mail'       => 'E-mail check',
            'tools.ssl'        => 'SSL check',
            'tools.sslall'     => 'SSL overview',
            'btn.scan'         => 'Scan',
            'btn.ping'         => 'Ping',
            'btn.dns'          => 'Look up',
            'btn.mail'         => 'Check domain',
            'btn.ssl'          => 'Check certificate',
            'btn.sslall'       => 'Check all HTTPS links',
        ],
        'Diff' => [
            'diff.before'      => 'Before',
            'diff.after'       => 'After',
            'diff.ws'          => 'Ignore whitespace',
            'diff.forti'       => 'Ignore FortiOS noise (header, uuid, ENC)',
            'diff.fold'        => 'Hide unchanged lines',
            'btn.compare'      => 'Compare',
            'btn.swap'         => 'Swap',
            'btn.patch'        => 'Copy unified diff',
            'btn.clear'        => 'Clear',
        ],
    ];
}
function label_defaults(): array { return array_merge(...array_values(label_groups())); }
function labels(): array {
    $over = setting('labels', []);
    $out = [];
    foreach (label_defaults() as $k => $v) $out[$k] = (is_array($over) && isset($over[$k]) && $over[$k] !== '') ? (string)$over[$k] : $v;
    return $out;
}
function t(string $k): string { static $l = null; $l ??= labels(); return $l[$k] ?? $k; }

function site_title(): string { return (string)setting('site_title', 'Link Portal') ?: 'Link Portal'; }

// ---------------------------------------------------------------------
//  Admin: session, CSRF, innloggingssperre
// ---------------------------------------------------------------------

function admin_session_start(): void {
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_name($https ? '__Host-linkportal' : 'linkportal');
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Strict']);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    $sess = data_file('sessions');
    if ((is_dir($sess) || @mkdir($sess, 0700)) && is_writable($sess)) session_save_path($sess);
    session_start();
    if (!empty($_SESSION['admin']) && time() - ($_SESSION['last'] ?? 0) > ADMIN_IDLE_SECONDS) unset($_SESSION['admin']);
    $_SESSION['last'] = time();
}
function admin_session_active(): bool {
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $name = $https ? '__Host-linkportal' : 'linkportal';
    if (empty($_COOKIE[$name])) return false;
    admin_session_start();
    return !empty($_SESSION['admin']);
}

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
    return $_SESSION['csrf'];
}
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">'; }
function csrf_check(): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) { http_response_code(400); exit('Invalid form (CSRF). Reload the page.'); }
}
function flash(?string $msg = null, string $type = 'ok') {
    if ($msg !== null) { $_SESSION['flash'][] = [$type, $msg]; $GLOBALS['LP_LAST_FLASH'] = [$type, $msg]; return null; }
    $f = $_SESSION['flash'] ?? []; unset($_SESSION['flash']); return $f;
}

// ---------------------------------------------------------------------
//  Systemlogg: endringer i admin og meldinger fra jobbene (skann, agenter, FortiGate, sikkerhet …)
//  Én JSON-linje per hendelse i <data>/log/ÅÅÅÅMMDD.jsonl. Skanneren skriver i sin egen mappe.
// ---------------------------------------------------------------------
const LOG_KEEP_DAYS = 30;
const LOG_SOURCES = ['admin' => 'Admin', 'sikkerhet' => 'Security', 'skann' => 'Network scan', 'agent' => 'Agents',
                     'fortigate' => 'FortiGate', 'unifi' => 'UniFi', 'meraki' => 'Meraki', 'snmp' => 'Synology & Proxmox', 'monitor' => 'Monitoring', 'dns' => 'DNS', 'system' => 'System'];
const LOG_LEVELS = ['info' => 'Info', 'ok' => 'OK', 'warn' => 'Warning', 'err' => 'Error'];

/**
 * Kjør kommandoer parallelt som egne prosesser (bare CLI – PHP-FPM har proc_open slått av).
 * $jobs: [nøkkel => argv-liste]. Maks $max samtidig; det som ikke er ferdig innen $deadline sekunder, avsluttes.
 * Returnerer [nøkkel => ['code' => int|null, 'out' => string, 'err' => string, 'ms' => int, 'killed' => bool]].
 */
function run_parallel(array $jobs, int $max = 8, int $deadline = 50): array {
    $res = []; $run = []; $queue = $jobs; $end = microtime(true) + $deadline;
    $start = function ($key, array $cmd) use (&$run, &$res) {
        $p = @proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($p)) { $res[$key] = ['code' => null, 'out' => '', 'err' => 'could not start', 'ms' => 0, 'killed' => false]; return; }
        stream_set_blocking($pipes[1], false); stream_set_blocking($pipes[2], false);
        $run[$key] = ['p' => $p, 'pipes' => $pipes, 'out' => '', 'err' => '', 't' => microtime(true)];
    };
    while ($queue || $run) {
        while ($queue && count($run) < $max) { $k = array_key_first($queue); $start($k, $queue[$k]); unset($queue[$k]); }
        if (!$run) break;
        $r = [];
        foreach ($run as $j) { $r[] = $j['pipes'][1]; $r[] = $j['pipes'][2]; }
        $w = $e = null;
        @stream_select($r, $w, $e, 0, 200000);
        foreach ($run as $k => &$j) {
            $j['out'] .= (string)stream_get_contents($j['pipes'][1]);
            $j['err'] .= (string)stream_get_contents($j['pipes'][2]);
            $st = proc_get_status($j['p']);
            $late = microtime(true) > $end;
            if ($st['running'] && !$late) continue;
            if ($st['running']) { proc_terminate($j['p'], 15); usleep(200000); if (proc_get_status($j['p'])['running']) proc_terminate($j['p'], 9); }
            $j['out'] .= (string)stream_get_contents($j['pipes'][1]);
            $j['err'] .= (string)stream_get_contents($j['pipes'][2]);
            fclose($j['pipes'][1]); fclose($j['pipes'][2]);
            proc_close($j['p']);
            $res[$k] = ['code' => $st['running'] ? null : (int)$st['exitcode'], 'out' => substr($j['out'], 0, 65536), 'err' => substr($j['err'], 0, 65536),
                        'ms' => (int)((microtime(true) - $j['t']) * 1000), 'killed' => $st['running']];
            unset($run[$k]);
        }
        unset($j);
        if (microtime(true) > $end) foreach ($queue as $k => $_) { $res[$k] = ['code' => null, 'out' => '', 'err' => 'not started – out of time', 'ms' => 0, 'killed' => true]; unset($queue[$k]); }
    }
    return $res;
}

/** Skriv en linje til systemloggen. Kaster aldri – logging skal ikke kunne stoppe noe. */
function lplog(string $src, string $lvl, string $msg, array $ctx = [], ?string $dir = null): void {
    try {
        $dir ??= data_file('log');
        if (!is_dir($dir)) @mkdir($dir, 0750, true);
        $e = ['t' => time(), 'lvl' => isset(LOG_LEVELS[$lvl]) ? $lvl : 'info', 'src' => $src, 'msg' => str_cut(preg_replace('/[\x00-\x1f]+/', ' ', $msg) ?? '', 600)];
        $ctx = array_filter($ctx, fn($v) => $v !== null && $v !== '' && $v !== []);
        if ($ctx) $e['ctx'] = array_map(fn($v) => is_scalar($v) ? str_cut((string)$v, 300) : $v, $ctx);
        if (PHP_SAPI !== 'cli' && isset($_SERVER['REMOTE_ADDR'])) $e['ip'] = (string)$_SERVER['REMOTE_ADDR'];
        if (($u = web_user()) !== '') $e['user'] = $u;
        $f = $dir . '/' . date('Ymd') . '.jsonl';
        $new = !is_file($f);
        @file_put_contents($f, json_encode($e, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
        if ($new) {   // ny dag: rydd bort gamle filer
            @chmod($f, 0640);
            foreach (glob($dir . '/*.jsonl') ?: [] as $old) if (basename($old, '.jsonl') < date('Ymd', time() - LOG_KEEP_DAYS * 86400)) @unlink($old);
        }
    } catch (Throwable) { }
}

/** Som lplog, men høyst én gang per $key per $sec sekunder (f.eks. en agent som avvises hvert minutt) */
function lplog_throttled(string $key, int $sec, string $src, string $lvl, string $msg, array $ctx = []): void {
    try {
        $f = data_file('log/throttle.json');
        $t = is_file($f) ? (json_decode((string)file_get_contents($f), true) ?: []) : [];
        if (($t[$key] ?? 0) > time() - $sec) return;
        $t[$key] = time();
        $t = array_filter($t, fn($ts) => $ts > time() - 86400);
        if (!is_dir(dirname($f))) @mkdir(dirname($f), 0750, true);
        @file_put_contents($f, json_encode($t), LOCK_EX);
        lplog($src, $lvl, $msg, $ctx);
    } catch (Throwable) { }
}

/** Mapper som leses av loggvisningen (portalens egen + skannerens) */
function lplog_dirs(): array {
    $d = [data_file('log')];
    if (function_exists('scan_enabled') && scan_enabled()) $d[] = scan_dir() . '/log';
    return $d;
}

/**
 * Les loggen, nyeste først. $f: src, lvl (warn = advarsler og feil, err = bare feil), q (fritekst), since, until.
 */
function lplog_read(array $f = [], int $max = 500): array {
    $since = (int)($f['since'] ?? time() - 86400);
    $until = (int)($f['until'] ?? PHP_INT_MAX);
    $out = [];
    $days = [];
    for ($t = time(); $t >= $since - 86400; $t -= 86400) $days[] = date('Ymd', $t);
    foreach ($days as $day) {
        foreach (lplog_dirs() as $dir) {
            $file = "$dir/$day.jsonl";
            if (!is_readable($file)) continue;
            foreach (array_reverse(file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) as $l) {
                $e = json_decode($l, true);
                if (!is_array($e) || ($e['t'] ?? 0) < $since || $e['t'] > $until) continue;
                if (!empty($f['src']) && $e['src'] !== $f['src']) continue;
                if (($f['lvl'] ?? '') === 'warn' && !in_array($e['lvl'], ['warn', 'err'], true)) continue;
                if (($f['lvl'] ?? '') === 'err' && $e['lvl'] !== 'err') continue;
                if (!empty($f['q']) && !str_contains(mb_strtolower($e['msg'] . ' ' . json_encode($e['ctx'] ?? [], JSON_UNESCAPED_UNICODE)), mb_strtolower((string)$f['q']))) continue;
                $out[] = $e;
            }
        }
        if (count($out) >= $max * 2) break;
    }
    usort($out, fn($a, $b) => $b['t'] <=> $a['t']);
    return array_slice($out, 0, $max);
}

/** Hva en handling i admin/sikkerhet heter i loggen */
const LOG_ACTIONS = [
    'labels_save' => 'Texts saved', 'labels_reset' => 'Texts reset', 'settings_save' => 'Settings saved', 'password_change' => 'Admin password changed',
    'export' => 'Links exported', 'import' => 'Links imported', 'restore' => 'Restored from backup', 'oui_update' => 'MAC vendor list updated',
    'dns_zone_add' => 'DNS zone added', 'dns_zone_delete' => 'DNS zone deleted', 'dns_rec_add' => 'DNS record added', 'dns_rec_delete' => 'DNS record deleted', 'dns_test' => 'DNS lookup tested',
    'fgt_save' => 'FortiGate saved', 'fgt_delete' => 'FortiGate deleted', 'fgt_test' => 'FortiGate tested', 'sl_test' => 'Starlink tested', 'fgt_settings' => 'FortiGate settings saved',
    'scan_target_add' => 'Scan target added', 'scan_target_toggle' => 'Scan target toggled', 'scan_target_delete' => 'Scan target removed', 'scan_schedule' => 'Scan schedule saved',
    'scan_now' => 'Scan started manually', 'scan_stop' => 'Scan stopped', 'device_name' => 'Device name set',
    'accept' => 'Finding accepted', 'unaccept' => 'Acceptance removed', 'f_bulk' => 'Findings accepted/reopened', 'f_note' => 'Note/owner on finding',
    'asset_save' => 'Device saved', 'asset_delete' => 'Device removed',
    'agent_rename' => 'Agent renamed', 'agent_delete' => 'Agent deleted', 'agent_pull_add' => 'Agent added (the portal connects)', 'agent_pull_save' => 'Agent address changed', 'agent_pull_renew' => 'New install file for agent', 'agent_pull_file' => 'Install file for agent downloaded', 'agent_pull_test' => 'Connection to agent tested', 'agent_action' => 'Action ordered on agent', 'agent_mute' => 'Health warning ignored/shown', 'agent_check' => '“Check now” on agent', 'agent_allow' => 'Allowed networks for agents changed', 'agent_rotate' => 'New enrolment key for agents',
    'sla_save' => 'Deadlines saved', 'notify_save' => 'Notifications saved', 'notify_test' => 'Test notification sent', 'feeds_save' => 'KEV/EPSS options saved', 'feeds_now' => 'KEV/EPSS fetched manually',
    'sync_now' => 'Security synced manually', 'customer_add' => 'Customer added', 'customer_delete' => 'Customer removed', 'site_add' => 'Site added', 'site_save' => 'Site saved', 'site_delete' => 'Site removed',
    'news_seen' => "What's new read",
    'mon_add' => 'Check added', 'mon_save' => 'Check changed', 'mon_toggle' => 'Check toggled', 'mon_delete' => 'Check deleted',
    'unifi_save' => 'UniFi controller saved', 'unifi_delete' => 'UniFi controller removed', 'unifi_test' => 'UniFi controller tested', 'unifi_settings' => 'UniFi settings saved',
    'meraki_save' => 'Meraki account saved', 'meraki_delete' => 'Meraki account removed', 'meraki_test' => 'Meraki account tested', 'meraki_settings' => 'Meraki settings saved',
    'vendor_save' => 'Vendor vulnerability settings saved', 'vendor_now' => 'Vendor vulnerabilities checked manually', 'mail_save' => 'E-mail settings saved', 'mail_test' => 'Test e-mail sent',
    'web_save' => 'Web services to check saved', 'web_now' => 'Web services checked manually', 'web_srv' => 'Server type saved',
    'wt_set' => 'Web traffic turned on/off', 'wt_forget' => 'Web traffic numbers deleted', 'wt_save' => 'Web traffic settings saved', 'wt_geo' => 'Country database updated',
    'mon_maint_add' => 'Maintenance window added', 'mon_maint_delete' => 'Maintenance window removed',
    'mon_pick' => 'Services from the network scan added to monitoring', 'mon_settings' => 'Monitoring settings saved', 'mon_run' => 'Monitoring run manually',
];
/** Logg en handling fra et skjema. Bare trygge felt tas med – aldri passord, nøkler eller notater i sin helhet. */
function lplog_action(string $src, string $a, ?Throwable $err = null): void {
    if (in_array($a, ['news_seen', 'login', 'logout'], true)) return;
    $ctx = [];
    foreach (['name' => 'name', 'cidr' => 'net', 'ip' => 'ip', 'id' => 'id', 'z' => 'zone', 'host' => 'host', 'mode' => 'mode', 'op' => 'op', 'reason' => 'reason', 'until' => 'days'] as $k => $lbl)
        if (isset($_POST[$k]) && is_scalar($_POST[$k]) && $_POST[$k] !== '') $ctx[$lbl] = str_cut((string)$_POST[$k], 80);
    if (isset($_POST['fids']) && is_array($_POST['fids'])) $ctx['count'] = count($_POST['fids']);
    $last = $GLOBALS['LP_LAST_FLASH'] ?? null;
    if ($err) lplog($src, 'warn', (LOG_ACTIONS[$a] ?? $a) . ' failed: ' . $err->getMessage(), $ctx);
    else lplog($src, 'ok', (LOG_ACTIONS[$a] ?? $a) . ($last && $last[0] === 'ok' && strlen($last[1]) < 200 ? ' – ' . $last[1] : ''), $ctx);
}

/** Filter for loggvisningen fra GET */
function log_filter_from(array $g): array {
    $f = [];
    if (isset(LOG_SOURCES[$g['src'] ?? ''])) $f['src'] = $g['src'];
    if (in_array($g['lvl'] ?? '', ['warn', 'err'], true)) $f['lvl'] = $g['lvl'];
    if (trim((string)($g['q'] ?? '')) !== '') $f['q'] = str_cut(trim((string)$g['q']), 100);
    return $f;
}
/** Én logglinje klar til visning (også til JavaScript) */
function log_row_json(array $r): array {
    $ctx = [];
    foreach ((array)($r['ctx'] ?? []) as $k => $v) $ctx[] = $k . '=' . (is_scalar($v) ? $v : json_encode($v, JSON_UNESCAPED_UNICODE));
    if (!empty($r['user'])) $ctx[] = 'by ' . $r['user'] . (!empty($r['ip']) ? ' (' . $r['ip'] . ')' : '');
    elseif (!empty($r['ip']) && ($r['src'] ?? '') === 'admin') $ctx[] = 'from ' . $r['ip'];
    return ['t' => (int)$r['t'], 'time' => date('d.m H:i:s', (int)$r['t']), 'lvl' => (string)$r['lvl'], 'lvl_no' => LOG_LEVELS[$r['lvl']] ?? $r['lvl'],
            'src_no' => LOG_SOURCES[$r['src']] ?? (string)$r['src'], 'msg' => (string)$r['msg'], 'ctx' => implode(' · ', $ctx)];
}

// ---------------------------------------------------------------------
//  Hjelp og «Hva er nytt»
// ---------------------------------------------------------------------
/** Liten ?-knapp med forklaring (vises ved klikk/hover – ingen inline-skript) */
function help(string $text): string {
    return '<button type="button" class="help-q" aria-label="Help" data-help="' . h($text) . '">?</button>';
}
function news_text(): string { return (string)@file_get_contents(__DIR__ . '/CHANGELOG.md'); }
/** Nyeste versjon = første «## x.y.z» i CHANGELOG.md */
function news_latest(): string {
    static $v = null;
    return $v ??= preg_match('/^##\s+([0-9][\w.\-]*)/m', news_text(), $m) ? $m[1] : '';
}
function news_unseen(): bool { return news_latest() !== '' && (string)setting('news_seen', '') !== news_latest(); }

/** Svært enkel Markdown → HTML for CHANGELOG (overskrifter, punktlister, fet, kode, lenker). Alt escapes først. */
function md_lite(string $md): string {
    $inline = function (string $t): string {
        $t = h($t);
        $t = preg_replace('/`([^`]+)`/', '<code>$1</code>', $t) ?? $t;
        $t = preg_replace('/\*\*([^*]+)\*\*/', '<strong>$1</strong>', $t) ?? $t;
        return preg_replace('/\[([^\]]+)\]\((https:\/\/[^\s)]+)\)/', '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>', $t) ?? $t;
    };
    $out = ''; $inList = 0; $para = [];
    $flush = function () use (&$out, &$para, $inline) { if ($para) { $out .= '<p>' . $inline(implode(' ', $para)) . '</p>'; $para = []; } };
    $close = function (int $to = 0) use (&$out, &$inList) { while ($inList > $to) { $out .= '</li></ul>'; $inList--; } };
    foreach (explode("\n", str_replace("\r", '', $md)) as $line) {
        if (preg_match('/^(#{1,4})\s+(.*)$/', $line, $m)) { $flush(); $close(); $lv = min(4, strlen($m[1]) + 1); $out .= "<h$lv>" . $inline($m[2]) . "</h$lv>"; continue; }
        if (preg_match('/^(\s*)[-*]\s+(.*)$/', $line, $m)) {
            $flush();
            $depth = intdiv(strlen($m[1]), 2) + 1;
            if ($depth > $inList) { while ($inList < $depth) { $out .= '<ul><li>'; $inList++; } }
            else { $close($depth); $out .= '</li><li>'; }
            $out .= $inline($m[2]);
            continue;
        }
        if (trim($line) === '') { $flush(); $close(); continue; }
        if ($inList) { $out .= ' ' . $inline(trim($line)); continue; }
        $para[] = trim($line);
    }
    $flush(); $close();
    return $out;
}

function client_ip(): string { return (string)($_SERVER['REMOTE_ADDR'] ?? '0'); }
/**
 * Brukernavnet fra nginx basic auth (REMOTE_USER – nginx sender det til PHP), eller ''.
 * Bare til logging: sier hvem som gjorde en endring når flere har hver sin bruker.
 */
function web_user(): string {
    if (PHP_SAPI === 'cli') return '';
    $u = (string)($_SERVER['REMOTE_USER'] ?? $_SERVER['PHP_AUTH_USER'] ?? '');
    return preg_match('/^[\w.@+\-]{1,64}$/u', $u) ? $u : '';
}
function login_attempts(): array {
    $now = time();
    return array_values(array_filter(read_json('login_attempts.json', []), fn($a) => is_array($a) && ($a['ts'] ?? 0) > $now - LOGIN_WINDOW));
}
function login_blocked(): bool {
    $ip = client_ip();
    return count(array_filter(login_attempts(), fn($a) => ($a['ip'] ?? '') === $ip)) >= LOGIN_MAX_FAILS;
}
function login_failed(): void {
    with_lock(function () { $a = login_attempts(); $a[] = ['ip' => client_ip(), 'ts' => time()]; write_json('login_attempts.json', $a); });
}
function login_reset(): void {
    $ip = client_ip();
    with_lock(fn() => write_json('login_attempts.json', array_values(array_filter(login_attempts(), fn($a) => ($a['ip'] ?? '') !== $ip))));
}

function redirect(string $url): never { header('Location: ' . $url); exit; }

// ---------------------------------------------------------------------
//  Layout
// ---------------------------------------------------------------------

/** Ikoner som SVG-symboler, brukes med <svg class="i"><use href="#i-navn"/></svg> */
function icon_sprite(): string {
    $sym = [
        'copy'   => '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
        'edit'   => '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>',
        'trash'  => '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
        'download' => '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
        'lock'   => '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
        'unlock' => '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.7"/>',
        'plus'   => '<path d="M12 5v14M5 12h14"/>',
        'admin'  => '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
        'link'   => '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
        'term'   => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M12 15h5"/>',
        'desk'   => '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
        'search' => '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
        'pulse'  => '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
        'check'  => '<path d="M5 12l5 5 9-10"/>',
        'x'      => '<path d="M6 6l12 12M18 6L6 18"/>',
        'warn'   => '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.5"/>',
        'info'   => '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
        'go'     => '<path d="M5 12h14M13 6l6 6-6 6"/>',
        'grid'   => '<rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="5" rx="2"/><rect x="13" y="10" width="8" height="11" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/>',
        'grip'   => '<circle cx="9" cy="6" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="18" r="1"/>',
        'eyeoff' => '<path d="M3 3l18 18"/><path d="M10.6 6.1A9.8 9.8 0 0 1 12 6c5 0 9 6 9 6a17 17 0 0 1-2.8 3.3M6.6 7.6C4.4 9.1 3 12 3 12s4 6 9 6a8.8 8.8 0 0 0 4.4-1.2"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
        'left'   => '<path d="M15 6l-6 6 6 6"/>',
        'right'  => '<path d="M9 6l6 6-6 6"/>',
        'shrink' => '<path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7"/>',
        'expand' => '<path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/>',
        'wifi'   => '<path d="M2 8.5a15 15 0 0 1 20 0"/><path d="M5 12a10 10 0 0 1 14 0"/><path d="M8.5 15.5a5 5 0 0 1 7 0"/><circle cx="12" cy="19" r="1"/>',
        'shield' => '<path d="M12 3 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6z"/>',
        'menu'   => '<path d="M4 6h16M4 12h16M4 18h16"/>',
        'star'   => '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>',
        'tv'     => '<rect x="2" y="4" width="20" height="14" rx="2"/><path d="M8 21h8M12 18v3"/>',
        'server' => '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><circle cx="7" cy="7" r=".8"/><circle cx="7" cy="17" r=".8"/>',
        'dish'   => '<path d="M4 10a7.31 7.31 0 0 0 10 10Z"/><path d="m9 15 3-3"/><path d="M17 13a6 6 0 0 0-6-6"/><path d="M21 13A10 10 0 0 0 11 3"/>',
        'topo'   => '<circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.5 11.2 16.5 7M7.5 12.8 16.5 17"/>',
        'vpn'    => '<rect x="3" y="11" width="7" height="9" rx="1.5"/><rect x="14" y="11" width="7" height="9" rx="1.5"/><path d="M6.5 11V8a5.5 5.5 0 0 1 11 0v3"/>',
        'site'   => '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V20h14V9.5"/>',
        'switch' => '<rect x="2.5" y="7" width="19" height="10" rx="2"/><path d="M6 11v2M9 11v2M12 11v2M15 11v2M18 11v2"/>',
        'globe'  => '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    ];
    $out = '<svg class="sprite" aria-hidden="true">';
    foreach ($sym as $id => $paths) {
        $out .= '<symbol id="i-' . $id . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' . $paths . '</symbol>';
    }
    return $out . '</svg>';
}
/** Versjonsnummer for statiske filer, så nettleseren henter nye filer etter oppdatering */
function asset_v(string $file): string { return (string)(@filemtime(__DIR__ . '/' . $file) ?: 0); }

function icon(string $name): string { return '<svg class="i" aria-hidden="true"><use href="#i-' . h($name) . '"/></svg>'; }

function page_head(string $title, string $nav = '', string $right = '', array $opts = []): void {
    $site = site_title();
    $sub = (string)setting('subtitle', '');
    $page = (string)($opts['page'] ?? 'portal');
    $adminPage = (string)($opts['admin_page'] ?? '');
    $secTab = (string)($opts['sec_tab'] ?? '');
    $isAgents = $page === 'security' && $secTab === 'agents';
    $isStatus = $page === 'admin' && $adminPage === 'status';
    $isDns = $page === 'admin' && $adminPage === 'dns';
    $railStarlink = !empty($opts['rail_starlink']);
    $railDns = !empty($opts['rail_dns']);
    $railSec = array_key_exists('rail_sec', $opts) ? (bool)$opts['rail_sec'] : true;
    $railSecGrade = (string)($opts['rail_sec_grade'] ?? '');
    $railNews = !empty($opts['rail_news']);
    $railStatus = isset($opts['rail_status']) && is_array($opts['rail_status']) ? $opts['rail_status'] : null;
    $railTelemetry = isset($opts['rail_telemetry']) && is_array($opts['rail_telemetry']) ? $opts['rail_telemetry'] : null;
    $ver = function_exists('news_latest') ? news_latest() : '';
    $stLvl = $railStatus ? (string)($railStatus['lvl'] ?? 'idle') : '';
    $stDot = ['ok' => 'up', 'warn' => 'warn', 'fail' => 'down', 'run' => 'run pulse'][$stLvl] ?? 'idle';
    if ($opts['search'] ?? true) $GLOBALS['LP_BNAV'] = ['page' => $page, 'agents' => $railSec, 'on' => !empty($opts['sec_tab']) && $opts['sec_tab'] === 'agents' ? 'agents' : ''];
    ?>
<!DOCTYPE html>
<html lang="<?= h($GLOBALS['LP_LANG'] ?? 'no') ?>">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title><?= h($title) ?> – <?= h($site) ?></title>
<link rel="icon" type="image/png" href="icons/icon-192.png">
<link rel="apple-touch-icon" href="icons/icon-180.png">
<link rel="manifest" href="manifest.webmanifest" crossorigin="use-credentials">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="<?= h(str_cut($site, 24)) ?>">
<meta name="theme-color" content="#f3f6fb" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#090d16" media="(prefers-color-scheme: dark)">
<link rel="stylesheet" href="style.css?v=<?= asset_v('style.css') ?>">
<script src="theme.js?v=<?= asset_v('theme.js') ?>"></script>
</head>
<body>
<?= icon_sprite() ?>
<div class="shell">
  <aside class="rail" id="rail" aria-label="Navigation">
    <div class="rail-brand">
      <a class="mark" href="index.php" title="<?= h($site) ?>"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="19" r="2.2"/><circle cx="19" cy="19" r="2.2"/><path d="M12 7.2V12M12 12l-5.4 5.3M12 12l5.4 5.3"/></svg></a>
      <div class="rail-brand-txt">
        <div class="rail-title-row">
          <strong class="rail-name"><?= h($site) ?></strong>
          <?php if ($ver !== ''): ?><span class="rail-vp mono">v<?= h($ver) ?></span><?php endif; ?>
        </div>
        <?php if ($sub !== ''): ?><span class="rail-sub"><?= h($sub) ?></span><?php endif; ?>
      </div>
      <button type="button" class="icon ghost rail-close" id="rail-close" aria-label="Close menu"><?= icon('x') ?></button>
    </div>
    <nav class="rail-nav" id="rail-nav">
      <div class="rail-group">
        <div class="rail-lbl">Workspace</div>
        <?php if ($page === 'portal'): ?>
        <button type="button" class="rail-item on" data-view="links" title="Overview"><?= icon('grid') ?><span class="rail-txt">Overview</span></button>
        <button type="button" class="rail-item" data-view="library" title="Links – all links, ★ for Quick Launch"><?= icon('link') ?><span class="rail-txt">Links</span></button>
        <button type="button" class="rail-item" data-view="fleet" title="Fleet – all devices and sites"><?= icon('site') ?><span class="rail-txt">Fleet</span><span class="nb-dot dn" id="rail-fleet-dot" hidden title="Something is down"></span></button>
        <?php if ($railSec): ?><a class="rail-item" href="security.php?t=agents" title="Servers &amp; Agents – health, containers, updates and actions"><?= icon('server') ?><span class="rail-txt">Servers &amp; Agents</span></a><?php endif; ?>
        <button type="button" class="rail-item" data-view="monitor" data-vsub="checks" title="Monitor &amp; Map"><?= icon('pulse') ?><span class="rail-txt">Monitor &amp; Map</span><span class="nb-dot dn" id="rail-inc-dot" hidden title="Ongoing incident"></span></button>
        <button type="button" class="rail-item" id="rail-starlink" data-view="monitor" data-vsub="starlink" title="Starlink"<?= $railStarlink ? '' : ' hidden' ?>><?= icon('dish') ?><span class="rail-txt">Starlink</span></button>
        <button type="button" class="rail-item" data-view="tools" title="NetOps &amp; Tools"><?= icon('term') ?><span class="rail-txt">NetOps &amp; Tools</span></button>
        <?php else: ?>
        <a class="rail-item" href="index.php#links" title="Overview"><?= icon('grid') ?><span class="rail-txt">Overview</span></a>
        <a class="rail-item" href="index.php#library" title="Links"><?= icon('link') ?><span class="rail-txt">Links</span></a>
        <a class="rail-item" href="index.php#fleet" title="Fleet – all devices and sites"><?= icon('site') ?><span class="rail-txt">Fleet</span></a>
        <?php if ($railSec): ?><a class="rail-item<?= $isAgents ? ' on' : '' ?>" href="security.php?t=agents" title="Servers &amp; Agents – health, containers, updates and actions"><?= icon('server') ?><span class="rail-txt">Servers &amp; Agents</span></a><?php endif; ?>
        <a class="rail-item" href="index.php#monitor/checks" title="Monitor &amp; Map"><?= icon('pulse') ?><span class="rail-txt">Monitor &amp; Map</span></a>
        <?php if ($railStarlink): ?><a class="rail-item" href="index.php#monitor/starlink" title="Starlink"><?= icon('dish') ?><span class="rail-txt">Starlink</span></a><?php endif; ?>
        <a class="rail-item" href="index.php#tools" title="NetOps &amp; Tools"><?= icon('term') ?><span class="rail-txt">NetOps &amp; Tools</span></a>
        <?php endif; ?>
      </div>
      <div class="rail-group">
        <div class="rail-lbl">System</div>
        <?php if ($railSec): ?>
        <a class="rail-item<?= $page === 'security' && !$isAgents ? ' on' : '' ?>" href="security.php" title="Security &amp; EOL"><?= icon('shield') ?><span class="rail-txt">Security &amp; EOL</span><?php if ($railSecGrade !== ''): ?><span class="rail-badge grade-<?= h($railSecGrade) ?>"><?= h($railSecGrade) ?></span><?php endif; ?></a>
        <?php endif; ?>
        <?php if ($railDns): ?>
        <a class="rail-item<?= $isDns ? ' on' : '' ?>" href="admin.php?p=dns" title="Internal DNS"><?= icon('globe') ?><span class="rail-txt">DNS</span></a>
        <?php endif; ?>
        <a class="rail-item<?= $page === 'admin' && !$isDns ? ' on' : '' ?>" href="admin.php" title="<?= h(t('top.admin')) ?>"><?= icon('admin') ?><span class="rail-txt"><?= h(t('top.admin')) ?></span><?php if ($stLvl === 'fail' || $stLvl === 'warn'): ?><span class="nb-dot <?= $stLvl === 'fail' ? 'dn' : 'wn' ?>" title="System status needs a look"></span><?php endif; ?></a>
      </div>
    </nav>
    <div class="rail-foot">
      <?php if ($railTelemetry): ?>
      <div class="rail-tele">
        <?php foreach ($railTelemetry as $rt):
          $rDot = ['up' => 'up', 'ok' => 'up', 'warn' => 'warn', 'down' => 'down', 'fail' => 'down'][$rt['dot'] ?? 'idle'] ?? 'idle';
          $rTag = !empty($rt['href']) ? 'a' : 'div';
          $rAttr = !empty($rt['href']) ? ' href="' . h((string)$rt['href']) . '"' : ''; ?>
        <<?= $rTag ?> class="rt-row"<?= $rAttr ?> title="<?= h((string)$rt['text']) ?>"><span class="dot <?= h($rDot) ?>"></span><span class="rail-txt"><?= h((string)$rt['text']) ?></span></<?= $rTag ?>>
        <?php endforeach; ?>
      </div>
      <?php elseif ($railStatus !== null): ?>
      <a class="rail-health st-<?= h($stLvl) ?>" href="admin.php?p=status" title="Open Admin → Status">
        <span class="dot <?= h($stDot) ?>"></span>
        <span class="rail-txt"><?= h((string)($railStatus['label'] ?? 'Status')) ?></span>
      </a>
      <?php elseif ($page === 'portal'): ?>
      <div class="rail-tele">
        <button type="button" class="rt-row rt-btn" id="rail-live-pill" data-view="monitor" data-vsub="checks" title="Open Monitor">
          <span class="dot" id="rail-live-dot"></span>
          <span class="rail-txt" id="rail-live-txt">Live status</span>
        </button>
        <button type="button" class="rt-row rt-btn" id="rail-vpn-pill" data-view="links" title="Site-to-site VPN status" hidden>
          <span class="dot" id="rail-vpn-dot"></span>
          <span class="rail-txt" id="rail-vpn-txt">VPN</span>
        </button>
      </div>
      <?php endif; ?>
      <div class="rail-meta">
        <?php if ($ver !== ''): ?><a class="rail-ver mono" href="admin.php?p=news" title="What's new in v<?= h($ver) ?>">v<?= h($ver) ?><?php if ($railNews): ?><span class="nb-dot" title="New since last visit"></span><?php endif; ?></a><?php endif; ?>
        <button type="button" id="rail-compact" class="icon ghost small" title="Collapse sidebar" aria-label="Collapse sidebar"><?= icon('left') ?></button>
      </div>
    </div>
  </aside>
  <div class="rail-scrim" id="rail-scrim" hidden></div>
  <div class="stage">
    <header class="top">
      <button type="button" class="icon ghost rail-toggle" id="rail-toggle" aria-label="Open menu" title="Menu"><?= icon('menu') ?></button>
      <div class="top-lead">
        <h1 id="page-heading"><?= h($title) ?></h1>
        <?php if (!empty($opts['site_bar'])): ?><div id="site-bar" class="site-bar" hidden></div><?php endif; ?>
        <?php if ($page === 'portal'): ?><span id="top-vpn-pill" class="top-vpn-pill" hidden></span><?php endif; ?>
      </div>
      <?= $nav ?>
      <div class="top-right">
        <?php if ($opts['search'] ?? true): if (!function_exists('dns_enabled')) require_once __DIR__ . '/dns.php'; $GLOBALS['LP_SEARCH'] = ['starlink' => $railStarlink, 'dns' => dns_enabled()]; ?><button type="button" id="cmd-open" class="cmd-btn" title="Quick search (Ctrl+K, ⌘K or /)" aria-label="Quick search"><?= icon('search') ?><span class="cmd-lbl">Search everything …</span><kbd>⌘K</kbd></button><?php endif; ?>
        <?= $right ?>
        <button type="button" id="tv-toggle" class="tv-btn" title="TV / Wallboard mode (T)" aria-label="TV / Wallboard mode"><?= icon('tv') ?><span class="tv-lbl">TV Mode</span></button>
        <button type="button" id="theme" class="icon" title="<?= h(t('top.theme')) ?>"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg></button>
      </div>
    </header>
    <main>
<?php
}

/** Bunnmenyen på telefon (skjult på bredere skjermer, der sidemenyen brukes) */
function bottom_nav(array $o): void {
    $it = fn(string $k, string $href, string $ic, string $txt, string $dot = '') => '<a class="bn' . ($o['on'] === $k ? ' on" aria-current="page' : '') . '" data-bn="' . $k . '" href="' . h($href) . '">' . icon($ic) . $dot . '<span>' . $txt . '</span></a>'; ?>
<nav class="bnav" aria-label="Main menu">
  <?= $it('links', 'index.php#links', 'grid', 'Overview') ?>
  <?= $it('monitor', 'index.php#monitor/checks', 'pulse', 'Monitor', '<span class="nb-dot dn" id="bn-inc-dot" hidden title="Ongoing incident"></span>') ?>
  <button type="button" class="bn" id="bn-search"><?= icon('search') ?><span>Search</span></button>
  <?= $o['agents'] ? $it('agents', 'security.php?t=agents', 'server', 'Servers') : $it('fleet', 'index.php#fleet', 'site', 'Fleet') ?>
  <button type="button" class="bn" id="bn-more" aria-controls="rail"><?= icon('menu') ?><span>More</span></button>
</nav>
<?php }

/** Hurtigsøket (Ctrl+K) og oversikten over hurtigtaster. Innholdet hentes først når søket åpnes (api.php?a=search). */
function search_dialog(array $o): void {
    $admin = session_status() === PHP_SESSION_ACTIVE ? !empty($_SESSION['admin']) : admin_session_active(); $l = labels();
    $cfg = $o + ['isAdmin' => $admin, 'csrf' => $admin ? csrf_token() : '',
        'labels' => array_filter($l, fn($k) => $k === 'top.admin' || str_starts_with($k, 'tools.') || str_starts_with($k, 'calc.'), ARRAY_FILTER_USE_KEY)]; ?>
<script type="application/json" id="cmd-cfg"><?= json_encode($cfg, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<dialog id="cmd-dlg" class="cmd-dlg" aria-label="Quick search">
  <div class="cmd-head">
    <?= icon('search') ?>
    <input type="search" id="cmd-q" placeholder="<?= h(t('cmd.placeholder')) ?>" autocomplete="off" autocapitalize="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="cmd-list" aria-label="Search">
    <button type="button" class="ghost" id="cmd-close" aria-label="Close search"><kbd>ESC</kbd><?= icon('x') ?></button>
  </div>
  <div id="cmd-list" class="cmd-list" role="listbox" aria-label="Results"></div>
  <div class="cmd-foot">
    <span><kbd>↑</kbd><kbd>↓</kbd> select</span>
    <span><kbd>↵</kbd> open</span>
    <span><kbd>Shift</kbd>+<kbd>↵</kbd> copy address</span>
    <button type="button" class="linkish" id="cmd-keys">Keyboard shortcuts</button>
  </div>
</dialog>
<dialog id="keys-dlg" class="keys-dlg" aria-labelledby="keys-h">
  <div class="keys-head"><h2 id="keys-h">Keyboard shortcuts</h2><button type="button" class="icon ghost" id="keys-close" aria-label="Close"><?= icon('x') ?></button></div>
  <ul class="keys">
    <li><span>Search everything</span><span><span id="keys-pal"></span> or <kbd>/</kbd></span></li>
    <li><span>TV mode</span><kbd>T</kbd></li>
    <li><span>This list</span><kbd>?</kbd></li>
  </ul>
  <h3>Go to</h3>
  <ul class="keys" id="keys-go"></ul>
  <label class="check"><input type="checkbox" id="keys-on"> Use single-key shortcuts in this browser</label>
</dialog>
<?php }

function page_foot(array $scripts = []): void { ?>
    </main>
    <div class="tv-bar" id="tv-bar" hidden>
      <span class="tv-live"><span class="lp-dot"></span><span id="tv-clock" class="mono"></span></span>
      <button type="button" id="tv-rot" class="small ghost" title="Cycle Overview → Monitor → Starlink every 30s" hidden>Auto-rotate 30s</button>
      <button type="button" id="tv-exit" class="small">Exit TV mode <kbd>Esc</kbd></button>
    </div>
  </div>
</div>
<?php if (isset($GLOBALS['LP_BNAV'])) bottom_nav($GLOBALS['LP_BNAV']); ?>
<div id="toasts" class="toasts" aria-live="polite"></div>
<?php if (isset($GLOBALS['LP_SEARCH'])) search_dialog($GLOBALS['LP_SEARCH']); ?>
<?php foreach ($scripts as $s): ?><script src="<?= h($s) ?>?v=<?= asset_v($s) ?>"></script>
<?php endforeach; ?>
<script src="app.js?v=<?= asset_v('app.js') ?>"></script>
</body>
</html>
<?php }

/**
 * JSON som bare kunne kodes delvis (JSON_PARTIAL_OUTPUT_ON_ERROR erstatter verdien med null, f.eks. NaN/Inf):
 * skriv en advarsel i systemloggen, høyst én gang i timen per sted, så feilen ikke forsvinner i stillhet.
 */
function json_partial_log(string $where): void {
    $err = json_last_error_msg();
    try { lplog_throttled('json:' . $where, 3600, 'system', 'warn', "Some data could not be encoded as JSON ($where): $err – the value was left out"); }
    catch (Throwable $e) { error_log("linkportal json ($where): $err"); }
}
