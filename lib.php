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
        $data = $fn(read_json($name, []));
        write_json($name, $data, $backup);
        return $data;
    });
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
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $tmp = $file . '.tmp.' . getmypid();
        if (@file_put_contents($tmp, $json) === false || !@rename($tmp, $file)) {
            @unlink($tmp);
            throw new RuntimeException('Kunne ikke skrive ' . $name . ' – sjekk rettighetene til ' . data_dir());
        }
        @chmod($file, 0640);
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
function dash_clean($in): ?array {
    if (!is_array($in) || !isset($in['items']) || !is_array($in['items'])) return null;
    $out = []; $seen = [];
    foreach (array_slice($in['items'], 0, 300) as $it) {
        if (!is_array($it) || !is_string($it['id'] ?? null)) continue;
        $id = str_cut(trim($it['id']), 160);
        if ($id === '' || isset($seen[$id]) || !preg_match('/^(fgt|grp|status|vuln)(:|$)/', $id)) continue;
        $seen[$id] = true;
        $w = (int)($it['w'] ?? 6);
        $hgt = isset($it['hgt']) && $it['hgt'] !== null ? max(80, min(2000, (int)$it['hgt'])) : null;
        $out[] = ['id' => $id, 'w' => $w >= 2 && $w <= 12 ? $w : 6, 'c' => !empty($it['c']), 'h' => !empty($it['h']), 'hgt' => $hgt];
    }
    return ['items' => $out];
}
function save_settings(array $changes): void {
    update_json('settings.json', fn($s) => array_merge($s, $changes));
}

/** Alle tekster som kan endres i admin, gruppert. Nøkkel => standardtekst. */
function label_groups(): array {
    return [
        'Meny og topplinje' => [
            'nav.links'        => 'Lenker',
            'nav.monitor'      => 'Monitor',
            'nav.calc'         => 'Kalkulatorer',
            'nav.tools'        => 'Verktøy',
            'nav.diff'         => 'Diff',
            'top.locked'       => 'Låst – lås opp for å endre lenker',
            'top.unlocked'     => 'Ulåst – lås igjen',
            'top.status'       => 'Live status på lenkene',
            'top.theme'        => 'Bytt lys/mørk',
            'top.admin'        => 'Admin',
        ],
        'Lenker' => [
            'links.search'     => 'Søk i lenker …',
            'links.add'        => 'Ny lenke',
            'links.empty'      => 'Ingen lenker ennå. Lås opp og trykk «Ny lenke».',
            'links.nohits'     => 'Ingen lenker passer søket.',
            'links.group'      => 'Internt',
            'links.copy'       => 'Kopier adresse',
            'links.edit'       => 'Rediger',
            'links.delete'     => 'Slett',
            'links.confirm'    => 'Slette «{title}»?',
            'modal.add'        => 'Ny lenke',
            'modal.edit'       => 'Rediger lenke',
            'field.client'     => 'Kunde / site',
            'field.title'      => 'Tittel',
            'field.url'        => 'URL / mål',
            'field.category'   => 'Kategori',
            'btn.save'         => 'Lagre',
            'btn.cancel'       => 'Avbryt',
        ],
        'Forside: status og brannmurer' => [
            'dash.edit'        => 'Tilpass',
            'dash.done'        => 'Ferdig',
            'dash.reset'       => 'Tilbakestill',
            'dash.hidden'      => 'Skjulte widgets',
            'dash.hint'        => 'Dra kortene for å flytte dem. Velg bredde, kompakt visning eller skjul.',
            'status.title'     => 'Tjenester',
            'kpi.up'           => 'Oppe',
            'kpi.warn'         => 'Tjeneste nede',
            'kpi.warn_sub'     => 'vert svarer ping',
            'kpi.down'         => 'Helt nede',
            'kpi.down_sub'     => 'klikk for filter',
            'kpi.lat'          => 'Svartid',
            'kpi.filter'       => 'Filter',
            'fgt.cpu'          => 'CPU',
            'fgt.mem'          => 'Minne',
            'fgt.sessions'     => 'Sesjoner',
            'fgt.vpn'          => 'VPN',
            'fgt.uptime'       => 'Oppetid',
            'fgt.traffic'      => 'Trafikk',
            'fgt.offline'      => 'Svarer ikke på SNMP',
            'vuln.title'       => 'Sårbarheter',
            'vuln.none'        => 'Ingen funn',
            'vuln.running'     => 'Skanner …',
            'vuln.never'       => 'Ikke skannet ennå',
            'vuln.open'        => 'Åpne',
            'cmd.placeholder'  => 'Søk i kunder, lenker, IP-er eller hopp til verktøy …',
        ],
        'Monitor' => [
            'mon.status'       => 'Status',
            'mon.latency'      => 'Svartid',
            'mon.client'       => 'Kunde',
            'mon.ip'           => 'IP',
            'mon.name'         => 'Navn',
            'mon.link'         => 'Lenke',
            'mon.empty'        => 'Ingen lenker med IP-adresse.',
        ],
        'Kalkulatorer' => [
            'calc.vlsm'        => 'VLSM',
            'calc.agg'         => 'IP-oppslag og summering',
            'calc.mask'        => 'Maske / wildcard / ACL',
            'calc.mac'         => 'MAC',
            'calc.pw'          => 'Passord / PSK',
        ],
        'Verktøy' => [
            'tools.scan'       => 'Portskanner',
            'tools.ping'       => 'Ping',
            'tools.dns'        => 'DNS',
            'tools.mail'       => 'E-postsjekk',
            'tools.ssl'        => 'SSL',
            'tools.sslall'     => 'SSL-oversikt',
            'btn.scan'         => 'Skann',
            'btn.ping'         => 'Ping',
            'btn.dns'          => 'Slå opp',
            'btn.mail'         => 'Sjekk domene',
            'btn.ssl'          => 'Sjekk sertifikat',
            'btn.sslall'       => 'Sjekk alle HTTPS-lenker',
        ],
        'Diff' => [
            'diff.before'      => 'Før',
            'diff.after'       => 'Etter',
            'diff.ws'          => 'Ignorer mellomrom',
            'diff.forti'       => 'Ignorer FortiOS-støy (header, uuid, ENC)',
            'diff.fold'        => 'Skjul uendrede linjer',
            'btn.compare'      => 'Sammenlign',
            'btn.swap'         => 'Bytt',
            'btn.patch'        => 'Kopier unified diff',
            'btn.clear'        => 'Tøm',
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

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(16));
    return $_SESSION['csrf'];
}
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">'; }
function csrf_check(): void {
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)($_POST['csrf'] ?? ''))) { http_response_code(400); exit('Ugyldig skjema (CSRF). Last siden på nytt.'); }
}
function flash(?string $msg = null, string $type = 'ok') {
    if ($msg !== null) { $_SESSION['flash'][] = [$type, $msg]; return null; }
    $f = $_SESSION['flash'] ?? []; unset($_SESSION['flash']); return $f;
}

function client_ip(): string { return (string)($_SERVER['REMOTE_ADDR'] ?? '0'); }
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
        'shield' => '<path d="M12 3 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6z"/>',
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

function page_head(string $title, string $nav = '', string $right = ''): void {
    $site = site_title();
    $sub = (string)setting('subtitle', ''); ?>
<!DOCTYPE html>
<html lang="no">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= h($title) ?> – <?= h($site) ?></title>
<link rel="icon" href="data:,">
<link rel="stylesheet" href="style.css?v=<?= asset_v('style.css') ?>">
<script src="theme.js?v=<?= asset_v('theme.js') ?>"></script>
</head>
<body>
<?= icon_sprite() ?>
<main>
<div class="top">
  <a class="mark" href="index.php" title="<?= h($site) ?>"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="19" r="2.2"/><circle cx="19" cy="19" r="2.2"/><path d="M12 7.2V12M12 12l-5.4 5.3M12 12l5.4 5.3"/></svg></a>
  <div class="grow"><h1><?= h($site) ?></h1><?php if ($sub !== ''): ?><div class="sub"><?= h($sub) ?></div><?php endif; ?></div>
  <?= $nav ?>
  <?= $right ?>
  <button type="button" id="theme" class="icon" title="<?= h(t('top.theme')) ?>"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg></button>
</div>
<?php
}

function page_foot(array $scripts = []): void { ?>
</main>
<div id="toasts" class="toasts" aria-live="polite"></div>
<?php foreach ($scripts as $s): ?><script src="<?= h($s) ?>?v=<?= asset_v($s) ?>"></script>
<?php endforeach; ?>
<script src="app.js?v=<?= asset_v('app.js') ?>"></script>
</body>
</html>
<?php }
