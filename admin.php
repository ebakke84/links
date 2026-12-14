<?php
// Link Portal – admin: tekster, innstillinger, data og passord
require __DIR__ . '/lib.php';
require __DIR__ . '/dns.php';
require __DIR__ . '/fortigate.php';
require __DIR__ . '/scanner.php';
require __DIR__ . '/agents.php';
admin_session_start();

$hash   = (string)setting('admin_hash', '');
$authed = !empty($_SESSION['admin']);
$a      = (string)($_POST['a'] ?? '');

$nav = '<nav class="seg"><a href="index.php">Portal</a><a href="admin.php" class="on">Admin</a></nav>';

// ---------- Innlogging ----------
if ($a === 'login' && $hash !== '') {
    csrf_check();
    if (login_blocked()) { flash('For mange feilede forsøk. Prøv igjen om 15 minutter.', 'err'); redirect('admin.php'); }
    if (password_verify((string)($_POST['pw'] ?? ''), $hash)) {
        login_reset();
        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) save_settings(['admin_hash' => password_hash((string)$_POST['pw'], PASSWORD_DEFAULT)]);
        session_regenerate_id(true);
        $_SESSION['admin'] = true;
        redirect('admin.php');
    }
    login_failed(); usleep(800000); flash('Feil passord.', 'err'); redirect('admin.php');
}
if ($a === 'logout') { csrf_check(); $_SESSION = []; session_destroy(); session_start(); redirect('admin.php'); }

// ---------- Live status til admin-sidene (JSON, krever innlogging) ----------
if (isset($_GET['json'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$authed) { http_response_code(401); echo '{"error":"logg inn"}'; exit; }
    session_write_close();   // ikke blokker andre faner mens vi svarer
    if ($_GET['json'] === 'scan') {
        $st = scan_read('status.json') ?? [];
        $trg = data_file('scan-now.trigger');
        $pending = is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0) && ($st['state'] ?? '') !== 'running';
        echo json_encode(['state' => $st['state'] ?? 'idle', 'pending' => $pending, 'phase' => (string)($st['phase'] ?? ''), 'pct' => (int)($st['pct'] ?? 0),
            'target' => (int)($st['target'] ?? 0), 'targets' => (int)($st['targets'] ?? 0), 'started' => (int)($st['started'] ?? 0),
            'finished' => (int)($st['finished'] ?? 0), 'message' => (string)($st['message'] ?? ''), 'now' => time(), 'detail' => (string)($st['detail'] ?? ''),
            'updated' => (int)($st['updated'] ?? 0),
            'started_txt' => scan_fmt_time($st['started'] ?? null)]);
        exit;
    }
    if ($_GET['json'] === 'agent') {
        $id = (string)($_GET['id'] ?? '');
        $ag = agents_conf()['agents'][$id] ?? null;
        if (!$ag) { http_response_code(404); echo '{"error":"ukjent agent"}'; exit; }
        $d = agent_data($id) ?? [];
        echo json_encode(['check_req' => (int)($ag['check_req'] ?? 0), 'last_seen' => (int)($ag['last_seen'] ?? 0),
            'received' => (int)($d['received'] ?? 0), 'processing' => !empty($d['processing']), 'now' => time()]);
        exit;
    }
    http_response_code(404); echo '{}'; exit;
}

if (!$authed) {
    page_head('Admin', $nav); ?>
    <?php foreach (flash() as [$t, $m]): ?><div class="flash <?= h($t) ?>"><?= h($m) ?></div><?php endforeach; ?>
    <div class="card narrow">
      <?php if ($hash === ''): ?>
        <h2>Admin er ikke satt opp</h2>
        <p>Sett admin-passord fra kommandolinjen på serveren:</p>
        <pre><code>sudo -u linkportal php /var/www/linkportal/bin/set-password.php</code></pre>
      <?php else: ?>
        <h2>Logg inn</h2>
        <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="login">
          <label>Passord<input type="password" name="pw" required autofocus></label>
          <button class="btn primary">Logg inn</button>
        </form>
      <?php endif; ?>
    </div>
    <?php page_foot(); exit;
}

// ---------- Handlinger (krever innlogging) ----------
if ($a !== '') {
    csrf_check();
    $back = 'admin.php?p=' . rawurlencode((string)($_POST['p'] ?? 'labels'));
    $zone = strtolower(trim((string)($_POST['z'] ?? '')));
    if ($zone !== '' && dns_valid_zone($zone)) $back .= '&z=' . rawurlencode($zone);
    if (preg_match('/^[a-f0-9]{12}$/', (string)($_POST['id'] ?? '')) && ($_POST['p'] ?? '') === 'agents') $back .= '&id=' . $_POST['id'];
    try {
        switch ($a) {
            case 'labels_save':
                $defaults = label_defaults();
                $over = [];
                foreach ((array)($_POST['l'] ?? []) as $k => $v) {
                    $v = str_cut(trim((string)$v), 200);
                    if (isset($defaults[$k]) && $v !== '' && $v !== $defaults[$k]) $over[$k] = $v;
                }
                save_settings(['labels' => $over]);
                flash(count($over) ? count($over) . ' tekst(er) er endret fra standard.' : 'Alle tekster er standard.');
                break;

            case 'labels_reset':
                save_settings(['labels' => []]);
                flash('Alle tekster er tilbakestilt til standard.');
                break;

            case 'settings_save':
                save_settings([
                    'site_title'       => str_cut(trim((string)($_POST['site_title'] ?? '')), 80) ?: 'Link Portal',
                    'subtitle'         => str_cut(trim((string)($_POST['subtitle'] ?? '')), 160),
                    'lock_default'     => isset($_POST['lock_default']),
                    'live_default'     => isset($_POST['live_default']),
                    'grid_interval'    => max(10, min(3600, (int)($_POST['grid_interval'] ?? 30))),
                    'monitor_interval' => max(3, min(600, (int)($_POST['monitor_interval'] ?? 5))),
                ]);
                flash('Innstillinger lagret.');
                break;

            case 'password_change':
                $pw = (string)($_POST['pw'] ?? '');
                if (!password_verify((string)($_POST['old'] ?? ''), $hash)) throw new RuntimeException('Nåværende passord er feil.');
                if (strlen($pw) < 12 || $pw !== ($_POST['pw2'] ?? '')) throw new RuntimeException('Nytt passord må ha minst 12 tegn og være likt i begge feltene.');
                save_settings(['admin_hash' => password_hash($pw, PASSWORD_DEFAULT)]);
                flash('Passord endret.');
                break;

            case 'export':
                header('Content-Type: application/json; charset=utf-8');
                header('Content-Disposition: attachment; filename="links-' . date('Ymd') . '.json"');
                echo json_encode(['links' => load_links()], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                exit;

            case 'import':
                $in = json_decode((string)($_POST['json'] ?? ''), true);
                if (is_array($in) && isset($in['links']) && is_array($in['links'])) $in = $in['links'];
                if (!is_array($in) || !is_list_array($in)) throw new RuntimeException('Fant ingen liste med lenker i teksten.');
                $new = [];
                foreach ($in as $l) if (is_array($l) && ($c = clean_link($l))) $new[] = $c;
                if (!$new) throw new RuntimeException('Ingen gyldige lenker (hver lenke må ha tittel og url).');
                $links = ($_POST['mode'] ?? '') === 'append' ? load_links() : [];
                $ids = array_column($links, 'id');
                foreach ($new as $l) {
                    while (in_array($l['id'], $ids, true)) $l['id'] = bin2hex(random_bytes(6));
                    $ids[] = $l['id'];
                    $links[] = $l;
                }
                write_json('links.json', ['links' => $links], true);
                flash(count($new) . ' lenker importert. Forrige versjon ligger i backup.');
                break;

            case 'restore':
                $file = basename((string)($_POST['file'] ?? ''));
                $path = data_file('backups') . '/' . $file;
                if (!preg_match('/^links-\d{8}-\d{6}\.json$/', $file) || !is_file($path)) throw new RuntimeException('Fant ikke backupen.');
                $d = json_decode((string)file_get_contents($path), true);
                if (!is_array($d)) throw new RuntimeException('Backupen er ikke gyldig JSON.');
                $links = isset($d['links']) ? $d['links'] : $d;
                write_json('links.json', ['links' => array_values(array_filter(array_map(fn($l) => is_array($l) ? clean_link($l) : null, (array)$links)))], true);
                flash('Lenkene er gjenopprettet fra ' . $file . '. Versjonen du hadde, ligger i backup.');
                break;

            case 'oui_update':
                if (!function_exists('curl_init')) throw new RuntimeException('PHP-utvidelsen curl mangler.');
                @set_time_limit(120);
                $tmp = data_file('oui.csv.tmp');
                $fh = fopen($tmp, 'w');
                $ch = curl_init('https://standards-oui.ieee.org/oui/oui.csv');
                curl_setopt_array($ch, [CURLOPT_FILE => $fh, CURLOPT_FOLLOWLOCATION => true, CURLOPT_TIMEOUT => 90,
                    CURLOPT_FAILONERROR => true, CURLOPT_USERAGENT => 'Mozilla/5.0 (Link Portal)']);
                $ok = curl_exec($ch); $err = curl_error($ch);
                fclose($fh);
                if (!$ok || filesize($tmp) < 100000 || stripos((string)file_get_contents($tmp, false, null, 0, 200), 'Assignment') === false) {
                    @unlink($tmp);
                    throw new RuntimeException('Nedlasting feilet' . ($err ? ": $err" : '') . '. Serveren må nå standards-oui.ieee.org.');
                }
                rename($tmp, data_file('oui.csv'));
                flash('Produsentlisten er oppdatert.');
                break;

            // ---------- Intern DNS ----------
            case 'dns_zone_add':
                $msg = dns_add_zone((string)($_POST['zone'] ?? ''));
                flash($msg, strpos($msg, 'Merk:') !== false ? 'warn' : 'ok');
                $back = 'admin.php?p=dns&z=' . rawurlencode(strtolower(rtrim(trim((string)$_POST['zone']), '.')));
                break;

            case 'dns_zone_delete':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Ugyldig sone.');
                if (strtolower(trim((string)($_POST['confirm_zone'] ?? ''))) !== $zone) throw new RuntimeException('Skriv sonenavnet for å bekrefte sletting.');
                dns_delete_zone($zone);
                flash("Sonen $zone er slettet.");
                $back = 'admin.php?p=dns';
                break;

            case 'dns_rec_add':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Ugyldig sone.');
                flash(dns_add_record($zone, (string)($_POST['name'] ?? ''), (string)($_POST['type'] ?? 'A'),
                    (string)($_POST['value'] ?? ''), (int)($_POST['ttl'] ?? 60), isset($_POST['replace'])));
                break;

            case 'dns_rec_delete':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Ugyldig sone.');
                dns_delete_record($zone, (string)($_POST['fq'] ?? ''), (string)($_POST['type'] ?? ''), (string)($_POST['content'] ?? ''));
                flash('Posten er slettet.');
                break;

            case 'dns_test':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Ugyldig sone.');
                $_SESSION['dns_test'] = ['name' => (string)($_POST['name'] ?? ''), 'out' => dns_test((string)($_POST['name'] ?? ''), $zone)];
                break;

            // ---------- FortiGate (SNMPv3) ----------
            case 'fgt_save':
                $devs = fgt_devices();
                $id = (string)($_POST['id'] ?? '');
                $idx = null;
                foreach ($devs as $i => $d) if ($d['id'] === $id) $idx = $i;
                $dev = fgt_clean($_POST, $idx !== null ? $devs[$idx] : null);
                if ($idx !== null) $devs[$idx] = $dev; else $devs[] = $dev;
                fgt_save_devices($devs);
                @unlink(data_file('fgt-cache-' . $dev['id'] . '.json'));
                flash("«{$dev['name']}» er lagret." . (isset($_POST['test']) ? ' Test: ' . fgt_test($dev) : ''));
                $back = 'admin.php?p=fgt';
                break;

            case 'fgt_delete':
                $id = (string)($_POST['id'] ?? '');
                fgt_save_devices(array_values(array_filter(fgt_devices(), fn($d) => $d['id'] !== $id)));
                @unlink(data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $id) . '.json'));
                $hd = data_file('fgt-hist/' . preg_replace('/[^a-z0-9]/', '', $id));
                if ($id !== '' && is_dir($hd)) { array_map('unlink', glob($hd . '/*') ?: []); @rmdir($hd); }
                flash('Enheten og historikken er fjernet.');
                break;

            case 'fgt_test':
                $id = (string)($_POST['id'] ?? '');
                foreach (fgt_devices() as $d) if ($d['id'] === $id) { flash('Svar fra ' . $d['name'] . ': ' . fgt_test($d)); break 2; }
                throw new RuntimeException('Fant ikke enheten.');

            case 'sl_test':
                $id = (string)($_POST['id'] ?? '');
                foreach (fgt_devices() as $d) if ($d['id'] === $id && ($slc = fgt_starlink($d))) {
                    $_SESSION['sl_test'] = ['id' => $id, 'at' => time()];
                    try {
                        $t = sl_test($slc);
                        $_SESSION['sl_test'] += ['ok' => true, 'status' => $t['status'], 'dump' => $t['dump']];
                        flash('Starlink svarer: ' . $t['status']['state'] . ($t['status']['sw'] ? ' · programvare ' . $t['status']['sw'] : '') . '.');
                    } catch (Throwable $e) {
                        $_SESSION['sl_test'] += ['ok' => false, 'error' => $e->getMessage()];
                        flash('Starlink: ' . $e->getMessage(), 'err');
                    }
                    break 2;
                }
                throw new RuntimeException('Fant ikke enheten eller Starlink er ikke slått på.');

            case 'fgt_settings':
                save_settings(['fgt_front' => isset($_POST['fgt_front']), 'fgt_interval' => max(5, min(300, (int)($_POST['fgt_interval'] ?? 10)))]);
                flash('Lagret.');
                break;

            // ---------- Sårbarhetsskanner ----------
            case 'scan_target_add':
                $c = scan_config();
                $t = scan_clean_target($_POST + ['enabled' => 1]);
                foreach ($c['targets'] as $x) if ($x['cidr'] === $t['cidr']) throw new RuntimeException("{$t['cidr']} er allerede et mål.");
                $c['targets'][] = $t;
                scan_save_config($c);
                flash("{$t['name']} ({$t['cidr']}) er lagt til.");
                break;

            case 'scan_target_toggle':
            case 'scan_target_delete':
                $c = scan_config();
                $id = (string)($_POST['id'] ?? '');
                $c['targets'] = array_values(array_filter(array_map(function ($t) use ($id, $a) {
                    if ($t['id'] !== $id) return $t;
                    return $a === 'scan_target_delete' ? null : array_merge($t, ['enabled' => empty($t['enabled'])]);
                }, $c['targets'])));
                scan_save_config($c);
                break;

            case 'scan_schedule':
                $c = scan_config();
                $mode = in_array($_POST['mode'] ?? '', ['off', 'daily', 'weekly'], true) ? $_POST['mode'] : 'daily';
                $c['schedule'] = ['mode' => $mode, 'hour' => max(0, min(23, (int)($_POST['hour'] ?? 2))),
                                  'weekday' => max(1, min(7, (int)($_POST['weekday'] ?? 7))), 'set_at' => time()];
                $c['options'] = ['rate' => max(50, min(2000, (int)($_POST['rate'] ?? 300))),
                                 'top_ports' => (int)($_POST['top_ports'] ?? 1000) === 100 ? 100 : 1000,
                                 'default_login' => isset($_POST['default_login']),
                                 'scope' => isset(SCAN_SCOPES[$_POST['scope'] ?? '']) ? $_POST['scope'] : 'known'];
                scan_save_config($c);
                flash('Tidsplan og valg er lagret.');
                break;

            case 'accept':
                accept_finding((string)($_POST['key'] ?? ''), (string)($_POST['note'] ?? ''), (string)($_POST['title'] ?? ''), (string)($_POST['sev'] ?? ''), (string)($_POST['where'] ?? ''));
                flash('Funnet er godkjent og telles ikke lenger. Du finner det under «Godkjent».');
                break;

            case 'unaccept':
                unaccept_finding((string)($_POST['key'] ?? ''));
                flash('Godkjenningen er fjernet.');
                break;

            case 'agent_rename':
                agent_rename((string)($_POST['id'] ?? ''), (string)($_POST['name'] ?? ''));
                flash('Navnet er lagret.');
                break;

            case 'agent_delete':
                agent_delete((string)($_POST['id'] ?? ''));
                flash('Agenten er slettet.');
                $back = 'admin.php?p=agents';
                break;

            case 'agent_check':
                $ids = ($_POST['id'] ?? '') === 'all' ? array_keys(agents_conf()['agents']) : [(string)($_POST['id'] ?? '')];
                agents_request_check($ids);
                flash(count($ids) > 1 ? 'Alle agenter sjekker innen et par minutter.' : 'Agenten sjekker innen et par minutter. Siden oppdateres av seg selv.');
                if (count($ids) > 1) $back = 'admin.php?p=agents';
                break;

            case 'agent_allow':
                $list = agents_clean_allow((string)($_POST['allow'] ?? ''));
                agents_set_allow($list);
                $back = 'admin.php?p=agents&add=1#allow';
                flash($list ? 'Agenter godtas nå bare fra: ' . implode(', ', $list) . '.' : 'Agenter godtas fra alle nett som når portalen (med gyldig token).');
                break;

            case 'agent_rotate':
                agents_enroll_key(true);
                $back = 'admin.php?p=agents&add=1';
                flash('Ny registreringsnøkkel er laget. Bruk de nye kommandoene for nye maskiner.');
                break;

            case 'device_name':
                set_device_name((string)($_POST['ip'] ?? ''), (string)($_POST['name'] ?? ''));
                flash('Navnet er lagret.');
                break;

            case 'scan_stop':
                scan_stop();
                flash('Skanningen stoppes – resultatene fra forrige fullførte skanning beholdes.');
                break;

            case 'scan_now':
                if (!scan_enabled()) throw new RuntimeException('Skanneren er ikke installert.');
                if (!array_filter(scan_config()['targets'], fn($t) => !empty($t['enabled']))) throw new RuntimeException('Legg til minst ett aktivt mål først.');
                scan_trigger();
                flash('Skanningen starter om noen sekunder.');
                break;
        }
    } catch (Throwable $e) {
        flash($e instanceof RuntimeException ? $e->getMessage() : 'Feil: ' . $e->getMessage(), 'err');
    }
    redirect($back);
}

// ---------- Visning ----------
$p = $_GET['p'] ?? 'labels';
$right = '<form method="post" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="logout"><button class="btn small">Logg ut</button></form>';
page_head('Admin', $nav, $right);
foreach (flash() as [$t, $m]): ?><div class="flash <?= h($t) ?>"><?= h($m) ?></div><?php endforeach; ?>

<div class="adminbar">
  <nav class="seg">
    <a href="?p=labels" class="<?= $p === 'labels' ? 'on' : '' ?>">Tekster</a>
    <a href="?p=settings" class="<?= $p === 'settings' ? 'on' : '' ?>">Innstillinger</a>
    <a href="?p=data" class="<?= $p === 'data' ? 'on' : '' ?>">Data</a>
    <?php if (dns_enabled()): ?><a href="?p=dns" class="<?= $p === 'dns' ? 'on' : '' ?>">DNS</a><?php endif; ?>
    <a href="?p=fgt" class="<?= $p === 'fgt' ? 'on' : '' ?>">FortiGate</a>
    <a href="?p=scan" class="<?= $p === 'scan' ? 'on' : '' ?>">Nettverksskann</a>
    <a href="?p=agents" class="<?= $p === 'agents' ? 'on' : '' ?>">Agenter</a>
  </nav>
</div>

<?php if ($p === 'labels'):
    $over = (array)setting('labels', []); ?>
<form method="post">
  <?= csrf_field() ?><input type="hidden" name="a" value="labels_save"><input type="hidden" name="p" value="labels">
  <p class="muted small">Tekster på menyer, knapper og overskrifter. Tomt felt = standardteksten (vist i feltet). Endrede felt er merket.</p>
  <?php foreach (label_groups() as $group => $items): ?>
  <div class="card">
    <h2><?= h($group) ?></h2>
    <div class="lblgrid">
      <?php foreach ($items as $k => $def): $cur = (string)($over[$k] ?? ''); ?>
      <label><?= h($def) ?><?php if ($cur !== ''): ?> <span class="tag chg">endret</span><?php endif; ?><span class="key"><?= h($k) ?></span>
        <input name="l[<?= h($k) ?>]" value="<?= h($cur) ?>" placeholder="<?= h($def) ?>"></label>
      <?php endforeach; ?>
    </div>
  </div>
  <?php endforeach; ?>
  <div class="stickybar"><button class="btn primary">Lagre tekster</button></div>
</form>
<form method="post" data-confirm="Tilbakestille alle tekster til standard?">
  <?= csrf_field() ?><input type="hidden" name="a" value="labels_reset"><input type="hidden" name="p" value="labels">
  <button class="btn danger small">Tilbakestill alle tekster</button>
</form>

<?php elseif ($p === 'settings'): ?>
<div class="card">
  <h2>Generelt</h2>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="settings_save"><input type="hidden" name="p" value="settings">
    <label>Sidetittel<input name="site_title" value="<?= h(site_title()) ?>"></label>
    <label class="wide">Undertittel <span class="muted">(valgfri)</span><input name="subtitle" value="<?= h((string)setting('subtitle', '')) ?>"></label>
    <label>Status på lenkene, hvert (sek)<input type="number" name="grid_interval" min="10" max="3600" value="<?= (int)setting('grid_interval', 30) ?>"></label>
    <label>Monitor, hvert (sek)<input type="number" name="monitor_interval" min="3" max="600" value="<?= (int)setting('monitor_interval', 5) ?>"></label>
    <label class="check"><input type="checkbox" name="lock_default" <?= setting('lock_default', true) ? 'checked' : '' ?>> Lenkene er låst når siden åpnes</label>
    <label class="check"><input type="checkbox" name="live_default" <?= setting('live_default', true) ? 'checked' : '' ?>> Live status på som standard</label>
    <div class="wide"><button class="btn primary">Lagre</button></div>
  </form>
</div>
<div class="card">
  <h2>Bytt admin-passord</h2>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="password_change"><input type="hidden" name="p" value="settings">
    <label>Nåværende<input type="password" name="old" required autocomplete="current-password"></label>
    <label>Nytt<input type="password" name="pw" minlength="12" required autocomplete="new-password"></label>
    <label>Gjenta nytt<input type="password" name="pw2" minlength="12" required autocomplete="new-password"></label>
    <div class="wide"><button class="btn primary">Bytt passord</button></div>
  </form>
</div>

<?php elseif ($p === 'data'):
    $links = load_links();
    $backups = list_backups('links.json');
    $oui = data_file('oui.csv'); ?>
<div class="tiles">
  <div class="tile"><b><?= count($links) ?></b><span>Lenker</span></div>
  <div class="tile"><b><?= count(array_unique(array_map(fn($l) => $l['client'] ?: '-', $links))) ?></b><span>Kunder / siter</span></div>
  <div class="tile"><b><?= count($backups) ?></b><span>Backups (maks <?= BACKUP_KEEP ?>)</span></div>
</div>

<div class="card">
  <h2>Eksport</h2>
  <p class="muted small">Alle lenker som JSON. Filene ligger i <code><?= h(data_dir()) ?></code>.</p>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="export"><button class="btn">Last ned lenker (JSON)</button></form>
</div>

<div class="card">
  <h2>Import</h2>
  <p class="muted small">Lim inn innholdet fra en <code>links.json</code> (også fra den gamle portalen) eller en eksport herfra.</p>
  <form method="post" data-confirm="Importere lenkene? Nåværende versjon tas vare på som backup.">
    <?= csrf_field() ?><input type="hidden" name="a" value="import"><input type="hidden" name="p" value="data">
    <textarea name="json" rows="6" class="mono" required placeholder='{"links":[{"client":"Kunde","title":"FortiGate","url":"https://10.0.0.1","category":"Brannmur"}]}'></textarea>
    <div class="row">
      <label class="check"><input type="radio" name="mode" value="append" checked> Legg til</label>
      <label class="check"><input type="radio" name="mode" value="replace"> Erstatt alle</label>
      <button class="btn primary">Importer</button>
    </div>
  </form>
</div>

<div class="card">
  <h2>Backup <span class="muted">– tas automatisk ved hver endring</span></h2>
  <?php if (!$backups): ?><p class="muted small">Ingen backups ennå.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Tidspunkt</th><th class="r">Lenker</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($backups as $f):
        $d = json_decode((string)@file_get_contents($f), true);
        $n = is_array($d) ? count(isset($d['links']) ? (array)$d['links'] : $d) : 0;
        $ts = DateTime::createFromFormat('Ymd-His', substr(basename($f, '.json'), 6)); ?>
      <tr><td><?= h($ts ? $ts->format('d.m.Y H:i:s') : basename($f)) ?></td><td class="r"><?= $n ?></td>
        <td class="r"><form method="post" class="inline" data-confirm="Gjenopprette lenkene fra denne backupen?">
          <?= csrf_field() ?><input type="hidden" name="a" value="restore"><input type="hidden" name="p" value="data"><input type="hidden" name="file" value="<?= h(basename($f)) ?>">
          <button class="btn small">Gjenopprett</button></form></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card">
  <h2>MAC-produsenter (IEEE OUI)</h2>
  <p class="muted small">
    <?php if (is_file($oui)): ?>Lastet ned <?= date('d.m.Y', (int)filemtime($oui)) ?> (<?= number_format(filesize($oui) / 1048576, 1, ',', ' ') ?> MB).
    <?php else: ?>Ikke lastet ned – MAC-verktøyet viser da ikke produsent.<?php endif; ?>
    Listen hentes også når <code>install.sh</code> kjøres og den er eldre enn 30 dager.
  </p>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="oui_update"><input type="hidden" name="p" value="data">
    <button class="btn"><?= is_file($oui) ? 'Oppdater nå' : 'Last ned nå' ?></button></form>
</div>

<?php elseif ($p === 'dns' && dns_enabled()):
    $c = dns_cfg();
    $z = strtolower(trim((string)($_GET['z'] ?? '')));
    $zones = []; $err = '';
    try { $zones = dns_zones(); } catch (Throwable $e) { $err = $e->getMessage(); }
    $names = array_map(fn($x) => rtrim($x['name'], '.'), $zones);
    if ($z !== '' && !in_array($z, $names, true)) $z = '';
    $ip = (string)($c['server_ip'] ?? ''); ?>
<?php if ($err): ?><div class="flash err"><?= h($err) ?></div><?php endif; ?>

<?php if ($z === ''): ?>
<div class="card">
  <h2>Intern DNS</h2>
  <dl class="kv">
    <div><dt>DNS-server for klientene</dt><dd class="mono"><?= h(implode(', ', (array)($c['listen'] ?? []))) ?></dd></div>
    <div><dt>Tillatte nett</dt><dd class="mono"><?= h(implode(', ', (array)($c['allow'] ?? []))) ?></dd></div>
    <div><dt>Soner</dt><dd><?= count($zones) ?></dd></div>
  </dl>
  <p class="muted small mt">Sett <code><?= h($ip) ?></code> som DNS-server i VPN-profilen. Med split DNS sender du bare de interne sonene hit. Endringer virker med en gang.</p>
</div>

<div class="card">
  <h2>Soner</h2>
  <?php if (!$zones): ?><p class="muted small">Ingen soner ennå.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Sone</th><th class="r">Serienummer</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($zones as $zz): $zn = rtrim($zz['name'], '.'); ?>
      <tr><td><a href="?p=dns&amp;z=<?= h(rawurlencode($zn)) ?>"><strong><?= h($zn) ?></strong></a></td>
        <td class="r mono small"><?= h((string)($zz['serial'] ?? '')) ?></td>
        <td class="r"><a class="btn small" href="?p=dns&amp;z=<?= h(rawurlencode($zn)) ?>">Åpne</a></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
  <h3>Ny sone</h3>
  <form method="post" class="row">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_zone_add"><input type="hidden" name="p" value="dns">
    <input name="zone" required placeholder="intern.firma.no" class="mono" autocomplete="off">
    <button class="btn primary">Legg til sone</button>
  </form>
  <p class="muted small">Bruk et underdomene av et domene dere eier (f.eks. <code>intern.firma.no</code>). Unngå <code>.local</code> (brukes av mDNS på Mac/iPhone) og navn som finnes på internett.</p>
</div>

<?php else:
    $zd = []; try { $zd = dns_zone($z); } catch (Throwable $e) { echo '<div class="flash err">' . h($e->getMessage()) . '</div>'; }
    $rows = [];
    foreach ($zd['rrsets'] ?? [] as $rr) {
        if ($rr['type'] === 'SOA') continue;
        foreach ($rr['records'] as $r) $rows[] = ['fq' => $rr['name'], 'rel' => dns_rel($rr['name'], $z), 'type' => $rr['type'], 'ttl' => $rr['ttl'], 'content' => $r['content']];
    }
    usort($rows, fn($a, $b) => [$a['rel'] === '@' ? '' : $a['rel'], $a['type']] <=> [$b['rel'] === '@' ? '' : $b['rel'], $b['type']]);
    $test = $_SESSION['dns_test'] ?? null; unset($_SESSION['dns_test']); ?>
<p><a href="?p=dns">← Alle soner</a></p>
<div class="card">
  <h2><?= h($z) ?> <span class="sc"><?= count($rows) ?> poster</span></h2>
  <table class="list admin">
    <thead><tr><th>Navn</th><th>Type</th><th>Verdi</th><th class="r">TTL</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): $locked = $r['type'] === 'NS' && $r['rel'] === '@'; ?>
      <tr><td class="mono"><?= h($r['rel']) ?><?php if ($r['rel'] !== '@'): ?><span class="muted">.<?= h($z) ?></span><?php endif; ?></td>
        <td><span class="tag <?= $r['type'] === 'CNAME' ? 'chg' : '' ?>"><?= h($r['type']) ?></span></td>
        <td class="mono"><?= h($r['content']) ?></td><td class="r small muted"><?= (int)$r['ttl'] ?></td>
        <td class="r"><?php if (!$locked): ?><form method="post" class="inline" data-confirm="Slette <?= h($r['rel'] . ' ' . $r['type'] . ' ' . $r['content']) ?>?">
          <?= csrf_field() ?><input type="hidden" name="a" value="dns_rec_delete"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
          <input type="hidden" name="fq" value="<?= h($r['fq']) ?>"><input type="hidden" name="type" value="<?= h($r['type']) ?>"><input type="hidden" name="content" value="<?= h($r['content']) ?>">
          <button class="btn small danger">Slett</button></form><?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h3>Ny post</h3>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_rec_add"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <label>Navn <span class="muted">(portal, *.lab eller @)</span><input name="name" required class="mono" placeholder="portal" autocomplete="off"></label>
    <label>Type<select name="type"><option>A</option><option>CNAME</option></select></label>
    <label>Verdi <span class="muted">(IP for A, vertsnavn for CNAME)</span><input name="value" id="rec-value" required class="mono" autocomplete="off"></label>
    <label>TTL (sek)<input type="number" name="ttl" value="60" min="30" max="86400"></label>
    <div class="wide row">
      <button class="btn primary">Lagre post</button>
      <?php if ($ip !== ''): ?><button type="button" class="btn" data-fill="rec-value" data-value="<?= h($ip) ?>">Denne serveren (<?= h($ip) ?>)</button><?php endif; ?>
      <label class="check"><input type="checkbox" name="replace"> Erstatt eksisterende A-poster på navnet</label>
    </div>
  </form>
</div>

<div class="card">
  <h2>Test oppslag</h2>
  <form method="post" class="row">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_test"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <input name="name" required class="mono" placeholder="portal" value="<?= h($test['name'] ?? '') ?>" autocomplete="off">
    <button class="btn">Slå opp via <?= h($ip ?: 'DNS') ?></button>
  </form>
  <?php if ($test): ?><pre class="mt"><?= h($test['out']) ?></pre><?php endif; ?>
</div>

<div class="card danger-zone">
  <h2>Slett sonen</h2>
  <p class="muted small">Sletter <strong><?= h($z) ?></strong> med alle poster. Klienter får ikke lenger svar på navnene.</p>
  <form method="post" class="row" data-confirm="Slette sonen <?= h($z) ?> med alle poster?">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_zone_delete"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <input name="confirm_zone" placeholder="Skriv <?= h($z) ?>" autocomplete="off" required>
    <button class="btn danger">Slett sone</button>
  </form>
</div>
<?php endif; ?>
<?php elseif ($p === 'fgt'):
    $devs = fgt_devices();
    $edit = null;
    foreach ($devs as $d) if ($d['id'] === ($_GET['id'] ?? '')) $edit = $d;
    $snmpOk = extension_loaded('snmp') || fgt_mock(); ?>
<?php if (!$snmpOk): ?><div class="flash warn">PHP-utvidelsen <code>snmp</code> mangler. Kjør <code>sudo ./install.sh</code> på nytt (den installerer php-snmp).</div><?php endif; ?>
<div class="card">
  <h2>FortiGate-enheter <span class="muted">– live data via SNMPv3 på forsiden</span></h2>
  <?php if (!$devs): ?><p class="muted small">Ingen enheter ennå. Legg til en under.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Navn</th><th>Adresse</th><th>Bruker</th><th>Sikkerhet</th><th>Grensesnitt</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($devs as $d): ?>
      <tr><td><strong><?= h($d['name']) ?></strong></td>
        <td class="mono small"><?= h($d['host']) ?><?= $d['port'] !== 161 ? ':' . (int)$d['port'] : '' ?></td>
        <td class="mono small"><?= h($d['user']) ?></td>
        <td class="small"><?= h($d['auth_proto']) ?> / <?= h($d['priv_proto']) ?></td>
        <td class="mono small"><?= h($d['interfaces'] ?: 'wan*') ?><?= !empty($d['sl']['on']) ? ' <span class="tag chg">Starlink ' . h($d['sl']['if'] ?: '') . '</span>' : '' ?></td>
        <td class="r nowrap">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="fgt_test"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small">Test</button></form>
          <?php if (!empty($d['sl']['on'])): ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="sl_test"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small">Test Starlink</button></form><?php endif; ?>
          <a class="btn small" href="?p=fgt&amp;id=<?= h($d['id']) ?>">Endre</a>
          <form method="post" class="inline" data-confirm="Fjerne <?= h($d['name']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="fgt_delete"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small danger">Fjern</button></form>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card">
  <h2><?= $edit ? 'Endre ' . h($edit['name']) : 'Legg til FortiGate' ?></h2>
  <form method="post" class="grid" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="fgt_save"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($edit['id'] ?? '') ?>">
    <label>Navn<input name="name" value="<?= h($edit['name'] ?? '') ?>" placeholder="FGT-Hovedkontor"></label>
    <label>Adresse (IP eller FQDN)<input name="host" required class="mono" value="<?= h($edit['host'] ?? '') ?>" placeholder="192.168.10.1"></label>
    <label>UDP-port<input type="number" name="port" min="1" max="65535" value="<?= (int)($edit['port'] ?? 161) ?>"></label>
    <label>SNMPv3-bruker<input name="user" required class="mono" value="<?= h($edit['user'] ?? '') ?>" placeholder="linkportal"></label>
    <label>Autentisering<select name="auth_proto"><?php foreach (FGT_AUTH_PROTOS as $x): ?><option <?= ($edit['auth_proto'] ?? 'SHA256') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Autentiseringspassord<input type="password" name="auth_pass" minlength="8" <?= $edit ? '' : 'required' ?> placeholder="<?= $edit ? 'uendret' : 'minst 8 tegn' ?>" autocomplete="new-password"></label>
    <label>Kryptering<select name="priv_proto"><?php foreach (FGT_PRIV_PROTOS as $x): ?><option <?= ($edit['priv_proto'] ?? 'AES128') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Krypteringspassord<input type="password" name="priv_pass" minlength="8" <?= $edit ? '' : 'required' ?> placeholder="<?= $edit ? 'uendret' : 'minst 8 tegn' ?>" autocomplete="new-password"></label>
    <label class="wide">Grensesnitt som vises <span class="muted">(kommaseparert, f.eks. wan1, wan2, internal – tomt = alle wan*)</span><input name="interfaces" class="mono" value="<?= h($edit['interfaces'] ?? '') ?>"></label>
    <?php $sl = $edit['sl'] ?? []; ?>
    <fieldset class="wide sl-fields">
      <legend><label class="check"><input type="checkbox" name="sl_on" <?= !empty($sl['on']) ? 'checked' : '' ?>> Starlink bak denne brannmuren</label></legend>
      <div class="grid">
        <label>Starlink-adresse <span class="muted">(tomt = samme som brannmuren, via VIP)</span><input name="sl_host" class="mono" value="<?= h($sl['host'] ?? '') ?>" placeholder="<?= h($edit['host'] ?? '192.168.10.1') ?>"></label>
        <label>Port <span class="muted">(9201 = gRPC-web, 9200 = gRPC)</span><input type="number" name="sl_port" min="1" max="65535" value="<?= (int)($sl['port'] ?? 9201) ?>"></label>
        <label>WAN-grensesnitt <span class="muted">(for kobling til trafikk og SD-WAN)</span><input name="sl_if" class="mono" value="<?= h($sl['if'] ?? 'wan2') ?>" placeholder="wan2"></label>
      </div>
    </fieldset>
    <div class="wide row">
      <button class="btn primary">Lagre</button>
      <button class="btn" name="test" value="1">Lagre og test</button>
      <?php if ($edit): ?><a class="btn ghost" href="?p=fgt">Avbryt</a><?php endif; ?>
    </div>
  </form>
  <p class="muted small">Passordene lagres bare på serveren (i <code>fortigate.json</code> i datamappa) og sendes aldri til nettleseren. Bruk en egen SNMP-bruker som bare kan lese.</p>
</div>

<div class="card">
  <h2>Oppsett på FortiGate</h2>
  <p class="muted small">Kjør i FortiOS-CLI (bytt brukernavn og passord). <code>aes</code> i FortiOS er AES128. Husk å tillate SNMP på grensesnittet som portalserveren når FortiGate gjennom, og gjerne en local-in-policy som bare slipper inn portalserverens IP.</p>
  <pre class="mono small code">config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "linkportal"
        set queries enable
        set query-port 161
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd &lt;autentiseringspassord&gt;
        set priv-proto aes
        set priv-pwd &lt;krypteringspassord&gt;
    next
end
config system interface
    edit "internal"
        append allowaccess snmp
    next
end</pre>
</div>

<?php if (!empty($_SESSION['sl_test']) && $_SESSION['sl_test']['at'] > time() - 600): $tr = $_SESSION['sl_test']; ?>
<div class="card">
  <h2>Siste Starlink-test <span class="muted">– <?= h(date('H:i:s', $tr['at'])) ?></span></h2>
  <?php if ($tr['ok']): $ts = $tr['status']; ?>
  <dl class="agent-meta">
    <div><dt>Status</dt><dd><?= h($ts['state']) ?></dd></div>
    <div><dt>Forsinkelse / tap</dt><dd><?= $ts['lat'] !== null ? round($ts['lat']) . ' ms' : '–' ?> · <?= $ts['drop'] !== null ? round($ts['drop'] * 100, 2) . ' %' : '–' ?></dd></div>
    <div><dt>Ned / opp nå</dt><dd><?= $ts['down'] !== null ? round($ts['down'] / 1e6, 1) . ' Mbit/s' : '–' ?> / <?= $ts['up'] !== null ? round($ts['up'] / 1e6, 1) . ' Mbit/s' : '–' ?></dd></div>
    <div><dt>Hindret</dt><dd><?= $ts['obs'] !== null ? round($ts['obs'] * 100, 2) . ' %' : '–' ?><?= $ts['cob'] ? ' (akkurat nå)' : '' ?></dd></div>
    <div><dt>Programvare</dt><dd class="mono"><?= h($ts['sw'] ?: '–') ?></dd></div>
    <div><dt>Maskinvare / ID</dt><dd class="mono small"><?= h(trim($ts['hw'] . ' · ' . $ts['id'], ' ·')) ?: '–' ?></dd></div>
    <div><dt>GPS</dt><dd><?= $ts['gps_ok'] === null ? '–' : ($ts['gps_ok'] ? 'OK' : 'ugyldig') . ($ts['gps_sats'] !== null ? ' · ' . (int)$ts['gps_sats'] . ' satellitter' : '') ?></dd></div>
    <div><dt>Varsler</dt><dd><?= $ts['alerts'] ? h(implode(', ', $ts['alerts'])) : 'ingen' ?></dd></div>
  </dl>
  <details class="sl-dump"><summary class="small">Rått svar fra parabolen (feltnummer: verdi) – brukes til å justere tolkningen hvis noe ser feil ut</summary><pre class="mono small code"><?= h($tr['dump']) ?></pre></details>
  <?php else: ?><p class="small bad"><?= h($tr['error']) ?></p><?php endif; ?>
</div>
<?php endif; ?>

<div class="card">
  <h2>Starlink: oppsett på FortiGate</h2>
  <p class="muted small">Alle Starlink-paraboler har adressen 192.168.100.1. For at portalen skal nå riktig parabol på hver lokasjon, videresendes en port på brannmuren (VIP) til parabolen. Da bruker portalen samme adresse som for SNMP. Bytt <code>internal</code>, <code>wan2</code> og portalserverens adresse til ditt oppsett. Ruten til 192.168.100.1 via wan2 har du allerede.</p>
  <pre class="mono small code">config firewall address
    edit "linkportal"
        set subnet <?= h(($_SERVER['REMOTE_ADDR'] ?? '192.168.10.5')) ?>/32   # portalserveren
    next
end
config firewall vip
    edit "starlink-grpc"
        set extintf "internal"
        set extip &lt;brannmurens IP på internal&gt;
        set mappedip "192.168.100.1"
        set portforward enable
        set extport 9201
        set mappedport 9201
    next
end
config firewall policy
    edit 0
        set name "linkportal-starlink"
        set srcintf "internal"
        set dstintf "wan2"
        set srcaddr "linkportal"
        set dstaddr "starlink-grpc"
        set action accept
        set schedule "always"
        set service "ALL_TCP"
        set nat enable
    next
end</pre>
  <p class="muted small">Port 9201 er gRPC-web (HTTP/1.1), og det er den portalen bruker som standard. Port 9200 (ren gRPC over HTTP/2) går også, men da må <em>Port</em> settes til 9200. Parabolen krever ikke innlogging for status. Hvis firmware endrer feltene, viser «Test Starlink» det rå svaret.</p>
</div>

<div class="card">
  <h2>Visning</h2>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="fgt_settings"><input type="hidden" name="p" value="fgt">
    <label>Oppdater hvert (sek)<input type="number" name="fgt_interval" min="5" max="300" value="<?= (int)setting('fgt_interval', 10) ?>"></label>
    <label class="check"><input type="checkbox" name="fgt_front" <?= setting('fgt_front', true) ? 'checked' : '' ?>> Vis brannmurene på forsiden</label>
    <div class="wide"><button class="btn primary">Lagre</button></div>
  </form>
</div>

<?php elseif ($p === 'scan'):
    $scfg = scan_config();
    $st  = scan_read('status.json') ?? [];
    $l   = scan_read('latest.json');
    $running = ($st['state'] ?? '') === 'running';
    $sch = $scfg['schedule'];
    $next = scan_next_slot($sch, time());
    $counts = array_fill_keys(SCAN_SEVERITIES, 0);
    $accNet = array_filter(accepted_all(), fn($k) => str_starts_with((string)$k, 'net:'), ARRAY_FILTER_USE_KEY);
    foreach ((array)($l['findings'] ?? []) as $f) if (!isset($accNet['net:' . $f['key']])) $counts[$f['severity']]++;
    $ch = $l['changes'] ?? [];
    $where = function (string $matched, string $ip) {   // «https://10.0.0.5:443 (NAS)»
        $n = device_name($ip);
        return $matched . ($n !== '' ? " ($n)" : '');
    };
    $newKeys = array_flip($ch['new_findings'] ?? []);
    $sevF = in_array($_GET['sev'] ?? '', SCAN_SEVERITIES, true) ? $_GET['sev'] : ''; ?>
<?php if (!scan_enabled()): ?>
<div class="card">
  <h2>Sårbarhetsskanneren er ikke installert</h2>
  <p class="muted small">Den installeres med <code>sudo ./install.sh --scanner</code>. Da kommer <strong>nmap</strong> og <strong>Nuclei</strong> på plass, sammen med en egen systembruker og en systemd-timer.
  Skanningen kjører utenfor webserveren, og malene med kjente sårbarheter oppdateres automatisk før hver kjøring.</p>
</div>
<?php else: ?>
<?php $trg = data_file('scan-now.trigger');
      $pending = !$running && is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0); ?>
<div class="scan-head card<?= $running || $pending ? ' running' : '' ?>" id="scan-status" data-live="scan" data-active="<?= $running || $pending ? 1 : 0 ?>">
  <div class="scan-state">
    <span class="dot <?= $running || $pending ? 'wn pulse' : ($l ? 'up' : '') ?>" id="scan-dot"></span>
    <div>
      <strong id="scan-phase"><?= $pending ? 'Venter på at skanningen starter …' : ($running ? h($st['phase'] ?: 'Skanner') : ($l ? 'Klar' : 'Ikke skannet ennå')) ?></strong>
      <div class="muted small" id="scan-sub">
        <?php if ($running): ?>Startet <?= h(scan_fmt_time($st['started'] ?? null)) ?><?= ($st['targets'] ?? 0) > 1 ? ' · mål ' . (int)$st['target'] . ' av ' . (int)$st['targets'] : '' ?>
        <?php else: ?>Sist: <?= h(scan_fmt_time($l['finished'] ?? null)) ?><?= $l ? ' (' . h(scan_fmt_dur((int)$l['duration'])) . ')' : '' ?> · Neste: <?= $sch['mode'] === 'off' ? 'bare manuelt' : h(scan_fmt_time($next)) ?><?php endif; ?>
      </div>
    </div>
  </div>
  <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_now"><input type="hidden" name="p" value="scan">
    <button class="btn primary" id="scan-btn" <?= $running || $pending ? 'hidden' : '' ?>><svg class="i"><use href="#i-go"/></svg> Skann nå</button></form>
  <form method="post" class="inline" id="scan-stop" <?= $running ? '' : 'hidden' ?> data-confirm="Stoppe skanningen? Resultatene fra forrige fullførte skanning beholdes."><?= csrf_field() ?><input type="hidden" name="a" value="scan_stop"><input type="hidden" name="p" value="scan">
    <button class="btn danger">■ Stopp</button></form>
  <div class="scan-prog" <?= $running ? '' : 'hidden' ?>><span id="scan-bar" data-pct="<?= (int)($st['pct'] ?? 0) ?>"></span></div>
</div>
<?php if (!empty($st['message']) && !$running): ?><div class="flash warn">Siste kjøring: <?= h($st['message']) ?></div><?php endif; ?>

<?php if ($l): ?>
<div class="sev-tiles">
  <?php foreach (SCAN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?p=scan<?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= SCAN_SEV_NO[$s] ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($l['hosts']) ?></b><span>Verter</span></div>
  <div class="sev-tile"><b><?= count($accNet) ?></b><span>Godkjent</span></div>
</div>

<?php if (empty($ch['first'])):
    $chg = array_filter(['Nye funn' => count($ch['new_findings'] ?? []), 'Løst' => count($ch['resolved'] ?? []), 'Nye verter' => count($ch['new_hosts'] ?? []),
                         'Borte' => count($ch['gone_hosts'] ?? []), 'Nye porter' => count($ch['new_ports'] ?? []), 'Lukkede porter' => count($ch['closed_ports'] ?? [])]); ?>
<div class="card">
  <h2>Endringer siden forrige skanning</h2>
  <?php if (!$chg): ?><p class="muted small">Ingen endringer.</p><?php else: ?>
  <div class="chg-list">
    <?php foreach ($ch['new_hosts'] ?? [] as $x): ?><span class="tag new">+ vert <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['gone_hosts'] ?? [] as $x): ?><span class="tag gone">− vert <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['new_ports'] ?? [] as $x): ?><span class="tag warn">+ port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['closed_ports'] ?? [] as $x): ?><span class="tag">− port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['resolved'] ?? [] as $x): ?><span class="tag new">✓ løst: <?= h($x['name']) ?> (<?= h($x['matched']) ?>)</span><?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card" id="funn">
  <h2>Funn<?= $sevF ? ' – ' . SCAN_SEV_NO[$sevF] : '' ?> <span class="muted">– Nuclei <?= h($l['nuclei'] ?: '') ?>, maler <?= h($l['templates'] ?: '') ?></span></h2>
  <?php $list = array_filter($l['findings'], fn($f) => (!$sevF || $f['severity'] === $sevF) && !isset($accNet['net:' . $f['key']]));
  if (!$list): ?><p class="muted small">Ingen funn<?= $sevF ? ' med denne alvorlighetsgraden' : '' ?>. 👍</p><?php else: ?>
  <div class="findings">
  <?php foreach ($list as $f): ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= SCAN_SEV_NO[$f['severity']] ?? h($f['severity']) ?></span>
        <span class="f-name"><?= h($f['name']) ?><?= isset($newKeys[$f['key']]) ? ' <span class="tag new">ny</span>' : '' ?></span>
        <span class="mono small f-where"><?= h($where($f['matched'], $f['ip'])) ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cve'] || $f['cvss']): ?><p class="small">
          <?php foreach ($f['cve'] as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?>
          <?php if ($f['cvss']): ?><span class="tag">CVSS <?= h((string)$f['cvss']) ?></span><?php endif; ?></p><?php endif; ?>
        <?php if ($f['description']): ?><p class="small"><?= nl2br(h($f['description'])) ?></p><?php endif; ?>
        <?php if ($f['remediation']): ?><p class="small"><strong>Tiltak:</strong> <?= nl2br(h($f['remediation'])) ?></p><?php endif; ?>
        <?php if ($f['extracted']): ?><p class="small mono"><?= h(implode(', ', array_map('strval', $f['extracted']))) ?></p><?php endif; ?>
        <p class="small muted">Mal: <span class="mono"><?= h($f['id']) ?></span>
        <?php foreach ($f['refs'] as $r): if (!preg_match('#^https?://#i', $r)) continue; ?> · <a href="<?= h($r) ?>" target="_blank" rel="noopener noreferrer"><?= h(parse_url($r, PHP_URL_HOST) ?: $r) ?></a><?php endforeach; ?></p>
        <?= accept_form('net:' . $f['key'], 'scan', ['title' => $f['name'], 'severity' => $f['severity']], $where($f['matched'], $f['ip'])) ?>
      </div>
    </details>
  <?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>

<?= accepted_section($accNet, 'scan') ?>

<div class="card">
  <h2>Verter og åpne porter <span class="muted">– gi enhetene navn, så vises de i funn og på tvers av skanninger</span></h2>
  <?php if (!$l['hosts']): ?><p class="muted small">Fant ingen verter som svarte.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>IP</th><th>Navn</th><th>Nett</th><th>Åpne porter</th></tr></thead>
    <tbody>
    <?php foreach ($l['hosts'] as $ip => $hh): ?>
      <tr><td class="mono"><?= h((string)$ip) ?><?= in_array((string)$ip, $ch['new_hosts'] ?? [], true) ? ' <span class="tag new">ny</span>' : '' ?></td>
        <td class="small"><form method="post" class="name-form"><?= csrf_field() ?><input type="hidden" name="a" value="device_name"><input type="hidden" name="p" value="scan"><input type="hidden" name="ip" value="<?= h((string)$ip) ?>">
          <input name="name" maxlength="80" value="<?= h(device_name((string)$ip)) ?>" placeholder="<?= h($hh['name'] ?: 'Gi navn …') ?>"><button class="btn small ghost" title="Lagre navn"><svg class="i"><use href="#i-check"/></svg></button></form></td>
        <td class="small muted"><?= h($hh['target']) ?></td>
        <td class="ports"><?php foreach ($hh['ports'] as $pp): ?><span class="port" title="<?= h(trim($pp['service'] . ' ' . $pp['version'])) ?>"><b><?= (int)$pp['port'] ?></b> <?= h($pp['service']) ?><?= $pp['version'] !== '' ? ' <i>' . h($pp['version']) . '</i>' : '' ?></span><?php endforeach; ?><?= !$hh['ports'] ? '<span class="muted small">–</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card">
  <h2>Mål <span class="muted">– nett som skannes (maks /20 per mål)</span></h2>
  <?php if ($scfg['targets']): ?>
  <table class="list admin">
    <thead><tr><th>Navn</th><th>Nett</th><th>Unntak</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($scfg['targets'] as $t): ?>
      <tr class="<?= empty($t['enabled']) ? 'off' : '' ?>"><td><strong><?= h($t['name']) ?></strong><?= empty($t['enabled']) ? ' <span class="tag">av</span>' : '' ?></td>
        <td class="mono small"><?= h($t['cidr']) ?></td><td class="mono small"><?= h($t['exclude'] ?: '–') ?></td>
        <td class="r nowrap">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_toggle"><input type="hidden" name="p" value="scan"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small"><?= empty($t['enabled']) ? 'Slå på' : 'Slå av' ?></button></form>
          <form method="post" class="inline" data-confirm="Fjerne <?= h($t['cidr']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_delete"><input type="hidden" name="p" value="scan"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small danger">Fjern</button></form>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php else: ?><p class="muted small">Ingen mål ennå.</p><?php endif; ?>
  <h3>Nytt mål</h3>
  <form method="post" class="grid" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_target_add"><input type="hidden" name="p" value="scan">
    <label>Navn<input name="name" placeholder="Kontor-LAN"></label>
    <label>Nett (CIDR)<input name="cidr" required class="mono" placeholder="192.168.10.0/24"></label>
    <label class="wide">Unntak <span class="muted">(valgfritt – IP-er eller nett som ikke skal røres, kommaseparert)</span><input name="exclude" class="mono" placeholder="192.168.10.1, 192.168.10.200/29"></label>
    <div class="wide"><button class="btn primary">Legg til</button></div>
  </form>
</div>

<div class="card">
  <h2>Tidsplan og valg</h2>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_schedule"><input type="hidden" name="p" value="scan">
    <label>Kjør<select name="mode">
      <option value="daily" <?= $sch['mode'] === 'daily' ? 'selected' : '' ?>>Hver natt</option>
      <option value="weekly" <?= $sch['mode'] === 'weekly' ? 'selected' : '' ?>>Én gang i uka</option>
      <option value="off" <?= $sch['mode'] === 'off' ? 'selected' : '' ?>>Bare manuelt</option></select></label>
    <label>Ukedag (ukentlig)<select name="weekday"><?php foreach (SCAN_WEEKDAYS as $n => $wd): ?><option value="<?= $n ?>" <?= (int)$sch['weekday'] === $n ? 'selected' : '' ?>><?= $wd ?></option><?php endforeach; ?></select></label>
    <label>Klokkeslett<select name="hour"><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (int)$sch['hour'] === $hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
    <label>Porter per vert<select name="top_ports">
      <option value="1000" <?= (int)$scfg['options']['top_ports'] === 1000 ? 'selected' : '' ?>>1000 vanligste</option>
      <option value="100" <?= (int)$scfg['options']['top_ports'] === 100 ? 'selected' : '' ?>>100 vanligste (raskt)</option></select></label>
    <label>Maks pakker per sekund<input type="number" name="rate" min="50" max="2000" value="<?= (int)$scfg['options']['rate'] ?>"></label>
    <label class="wide">Omfang for Nuclei<select name="scope"><?php foreach (SCAN_SCOPES as $k => [$lbl, $desc]): ?><option value="<?= $k ?>" <?= ($scfg['options']['scope'] ?? 'known') === $k ? 'selected' : '' ?>><?= h($lbl) ?> – <?= h($desc) ?></option><?php endforeach; ?></select></label>
    <label class="check wide"><input type="checkbox" name="default_login" <?= !empty($scfg['options']['default_login']) ? 'checked' : '' ?>> Test standardpassord <span class="muted">(prøver innlogging – kan låse kontoer)</span></label>
    <div class="wide"><button class="btn primary">Lagre</button></div>
  </form>
  <p class="muted small">Skanningen er laget for å være skånsom: ingen DoS-, fuzzing- eller inntrengende maler, og ingen tilbakekall til eksterne tjenester (Nuclei kjører med <code>-ni</code>). Den sjekker kjente sårbarheter (CVE), feilkonfigurasjon, utdaterte versjoner og eksponerte paneler.</p>
</div>
<?php endif; ?>
<?php elseif ($p === 'agents'):
    $base = (($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'portal');
    $ago = function (?int $ts): string {
        if (!$ts) return 'aldri';
        $d = time() - $ts;
        return $d < 90 ? 'nå nettopp' : ($d < 5400 ? round($d / 60) . ' min siden' : ($d < 172800 ? round($d / 3600) . ' t siden' : round($d / 86400) . ' d siden'));
    };
    $aid = (string)($_GET['id'] ?? '');
    $conf = agents_conf();
    if ($aid !== '' && isset($conf['agents'][$aid])):
        $ag = $conf['agents'][$aid] + ['id' => $aid];
        $d  = agent_data($aid) ?? [];
        $rp = $d['report'] ?? ['meta' => [], 'packages' => [], 'updates' => [], 'ports' => [], 'users' => [], 'checks' => []];
        $m  = $rp['meta'];
        $online = ($ag['last_seen'] ?? 0) > time() - AGENT_ONLINE_SEC;
        $acc = array_filter(accepted_all(), fn($k) => str_starts_with((string)$k, "agt:$aid:"), ARRAY_FILTER_USE_KEY);
        $findings = array_filter((array)($d['findings'] ?? []), fn($f) => !isset($acc["agt:$aid:" . $f['key']]));
        $counts = agent_counts($aid, $d);
        $sevF = in_array($_GET['sev'] ?? '', VULN_SEVERITIES, true) ? $_GET['sev'] : '';
        $hid = '<input type="hidden" name="id" value="' . h($aid) . '">';
        $upt = (int)($m['uptime'] ?? 0); ?>
<p><a href="?p=agents" class="back-link"><svg class="i"><use href="#i-left"/></svg> Alle agenter</a></p>
<div class="card agent-head">
  <div class="ah-title">
    <span class="dot <?= $online ? 'up' : 'down' ?>"></span>
    <div>
      <h2><?= h(agent_display($ag)) ?> <span class="tag"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Windows' : 'Linux' ?></span></h2>
      <div class="muted small"><?= h($m['os_name'] ?? '') ?> · sist rapport <?= h($ago($ag['last_seen'] ?? 0)) ?><?= !empty($d['processing']) ? ' · regner ut funn …' : '' ?></div>
    </div>
    <form method="post" class="name-form ah-rename"><?= csrf_field() ?><input type="hidden" name="a" value="agent_rename"><input type="hidden" name="p" value="agents"><?= $hid ?>
      <input name="name" maxlength="80" value="<?= h($ag['name'] ?? '') ?>" placeholder="Visningsnavn (valgfritt)"><button class="btn small ghost" title="Lagre navn"><svg class="i"><use href="#i-check"/></svg></button></form>
    <?php $pend = agent_check_pending($ag); $av = (int)($m['agent_version'] ?? 1); ?>
    <div class="ah-check" data-live="agent" data-id="<?= h($aid) ?>" data-since="<?= (int)($d['received'] ?? 0) ?>" data-pending="<?= $pend ? 1 : 0 ?>">
      <?php if ($pend): ?><span class="dot wn pulse"></span><span id="agent-live" class="small">Venter på agenten …</span>
      <?php else: ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="p" value="agents"><?= $hid ?>
        <button class="btn small primary" title="Agenten sender ny rapport innen 1–2 minutter">⟳ Sjekk nå</button></form><?php endif; ?>
    </div>
  </div>
  <?php if ($av < AGENT_LATEST): ?><p class="flash warn small">Agenten er v<?= $av ?> og kan ikke «Sjekk nå» eller oppdatere seg selv. Kjør installasjonskommandoen (Legg til agent) én gang på maskinen – etter det oppdaterer den seg selv.</p><?php endif; ?>
  <dl class="agent-meta">
    <div><dt>Vertsnavn</dt><dd class="mono"><?= h($m['fqdn'] ?? $ag['hostname'] ?? '') ?></dd></div>
    <div><dt>IP</dt><dd class="mono"><?= h(str_replace(',', ', ', $m['ips'] ?? '')) ?: h($ag['ip'] ?? '') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Bygg' : 'Kjerne' ?></dt><dd class="mono"><?= h($m['kernel'] ?? '') ?></dd></div>
    <div><dt>Oppetid</dt><dd><?= $upt ? h(intdiv($upt, 86400) . ' d ' . intdiv($upt % 86400, 3600) . ' t') : '–' ?></dd></div>
    <div><dt>Maskin</dt><dd><?= h($m['cpu'] ?? '') ?><?= !empty($m['mem_mb']) ? ' · ' . round((int)$m['mem_mb'] / 1024) . ' GB minne' : '' ?></dd></div>
    <div><dt>Disk</dt><dd><?= h($m['disk_root'] ?? '–') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Domene' : 'Plattform' ?></dt><dd><?= h(($ag['os_family'] ?? '') === 'windows' ? ($m['domain'] ?? '') : ($m['virt'] ?? '')) ?></dd></div>
    <div><dt>Oppdateringer</dt><dd><?= (int)($d['updates_security'] ?? 0) ?> sikkerhet · <?= (int)($d['updates_total'] ?? 0) ?> totalt<?= ($m['reboot_required'] ?? '0') === '1' ? ' · <span class="tag warn">omstart</span>' : '' ?></dd></div>
    <div><dt>Sist oppdatert</dt><dd><?= !empty($m['last_upgrade']) ? h(date('d.m.Y', (int)$m['last_upgrade'])) : '–' ?></dd></div>
    <div><dt>Støtte til</dt><dd><?= !empty($d['eol']) ? h(date('d.m.Y', (int)$d['eol']['ts'])) : '<span class="muted">ukjent</span>' ?></dd></div>
    <div><dt>CVE-database</dt><dd><?= h(($d['osv']['status'] ?? '–') === 'ok' ? 'OSV · ' . ($d['osv']['eco'] ?? '') . ((int)($d['osv']['unfixed'] ?? 0) ? ' · ' . (int)$d['osv']['unfixed'] . ' uten rettelse ennå' : '') : (($ag['os_family'] ?? '') === 'windows' ? 'Windows Update' : ($d['osv']['status'] ?? '–'))) ?></dd></div>
    <div><dt>Agent</dt><dd>v<?= h($m['agent_version'] ?? '?') ?> · registrert <?= h(date('d.m.Y', (int)($ag['created'] ?? 0))) ?></dd></div>
  </dl>
</div>

<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?p=agents&amp;id=<?= h($aid) ?><?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($rp['packages']) ?></b><span><?= ($ag['os_family'] ?? '') === 'windows' ? 'Programmer' : 'Pakker' ?></span></div>
  <div class="sev-tile"><b><?= count($acc) ?></b><span>Godkjent</span></div>
</div>

<div class="card" id="funn">
  <h2>Funn<?= $sevF ? ' – ' . VULN_SEV_NO[$sevF] : '' ?></h2>
  <?php $list = array_filter($findings, fn($f) => !$sevF || $f['severity'] === $sevF);
  if (!$d): ?><p class="muted small">Venter på første rapport fra agenten.</p>
  <?php elseif (!$list): ?><p class="muted small">Ingen funn<?= $sevF ? ' med denne alvorlighetsgraden' : '' ?>. 👍</p>
  <?php else: ?>
  <?php
    // Mange ventende oppdateringer samles i én gruppe, så viktige funn ikke drukner
    $upd = array_filter($list, fn($f) => $f['kind'] === 'update');
    $groupUpd = count($upd) > 4;
    $main = $groupUpd ? array_filter($list, fn($f) => $f['kind'] !== 'update') : $list;
    $renderList = [['items' => $main, 'group' => false]];
    if ($groupUpd) $renderList[] = ['items' => $upd, 'group' => true];
  ?>
  <?php foreach ($renderList as $blk):
    if (!$blk['items']) continue;
    if ($blk['group']):
      $top = array_reduce($blk['items'], fn($c, $f) => sev_max($c, $f['severity']), 'low'); ?>
  <details class="finding-group sev-<?= h($top) ?>">
    <summary><span class="sev-pill sev-<?= h($top) ?>"><?= VULN_SEV_NO[$top] ?></span><span class="f-name"><?= count($blk['items']) ?> sikkerhetsoppdateringer venter</span>
      <span class="small muted"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Installer via Windows Update' : 'Løses med apt upgrade / dnf upgrade' ?></span></summary>
  <?php endif; ?>
  <div class="findings">
  <?php foreach ($blk['items'] as $f): $isNew = ($d['seen'][$f['key']] ?? 0) > time() - 86400 && ($d['seen'][$f['key']] ?? 0) > (int)($ag['created'] ?? 0) + 7200; ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= VULN_SEV_NO[$f['severity']] ?></span>
        <span class="f-name"><?= h($f['title']) ?><?= $isNew ? ' <span class="tag new">ny</span>' : '' ?></span>
        <span class="small f-where"><?= h(['cve' => 'Sårbar pakke', 'update' => 'Oppdatering', 'check' => 'Herding', 'eol' => 'OS-støtte'][$f['kind']] ?? '') ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cves']): ?><p class="small"><?php foreach (array_slice($f['cves'], 0, 20) as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?></p><?php endif; ?>
        <?php if ($f['detail'] !== ''): ?><p class="small f-detail"><?= nl2br(h($f['detail'])) ?></p><?php endif; ?>
        <?php if ($f['fix'] !== ''): ?><p class="small"><strong>Tiltak:</strong> <?= h($f['fix']) ?></p><?php endif; ?>
        <?= accept_form("agt:$aid:" . $f['key'], 'agents', $f, agent_display($ag), $hid) ?>
      </div>
    </details>
  <?php endforeach; ?>
  </div>
  <?php if ($blk['group']): ?></details><?php endif; ?>
  <?php endforeach; ?>
  <?php endif; ?>
</div>

<?= accepted_section($acc, 'agents', $hid) ?>

<div class="agent-grid">
  <div class="card">
    <h2>Herding</h2>
    <?php if (!$rp['checks']): ?><p class="muted small">Ingen data.</p><?php else: ?>
    <table class="list admin checks">
      <tbody>
      <?php foreach ($rp['checks'] as $c): ?>
        <tr class="chk-<?= h($c['status']) ?>">
          <td class="chk-ico"><?= ['pass' => '<span class="ok">✓</span>', 'fail' => '<span class="bad">✕</span>', 'info' => '<span class="inf">i</span>'][$c['status']] ?? '<span class="muted">–</span>' ?></td>
          <td><?= h(AGENT_CHECK_LABEL[$c['id']] ?? $c['id']) ?></td>
          <td class="small muted"><?= h($c['detail']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>

  <div class="card">
    <h2>Brukere <span class="muted">– <?= ($ag['os_family'] ?? '') === 'windows' ? 'lokale og medlemmer av Administratorer' : 'med innlogging eller sudo' ?></span></h2>
    <?php if (!$rp['users']): ?><p class="muted small">Ingen data.</p><?php else: ?>
    <table class="list admin">
      <thead><tr><th>Bruker</th><th>Rolle</th><th>Detaljer</th></tr></thead>
      <tbody>
      <?php foreach ($rp['users'] as $u): ?>
        <tr class="<?= $u['enabled'] === '1' ? '' : 'off' ?>"><td class="mono"><?= h($u['name']) ?></td>
          <td><?= $u['admin'] === '1' ? '<span class="tag warn">admin</span>' : '<span class="tag">bruker</span>' ?><?= $u['enabled'] === '1' ? '' : ' <span class="tag">deaktivert</span>' ?></td>
          <td class="small muted"><?= h($u['detail']) ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>
</div>

<div class="card">
  <h2>Porter som lytter <span class="muted">– <?= count($rp['ports']) ?></span></h2>
  <?php if (!$rp['ports']): ?><p class="muted small">Ingen data.</p><?php else: ?>
  <div class="port-list">
    <?php foreach ($rp['ports'] as $pt):
      $local = preg_match('/^(127\.|::1$|localhost)/', $pt['address']);
      $all = in_array($pt['address'], ['0.0.0.0', '::', '*', '[::]'], true); ?>
    <span class="port<?= $local ? ' lo' : '' ?>" title="<?= h($pt['proto'] . ' ' . $pt['address'] . ':' . $pt['port']) ?>"><b><?= h($pt['port']) ?></b>/<?= h($pt['proto']) ?> <?= h($pt['process']) ?> <i><?= $local ? 'lokal' : ($all ? 'alle' : h($pt['address'])) ?></i></span>
    <?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>

<?php if ($rp['updates']): ?>
<details class="card">
  <summary><h2>Ventende oppdateringer <span class="muted">– <?= count($rp['updates']) ?>, <?= (int)($d['updates_security'] ?? 0) ?> sikkerhet</span></h2></summary>
  <table class="list admin">
    <thead><tr><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'KB' : 'Pakke' ?></th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Tittel' : 'Versjon' ?></th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rp['updates'] as $u): ?>
      <tr><td class="mono small"><?= h($u['id']) ?></td>
        <td class="small"><?= h($u['title'] !== '' ? $u['title'] : $u['current'] . ' → ' . $u['new']) ?></td>
        <td class="r"><?= $u['security'] === '1' ? '<span class="tag gone">sikkerhet' . ($u['severity'] !== '' ? ' · ' . h($u['severity']) : '') . '</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>
<?php endif; ?>

<details class="card">
  <summary><h2><?= ($ag['os_family'] ?? '') === 'windows' ? 'Installerte programmer' : 'Installerte pakker' ?> <span class="muted">– <?= count($rp['packages']) ?></span></h2></summary>
  <table class="list admin">
    <thead><tr><th>Navn</th><th>Versjon</th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Utgiver' : 'Kildepakke' ?></th></tr></thead>
    <tbody>
    <?php foreach ($rp['packages'] as $pk): ?>
      <tr><td class="small"><?= h($pk['name']) ?></td><td class="mono small"><?= h($pk['version']) ?></td><td class="small muted"><?= h(($ag['os_family'] ?? '') === 'windows' ? $pk['extra'] : $pk['source']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>

<div class="card danger-zone">
  <h2>Fjern agenten</h2>
  <p class="muted small">Sletter all data og tilbakekaller tokenet. Agenten på maskinen får «ukjent agent» ved neste rapport – avinstaller den med <code><?= ($ag['os_family'] ?? '') === 'windows' ? '-Uninstall' : 'linkportal-agent --uninstall' ?></code>.</p>
  <form method="post" data-confirm="Slette <?= h(agent_display($ag)) ?> og alle dataene?"><?= csrf_field() ?><input type="hidden" name="a" value="agent_delete"><input type="hidden" name="p" value="agents"><?= $hid ?><button class="btn danger">Slett agenten</button></form>
</div>

<?php else:
    $list = agents_list();
    $sum = agents_summary();
    $key = agents_enroll_key();
    $adding = isset($_GET['add']) || !$list;
    $allowNow = agents_conf()['allow']; ?>
<?php if ($list): ?>
<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?><div class="sev-tile sev-<?= $s ?>"><b><?= (int)$sum['counts'][$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></div><?php endforeach; ?>
  <div class="sev-tile"><b><?= (int)$sum['total'] - (int)$sum['offline'] ?><small>/<?= (int)$sum['total'] ?></small></b><span>Agenter på nett</span></div>
  <div class="sev-tile"><b><?= (int)$sum['security_updates'] ?></b><span>Sikkerhetsoppdat.</span></div>
</div>
<div class="card">
  <div class="card-head">
    <h2>Maskiner <span class="muted">– <?= count($list) ?></span></h2>
    <a class="muted small" href="?p=agents&amp;add=1#allow" title="Hvilke nett agentene kan rapportere fra">Tillatte nett: <?= $allowNow ? h(implode(', ', array_slice($allowNow, 0, 3)) . (count($allowNow) > 3 ? ' …' : '')) : 'alle' ?></a>
    <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="p" value="agents"><input type="hidden" name="id" value="all"><button class="btn small" title="Alle agenter (v2+) sender ny rapport innen 1–2 minutter">⟳ Sjekk alle</button></form>
    <?php if (!$adding): ?><a class="btn primary small" href="?p=agents&amp;add=1"><svg class="i"><use href="#i-plus"/></svg> Legg til agent</a><?php endif; ?>
  </div>
  <table class="list admin agents">
    <thead><tr><th>Maskin</th><th>OS</th><th>IP</th><th>Sist sett</th><th>Funn</th><th>Oppdateringer</th></tr></thead>
    <tbody>
    <?php foreach ($list as $ag): $dd = $ag['data'] ?? []; ?>
      <tr>
        <td><a href="?p=agents&amp;id=<?= h($ag['id']) ?>" class="agent-link"><span class="dot <?= $ag['online'] ? 'up' : 'down' ?>"></span><strong><?= h(agent_display($ag)) ?></strong></a>
          <?php if (($ag['name'] ?? '') !== ''): ?><span class="muted small mono"> <?= h($ag['hostname']) ?></span><?php endif; ?></td>
        <td class="small"><?= h(($dd['os_name'] ?? '') ?: ($ag['os'] ?? '')) ?><?= !empty($dd['eol']) && $dd['eol']['ts'] < time() ? ' <span class="tag gone">uten støtte</span>' : '' ?></td>
        <td class="mono small"><?= h($ag['ip'] ?? '') ?></td>
        <td class="small<?= $ag['online'] ? '' : ' bad' ?>"><?= h($ago($ag['last_seen'] ?? 0)) ?><?= agent_check_pending($ag) ? ' <span class="tag warn">sjekker …</span>' : '' ?></td>
        <td class="nowrap"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (!$ag['counts'][$s]) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$ag['counts'][$s] ?></b> <?= VULN_SEV_NO[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">Ingen</span>' ?></td>
        <td class="small"><?= (int)($dd['updates_security'] ?? 0) ?> sikk. / <?= (int)($dd['updates_total'] ?? 0) ?><?= !empty($dd['reboot']) ? ' <span class="tag warn">omstart</span>' : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<?php if ($adding): ?>
<div class="card add-agent">
  <div class="card-head">
    <h2>Legg til agent <span class="muted">– Linux (Debian/Ubuntu/RHEL) og Windows (10/11, Server 2016+)</span></h2>
    <?php if ($list): ?><a class="btn small ghost" href="?p=agents">Lukk</a><?php endif; ?>
  </div>
  <p class="muted small">Agenten samler inn OS, pakker/programmer, ventende oppdateringer, herding, brukere og porter, og sender til portalen hver time. Den trenger bare å nå <code><?= h($base) ?>/agent.php</code>. Den kjører som root/SYSTEM, men sender aldri passord eller filinnhold.</p>
  <h3>Linux (som root)</h3>
  <pre class="mono small code">curl -fsSL <?= h($base) ?>/agent/linkportal-agent.sh | sudo bash -s -- --install --url <?= h($base) ?> --key <?= h($key) ?></pre>
  <h3>Windows (PowerShell som administrator)</h3>
  <pre class="mono small code">iwr <?= h($base) ?>/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url <?= h($base) ?> -Key <?= h($key) ?></pre>
  <p class="muted small">Selvsignert sertifikat? Legg til <code>--insecure</code> / <code>-Insecure</code>. Står maskinene i andre nett enn de som har tilgang til portalen, må de slippes inn med <code>sudo ./install.sh --agent-allow 10.0.0.0/8,…</code>.
  Samme vertsnavn registreres som samme agent ved reinstallasjon.</p>
  <form method="post" class="inline" data-confirm="Lage ny registreringsnøkkel? Agenter som alt er installert, fortsetter å virke."><?= csrf_field() ?><input type="hidden" name="a" value="agent_rotate"><input type="hidden" name="p" value="agents"><button class="btn small">Lag ny registreringsnøkkel</button></form>
</div>

<div class="card" id="allow">
  <h2>Tillatte nett <span class="muted">– hvor agentene kan rapportere fra</span></h2>
  <?php $allow = agents_conf()['allow']; $me = (string)($_SERVER['REMOTE_ADDR'] ?? ''); ?>
  <p class="muted small">Tomt = alle maskiner som når <code>agent.php</code> (de trenger fortsatt gyldig token).
  Med nett i listen avvises rapporter og registrering fra andre adresser med 403. Gjelder med en gang – ingen omstart.
  IPv4 og IPv6, med eller uten prefiks.</p>
  <form method="post" class="allow-form"><?= csrf_field() ?><input type="hidden" name="a" value="agent_allow"><input type="hidden" name="p" value="agents">
    <textarea name="allow" rows="3" class="mono" placeholder="10.20.0.0/16&#10;172.16.5.0/24&#10;192.168.10.15"><?= h(implode("\n", $allow)) ?></textarea>
    <div class="row"><button class="btn primary">Lagre</button>
      <span class="muted small">Én per linje eller kommaseparert. Agenter som står utenfor listen nå:
      <?php $out = array_filter(agents_list(), fn($a) => !empty($a['ip']) && $allow && !agent_ip_allowed((string)$a['ip']));
      echo $out ? '<b class="bad">' . h(implode(', ', array_map(fn($a) => agent_display($a) . ' (' . $a['ip'] . ')', $out))) . '</b>' : 'ingen'; ?></span></div>
  </form>
  <p class="muted small">Dette kommer i tillegg til nginx: står portalen bak <code>--site-allow</code>, må agentnettene også slippes inn der med <code>sudo ./install.sh --agent-allow …</code> (eller la <code>--agent-allow</code> stå tomt og styre alt herfra hvis du ikke bruker <code>--site-allow</code>).</p>
</div>
<?php endif; ?>
<?php endif; ?>
<?php endif;
page_foot();
