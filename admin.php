<?php
// Link Portal – admin: tekster, innstillinger, data og passord
require __DIR__ . '/lib.php';
require __DIR__ . '/dns.php';
require __DIR__ . '/fortigate.php';
require_once __DIR__ . '/scanner.php';
require_once __DIR__ . '/vuln.php';
require_once __DIR__ . '/monitor.php';
admin_session_start();

$hash   = (string)setting('admin_hash', '');
$authed = !empty($_SESSION['admin']);
$a      = (string)($_POST['a'] ?? '');

$nav = '<nav class="seg"><a href="index.php">Portal</a><a href="security.php">Sikkerhet</a><a href="admin.php" class="on">Admin</a></nav>';

// ---------- Innlogging ----------
if ($a === 'login' && $hash !== '') {
    csrf_check();
    if (login_blocked()) { lplog('admin', 'warn', 'Innlogging blokkert – for mange feilede forsøk'); flash('For mange feilede forsøk. Prøv igjen om 15 minutter.', 'err'); redirect('admin.php'); }
    if (password_verify((string)($_POST['pw'] ?? ''), $hash)) {
        login_reset();
        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) save_settings(['admin_hash' => password_hash((string)$_POST['pw'], PASSWORD_DEFAULT)]);
        session_regenerate_id(true);
        $_SESSION['admin'] = true;
        lplog('admin', 'info', 'Logget inn');
        $next = (string)($_POST['next'] ?? '');
        redirect(preg_match('#^security\.php(\?[\w=&%.\-:]*)?$#', $next) ? $next : 'admin.php');
    }
    login_failed(); lplog('admin', 'warn', 'Feil passord ved innlogging'); usleep(800000); flash('Feil passord.', 'err'); redirect('admin.php');
}
if ($a === 'logout') { csrf_check(); lplog('admin', 'info', 'Logget ut'); $_SESSION = []; session_destroy(); session_start(); redirect('admin.php'); }

// Sikkerhet har flyttet til egen side
// Systemlogg live (JSON, krever innlogging)
if (($_GET['json'] ?? '') === 'log') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$authed) { http_response_code(401); echo '{"error":"logg inn"}'; exit; }
    session_write_close();
    $rows = lplog_read(log_filter_from($_GET) + ['since' => max(time() - 3600, (int)($_GET['since'] ?? 0) + 1)], 200);
    echo json_encode(['now' => time(), 'rows' => array_map('log_row_json', $rows)], JSON_UNESCAPED_UNICODE);
    exit;
}
if (in_array($_GET['p'] ?? '', ['scan', 'agents'], true) || isset($_GET['json'])) {
    $q = ($_GET['p'] ?? '') === 'agents' ? 't=agents' . (preg_match('/^[a-f0-9]{12}$/', (string)($_GET['id'] ?? '')) ? '&id=' . $_GET['id'] : '') : 't=net';
    if (isset($_GET['json'])) $q = 'json=' . rawurlencode((string)$_GET['json']) . (isset($_GET['id']) ? '&id=' . rawurlencode((string)$_GET['id']) : '');
    redirect('security.php?' . $q);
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
        <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="login"><input type="hidden" name="next" value="<?= h(preg_match('#^security\.php(\?[\w=&%.\-:]*)?$#', (string)($_GET['next'] ?? '')) ? (string)$_GET['next'] : '') ?>">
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

            // ---------- Overvåking ----------
            case 'mon_add':
                mon_add($_POST + ['src' => 'manual']);
                flash('Sjekken er lagt til. Første resultat kommer innen et minutt.');
                break;
            case 'mon_save':
                mon_save((string)($_POST['id'] ?? ''), $_POST);
                flash('Sjekken er lagret.');
                $back = 'admin.php?p=mon';
                break;
            case 'mon_toggle':
                mon_toggle((string)($_POST['id'] ?? ''));
                break;
            case 'mon_delete':
                mon_delete((string)($_POST['id'] ?? ''));
                flash('Sjekken og historikken er slettet.');
                break;
            case 'mon_pick':
                $n = 0; $skip = 0;
                foreach ((array)($_POST['pick'] ?? []) as $v) {
                    if (!is_string($v) || !preg_match('/^(ping|tcp|http|https)\|([0-9a-fA-F:.]+)\|(\d{1,5})$/', $v, $m)) continue;
                    try { mon_add(['type' => $m[1], 'host' => $m[2], 'port' => (int)$m[3], 'interval' => (int)($_POST['interval'] ?? 60), 'src' => 'scan', 'expect' => 'any']); $n++; }
                    catch (RuntimeException) { $skip++; }
                }
                if (!$n && !$skip) throw new RuntimeException('Velg minst én tjeneste.');
                flash("$n sjekker lagt til" . ($skip ? ", $skip fantes fra før" : '') . '. Første resultat kommer innen et minutt.');
                break;
            case 'mon_settings':
                mon_update(function ($c) {
                    $c['settings'] = ['links' => isset($_POST['links']), 'notify' => isset($_POST['notify']),
                                      'fails' => max(1, min(5, (int)($_POST['fails'] ?? 2))), 'timeout' => max(2, min(15, (int)($_POST['timeout'] ?? 5)))];
                    return $c;
                });
                flash('Lagret.');
                break;
            case 'mon_run':
                @set_time_limit(60);
                $n = mon_tick(true);
                flash("$n sjekker kjørt nå.");
                break;

        }
        lplog_action('admin', $a);
    } catch (Throwable $e) {
        flash($e instanceof RuntimeException ? $e->getMessage() : 'Feil: ' . $e->getMessage(), 'err');
        lplog_action('admin', $a, $e);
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
    <a href="?p=mon" class="<?= $p === 'mon' ? 'on' : '' ?>">Overvåking</a>
    <a href="?p=log" class="<?= $p === 'log' ? 'on' : '' ?>">Systemlogg</a>
    <a href="?p=news" class="<?= $p === 'news' ? 'on' : '' ?>">Hva er nytt<?= news_unseen() ? ' <span class="nb-dot" title="Nytt siden sist"></span>' : '' ?></a>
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
  <h2>Backup <span class="muted">– tas automatisk ved hver endring</span> <?= help('Før hver endring av lenkene lagres en kopi. De 10 siste beholdes. Ta med /var/lib/linkportal i den vanlige backupen for kopi utenfor serveren.') ?></h2>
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
  <h2>MAC-produsenter (IEEE OUI) <?= help('Listen over hvilken produsent som eier en MAC-adresse, brukt av MAC-oppslaget i verktøyene. Hentes fra IEEE.') ?></h2>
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
<?php elseif ($p === 'mon'):
    $mc = mon_conf();
    $mons = mon_all();
    $mst = mon_state();
    $lastRun = max([0, ...array_map(fn($x) => (int)($x['last'] ?? 0), $mst)]);
    $edit = isset($_GET['edit'], $mc['monitors'][$_GET['edit']]) ? $mc['monitors'][$_GET['edit']] + ['id' => (string)$_GET['edit']] : null;
    $have = []; foreach ($mons as $m) $have[mon_key($m)] = true;
    $scan = scan_enabled() ? scan_read('latest.json') : null;
    $pickHost = (string)($_GET['pick'] ?? '');
    ?>
<?php if (!$lastRun && $mons): ?>
<div class="flash warn">Ingen sjekker har kjørt ennå. Overvåkingen kjøres av <code>linkportal-mon.timer</code> – kjør <code>sudo ./install.sh</code> for å sette den opp, eller trykk «Kjør alle nå» for å teste.</div>
<?php endif; ?>

<div class="sec-cols">
<div class="sec-col">
  <div class="card">
    <div class="card-head"><h2>Overvåking <?= help("Sjekkene kjøres fra serveren hvert minutt (linkportal-mon.timer), også når ingen har siden åpen. Resultatet vises i Monitor-fanen på forsiden, med svartid, oppetid og historikk i 14 dager.\nPing: svarer verten? TCP: er porten åpen? HTTP/HTTPS: svarer webserveren (og når går sertifikatet ut?).") ?></h2>
      <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="mon_run"><input type="hidden" name="p" value="mon"><button class="btn small">Kjør alle nå</button></form></div>
    <p class="muted small"><?= count($mons) ?> sjekker · <?= count(array_filter($mons, fn($m) => !empty($m['enabled']))) ?> aktive · sist kjørt <?= $lastRun ? h(date('d.m H:i:s', $lastRun)) : 'aldri' ?> · <a href="index.php#monitor">Åpne Monitor</a></p>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="mon_settings"><input type="hidden" name="p" value="mon">
      <label class="check wide"><input type="checkbox" name="links" <?= $mc['settings']['links'] ? 'checked' : '' ?>> Overvåk alle lenker automatisk <?= help('Lenkene sjekkes på tjenesten i adressen (https://, ssh://, rdp:// …) eller med ping hvis adressen bare er et navn/IP. Gjelder både IP-adresser og vertsnavn, også eksterne som www.google.com. En ny lenke dukker opp med en gang og får første resultat innen et minutt. Enkeltlenker kan slås av i listen under.') ?></label>
      <label class="check wide"><input type="checkbox" name="notify" <?= $mc['settings']['notify'] ? 'checked' : '' ?>> Varsle når noe går ned eller kommer opp igjen <?= help('Bruker webhooken under Sikkerhet → Innstillinger → Varsling (Teams/Slack). Varselet sendes med en gang, ikke samlet i timen.') ?></label>
      <label>Nede etter<select name="fails"><?php for ($i = 1; $i <= 5; $i++): ?><option value="<?= $i ?>" <?= (int)$mc['settings']['fails'] === $i ? 'selected' : '' ?>><?= $i ?> feilet sjekk<?= $i > 1 ? 'er' : '' ?> på rad</option><?php endfor; ?></select></label>
      <label>Tidsavbrudd<select name="timeout"><?php foreach ([2, 3, 5, 10, 15] as $i): ?><option value="<?= $i ?>" <?= (int)$mc['settings']['timeout'] === $i ? 'selected' : '' ?>><?= $i ?> s</option><?php endforeach; ?></select></label>
      <div class="wide form-actions"><button class="btn primary">Lagre</button></div>
    </form>
  </div>
</div>
<div class="sec-col">
  <div class="card" id="ny">
    <h2><?= $edit ? 'Endre ' . h($edit['name'] ?: mon_target($edit)) : 'Ny sjekk' ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="<?= $edit ? 'mon_save' : 'mon_add' ?>"><input type="hidden" name="p" value="mon"><?= $edit ? '<input type="hidden" name="id" value="' . h($edit['id']) . '">' : '' ?>
      <label>Navn<input name="name" maxlength="80" value="<?= h($edit['name'] ?? '') ?>" placeholder="F.eks. NAS webgrensesnitt"></label>
      <label>Vert eller IP<input name="host" required class="mono" value="<?= h($edit['host'] ?? '') ?>" placeholder="192.168.10.20"></label>
      <label>Type<select name="type"><?php foreach (MON_TYPES as $k => $v): ?><option value="<?= $k ?>" <?= ($edit['type'] ?? 'tcp') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Port<input name="port" type="number" min="1" max="65535" value="<?= h((string)($edit['port'] ?? '')) ?>" placeholder="443"></label>
      <label>Sti (HTTP)<input name="path" class="mono" value="<?= h($edit['path'] ?? '/') ?>"></label>
      <label>Oppe når<select name="expect"><option value="any">Webserveren svarer (alle koder)</option><option value="ok" <?= ($edit['expect'] ?? '') === 'ok' ? 'selected' : '' ?>>Svar under 400 (ikke 4xx/5xx)</option></select></label>
      <label>Intervall<select name="interval"><?php foreach (MON_INTERVALS as $k => $v): ?><option value="<?= $k ?>" <?= (int)($edit['interval'] ?? 60) === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <div class="wide form-actions"><button class="btn primary"><?= $edit ? 'Lagre' : 'Legg til' ?></button><?php if ($edit): ?> <a class="btn ghost" href="?p=mon">Avbryt</a><?php endif; ?></div>
    </form>
  </div>
</div>
</div>

<div class="card" id="pick">
  <div class="card-head"><h2>Fra nettverksskannet <?= help('Tjenestene nettverksskannet fant, med forslag til sjekk: ping for verten, HTTP/HTTPS for webporter og TCP for resten. Huk av det du vil overvåke. Det som allerede overvåkes, er markert.') ?></h2>
    <?php if ($scan): ?><span class="muted small">Skann <?= h(scan_fmt_time($scan['finished'] ?? null)) ?> · <?= count((array)$scan['hosts']) ?> verter</span><?php endif; ?></div>
  <?php if (!$scan): ?><p class="muted small">Ingen resultater fra nettverksskannet ennå<?= scan_enabled() ? '' : ' (skanneren er ikke installert: sudo ./install.sh --scanner)' ?>.</p>
  <?php else: ?>
  <form method="get" class="sec-filter mon-pick-filter"><input type="hidden" name="p" value="mon">
    <input name="pick" value="<?= h($pickHost) ?>" placeholder="Filtrer på IP eller navn …"><button class="btn small">Filtrer</button><?php if ($pickHost !== ''): ?><a class="btn small ghost" href="?p=mon#pick">Vis alle</a><?php endif; ?></form>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="mon_pick"><input type="hidden" name="p" value="mon">
  <table class="list admin mon-pick">
    <thead><tr><th>Enhet</th><th>Tjenester</th></tr></thead>
    <tbody>
    <?php foreach ((array)$scan['hosts'] as $ip => $hh):
      $nm = device_name((string)$ip) ?: (string)$hh['name'];
      if ($pickHost !== '' && !str_contains(strtolower($ip . ' ' . $nm), strtolower($pickHost))) continue; ?>
      <tr><td class="nowrap"><strong><?= h($nm ?: (string)$ip) ?></strong><div class="mono small muted"><?= h((string)$ip) ?></div></td>
        <td><div class="pick-svcs"><?php foreach (mon_suggest((string)$ip, (array)$hh['ports']) as $sg): $k = $sg['type'] . '|' . $sg['host'] . '|' . $sg['port']; $on = isset($have[$k]); ?>
          <label class="pick<?= $on ? ' on' : '' ?>" title="<?= h($sg['svc'] ?? '') ?>"><input type="checkbox" name="pick[]" value="<?= h($k) ?>" <?= $on ? 'checked disabled' : '' ?>> <?= h($sg['label']) ?><?php if (!empty($sg['svc'])): ?> <i><?= h(str_cut($sg['svc'], 28)) ?></i><?php endif; ?><?= $on ? ' ✓' : '' ?></label>
        <?php endforeach; ?></div></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <div class="form-actions pick-actions"><label class="small">Intervall <select name="interval"><?php foreach (MON_INTERVALS as $k => $v): ?><option value="<?= $k ?>" <?= $k === 60 ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
    <button class="btn primary">Overvåk valgte</button></div>
  </form>
  <?php endif; ?>
</div>

<div class="card">
  <h2>Sjekker <span class="muted">– <?= count($mons) ?></span></h2>
  <?php if (!$mons): ?><p class="muted small">Ingen sjekker ennå. Legg til fra nettverksskannet eller for hånd.</p><?php else: ?>
  <table class="list admin tt" data-filter="Filtrer sjekker: navn, mål, status …">
    <thead><tr><th>Status</th><th>Navn</th><th>Mål</th><th>Kilde</th><th>Intervall</th><th class="nosort"></th></tr></thead>
    <tbody>
    <?php foreach ($mons as $id => $m): $s = $mst[$id] ?? []; $st = empty($m['enabled']) ? 'off' : (string)($s['st'] ?? 'unknown'); ?>
      <tr class="<?= empty($m['enabled']) ? 'off' : '' ?>"><td><span class="badge <?= ['up' => 'up', 'down' => 'down', 'warn' => 'warn'][$st] ?? '' ?>" title="<?= h((string)($s['err'] ?? '')) ?>"><?= h(MON_STATE_NO[$st] ?? $st) ?></span></td>
        <td><?= h($m['name'] !== '' ? $m['name'] : mon_group($m)) ?><?php if (($s['st'] ?? '') === 'down' && !empty($s['err'])): ?><div class="small bad"><?= h((string)$s['err']) ?></div><?php endif; ?></td>
        <td class="mono small"><?= h(mon_target($m)) ?></td>
        <td class="small"><?= ['link' => 'Lenke', 'scan' => 'Skann', 'manual' => 'Manuell'][$m['src']] ?? h($m['src']) ?></td>
        <td class="small" data-v="<?= (int)$m['interval'] ?>"><?= h(MON_INTERVALS[(int)$m['interval']] ?? '') ?></td>
        <td class="r nowrap">
          <?php if ($m['src'] !== 'link'): ?><a class="btn small ghost" href="?p=mon&amp;edit=<?= h((string)$id) ?>#ny">Endre</a><?php endif; ?>
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="mon_toggle"><input type="hidden" name="p" value="mon"><input type="hidden" name="id" value="<?= h((string)$id) ?>"><button class="btn small ghost"><?= empty($m['enabled']) ? 'Slå på' : 'Slå av' ?></button></form>
          <?php if ($m['src'] !== 'link'): ?><form method="post" class="inline" data-confirm="Slette sjekken og historikken?"><?= csrf_field() ?><input type="hidden" name="a" value="mon_delete"><input type="hidden" name="p" value="mon"><input type="hidden" name="id" value="<?= h((string)$id) ?>"><button class="btn small ghost danger-t">Slett</button></form><?php endif; ?>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php elseif ($p === 'log'):
    $lf = log_filter_from($_GET);
    $days = in_array((int)($_GET['days'] ?? 1), [1, 7, 30], true) ? (int)($_GET['days'] ?? 1) : 1;
    $rows = lplog_read($lf + ['since' => time() - $days * 86400], 500); ?>
<form method="get" class="card sec-filter">
  <input type="hidden" name="p" value="log">
  <select name="src"><option value="">Alle kilder</option><?php foreach (LOG_SOURCES as $k => $v): ?><option value="<?= $k ?>" <?= ($lf['src'] ?? '') === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select>
  <select name="lvl"><option value="">Alle nivåer</option><option value="warn" <?= ($lf['lvl'] ?? '') === 'warn' ? 'selected' : '' ?>>Advarsler og feil</option><option value="err" <?= ($lf['lvl'] ?? '') === 'err' ? 'selected' : '' ?>>Bare feil</option></select>
  <select name="days"><option value="1" <?= $days === 1 ? 'selected' : '' ?>>Siste døgn</option><option value="7" <?= $days === 7 ? 'selected' : '' ?>>Siste uke</option><option value="30" <?= $days === 30 ? 'selected' : '' ?>>Siste 30 dager</option></select>
  <input name="q" value="<?= h($lf['q'] ?? '') ?>" placeholder="Søk i meldinger …">
  <button class="btn small primary">Filtrer</button>
  <label class="check small" title="Nye linjer dukker opp øverst av seg selv"><input type="checkbox" id="log-live" checked> Live</label>
  <?= help('Systemloggen viser endringer gjort i admin og Sikkerhet, og meldinger fra jobbene som går av seg selv: nettverksskann, agentrapporter, FortiGate-hendelser (SD-WAN, VPN, HA, Starlink) og timen-jobben for Sikkerhet. Linjene beholdes i ' . LOG_KEEP_DAYS . ' dager. Passord, nøkler og notater skrives aldri til loggen.') ?>
</form>
<div class="card">
  <h2>Systemlogg <span class="muted">– <?= count($rows) ?><?= count($rows) >= 500 ? '+ (viser de 500 nyeste)' : '' ?> linjer</span></h2>
  <table class="list admin log-tbl" id="log-tbl" data-live-log data-since="<?= time() ?>" data-q="<?= h(http_build_query($lf)) ?>">
    <thead><tr><th>Tid</th><th>Nivå</th><th>Kilde</th><th>Melding</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): $j = log_row_json($r); ?>
      <tr class="lv-<?= h($j['lvl']) ?>"><td class="mono small nowrap" title="<?= h(date('d.m.Y H:i:s', $r['t'])) ?>"><?= h($j['time']) ?></td>
        <td><span class="lvl lvl-<?= h($j['lvl']) ?>"><?= h($j['lvl_no']) ?></span></td>
        <td class="small nowrap"><?= h($j['src_no']) ?></td>
        <td class="small"><?= h($j['msg']) ?><?php if ($j['ctx'] !== ''): ?><div class="muted mono log-ctx"><?= h($j['ctx']) ?></div><?php endif; ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$rows): ?><tr class="log-empty"><td colspan="4" class="muted small">Ingen linjer med dette filteret.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>

<?php elseif ($p === 'news'):
    if (news_unseen()) save_settings(['news_seen' => news_latest()]); ?>
<div class="card changelog">
  <div class="card-head"><h2>Hva er nytt</h2><span class="muted small">Versjon <?= h(news_latest() ?: '–') ?><?= is_dir(__DIR__ . '/.git') ? '' : '' ?></span></div>
  <?= md_lite(news_text()) ?>
</div>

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
  <h2>Oppsett på FortiGate <?= help('Portalen leser bare (SNMPv3 authPriv). Kommandoene lager en SNMP-bruker med SHA256/SHA512 og AES som bare portalens IP kan spørre fra.') ?></h2>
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

<?php endif;
page_foot();
