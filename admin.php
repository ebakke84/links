<?php
// Link Portal – admin: tekster, innstillinger, data og passord
require __DIR__ . '/lib.php';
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
                foreach ($new as $l) { if (in_array($l['id'], $ids, true)) $l['id'] .= '-' . bin2hex(random_bytes(2)); $links[] = $l; }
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
<?php endif;
page_foot();
