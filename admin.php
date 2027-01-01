<?php
// Link Portal – admin: tekster, innstillinger, data og passord (grensesnittet er på engelsk)
require __DIR__ . '/lib.php';
require __DIR__ . '/dns.php';
require __DIR__ . '/fortigate.php';
require_once __DIR__ . '/vuln.php';
require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/unifi.php';
require_once __DIR__ . '/meraki.php';
require_once __DIR__ . '/snmphost.php';
require_once __DIR__ . '/status.php';
admin_session_start();
$GLOBALS['LP_LANG'] = 'en';   // admin er kun på engelsk

$hash   = (string)setting('admin_hash', '');
$authed = !empty($_SESSION['admin']);
$a      = (string)($_POST['a'] ?? '');

$hasStarlink = false;
foreach (fgt_devices() as $fd) if (fgt_starlink($fd)) { $hasStarlink = true; break; }

// ---------- Innlogging ----------
if ($a === 'login' && $hash !== '') {
    csrf_check();
    if (login_blocked()) { lplog('admin', 'warn', 'Login blocked – too many failed attempts'); flash('Too many failed attempts. Try again in 15 minutes.', 'err'); redirect('admin.php'); }
    if (password_verify((string)($_POST['pw'] ?? ''), $hash)) {
        login_reset();
        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) save_settings(['admin_hash' => password_hash((string)$_POST['pw'], PASSWORD_DEFAULT)]);
        session_regenerate_id(true);
        $_SESSION['admin'] = true;
        lplog('admin', 'info', 'Logged in');
        $next = (string)($_POST['next'] ?? '');
        redirect(preg_match('#^security\.php(\?[\w=&%.\-:]*)?$#', $next) ? $next : 'admin.php');
    }
    login_failed(); lplog('admin', 'warn', 'Wrong password at login'); usleep(800000); flash('Wrong password.', 'err'); redirect('admin.php');
}
if ($a === 'logout') { csrf_check(); lplog('admin', 'info', 'Logged out'); $_SESSION = []; session_destroy(); session_start(); redirect('admin.php'); }

// Sikkerhet har flyttet til egen side
// Systemlogg live (JSON, krever innlogging)
if (($_GET['json'] ?? '') === 'log') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$authed) { http_response_code(401); echo '{"error":"log in"}'; exit; }
    session_write_close();
    $rows = lplog_read(log_filter_from($_GET) + ['since' => max(time() - 3600, (int)($_GET['since'] ?? 0) + 1)], 200);
    echo json_encode(['now' => time(), 'rows' => array_map('log_row_json', $rows)], JSON_UNESCAPED_UNICODE);
    exit;
}
if (in_array($_GET['p'] ?? '', ['scan', 'agents'], true) || isset($_GET['json'])) {
    $q = ($_GET['p'] ?? '') === 'agents' ? 't=agents' . (preg_match('/^[a-f0-9]{12}$/', (string)($_GET['id'] ?? '')) ? '&id=' . $_GET['id'] : '') : 't=oversikt';
    if (isset($_GET['json'])) $q = 'json=' . rawurlencode((string)$_GET['json']) . (isset($_GET['id']) ? '&id=' . rawurlencode((string)$_GET['id']) : '');
    redirect('security.php?' . $q);
}

if (!$authed) {
    page_head('Admin', '', '', [
        'page' => 'admin',
        'rail_starlink' => $hasStarlink,
        'rail_sec' => true,
        'rail_news' => news_unseen(),
        'search' => false,
    ]); ?>
    <?php foreach (flash() as [$t, $m]): ?><div class="flash <?= h($t) ?>"><?= h($m) ?></div><?php endforeach; ?>
    <div class="card narrow">
      <?php if ($hash === ''): ?>
        <h2>Admin is not set up</h2>
        <p>Set the admin password from the command line on the server:</p>
        <pre><code>sudo -u linkportal php /var/www/linkportal/bin/set-password.php</code></pre>
      <?php else: ?>
        <h2>Log in</h2>
        <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="login"><input type="hidden" name="next" value="<?= h(preg_match('#^security\.php(\?[\w=&%.\-:]*)?$#', (string)($_GET['next'] ?? '')) ? (string)$_GET['next'] : '') ?>">
          <label>Password<input type="password" name="pw" required autofocus></label>
          <button class="btn primary">Log in</button>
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
                flash(count($over) ? count($over) . ' text(s) changed from the default.' : 'All texts are default.');
                break;

            case 'labels_reset':
                save_settings(['labels' => []]);
                flash('All texts have been reset to default.');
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
                flash('Settings saved.');
                break;

            case 'satmap_save':
                require_once __DIR__ . '/satmap.php';
                save_settings(['satmap' => ['on' => isset($_POST['on']), 'min' => max(5, min(60, (int)($_POST['min'] ?? 25))), 'places' => sat_places_parse((string)($_POST['places'] ?? ''))]]);
                flash('Starlink map saved.');
                break;
            case 'satmap_fetch':
                require_once __DIR__ . '/satmap.php';
                $r = sat_run(true);
                flash(match ($r) { 'fresh' => 'The data are less than two hours old. CelesTrak does not allow fetching more often.', 'waiting' => 'The last attempt was less than 10 minutes ago. Wait a little.', 'busy' => 'The data are being fetched right now.', 'off' => 'The map is turned off.', default => "Orbital data fetched: $r." });
                break;

            case 'password_change':
                $pw = (string)($_POST['pw'] ?? '');
                if (!password_verify((string)($_POST['old'] ?? ''), $hash)) throw new RuntimeException('The current password is wrong.');
                if (strlen($pw) < 12 || $pw !== ($_POST['pw2'] ?? '')) throw new RuntimeException('The new password must be at least 12 characters and match in both fields.');
                save_settings(['admin_hash' => password_hash($pw, PASSWORD_DEFAULT)]);
                flash('Password changed.');
                break;

            case 'export':
                header('Content-Type: application/json; charset=utf-8');
                header('Content-Disposition: attachment; filename="links-' . date('Ymd') . '.json"');
                echo json_encode(['links' => load_links()], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                exit;

            case 'import':
                $in = json_decode((string)($_POST['json'] ?? ''), true);
                if (is_array($in) && isset($in['links']) && is_array($in['links'])) $in = $in['links'];
                if (!is_array($in) || !is_list_array($in)) throw new RuntimeException('No list of links found in the text.');
                $new = [];
                foreach ($in as $l) if (is_array($l) && ($c = clean_link($l))) $new[] = $c;
                if (!$new) throw new RuntimeException('No valid links (each link needs a title and url).');
                $links = ($_POST['mode'] ?? '') === 'append' ? load_links() : [];
                $ids = array_column($links, 'id');
                foreach ($new as $l) {
                    while (in_array($l['id'], $ids, true)) $l['id'] = bin2hex(random_bytes(6));
                    $ids[] = $l['id'];
                    $links[] = $l;
                }
                write_json('links.json', ['links' => $links], true);
                flash(count($new) . ' links imported. The previous version is in the backups.');
                break;

            case 'restore':
                $file = basename((string)($_POST['file'] ?? ''));
                $path = data_file('backups') . '/' . $file;
                if (!preg_match('/^links-\d{8}-\d{6}\.json$/', $file) || !is_file($path)) throw new RuntimeException('Backup not found.');
                $d = json_decode((string)file_get_contents($path), true);
                if (!is_array($d)) throw new RuntimeException('The backup is not valid JSON.');
                $links = isset($d['links']) ? $d['links'] : $d;
                write_json('links.json', ['links' => array_values(array_filter(array_map(fn($l) => is_array($l) ? clean_link($l) : null, (array)$links)))], true);
                flash('Links restored from ' . $file . '. The version you had is in the backups.');
                break;

            case 'fullbk_download':
                require_once __DIR__ . '/backup.php';
                $pass = (string)($_POST['pass'] ?? '');
                if ($pass !== '' && (strlen($pass) < 12 || $pass !== (string)($_POST['pass2'] ?? ''))) throw new RuntimeException('The passphrase must be at least 12 characters and match in both fields.');
                $f = fullbk_build($pass !== '' ? $pass : null);
                lplog('admin', 'info', 'Full backup downloaded' . ($pass !== '' ? ' (encrypted)' : ' (unencrypted)'), ['ip' => client_ip()]);
                fullbk_send($f, true);

            case 'fullbk_get':
                require_once __DIR__ . '/backup.php';
                $path = fullbk_path((string)($_POST['file'] ?? ''));
                if ($path === null) throw new RuntimeException('Backup not found.');
                lplog('admin', 'info', 'Automatic backup downloaded: ' . basename($path), ['ip' => client_ip()]);
                fullbk_send($path, false);

            case 'fullbk_now':
                require_once __DIR__ . '/backup.php';
                $c = fullbk_conf();
                if ($c['dir'] === '' || !is_dir($c['dir']) || !is_writable($c['dir'])) throw new RuntimeException('Automatic backups are not set up – run sudo ./install.sh.');
                $tmp = fullbk_build(fullbk_auto_pass(), $c['dir']);
                chmod($tmp, 0600);
                foreach (array_slice(fullbk_list(), $c['keep']) as $old) @unlink($c['dir'] . '/' . $old['file']);
                flash('Backup created: ' . basename($tmp) . ($c['encrypted'] ? ' (encrypted).' : '.'));
                break;

            case 'offsite_save':
                require_once __DIR__ . '/offsite.php';
                offsite_save($_POST);
                lplog('admin', 'info', 'Off-site backup settings saved');
                if (offsite_conf()['enabled']) { offsite_trigger(); flash('Saved. A copy is being sent and tested now – reload the page in a minute to see the result.'); }
                else flash('Saved. Off-site backup is off.');
                break;
            case 'offsite_now':
                require_once __DIR__ . '/offsite.php';
                if (!offsite_conf()['enabled']) throw new RuntimeException('Off-site backup is off.');
                offsite_trigger();
                flash('A copy is being sent and tested now – reload the page in a minute to see the result.');
                break;
            case 'offsite_forget':
                require_once __DIR__ . '/offsite.php';
                offsite_forget_host();
                lplog('admin', 'info', 'Off-site backup: host key forgotten');
                if (offsite_conf()['enabled']) offsite_trigger();
                flash('The old host key is forgotten. The key the server shows next is remembered.');
                break;

            case 'oui_update':
                if (!function_exists('curl_init')) throw new RuntimeException('The PHP extension curl is missing.');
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
                    throw new RuntimeException('Download failed' . ($err ? ": $err" : '') . '. The server must be able to reach standards-oui.ieee.org.');
                }
                rename($tmp, data_file('oui.csv'));
                flash('The vendor list has been updated.');
                break;

            // ---------- Intern DNS ----------
            case 'dns_zone_add':
                $msg = dns_add_zone((string)($_POST['zone'] ?? ''));
                flash($msg, strpos($msg, 'Note:') !== false ? 'warn' : 'ok');
                $back = 'admin.php?p=dns&z=' . rawurlencode(strtolower(rtrim(trim((string)$_POST['zone']), '.')));
                break;

            case 'dns_zone_delete':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Invalid zone.');
                if (strtolower(trim((string)($_POST['confirm_zone'] ?? ''))) !== $zone) throw new RuntimeException('Type the zone name to confirm deletion.');
                dns_delete_zone($zone);
                flash("Zone $zone deleted.");
                $back = 'admin.php?p=dns';
                break;

            case 'dns_rec_add':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Invalid zone.');
                flash(dns_add_record($zone, (string)($_POST['name'] ?? ''), (string)($_POST['type'] ?? 'A'),
                    (string)($_POST['value'] ?? ''), (int)($_POST['ttl'] ?? 60), isset($_POST['replace'])));
                break;

            case 'dns_rec_delete':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Invalid zone.');
                dns_delete_record($zone, (string)($_POST['fq'] ?? ''), (string)($_POST['type'] ?? ''), (string)($_POST['content'] ?? ''));
                flash('Record deleted.');
                break;

            case 'dns_test':
                if (!dns_valid_zone($zone)) throw new RuntimeException('Invalid zone.');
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
                flash("“{$dev['name']}” saved." . (isset($_POST['test']) ? ' Test: ' . fgt_test($dev) : ''));
                $back = 'admin.php?p=fgt';
                break;

            case 'fgt_delete':
                $id = (string)($_POST['id'] ?? '');
                fgt_save_devices(array_values(array_filter(fgt_devices(), fn($d) => $d['id'] !== $id)));
                @unlink(data_file('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $id) . '.json'));
                $hd = data_file('fgt-hist/' . preg_replace('/[^a-z0-9]/', '', $id));
                if ($id !== '' && is_dir($hd)) { array_map('unlink', glob($hd . '/*') ?: []); @rmdir($hd); }
                flash('The device and its history have been removed.');
                break;

            case 'fgt_test':
                $id = (string)($_POST['id'] ?? '');
                foreach (fgt_devices() as $d) if ($d['id'] === $id) { flash('Response from ' . $d['name'] . ': ' . fgt_test($d)); break 2; }
                throw new RuntimeException('Device not found.');

            case 'sl_test':
                $id = (string)($_POST['id'] ?? '');
                foreach (fgt_devices() as $d) if ($d['id'] === $id && ($slc = fgt_starlink($d))) {
                    $_SESSION['sl_test'] = ['id' => $id, 'at' => time()];
                    try {
                        $t = sl_test($slc);
                        $_SESSION['sl_test'] += ['ok' => true, 'status' => $t['status'], 'dump' => $t['dump']];
                        flash('Starlink responds: ' . $t['status']['state'] . ($t['status']['sw'] ? ' · software ' . $t['status']['sw'] : '') . '.');
                    } catch (Throwable $e) {
                        $_SESSION['sl_test'] += ['ok' => false, 'error' => $e->getMessage()];
                        flash('Starlink: ' . $e->getMessage(), 'err');
                    }
                    break 2;
                }
                throw new RuntimeException('Device not found, or Starlink is not enabled.');

            case 'fgt_settings':
                require_once __DIR__ . '/monitor.php';
                save_settings(['fgt_front' => isset($_POST['fgt_front']), 'fgt_interval' => max(5, min(300, (int)($_POST['fgt_interval'] ?? 10))),
                               'fgt_mon' => array_key_exists((string)($_POST['fgt_mon'] ?? ''), FGT_MON_MODES) ? (string)$_POST['fgt_mon'] : 'all']);
                flash('Saved.');
                break;

            // ---------- UniFi ----------
            case 'unifi_save':
                @set_time_limit(120);
                $uid = unifi_save($_POST);
                try { $r = unifi_refresh(true, $uid); flash('Saved and read: ' . $r); }
                catch (Throwable $e) { flash('Saved, but reading the controller failed: ' . $e->getMessage(), 'err'); }
                break;
            case 'unifi_delete':
                $c = unifi_controllers()[(string)($_POST['id'] ?? '')] ?? null;
                if ($c) { unifi_delete($c['id']); flash('Removed ' . $c['name'] . '.'); }
                break;
            case 'unifi_test':
                @set_time_limit(120);
                $uid = (string)($_POST['id'] ?? '');
                if (isset(unifi_controllers()[$uid])) flash(unifi_refresh(true, $uid));
                break;
            case 'unifi_settings':
                $mode = in_array($_POST['monitor'] ?? '', ['all', 'infra', 'off'], true) ? $_POST['monitor'] : 'all';
                $iv = in_array((int)($_POST['interval'] ?? 120), [60, 120, 300, 600], true) ? (int)$_POST['interval'] : 120;
                save_settings(['unifi' => ['front' => isset($_POST['front']), 'monitor' => $mode, 'interval' => $iv]]);
                flash('Saved.');
                break;

            // ---------- Endret sertifikat (Proxmox og UniFi) ----------
            case 'pin_accept':
                $pk = (string)($_POST['key'] ?? '');
                if (!preg_match('/^(uf|pve):[a-z0-9]+$/', $pk)) throw new RuntimeException('Unknown device.');
                tls_pin_accept($pk, (string)($_POST['seen'] ?? ''));
                lplog('admin', 'info', 'New certificate approved: ' . (unifi_controllers()[substr($pk, 3)]['name'] ?? snmph_hosts()[substr($pk, 4)]['name'] ?? $pk));
                flash('The new certificate is approved. The next reading uses it.');
                break;

            // ---------- Synology / Proxmox ----------
            case 'snmp_save':
                @set_time_limit(60);
                $sid = snmph_save($_POST);
                if (!empty($_POST['test'])) {
                    try { flash('Saved. Test: ' . snmph_test(snmph_hosts()[$sid])); }
                    catch (Throwable $e) { flash('Saved, but the test failed: ' . $e->getMessage(), 'err'); }
                } else flash('Saved. The first reading comes within a minute (linkportal-snmp.timer).');
                lplog('admin', 'info', 'Synology/Proxmox host saved: ' . (snmph_hosts()[$sid]['name'] ?? $sid));
                break;
            case 'snmp_test':
                @set_time_limit(60);
                $sh = snmph_hosts()[(string)($_POST['id'] ?? '')] ?? null;
                if ($sh) {
                    try { flash('Test: ' . snmph_test($sh)); }
                    catch (Throwable $e) { flash('Test failed: ' . $e->getMessage(), 'err'); }
                }
                break;
            case 'snmp_delete':
                $sh = snmph_hosts()[(string)($_POST['id'] ?? '')] ?? null;
                if ($sh) { snmph_delete($sh['id']); flash('Removed ' . $sh['name'] . '.'); lplog('admin', 'info', 'Synology/Proxmox host removed: ' . $sh['name']); }
                break;
            case 'snmp_settings':
                snmph_save_settings($_POST);
                flash('Saved.');
                break;

            // ---------- Meraki ----------
            case 'meraki_save':
                @set_time_limit(120);
                $mid = meraki_save($_POST);
                try { $r = meraki_refresh(true, $mid); flash('Saved and read: ' . $r); }
                catch (Throwable $e) { flash('Saved, but reading Meraki failed: ' . $e->getMessage(), 'err'); }
                break;
            case 'meraki_delete':
                $a = meraki_accounts()[(string)($_POST['id'] ?? '')] ?? null;
                if ($a) { meraki_delete($a['id']); flash('Removed ' . $a['name'] . '.'); }
                break;
            case 'meraki_test':
                @set_time_limit(120);
                $mid = (string)($_POST['id'] ?? '');
                if (isset(meraki_accounts()[$mid])) flash(meraki_refresh(true, $mid));
                break;
            case 'meraki_settings':
                $mode = in_array($_POST['monitor'] ?? '', ['all', 'infra', 'off'], true) ? $_POST['monitor'] : 'all';
                $iv = in_array((int)($_POST['interval'] ?? 300), [120, 300, 600], true) ? (int)$_POST['interval'] : 300;
                save_settings(['meraki' => ['front' => isset($_POST['front']), 'monitor' => $mode, 'interval' => $iv]]);
                flash('Saved.');
                break;

            // ---------- Overvåking ----------
            case 'mon_add':
                mon_add($_POST + ['src' => 'manual']);
                flash('Check added. The first result arrives within a minute.');
                break;
            case 'mon_save':
                mon_save((string)($_POST['id'] ?? ''), $_POST);
                flash('Check saved.');
                $back = 'admin.php?p=mon';
                break;
            case 'mon_toggle':
                mon_toggle((string)($_POST['id'] ?? ''));
                break;
            case 'mon_delete':
                mon_delete((string)($_POST['id'] ?? ''));
                flash('The check and its history have been deleted.');
                break;
            case 'mon_delete_many':
                $n = mon_delete_many((array)($_POST['ids'] ?? []));
                if (!$n) throw new RuntimeException('Choose at least one check.');
                flash($n === 1 ? 'The check and its history have been deleted.' : "$n checks and their history have been deleted.");
                break;
            case 'mon_settings':
                mon_update(function ($c) {
                    $c['settings'] = ['links' => isset($_POST['links']), 'notify' => isset($_POST['notify']), 'deps' => isset($_POST['deps']),
                                      'fails' => max(1, min(5, (int)($_POST['fails'] ?? 2))), 'timeout' => max(2, min(15, (int)($_POST['timeout'] ?? 5)))];
                    return $c;
                });
                flash('Saved.');
                break;
            case 'mon_maint_add':
                mon_maint_save($_POST);
                flash('Maintenance window saved.');
                break;
            case 'mon_maint_delete':
                mon_maint_delete((string)($_POST['id'] ?? ''));
                flash('Maintenance window removed.');
                break;
            case 'mon_run':
                @set_time_limit(60);
                $n = mon_tick(true);
                flash("$n checks run now.");
                break;

            // ---------- Varsling (Webhook, Push, E-post) ----------
            case 'notify_save':
                require_once __DIR__ . '/sec_core.php';
                require_once __DIR__ . '/agent_live.php';
                $url = trim((string)($_POST['url'] ?? ''));
                if ($url !== '' && (!preg_match('#^https://[^\s]+$#', $url) || strlen($url) > 1000)) throw new RuntimeException('The webhook address must start with https://');
                sec_save_settings(['notify' => ['url' => $url, 'type' => in_array($_POST['type'] ?? '', ['teams', 'slack', 'json'], true) ? $_POST['type'] : 'teams',
                    'min_sev' => in_array($_POST['min_sev'] ?? '', VULN_SEVERITIES, true) ? $_POST['min_sev'] : 'high', 'kev' => isset($_POST['kev']),
                    'digest_hour' => ($_POST['digest_hour'] ?? '') === '' ? '' : max(0, min(23, (int)$_POST['digest_hour'])),
                    'offline_hours' => max(0, min(720, (int)($_POST['offline_hours'] ?? 24))),
                    'offline_min' => in_array((int)($_POST['offline_min'] ?? 3), LIVE_ALERT, true) ? (int)$_POST['offline_min'] : 3]]);
                flash('Notifications saved.');
                break;
            case 'notify_test':
                require_once __DIR__ . '/sec_core.php';
                sec_notify_send('Link Portal: test notification', ['Notifications from Link Portal work 👍', 'Sent ' . date('d.m.Y H:i')], [], 'webhook');
                flash('Test notification sent.');
                break;
            case 'push_save':
                require_once __DIR__ . '/push.php';
                push_save($_POST);
                flash('Push settings saved.');
                break;
            case 'push_test':
                require_once __DIR__ . '/push.php';
                if (!push_ready()) throw new RuntimeException('Push is not set up.');
                push_post(push_conf(), 'Link Portal: test', 'Push notifications work 👍', 'normal');
                flash('Test sent to ' . PUSH_TYPES[push_conf()['type']] . '.');
                break;
            case 'mail_save':
                require_once __DIR__ . '/mail.php';
                mail_save($_POST);
                flash('E-mail settings saved.');
                break;
            case 'mail_test':
                require_once __DIR__ . '/mail.php';
                $mc = mail_conf();
                mail_send('Link Portal: test e-mail', "E-mail notifications from Link Portal work.\n\nSent " . date('d.m.Y H:i') . ' from ' . gethostname() . '.', null, $mc + ['enabled' => true]);
                flash('Test e-mail sent to ' . implode(', ', (array)$mc['to']) . '.');
                break;

        }
        lplog_action('admin', $a);
    } catch (Throwable $e) {
        flash($e instanceof RuntimeException ? $e->getMessage() : 'Error: ' . $e->getMessage(), 'err');
        lplog_action('admin', $a, $e);
    }
    redirect($back);
}

// ---------- Visning ----------
$p = $_GET['p'] ?? 'settings';
$sm = status_model();
$scnt = $sm['count'];
$railStatus = [
    'lvl' => $scnt['fail'] ? 'fail' : ($scnt['warn'] || ($sm['stale'] && $sm['t']) ? 'warn' : ($sm['t'] ? 'ok' : 'idle')),
    'label' => $scnt['fail'] ? $scnt['fail'] . ' failed' : ($scnt['warn'] ? $scnt['warn'] . ' warning' . ($scnt['warn'] > 1 ? 's' : '') : ($sm['t'] ? ($scnt['ok'] + $scnt['run']) . ' jobs/svcs OK' : 'Status pending')),
];
require_once __DIR__ . '/agents.php';
require_once __DIR__ . '/backup.php';
$rAg = agents_active(); $rAgOn = count(array_filter($rAg, fn($x) => $x['online']));
$rBk = fullbk_list()[0] ?? null; $rBkc = fullbk_conf();
$rDnsSvc = null;
foreach ($sm['svcs'] as $sv) if (str_starts_with($sv['id'], 'linkportal-dns')) { $rDnsSvc = $sv; break; }
$railTelemetry = [
    ['dot' => $rAg ? ($rAgOn < count($rAg) ? 'warn' : 'up') : 'idle', 'text' => $rAg ? "Agents · $rAgOn/" . count($rAg) . ' online' : 'Agents · none', 'href' => 'security.php?t=agents'],
    ['dot' => $rBk ? (time() - $rBk['mtime'] > 2 * 86400 ? 'warn' : 'up') : ($rBkc['dir'] !== '' ? 'warn' : 'idle'), 'text' => $rBk ? 'Backup ' . ($rBk['enc'] ? 'AES-256' : 'plain') . ' · OK' : ($rBkc['dir'] !== '' ? 'Backup · pending' : 'Backup · off'), 'href' => 'admin.php?p=data'],
    dns_enabled()
        ? ['dot' => $rDnsSvc ? ($rDnsSvc['lvl'] === 'ok' ? 'up' : ($rDnsSvc['lvl'] === 'fail' ? 'down' : 'warn')) : 'up', 'text' => 'PowerDNS · ' . ($rDnsSvc ? ($rDnsSvc['lvl'] === 'ok' ? 'active' : $rDnsSvc['active']) : 'enabled'), 'href' => 'admin.php?p=dns']
        : ['dot' => $railStatus['lvl'] === 'ok' ? 'up' : ($railStatus['lvl'] === 'fail' ? 'down' : ($railStatus['lvl'] === 'warn' ? 'warn' : 'idle')), 'text' => 'Jobs · ' . $railStatus['label'], 'href' => 'admin.php?p=status'],
];
$right = '<form method="post" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="logout"><button class="btn small">Log out</button></form>';
page_head('Admin', '', $right, [
    'page' => 'admin',
    'admin_page' => $p,
    'rail_starlink' => $hasStarlink,
    'rail_dns' => dns_enabled(),
    'rail_sec' => true,
    'rail_news' => news_unseen(),
    'rail_status' => $railStatus,
    'rail_telemetry' => $railTelemetry,
]);
foreach (flash() as [$t, $m]): ?><div class="flash <?= h($t) ?>"><?= h($m) ?></div><?php endforeach; ?>

<label class="adm-pick">Page
  <select id="adm-pick">
    <?php $pick = ['General' => ['settings' => 'Settings', 'labels' => 'Texts', 'notify' => 'Notifications', 'data' => 'Data'],
        'Integrations' => ['fgt' => 'FortiGate', 'unifi' => 'UniFi', 'meraki' => 'Meraki', 'snmp' => 'Synology & Proxmox'] + (dns_enabled() ? ['dns' => 'DNS'] : []),
        'Operations' => ['mon' => 'Monitoring', 'status' => 'Status' . (status_badge() ? ' – needs a look' : ''), 'log' => 'System log', 'news' => "What's new"]];
    foreach ($pick as $g => $l): ?><optgroup label="<?= h($g) ?>"><?php foreach ($l as $k => $n): ?><option value="<?= h($k) ?>"<?= $p === $k ? ' selected' : '' ?>><?= h($n) ?></option><?php endforeach; ?></optgroup><?php endforeach; ?>
  </select>
</label>
<div class="adminbar adm-groups">
  <div class="adm-grp">
    <span class="adm-glbl">General</span>
    <nav class="seg">
      <a href="?p=settings" class="<?= in_array($p, ['settings', 'labels'], true) ? 'on' : '' ?>">Settings</a>
      <a href="?p=notify" class="<?= $p === 'notify' ? 'on' : '' ?>">Notifications</a>
      <a href="?p=data" class="<?= $p === 'data' ? 'on' : '' ?>">Data</a>
    </nav>
  </div>
  <div class="adm-grp">
    <span class="adm-glbl">Integrations</span>
    <nav class="seg">
      <a href="?p=fgt" class="<?= $p === 'fgt' ? 'on' : '' ?>">FortiGate</a>
      <a href="?p=unifi" class="<?= $p === 'unifi' ? 'on' : '' ?>">UniFi</a>
      <a href="?p=meraki" class="<?= $p === 'meraki' ? 'on' : '' ?>">Meraki</a>
      <a href="?p=snmp" class="<?= $p === 'snmp' ? 'on' : '' ?>">Synology &amp; Proxmox</a>
      <?php if (dns_enabled()): ?><a href="?p=dns" class="<?= $p === 'dns' ? 'on' : '' ?>">DNS</a><?php endif; ?>
    </nav>
  </div>
  <div class="adm-grp">
    <span class="adm-glbl">Operations</span>
    <nav class="seg">
      <a href="?p=mon" class="<?= $p === 'mon' ? 'on' : '' ?>">Monitoring</a>
      <?php $stb = status_badge(); ?><a href="?p=status" class="<?= $p === 'status' ? 'on' : '' ?>">Status<?= $stb ? ' <span class="nb-dot ' . ($stb === 'fail' ? 'dn' : 'wn') . '" title="' . ($stb === 'fail' ? 'A job or service has failed' : 'Something needs a look') . '"></span>' : '' ?></a>
      <a href="?p=log" class="<?= $p === 'log' ? 'on' : '' ?>">System log</a>
    </nav>
  </div>
</div>

<?php if ($p === 'labels'):
    $over = (array)setting('labels', []); ?>
<form method="post">
  <?= csrf_field() ?><input type="hidden" name="a" value="labels_save"><input type="hidden" name="p" value="labels">
  <p class="muted small"><a href="?p=settings">← Back to Settings</a> · Texts on the front page menus, buttons and headings. Empty field = the default text (shown in the field). Changed fields are marked.</p>
  <?php foreach (label_groups() as $group => $items): ?>
  <div class="card">
    <h2><?= h($group) ?></h2>
    <div class="lblgrid">
      <?php foreach ($items as $k => $def): $cur = (string)($over[$k] ?? ''); ?>
      <label><?= h($def) ?><?php if ($cur !== ''): ?> <span class="tag chg">changed</span><?php endif; ?><span class="key"><?= h($k) ?></span>
        <input name="l[<?= h($k) ?>]" value="<?= h($cur) ?>" placeholder="<?= h($def) ?>"></label>
      <?php endforeach; ?>
    </div>
  </div>
  <?php endforeach; ?>
  <div class="stickybar"><button class="btn primary">Save texts</button></div>
</form>
<form method="post" data-confirm="Reset all texts to default?">
  <?= csrf_field() ?><input type="hidden" name="a" value="labels_reset"><input type="hidden" name="p" value="labels">
  <button class="btn danger small">Reset all texts</button>
</form>

<?php elseif ($p === 'settings'):
    $customLbl = count(array_filter((array)setting('labels', []), fn($v) => trim((string)$v) !== '')); ?>
<div class="card">
  <h2>General</h2>
  <form method="post" class="grid c4">
    <?= csrf_field() ?><input type="hidden" name="a" value="settings_save"><input type="hidden" name="p" value="settings">
    <label class="s2">Site title<input name="site_title" value="<?= h(site_title()) ?>"></label>
    <label class="s2">Subtitle <span class="muted">(optional)</span><input name="subtitle" value="<?= h((string)setting('subtitle', '')) ?>"></label>
    <label>Link status, every (sec)<input type="number" name="grid_interval" min="10" max="3600" value="<?= (int)setting('grid_interval', 30) ?>"></label>
    <label>Monitor, every (sec)<input type="number" name="monitor_interval" min="3" max="600" value="<?= (int)setting('monitor_interval', 5) ?>"></label>
    <div class="s2 checks"><label class="check"><input type="checkbox" name="lock_default" <?= setting('lock_default', true) ? 'checked' : '' ?>> Links are locked when the page opens</label>
    <label class="check"><input type="checkbox" name="live_default" <?= setting('live_default', true) ? 'checked' : '' ?>> Live status on by default</label></div>
    <div class="wide"><button class="btn primary">Save</button></div>
  </form>
</div>
<?php require_once __DIR__ . '/satmap.php'; $sm = sat_settings(); $ss = sat_state(); ?>
<div class="card" id="satmap">
  <div class="card-head"><h2>Starlink map <?= help("Shows the Starlink satellites on a world map under Monitor → Starlink map. The portal fetches orbital data from celestrak.org about every three hours, and the browser works out the positions.\nThe position is saved with two decimals (about 1 km). The name and position are visible to everyone who can open the front page, so use Home rather than an address.") ?></h2>
    <?php if ($sm['on']): ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="satmap_fetch"><input type="hidden" name="p" value="settings"><button class="btn small">Fetch now</button></form><?php endif; ?></div>
  <p class="muted small"><?= $ss['t'] ? number_format((int)$ss['n']) . ' satellites · fetched ' . h(date('d.m H:i', $ss['t'])) : 'Not fetched yet' ?><?= $sm['on'] ? ' · <a href="index.php#monitor/satmap">Open the map</a>' : '' ?></p>
  <?php if ($ss['error'] !== ''): ?><p class="flash warn small">Last attempt <?= h(date('d.m H:i', $ss['tried'])) ?> failed: <?= h($ss['error']) ?></p><?php endif; ?>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="satmap_save"><input type="hidden" name="p" value="settings">
    <label class="check wide"><input type="checkbox" name="on" <?= $sm['on'] ? 'checked' : '' ?>> Show the map and fetch orbital data</label>
    <label class="wide">Places, one per line: name, latitude, longitude<textarea name="places" rows="3" placeholder="Cabin, 61.12, 10.47"><?= h(implode("\n", array_map(fn($x) => "{$x['name']}, {$x['lat']}, {$x['lon']}", $sm['places']))) ?></textarea></label>
    <label>Lowest angle above the horizon (°)<input type="number" name="min" min="5" max="60" value="<?= $sm['min'] ?>"></label>
    <div class="wide"><button class="btn primary">Save</button></div>
  </form>
</div>
<div class="card">
  <h2>UI texts &amp; labels</h2>
  <p class="small muted">Customise front-page menu names, buttons and headings<?= $customLbl ? " ($customLbl customised)" : '' ?>.</p>
  <a class="btn small" href="?p=labels">Edit texts →</a>
</div>
<div class="card">
  <h2>Change admin password</h2>
  <form method="post" class="grid c3 narrow">
    <?= csrf_field() ?><input type="hidden" name="a" value="password_change"><input type="hidden" name="p" value="settings">
    <label>Current<input type="password" name="old" required autocomplete="current-password"></label>
    <label>New<input type="password" name="pw" minlength="12" required autocomplete="new-password"></label>
    <label>Repeat new<input type="password" name="pw2" minlength="12" required autocomplete="new-password"></label>
    <div class="wide"><button class="btn primary">Change password</button></div>
  </form>
</div>

<?php elseif ($p === 'data'):
    $links = load_links();
    $backups = list_backups('links.json');
    $oui = data_file('oui.csv'); ?>
<div class="tiles">
  <div class="tile"><b><?= count($links) ?></b><span>Links</span></div>
  <div class="tile"><b><?= count(array_unique(array_map(fn($l) => $l['client'] ?: '-', $links))) ?></b><span>Customers / sites</span></div>
  <div class="tile"><b><?= count($backups) ?></b><span>Backups (max <?= BACKUP_KEEP ?>)</span></div>
  <?php try { require_once __DIR__ . '/store.php'; $ss = store_stats(); } catch (Throwable $e) { $ss = null; } ?>
  <?php if ($ss): ?><div class="tile" title="<?= h(number_format($ss['findings']) . ' findings, ' . number_format($ss['assets']) . ' devices, ' . number_format($ss['events']) . ' events, ' . number_format($ss['mon_points']) . ' monitoring points') ?>"><b><?= h(number_format($ss['bytes'] / 1048576, 1)) ?> MB</b><span>Database (SQLite)</span></div><?php endif; ?>
</div>

<div class="card">
  <h2>Export</h2>
  <p class="muted small">All links as JSON. The files are in <code><?= h(data_dir()) ?></code>.</p>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="export"><button class="btn">Download links (JSON)</button></form>
</div>

<div class="card">
  <h2>Import</h2>
  <p class="muted small">Paste the contents of a <code>links.json</code> (also from the old portal) or an export from here.</p>
  <form method="post" data-confirm="Import the links? The current version is kept as a backup.">
    <?= csrf_field() ?><input type="hidden" name="a" value="import"><input type="hidden" name="p" value="data">
    <textarea name="json" rows="6" class="mono" required placeholder='{"links":[{"client":"Customer","title":"FortiGate","url":"https://10.0.0.1","category":"Firewall"}]}'></textarea>
    <div class="row">
      <label class="check"><input type="radio" name="mode" value="append" checked> Append</label>
      <label class="check"><input type="radio" name="mode" value="replace"> Replace all</label>
      <button class="btn primary">Import</button>
    </div>
  </form>
</div>

<div class="card">
  <h2>Backup <span class="muted">– taken automatically on every change</span> <?= help('A copy of the links is saved before every change to them. The last 10 are kept. For everything else, use Full backup below.') ?></h2>
  <?php if (!$backups): ?><p class="muted small">No backups yet.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Time</th><th class="r">Links</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($backups as $f):
        $d = json_decode((string)@file_get_contents($f), true);
        $n = is_array($d) ? count(isset($d['links']) ? (array)$d['links'] : $d) : 0;
        $ts = DateTime::createFromFormat('Ymd-His', substr(basename($f, '.json'), 6)); ?>
      <tr><td><?= h($ts ? $ts->format('d.m.Y H:i:s') : basename($f)) ?></td><td class="r"><?= $n ?></td>
        <td class="r"><form method="post" class="inline" data-confirm="Restore the links from this backup?">
          <?= csrf_field() ?><input type="hidden" name="a" value="restore"><input type="hidden" name="p" value="data"><input type="hidden" name="file" value="<?= h(basename($f)) ?>">
          <button class="btn small">Restore</button></form></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php require_once __DIR__ . '/backup.php'; $fb = fullbk_conf(); $fbl = fullbk_list(); ?>
<div class="card" id="fullbk">
  <h2>Full backup <?= help("Everything needed to restore the portal on this or a new server: links, settings, Security (findings, devices, agents), monitoring, FortiGate, DNS and history. Caches, sessions and locks are left out.\nRestore with: sudo ./install.sh --restore FILE\nAn unencrypted backup contains secrets (SNMP passwords, agent tokens, webhook addresses, the admin password hash). Use a passphrase when the file leaves the server.") ?></h2>
  <form method="post" class="grid c2 narrow">
    <?= csrf_field() ?><input type="hidden" name="a" value="fullbk_download"><input type="hidden" name="p" value="data">
    <label>Passphrase <span class="muted">(recommended, min. 12)</span><input type="password" name="pass" autocomplete="new-password" minlength="12"></label>
    <label>Repeat passphrase<input type="password" name="pass2" autocomplete="new-password"></label>
    <div class="wide form-actions"><button class="btn primary"><?= icon('download') ?> Download full backup</button></div>
    <p class="wide muted small note">Encrypted with AES-256 – open it without the portal with <code>openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -in FILE -out backup.tar.gz</code>. Without a passphrase the file is not encrypted.</p>
  </form>
  <h3>Automatic backups</h3>
  <?php if (!$fb['enabled'] || $fb['dir'] === ''): ?>
  <p class="muted small">Not set up. <code>sudo ./install.sh</code> sets up <code>linkportal-backup.timer</code> (daily, kept <?= (int)$fb['keep'] ?> days in <code>/var/backups/linkportal</code>). Choose another directory – e.g. a mounted NAS – with <code>--backup-dir</code>.</p>
  <?php else: ?>
  <p class="muted small">Daily from <code>linkportal-backup.timer</code> to <code><?= h($fb['dir']) ?></code>, the <?= (int)$fb['keep'] ?> newest are kept. Mount a NAS there, or fetch the files from another machine, to have a copy off the server.</p>
  <?php if (!$fbl): ?><p class="muted small">No automatic backups yet.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Time</th><th class="r">Size</th><th>Encrypted</th><th></th></tr></thead>
    <tbody>
    <?php foreach (array_slice($fbl, 0, 10) as $b): ?>
      <tr><td><?= h(date('d.m.Y H:i', $b['mtime'])) ?></td><td class="r"><?= h(number_format($b['size'] / 1048576, 1)) ?> MB</td><td><?= $b['enc'] ? 'yes' : 'no' ?></td>
        <td class="r"><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="fullbk_get"><input type="hidden" name="p" value="data"><input type="hidden" name="file" value="<?= h($b['file']) ?>"><button class="btn small">Download</button></form></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
  <form method="post" class="row after-table"><?= csrf_field() ?><input type="hidden" name="a" value="fullbk_now"><input type="hidden" name="p" value="data"><button class="btn small">Back up now</button><span class="muted small"><?= $fb['encrypted'] ? 'Encrypted with the passphrase from install.sh.' : 'Not encrypted – add --backup-pass-file to install.sh to encrypt the automatic backups.' ?></span></form>
  <?php endif; ?>
</div>

<?php require_once __DIR__ . '/offsite.php'; $oc = offsite_conf(); $os = offsite_state(); $okey = offsite_hostkey(); $ownPhrase = fullbk_auto_pass() === null; ?>
<div class="card" id="offsite">
  <h2>Off-site copy <?= help("Sends the nightly backup to another machine over SFTP, for example a Synology. The copy is always encrypted. After the upload it is fetched back, compared, decrypted and unpacked, so you know that it can be used.\nSynology: Control Panel → File Services → FTP → Enable SFTP service. Create a user that only has access to one shared folder, and allow SFTP for it under Applications.\nThe folder is written as SFTP shows it, e.g. /backup/linkportal.") ?></h2>
  <?php if ($oc['enabled']): ?>
  <p class="small"><?php if (!$os): ?><span class="dot"></span> Not run yet.
    <?php elseif (!empty($os['ok'])): ?><span class="dot up"></span> Sent and tested <?= h(date('d.m.Y H:i', (int)$os['t'])) ?> – <?= h($os['size'] < 1048576 ? ceil($os['size'] / 1024) . ' KB' : number_format($os['size'] / 1048576, 1) . ' MB') ?>, <?= (int)$os['files'] ?> files, <?= (int)$os['copies'] ?> cop<?= (int)$os['copies'] === 1 ? 'y' : 'ies' ?> on the server.
    <?php else: ?><span class="dot down"></span> <span class="txt-err"><?= h((string)$os['msg']) ?></span> <span class="muted">(<?= h(date('d.m.Y H:i', (int)$os['t'])) ?><?= !empty($os['last_ok']) ? ', last good copy ' . h(date('d.m.Y H:i', (int)$os['last_ok'])) : '' ?>)</span><?php endif; ?></p>
  <?php endif; ?>
  <form method="post" class="grid c2 narrow">
    <?= csrf_field() ?><input type="hidden" name="a" value="offsite_save"><input type="hidden" name="p" value="data">
    <label class="check wide"><input type="checkbox" name="enabled" <?= $oc['enabled'] ? 'checked' : '' ?>> Send a copy every night</label>
    <label>Address<input name="host" class="mono" value="<?= h($oc['host']) ?>" placeholder="10.0.0.20"></label>
    <label>Port<input type="number" name="port" min="1" max="65535" value="<?= (int)$oc['port'] ?>"></label>
    <label>User<input name="user" autocomplete="off" value="<?= h($oc['user']) ?>" placeholder="linkportal"></label>
    <label>Password <span class="muted">(empty with an SSH key)</span><input type="password" name="pass" autocomplete="new-password" placeholder="<?= $oc['pass'] !== '' ? 'unchanged' : '' ?>"></label>
    <label>Folder<input name="dir" class="mono" value="<?= h($oc['dir']) ?>" placeholder="/backup/linkportal"></label>
    <label>Copies to keep<input type="number" name="keep" min="1" max="365" value="<?= (int)$oc['keep'] ?>"></label>
    <?php if ($ownPhrase): ?><label class="wide">Passphrase <span class="muted">(min. 12 characters)</span><input type="password" name="phrase" autocomplete="new-password" minlength="12" placeholder="<?= $oc['phrase'] !== '' ? 'unchanged' : '' ?>"></label>
    <p class="wide muted small note"><b>Keep the passphrase somewhere other than this server.</b> Without it the copies cannot be opened.</p>
    <?php else: ?><p class="wide muted small note">Encrypted with the passphrase from install.sh. <b>Keep it somewhere other than this server.</b></p><?php endif; ?>
    <?php if ($oc['pass'] !== ''): ?><label class="check wide"><input type="checkbox" name="clear_pass"> Remove the stored password</label><?php endif; ?>
    <div class="wide form-actions"><button class="btn primary">Save and test</button><?php if ($oc['enabled']): ?> <button class="btn small" form="f-offsite-now">Send now</button><?php endif; ?></div>
  </form>
  <form method="post" id="f-offsite-now" hidden><?= csrf_field() ?><input type="hidden" name="a" value="offsite_now"><input type="hidden" name="p" value="data"></form>
  <?php if ($okey !== ''): ?><form method="post" class="row after-table" data-confirm="Only do this if the server was replaced or reinstalled. Forget the host key?"><?= csrf_field() ?><input type="hidden" name="a" value="offsite_forget"><input type="hidden" name="p" value="data"><span class="muted small">Host key <span class="mono brk"><?= h($okey) ?></span></span> <button class="btn small">Forget</button></form><?php endif; ?>
  <?php if (offsite_pubkey() !== ''): ?><details class="small"><summary>Use an SSH key instead of a password</summary><p class="muted">Add this to <code>~/.ssh/authorized_keys</code> for the user, and remove the stored password:</p><pre class="mono brk"><?= h(offsite_pubkey()) ?></pre></details><?php endif; ?>
</div>

<div class="card">
  <h2>MAC vendors (IEEE OUI) <?= help('The list of which vendor owns a MAC address, used by the MAC lookup in the tools. Fetched from IEEE.') ?></h2>
  <p class="muted small">
    <?php if (is_file($oui)): ?>Downloaded <?= date('d.m.Y', (int)filemtime($oui)) ?> (<?= number_format(filesize($oui) / 1048576, 1) ?> MB).
    <?php else: ?>Not downloaded – the MAC tool will not show the vendor.<?php endif; ?>
    The list is also fetched when <code>install.sh</code> runs and it is older than 30 days.
  </p>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="oui_update"><input type="hidden" name="p" value="data">
    <button class="btn"><?= is_file($oui) ? 'Update now' : 'Download now' ?></button></form>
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
  <h2>Internal DNS</h2>
  <dl class="kv">
    <div><dt>DNS server for clients</dt><dd class="mono"><?= h(implode(', ', (array)($c['listen'] ?? []))) ?></dd></div>
    <div><dt>Allowed networks</dt><dd class="mono"><?= h(implode(', ', (array)($c['allow'] ?? []))) ?></dd></div>
    <div><dt>Zones</dt><dd><?= count($zones) ?></dd></div>
  </dl>
  <p class="muted small mt">Sett <code><?= h($ip) ?></code> as the DNS server in the VPN profile. With split DNS, send only the internal zones here. Changes take effect immediately.</p>
</div>

<div class="card">
  <h2>Zones</h2>
  <?php if (!$zones): ?><p class="muted small">No zones yet.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Zone</th><th class="r">Serial</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($zones as $zz): $zn = rtrim($zz['name'], '.'); ?>
      <tr><td><a href="?p=dns&amp;z=<?= h(rawurlencode($zn)) ?>"><strong><?= h($zn) ?></strong></a></td>
        <td class="r mono small"><?= h((string)($zz['serial'] ?? '')) ?></td>
        <td class="r"><a class="btn small" href="?p=dns&amp;z=<?= h(rawurlencode($zn)) ?>">Open</a></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
  <h3>New zone</h3>
  <form method="post" class="row">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_zone_add"><input type="hidden" name="p" value="dns">
    <input name="zone" required placeholder="internal.example.com" class="mono" autocomplete="off">
    <button class="btn primary">Add zone</button>
  </form>
  <p class="muted small">Use a subdomain of a domain you own (e.g. <code>internal.example.com</code>). Avoid <code>.local</code> (used by mDNS on Mac/iPhone) and names that exist on the internet.</p>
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
<p><a href="?p=dns">← All zones</a></p>
<div class="card">
  <h2><?= h($z) ?> <span class="sc"><?= count($rows) ?> records</span></h2>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Type</th><th>Value</th><th class="r">TTL</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): $locked = $r['type'] === 'NS' && $r['rel'] === '@'; ?>
      <tr><td class="mono"><?= h($r['rel']) ?><?php if ($r['rel'] !== '@'): ?><span class="muted">.<?= h($z) ?></span><?php endif; ?></td>
        <td><span class="tag <?= $r['type'] === 'CNAME' ? 'chg' : '' ?>"><?= h($r['type']) ?></span></td>
        <td class="mono"><?= h($r['content']) ?></td><td class="r small muted"><?= (int)$r['ttl'] ?></td>
        <td class="r"><?php if (!$locked): ?><form method="post" class="inline" data-confirm="Delete <?= h($r['rel'] . ' ' . $r['type'] . ' ' . $r['content']) ?>?">
          <?= csrf_field() ?><input type="hidden" name="a" value="dns_rec_delete"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
          <input type="hidden" name="fq" value="<?= h($r['fq']) ?>"><input type="hidden" name="type" value="<?= h($r['type']) ?>"><input type="hidden" name="content" value="<?= h($r['content']) ?>">
          <button class="btn small danger">Delete</button></form><?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h3>New record</h3>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_rec_add"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <label>Name <span class="muted">(portal, *.lab or @)</span><input name="name" required class="mono" placeholder="portal" autocomplete="off"></label>
    <label>Type<select name="type"><option>A</option><option>CNAME</option></select></label>
    <label>Value <span class="muted">(IP for A, hostname for CNAME)</span><input name="value" id="rec-value" required class="mono" autocomplete="off"></label>
    <label>TTL (sec)<input type="number" name="ttl" value="60" min="30" max="86400"></label>
    <div class="wide row">
      <button class="btn primary">Save record</button>
      <?php if ($ip !== ''): ?><button type="button" class="btn" data-fill="rec-value" data-value="<?= h($ip) ?>">This server (<?= h($ip) ?>)</button><?php endif; ?>
      <label class="check"><input type="checkbox" name="replace"> Replace existing A records for the name</label>
    </div>
  </form>
</div>

<div class="card">
  <h2>Test lookup</h2>
  <form method="post" class="row">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_test"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <input name="name" required class="mono" placeholder="portal" value="<?= h($test['name'] ?? '') ?>" autocomplete="off">
    <button class="btn">Look up via <?= h($ip ?: 'DNS') ?></button>
  </form>
  <?php if ($test): ?><pre class="mt"><?= h($test['out']) ?></pre><?php endif; ?>
</div>

<div class="card danger-zone">
  <h2>Delete the zone</h2>
  <p class="muted small">Deletes <strong><?= h($z) ?></strong> with all records. Clients will no longer get answers for the names.</p>
  <form method="post" class="row" data-confirm="Delete the zone <?= h($z) ?> with all records?">
    <?= csrf_field() ?><input type="hidden" name="a" value="dns_zone_delete"><input type="hidden" name="p" value="dns"><input type="hidden" name="z" value="<?= h($z) ?>">
    <input name="confirm_zone" placeholder="Type <?= h($z) ?>" autocomplete="off" required>
    <button class="btn danger">Delete zone</button>
  </form>
</div>
<?php endif; ?>
<?php elseif ($p === 'mon'):
    $mc = mon_conf();
    $mons = mon_all();
    $mst = mon_state();
    $lastRun = max([0, ...array_map(fn($x) => (int)($x['last'] ?? 0), $mst)]);
    $edit = isset($_GET['edit'], $mc['monitors'][$_GET['edit']]) ? $mc['monitors'][$_GET['edit']] + ['id' => (string)$_GET['edit']] : null;
    ?>
<?php if (!$lastRun && $mons): ?>
<div class="flash warn">No checks have run yet. Monitoring is run by <code>linkportal-mon.timer</code> – run <code>sudo ./install.sh</code> to set it up, or press “Run all now” to test.</div>
<?php endif; ?>

<div class="sec-cols stretch">
<div class="sec-col">
  <div class="card">
    <div class="card-head"><h2>Monitoring <?= help("The checks run from the server every minute (linkportal-mon.timer), even when nobody has the page open. The result is shown in the Monitor tab on the front page, with response time, uptime and 14 days of history.\nPing: does the host answer? TCP: is the port open? HTTP/HTTPS: does the web server answer (and when does the certificate expire?).") ?></h2>
      <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="mon_run"><input type="hidden" name="p" value="mon"><button class="btn small">Run all now</button></form></div>
    <p class="muted small"><?= count($mons) ?> checks · <?= count(array_filter($mons, fn($m) => !empty($m['enabled']))) ?> active · last run <?= $lastRun ? h(date('d.m H:i:s', $lastRun)) : 'never' ?> · <a href="index.php#monitor">Open Monitor</a></p>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="mon_settings"><input type="hidden" name="p" value="mon">
      <label class="check wide"><input type="checkbox" name="links" <?= $mc['settings']['links'] ? 'checked' : '' ?>> Monitor all links automatically <?= help('Links are checked on the service in the address (https://, ssh://, rdp:// …) or with ping if the address is just a name/IP. Applies to both IP addresses and hostnames, including external ones like www.google.com. A new link shows up immediately and gets its first result within a minute. Single links can be turned off in the list below.') ?></label>
      <label class="check wide"><input type="checkbox" name="notify" <?= $mc['settings']['notify'] ? 'checked' : '' ?>> Notify when something goes down or comes back up <?= help('Uses the notification channels under Security → Settings → Notifications: webhook (Teams/Slack) and/or e-mail. Sent immediately, not batched hourly. Nothing is sent during a maintenance window – if something is still down when the window ends, you are notified then.') ?></label>
      <label class="check wide"><input type="checkbox" name="deps" <?= !empty($mc['settings']['deps']) ? 'checked' : '' ?>> Use dependencies <?= help("When a check depends on another check that is down, it is shown as Unreachable and no separate notification is sent – one alert for the firewall instead of one per service behind it.\nAutomatic: TCP/HTTP checks depend on the ping check for the same host. Choose another parent (e.g. the firewall or the VPN) per check under Depends on.") ?></label>
      <label>Down after<select name="fails"><?php for ($i = 1; $i <= 5; $i++): ?><option value="<?= $i ?>" <?= (int)$mc['settings']['fails'] === $i ? 'selected' : '' ?>><?= $i ?> failed check<?= $i > 1 ? 's' : '' ?> in a row</option><?php endfor; ?></select></label>
      <label>Timeout<select name="timeout"><?php foreach ([2, 3, 5, 10, 15] as $i): ?><option value="<?= $i ?>" <?= (int)$mc['settings']['timeout'] === $i ? 'selected' : '' ?>><?= $i ?> s</option><?php endforeach; ?></select></label>
      <div class="wide form-actions"><button class="btn primary">Save</button></div>
    </form>
  </div>
</div>
<div class="sec-col">
  <div class="card" id="ny">
    <h2><?= $edit ? 'Edit ' . h($edit['name'] ?: mon_target($edit)) : 'New check' ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="<?= $edit ? 'mon_save' : 'mon_add' ?>"><input type="hidden" name="p" value="mon"><?= $edit ? '<input type="hidden" name="id" value="' . h($edit['id']) . '">' : '' ?>
      <label>Name<input name="name" maxlength="80" value="<?= h($edit['name'] ?? '') ?>" placeholder="E.g. NAS web interface"></label>
      <label>Host or IP<input name="host" required class="mono" value="<?= h($edit['host'] ?? '') ?>" placeholder="192.168.10.20"></label>
      <label>Type<select name="type"><?php foreach (MON_TYPES as $k => $v): ?><option value="<?= $k ?>" <?= ($edit['type'] ?? 'tcp') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Port<input name="port" type="number" min="1" max="65535" value="<?= h((string)($edit['port'] ?? '')) ?>" placeholder="443"></label>
      <label>Path (HTTP)<input name="path" class="mono" value="<?= h($edit['path'] ?? '/') ?>"></label>
      <label>Up when<select name="expect"><option value="any">The web server answers (any code)</option><option value="ok" <?= ($edit['expect'] ?? '') === 'ok' ? 'selected' : '' ?>>Response below 400 (not 4xx/5xx)</option></select></label>
      <label>Interval<select name="interval"><?php foreach (MON_INTERVALS as $k => $v): ?><option value="<?= $k ?>" <?= (int)($edit['interval'] ?? 60) === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Depends on <?= help('If the check you choose here is down, this check is shown as Unreachable and no separate notification is sent. Automatic = the ping check for the same host, if there is one.') ?><select name="parent">
        <option value="">Automatic (ping for the same host)</option><option value="none" <?= ($edit['parent'] ?? '') === 'none' ? 'selected' : '' ?>>Nothing</option>
        <?php foreach ($mons as $pid => $pm): if (($edit && (string)$pid === $edit['id']) || ($pm['src'] === 'unifi' && !in_array($pm['kind'] ?? '', ['gateway', 'switch'], true))) continue; ?><option value="<?= h((string)$pid) ?>" <?= ($edit['parent'] ?? '') === (string)$pid ? 'selected' : '' ?>><?= h(($pm['name'] !== '' ? $pm['name'] . ' – ' : '') . mon_target($pm)) ?></option><?php endforeach; ?>
      </select></label>
      <div class="wide form-actions"><button class="btn primary"><?= $edit ? 'Save' : 'Add' ?></button><?php if ($edit): ?> <a class="btn ghost" href="?p=mon">Cancel</a><?php endif; ?></div>
    </form>
  </div>
</div>
</div>

<?php $mw = (array)($mc['maint'] ?? []); $now = time(); ?>
<div class="card" id="maint">
  <h2>Maintenance windows <?= help("During a maintenance window the checks keep running and the history is kept, but no notifications are sent. If something is still down when the window ends, you are notified then.\nApplies to: empty or * = all checks. Otherwise hosts, IPs, networks (10.1.0.0/24) or device names, comma-separated.") ?></h2>
  <?php if ($mw): ?>
  <table class="list admin maint-list">
    <thead><tr><th>Name</th><th>When</th><th>Applies to</th><th></th><th></th></tr></thead>
    <tbody>
    <?php foreach ($mw as $w): $act = mon_maint_active($w, $now); $past = ($w['kind'] ?? '') === 'once' && (int)$w['to'] <= $now; ?>
      <tr class="<?= $past ? 'off' : '' ?>"><td><?= h((string)$w['name']) ?></td><td class="small"><?= h(mon_maint_when($w)) ?></td><td class="small mono"><?= h(($w['scope'] ?? '') !== '' ? (string)$w['scope'] : 'all checks') ?></td>
        <td><?= $act ? '<span class="tag maint">ACTIVE</span>' : ($past ? '<span class="tag">ended</span>' : '') ?></td>
        <td class="r"><form method="post" class="inline" data-confirm="Remove this maintenance window?"><?= csrf_field() ?><input type="hidden" name="a" value="mon_maint_delete"><input type="hidden" name="p" value="mon"><input type="hidden" name="id" value="<?= h((string)$w['id']) ?>"><button class="btn small ghost danger-t">Remove</button></form></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php else: ?><p class="muted small">No maintenance windows.</p><?php endif; ?>
  <form method="post" class="grid c4 maint-form"><?= csrf_field() ?><input type="hidden" name="a" value="mon_maint_add"><input type="hidden" name="p" value="mon">
    <label>Name<input name="name" maxlength="80" placeholder="E.g. Patching night"></label>
    <label class="s2">Applies to<input name="scope" class="mono" maxlength="500" placeholder="* or 10.1.0.0/24, fw01 …"></label>
    <label>Kind<select name="kind" id="maint-kind"><option value="once">One-off</option><option value="weekly">Every week</option></select></label>
    <label data-kind="once">From<input type="datetime-local" name="from" value="<?= h(date('Y-m-d\TH:00', $now + 3600)) ?>"></label>
    <label data-kind="once">To<input type="datetime-local" name="to" value="<?= h(date('Y-m-d\TH:00', $now + 3 * 3600)) ?>"></label>
    <div class="wide days-pick" data-kind="weekly" hidden><?php foreach (MON_DAYS as $k => $v): ?><label class="check"><input type="checkbox" name="days[]" value="<?= $k ?>"> <?= $v ?></label><?php endforeach; ?></div>
    <label data-kind="weekly" hidden>Start<input type="time" name="start" value="23:00"></label>
    <label data-kind="weekly" hidden>End<input type="time" name="end" value="02:00"></label>
    <div class="wide form-actions"><button class="btn primary">Add window</button> <span class="muted small">Times are the server's local time (<?= h(date_default_timezone_get()) ?>).</span></div>
  </form>
</div>

<?php $imported = array_filter($mons, fn($m) => $m['src'] === 'scan'); if ($imported): ?>
<form method="post" class="card" id="imported" data-bulk data-confirm="Delete the selected checks and their history?">
  <h2>From the old network scan <span class="muted">– <?= count($imported) ?></span></h2>
  <p class="muted small">The network scan is gone, but these checks still run. Select the ones you do not need. The rest keep working, and you can edit them in the list below.</p>
  <?= csrf_field() ?><input type="hidden" name="a" value="mon_delete_many"><input type="hidden" name="p" value="mon">
  <label class="check imp-all"><input type="checkbox" class="bulk-all"> Select all</label>
  <div class="imp-list"><?php foreach ($imported as $id => $m): $tg = mon_target($m); $nm = $m['name'] !== '' ? $m['name'] : $tg; ?>
    <label class="check"><input type="checkbox" name="ids[]" value="<?= h((string)$id) ?>" class="bulk-cb"> <span><?= h($nm) ?> <span class="muted small"><?= strtoupper(h((string)$m['type'])) ?><?= $nm !== $tg ? ' · ' . h($tg) : '' ?></span></span></label><?php endforeach; ?>
  </div>
  <div class="form-actions"><button class="btn danger">Delete selected</button></div>
</form>
<?php endif; ?>

<div class="card">
  <h2>Checks <span class="muted">– <?= count($mons) ?></span></h2>
  <?php if (!$mons): ?><p class="muted small">No checks yet. Add a check above.</p><?php else: ?>
  <table class="list admin tt mon-own" data-filter="Filter checks: name, target, status …">
    <thead><tr><th>Status</th><th>Name</th><th>Target</th><th>Source</th><th>Interval</th><th class="nosort"></th></tr></thead>
    <tbody>
    <?php foreach ($mons as $id => $m): $s = $mst[$id] ?? []; $st = empty($m['enabled']) ? 'off' : (string)($s['st'] ?? 'unknown'); ?>
      <tr class="<?= empty($m['enabled']) ? 'off' : '' ?>"><td><span class="badge <?= ['up' => 'up', 'down' => 'down', 'warn' => 'warn', 'unreach' => 'unreach'][$st] ?? '' ?>" title="<?= h((string)($s['err'] ?? '')) ?>"><?= h(MON_STATE_EN[$st] ?? $st) ?></span><?= mon_in_maint($m, $mc, time()) ? ' <span class="tag maint">MAINT</span>' : '' ?></td>
        <td><?= h($m['name'] !== '' ? $m['name'] : mon_group($m)) ?><?php if (($s['st'] ?? '') === 'down' && !empty($s['err'])): ?><div class="small bad"><?= h((string)$s['err']) ?></div><?php endif; ?></td>
        <td class="mono small"><?= h(mon_target($m)) ?></td>
        <td class="small"><?= ['link' => 'Link', 'scan' => 'Manual (imported)', 'manual' => 'Manual', 'unifi' => 'UniFi', 'meraki' => 'Meraki', 'fortinet' => 'FortiGate', 'snmp' => 'SNMP host'][$m['src']] ?? h($m['src']) ?></td>
        <td class="small" data-v="<?= (int)$m['interval'] ?>"><?= h(MON_INTERVALS[(int)$m['interval']] ?? '') ?></td>
        <td class="acts"><span class="acts-in">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="mon_toggle"><input type="hidden" name="p" value="mon"><input type="hidden" name="id" value="<?= h((string)$id) ?>"><button class="btn small ghost"><?= empty($m['enabled']) ? 'Turn on' : 'Turn off' ?></button></form>
          <?php if (!in_array($m['src'], ['link', 'unifi', 'meraki', 'fortinet', 'snmp'], true)): ?><a class="btn small ghost" href="?p=mon&amp;edit=<?= h((string)$id) ?>#ny">Edit</a><?php endif; ?>
          <?php if (!in_array($m['src'], ['link', 'unifi', 'meraki', 'fortinet', 'snmp'], true)): ?><form method="post" class="inline" data-confirm="Delete the check and its history?"><?= csrf_field() ?><input type="hidden" name="a" value="mon_delete"><input type="hidden" name="p" value="mon"><input type="hidden" name="id" value="<?= h((string)$id) ?>"><button class="btn small ghost danger-t">Delete</button></form><?php endif; ?>
        </span></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php elseif ($p === 'status'):
    require __DIR__ . '/views/adm-status.php'; ?>

<?php elseif ($p === 'log'):
    $lf = log_filter_from($_GET);
    $days = in_array((int)($_GET['days'] ?? 1), [1, 7, 30], true) ? (int)($_GET['days'] ?? 1) : 1;
    $rows = lplog_read($lf + ['since' => time() - $days * 86400], 500); ?>
<form method="get" class="card sec-filter">
  <input type="hidden" name="p" value="log">
  <select name="src"><option value="">All sources</option><?php foreach (LOG_SOURCES as $k => $v): ?><option value="<?= $k ?>" <?= ($lf['src'] ?? '') === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select>
  <select name="lvl"><option value="">All levels</option><option value="warn" <?= ($lf['lvl'] ?? '') === 'warn' ? 'selected' : '' ?>>Warnings and errors</option><option value="err" <?= ($lf['lvl'] ?? '') === 'err' ? 'selected' : '' ?>>Errors only</option></select>
  <select name="days"><option value="1" <?= $days === 1 ? 'selected' : '' ?>>Last 24 hours</option><option value="7" <?= $days === 7 ? 'selected' : '' ?>>Last week</option><option value="30" <?= $days === 30 ? 'selected' : '' ?>>Last 30 days</option></select>
  <input name="q" value="<?= h($lf['q'] ?? '') ?>" placeholder="Search messages …">
  <button class="btn small primary">Filter</button>
  <label class="check small" title="New lines appear at the top by themselves"><input type="checkbox" id="log-live" checked> Live</label>
  <?= help('The system log shows changes made in admin and Security, and messages from the jobs that run by themselves: agent reports, FortiGate events (SD-WAN, VPN, HA, Starlink) and the hourly Security job. Lines are kept for ' . LOG_KEEP_DAYS . ' days. Passwords, keys and notes are never written to the log.') ?>
</form>
<div class="card">
  <h2>System log <span class="muted">– <?= count($rows) ?><?= count($rows) >= 500 ? '+ (showing the newest 500)' : '' ?> lines</span></h2>
  <table class="list admin log-tbl" id="log-tbl" data-live-log data-since="<?= time() ?>" data-q="<?= h(http_build_query($lf)) ?>">
    <thead><tr><th>Time</th><th>Level</th><th>Source</th><th>Message</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): $j = log_row_json($r); ?>
      <tr class="lv-<?= h($j['lvl']) ?>"><td class="mono small nowrap" title="<?= h(date('d.m.Y H:i:s', $r['t'])) ?>"><?= h($j['time']) ?></td>
        <td><span class="lvl lvl-<?= h($j['lvl']) ?>"><?= h($j['lvl_no']) ?></span></td>
        <td class="small nowrap"><?= h($j['src_no']) ?></td>
        <td class="small"><?= h($j['msg']) ?><?php if ($j['ctx'] !== ''): ?><div class="muted mono log-ctx"><?= h($j['ctx']) ?></div><?php endif; ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$rows): ?><tr class="log-empty"><td colspan="4" class="muted small">No lines match this filter.</td></tr><?php endif; ?>
    </tbody>
  </table>
</div>

<?php elseif ($p === 'news'):
    if (news_unseen()) save_settings(['news_seen' => news_latest()]); ?>
<div class="card changelog">
  <div class="card-head"><h2>What's new</h2><span class="muted small">Version <?= h(news_latest() ?: '–') ?><?= is_dir(__DIR__ . '/.git') ? '' : '' ?></span></div>
  <?= md_lite(news_text()) ?>
</div>

<?php elseif ($p === 'fgt'):
    $devs = fgt_devices();
    $edit = null;
    foreach ($devs as $d) if ($d['id'] === ($_GET['id'] ?? '')) $edit = $d;
    $snmpOk = extension_loaded('snmp') || fgt_mock(); ?>
<?php if (!$snmpOk): ?><div class="flash warn">The PHP extension <code>snmp</code> is missing. Run <code>sudo ./install.sh</code> again (it installs php-snmp).</div><?php endif; ?>
<div class="card">
  <h2>FortiGate devices <span class="muted">– live data via SNMPv3 on the front page</span></h2>
  <?php if (!$devs): ?><p class="muted small">No devices yet. Add one below.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Address</th><th>User</th><th>Security</th><th>Interfaces</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($devs as $d): ?>
      <tr><td><strong><?= h($d['name']) ?></strong><?= !empty($d['site']) ? ' <span class="tag">' . h($d['site']) . '</span>' : '' ?></td>
        <td class="mono small"><?= h($d['host']) ?><?= $d['port'] !== 161 ? ':' . (int)$d['port'] : '' ?></td>
        <td class="mono small"><?= h($d['user']) ?></td>
        <td class="small"><?= h($d['auth_proto']) ?> / <?= h($d['priv_proto']) ?></td>
        <td class="mono small"><?= h($d['interfaces'] ?: 'wan*') ?><?= !empty($d['sl']['on']) ? ' <span class="tag chg">Starlink ' . h($d['sl']['if'] ?: '') . '</span>' : '' ?></td>
        <td class="r nowrap">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="fgt_test"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small">Test</button></form>
          <?php if (!empty($d['sl']['on'])): ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="sl_test"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small">Test Starlink</button></form><?php endif; ?>
          <a class="btn small" href="?p=fgt&amp;id=<?= h($d['id']) ?>">Edit</a>
          <form method="post" class="inline" data-confirm="Remove <?= h($d['name']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="fgt_delete"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($d['id']) ?>"><button class="btn small danger">Remove</button></form>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card">
  <h2><?= $edit ? 'Edit ' . h($edit['name']) : 'Add FortiGate' ?></h2>
  <?php
  // Foreslå eksisterende site-navn fra lenkegrupper og UniFi-sites
  $fgtSites = [];
  foreach (load_links() as $lk) if (!empty($lk['client'])) $fgtSites[$lk['client']] = true;
  foreach (unifi_public() as $uc) foreach ($uc['sites'] as $us) if (!empty($us['name'])) $fgtSites[$us['name']] = true;
  ksort($fgtSites);
  ?>
  <form method="post" class="grid c4" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="fgt_save"><input type="hidden" name="p" value="fgt"><input type="hidden" name="id" value="<?= h($edit['id'] ?? '') ?>">
    <label>Name<input name="name" value="<?= h($edit['name'] ?? '') ?>" placeholder="FGT-HQ"></label>
    <label>Site <span class="muted">(optional – links to UniFi &amp; VPN map)</span><input name="site" list="fgt-sites" value="<?= h($edit['site'] ?? '') ?>" placeholder="Home, Cabin …"></label>
    <datalist id="fgt-sites"><?php foreach (array_keys($fgtSites) as $sn): ?><option value="<?= h($sn) ?>"><?php endforeach; ?></datalist>
    <label>Address (IP or FQDN)<input name="host" required class="mono" value="<?= h($edit['host'] ?? '') ?>" placeholder="192.168.10.1"></label>
    <label>UDP port<input type="number" name="port" min="1" max="65535" value="<?= (int)($edit['port'] ?? 161) ?>"></label>
    <label>SNMPv3 user<input name="user" required class="mono" value="<?= h($edit['user'] ?? '') ?>" placeholder="linkportal"></label>
    <label>Authentication<select name="auth_proto"><?php foreach (FGT_AUTH_PROTOS as $x): ?><option <?= ($edit['auth_proto'] ?? 'SHA256') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Authentication password<input type="password" name="auth_pass" minlength="8" <?= $edit ? '' : 'required' ?> placeholder="<?= $edit ? 'unchanged' : 'at least 8 characters' ?>" autocomplete="new-password"></label>
    <label>Encryption<select name="priv_proto"><?php foreach (FGT_PRIV_PROTOS as $x): ?><option <?= ($edit['priv_proto'] ?? 'AES128') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Encryption password<input type="password" name="priv_pass" minlength="8" <?= $edit ? '' : 'required' ?> placeholder="<?= $edit ? 'unchanged' : 'at least 8 characters' ?>" autocomplete="new-password"></label>
    <label class="wide">Interfaces to show <span class="muted">(comma-separated, e.g. wan1, wan2, internal – empty = all wan*)</span><input name="interfaces" class="mono" value="<?= h($edit['interfaces'] ?? '') ?>"></label>
    <?php $sl = $edit['sl'] ?? []; ?>
    <fieldset class="wide sl-fields">
      <legend><label class="check"><input type="checkbox" name="sl_on" <?= !empty($sl['on']) ? 'checked' : '' ?>> Starlink behind this firewall</label></legend>
      <div class="grid c3">
        <label>Starlink address <span class="muted">(empty = same as the firewall, via VIP)</span><input name="sl_host" class="mono" value="<?= h($sl['host'] ?? '') ?>" placeholder="<?= h($edit['host'] ?? '192.168.10.1') ?>"></label>
        <label>Port <span class="muted">(9201 = gRPC-web, 9200 = gRPC)</span><input type="number" name="sl_port" min="1" max="65535" value="<?= (int)($sl['port'] ?? 9201) ?>"></label>
        <label>WAN interface <span class="muted">(for linking to traffic and SD-WAN)</span><input name="sl_if" class="mono" value="<?= h($sl['if'] ?? 'wan2') ?>" placeholder="wan2"></label>
      </div>
    </fieldset>
    <div class="wide row">
      <button class="btn primary">Save</button>
      <button class="btn" name="test" value="1">Save and test</button>
      <?php if ($edit): ?><a class="btn ghost" href="?p=fgt">Cancel</a><?php endif; ?>
    </div>
  </form>
  <p class="muted small">The passwords are stored only on the server (in <code>fortigate.json</code> in the data directory) and are never sent to the browser. Use a dedicated read-only SNMP user.</p>
</div>

<div class="card">
  <h2>FortiGate setup <?= help('The portal only reads (SNMPv3 authPriv). The commands create an SNMP user with SHA256/SHA512 and AES that only the portal IP can query from.') ?></h2>
  <p class="muted small">Run in the FortiOS CLI (change user name and passwords). <code>aes</code> in FortiOS is AES128. Remember to allow SNMP on the interface the portal server reaches the FortiGate through, and preferably a local-in policy that only lets in the portal server IP.</p>
  <pre class="mono small code">config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "linkportal"
        set queries enable
        set query-port 161
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd &lt;auth password&gt;
        set priv-proto aes
        set priv-pwd &lt;encryption password&gt;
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
  <h2>Last Starlink test <span class="muted">– <?= h(date('H:i:s', $tr['at'])) ?></span></h2>
  <?php if ($tr['ok']): $ts = $tr['status']; ?>
  <dl class="agent-meta">
    <div><dt>Status</dt><dd><?= h($ts['state']) ?></dd></div>
    <div><dt>Latency / loss</dt><dd><?= $ts['lat'] !== null ? round($ts['lat']) . ' ms' : '–' ?> · <?= $ts['drop'] !== null ? round($ts['drop'] * 100, 2) . ' %' : '–' ?></dd></div>
    <div><dt>Down / up now</dt><dd><?= $ts['down'] !== null ? round($ts['down'] / 1e6, 1) . ' Mbit/s' : '–' ?> / <?= $ts['up'] !== null ? round($ts['up'] / 1e6, 1) . ' Mbit/s' : '–' ?></dd></div>
    <div><dt>Obstructed</dt><dd><?= $ts['obs'] !== null ? round($ts['obs'] * 100, 2) . ' %' : '–' ?><?= $ts['cob'] ? ' (right now)' : '' ?></dd></div>
    <div><dt>Software</dt><dd class="mono"><?= h($ts['sw'] ?: '–') ?></dd></div>
    <div><dt>Hardware / ID</dt><dd class="mono small"><?= h(trim($ts['hw'] . ' · ' . $ts['id'], ' ·')) ?: '–' ?></dd></div>
    <div><dt>GPS</dt><dd><?= $ts['gps_ok'] === null ? '–' : ($ts['gps_ok'] ? 'OK' : 'invalid') . ($ts['gps_sats'] !== null ? ' · ' . (int)$ts['gps_sats'] . ' satellites' : '') ?></dd></div>
    <div><dt>Alerts</dt><dd><?= $ts['alerts'] ? h(implode(', ', $ts['alerts'])) : 'none' ?></dd></div>
  </dl>
  <details class="sl-dump"><summary class="small">Raw response from the dish (field number: value) – used to adjust the parsing if something looks wrong</summary><pre class="mono small code"><?= h($tr['dump']) ?></pre></details>
  <?php else: ?><p class="small bad"><?= h($tr['error']) ?></p><?php endif; ?>
</div>
<?php endif; ?>

<div class="card">
  <h2>Starlink: FortiGate setup</h2>
  <p class="muted small">Every Starlink dish has the address 192.168.100.1. So the portal reaches the right dish at each site, a port on the firewall (VIP) is forwarded to the dish. The portal then uses the same address as for SNMP. Change <code>internal</code>, <code>wan2</code> and the portal server address to match your setup. You already have the route to 192.168.100.1 via wan2.</p>
  <pre class="mono small code">config firewall address
    edit "linkportal"
        set subnet <?= h(($_SERVER['REMOTE_ADDR'] ?? '192.168.10.5')) ?>/32   # the portal server
    next
end
config firewall vip
    edit "starlink-grpc"
        set extintf "internal"
        set extip &lt;firewall IP on internal&gt;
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
  <p class="muted small">Port 9201 is gRPC-web (HTTP/1.1), which the portal uses by default. Port 9200 (plain gRPC over HTTP/2) also works, but then <em>Port</em> must be set to 9200. The dish does not require sign-in for status. If firmware changes the fields, “Test Starlink” shows the raw response.</p>
</div>

<div class="card">
  <h2>Display</h2>
  <form method="post" class="grid c4">
    <?= csrf_field() ?><input type="hidden" name="a" value="fgt_settings"><input type="hidden" name="p" value="fgt">
    <label>Update every (sec)<input type="number" name="fgt_interval" min="5" max="300" value="<?= (int)setting('fgt_interval', 10) ?>"></label>
    <label class="check s3"><input type="checkbox" name="fgt_front" <?= setting('fgt_front', true) ? 'checked' : '' ?>> Show the firewalls on the front page</label>
    <label class="s2">Add to Monitoring<select name="fgt_mon"><?php require_once __DIR__ . '/monitor.php'; foreach (FGT_MON_MODES as $k => $v): ?><option value="<?= h($k) ?>" <?= setting('fgt_mon', 'all') === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
    <div class="wide"><button class="btn primary">Save</button></div>
  </form>
  <p class="muted small"><b>FortiSwitch and FortiAP</b> managed by a FortiGate (FortiLink / wireless controller) are read over the same SNMPv3 user once a minute by <code>linkportal-fgt.timer</code> – nothing extra to configure. They show on the FortiGate card and in its details, and become checks under Monitoring with the FortiGate as parent (if the FortiGate stops answering, switches and APs are <em>Unreachable</em> instead of each raising an alarm). FortiSwitch needs FortiOS 6.4 or newer (ports 7.0.1+). In a maintenance window, <code>fortinet</code> or the FortiGate's name in “Applies to” covers them.</p>
</div>

<?php elseif ($p === 'unifi'):
    $ucs = unifi_controllers();
    $uedit = $ucs[(string)($_GET['id'] ?? '')] ?? null;
    $utype = ($uedit['type'] ?? 'local') === 'cloud' ? 'cloud' : 'local';
    $us = unifi_settings();
    $upub = array_column(unifi_public(), null, 'id'); ?>
<div class="card">
  <h2>UniFi controllers <span class="muted">– status on the front page, devices in monitoring</span> <?= help("The portal reads the controllers every " . ($us['interval'] / 60) . " min (linkportal-unifi.timer) through either the local UniFi Network Integration API or the UniFi Site Manager Cloud API (api.ui.com). It only reads: sites, devices (name, model, IP, state, firmware) and the number of clients.\nThe devices are added to Monitoring, so you get notifications when something goes offline – with dependencies (an AP behind a gateway that is down is “unreachable”) and maintenance windows.\nDevices with a firmware update also show up as findings in Security.") ?></h2>
  <?php if (!$ucs): ?><p class="muted small">No controllers yet. Add one below.</p><?php else: ?>
  <?= tls_pin_alerts('uf', array_column($ucs, 'name', 'id'), 'unifi') ?>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Source / Address</th><th class="r">Sites</th><th class="r">Online</th><th class="r">Clients</th><th>Status</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($ucs as $id => $c): $x = $upub[$id] ?? ['sites' => [], 'fetched' => 0, 'error' => '', 'stale' => true];
        $isCloud = unifi_is_cloud($c);
        $tot = array_sum(array_column($x['sites'], 'devices')); $on = array_sum(array_column($x['sites'], 'online'));
        $cl = array_filter(array_column($x['sites'], 'clients'), fn($v) => $v !== null); ?>
      <tr><td><strong><?= h($c['name']) ?></strong></td>
        <td class="mono small"><?php if ($isCloud): ?><span class="tag">Site Manager</span> <?= h($c['url'] ?: UNIFI_CLOUD_URL) ?><?php else: ?><?= h($c['url']) ?><?= empty($c['verify']) ? ' <span class="tag" title="Not checked against a certificate authority – the certificate is remembered instead">self-signed</span>' . tls_pin_html('uf:' . $id) : '' ?><?php endif; ?></td>
        <td class="r small"><?= $x['fetched'] ? count($x['sites']) : '–' ?></td>
        <td class="r small"><?= $x['fetched'] ? "$on / $tot" : '–' ?></td>
        <td class="r small"><?= $cl ? array_sum($cl) : '–' ?></td>
        <td class="small"><?php if ($x['error'] !== ''): ?><span class="dot down"></span> <span class="txt-err" title="<?= h($x['error']) ?>"><?= h(str_cut($x['error'], 70)) ?></span>
          <?php elseif ($x['fetched']): ?><span class="dot <?= $x['stale'] ? 'warn' : 'up' ?>"></span> read <?= h(date('d.m H:i', $x['fetched'])) ?>
          <?php else: ?><span class="muted">not read yet</span><?php endif; ?></td>
        <td class="acts"><span class="acts-in">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="unifi_test"><input type="hidden" name="p" value="unifi"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small">Test</button></form>
          <a class="btn small" href="?p=unifi&amp;id=<?= h($id) ?>#uc-form">Edit</a>
          <form method="post" class="inline" data-confirm="Remove <?= h($c['name']) ?>? Its devices leave Monitoring and its findings are marked resolved."><?= csrf_field() ?><input type="hidden" name="a" value="unifi_delete"><input type="hidden" name="p" value="unifi"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small danger">Remove</button></form>
        </span></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card" id="uc-form">
  <h2><?= $uedit ? 'Edit ' . h($uedit['name']) : 'Add controller' ?></h2>
  <form method="post" class="grid c4" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="unifi_save"><input type="hidden" name="p" value="unifi">
    <?php if ($uedit): ?><input type="hidden" name="id" value="<?= h($uedit['id']) ?>"><?php endif; ?>
    <label>Type<select name="type" id="unifi-type">
      <option value="local" <?= $utype === 'local' ? 'selected' : '' ?>>Local controller (Integration API)</option>
      <option value="cloud" <?= $utype === 'cloud' ? 'selected' : '' ?>>UniFi Site Manager (unifi.ui.com)</option>
    </select></label>
    <label>Name<input name="name" required maxlength="60" value="<?= h($uedit['name'] ?? '') ?>" placeholder="E.g. Home UDM or UniFi Cloud"></label>
    <label class="s2" data-utype="local"<?= $utype === 'cloud' ? ' hidden' : '' ?>>Address<input name="url" id="unifi-url" <?= $utype === 'local' ? 'required ' : '' ?>class="mono" value="<?= h($utype === 'local' ? ($uedit['url'] ?? '') : '') ?>" placeholder="https://unifi.example.com"></label>
    <label class="s2" data-utype="cloud"<?= $utype === 'local' ? ' hidden' : '' ?>>Endpoint<input class="mono" value="https://api.ui.com" disabled></label>
    <label class="wide">API key<input name="key" id="unifi-key" class="mono" autocomplete="off" <?= $uedit ? '' : 'required' ?> data-ph-local="X-API-KEY from UniFi Network" data-ph-cloud="API key from unifi.ui.com" placeholder="<?= $uedit ? 'Saved – leave blank to keep it' : ($utype === 'cloud' ? 'API key from unifi.ui.com' : 'X-API-KEY from UniFi Network') ?>"></label>
    <label class="check wide" data-utype="local"<?= $utype === 'cloud' ? ' hidden' : '' ?>><input type="checkbox" name="verify" <?= !$uedit || !empty($uedit['verify']) ? 'checked' : '' ?>> Verify the certificate <span class="muted">(untick for a console with a self-signed certificate on the local network)</span></label>
    <p class="muted small wide" data-utype="cloud"<?= $utype === 'local' ? ' hidden' : '' ?>>Reads all consoles, sites and devices attached to the Ubiquiti account via <code>api.ui.com</code> (TLS verified, read-only). Works across remote sites even behind CGNAT/Starlink without VPN.</p>
    <div class="wide form-actions"><button class="btn primary"><?= $uedit ? 'Save' : 'Add and read' ?></button><?php if ($uedit): ?> <a class="btn ghost" href="?p=unifi">Cancel</a><?php endif; ?></div>
  </form>
  <p class="muted small">The API key is stored only on the server (in <code>unifi.json</code> in the data directory) and is never sent to the browser.</p>
</div>

<div class="sec-cols stretch">
<div class="sec-col">
  <div class="card">
    <h2>Display and monitoring</h2>
    <form method="post" class="grid c2">
      <?= csrf_field() ?><input type="hidden" name="a" value="unifi_settings"><input type="hidden" name="p" value="unifi">
      <label>Read the controllers every<select name="interval"><?php foreach ([60 => '1 min', 120 => '2 min', 300 => '5 min', 600 => '10 min'] as $k => $v): ?><option value="<?= $k ?>" <?= $us['interval'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Add to Monitoring<select name="monitor">
        <option value="all" <?= $us['monitor'] === 'all' ? 'selected' : '' ?>>All devices</option>
        <option value="infra" <?= $us['monitor'] === 'infra' ? 'selected' : '' ?>>Gateways and switches only</option>
        <option value="off" <?= $us['monitor'] === 'off' ? 'selected' : '' ?>>Nothing</option></select></label>
      <label class="check wide"><input type="checkbox" name="front" <?= $us['front'] ? 'checked' : '' ?>> Show the controllers on the front page</label>
      <div class="wide form-actions"><button class="btn primary">Save</button></div>
    </form>
    <p class="muted small">Each device becomes a check under Monitoring, grouped by site. Turn single devices off there. Notifications, dependencies and maintenance windows work as for other checks – in a maintenance window, <code>unifi</code> or a site name in “Applies to” covers the devices.</p>
  </div>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Create an API key</h2>
    <p class="small"><strong>UniFi Site Manager (unifi.ui.com – recommended for multi-site / remote):</strong></p>
    <ol class="small steps">
      <li>Sign in at <strong>unifi.ui.com</strong> with the Console Owner account.</li>
      <li>Open <strong>API</strong> in the left menu (or <strong>Settings → API Keys</strong>) and click <strong>Create API Key</strong>.</li>
      <li>Copy the key (shown only once), choose <em>UniFi Site Manager</em> above and paste it.</li>
    </ol>
    <p class="small"><strong>Local controller (Integration API – UniFi Network 9.0+):</strong></p>
    <ol class="small steps">
      <li>UniFi OS console (UDM, UCG, Cloud Key): <strong>UniFi Network → Settings → Control Plane → Integrations</strong>.</li>
      <li>Self-hosted Network Application / HostiFi: <strong>Settings → Integrations</strong>.</li>
      <li>Create an API key, enter the controller address without a path and paste the key above.</li>
    </ol>
    <p class="muted small">The key has the rights of the account/admin who created it; the portal only reads.</p>
  </div>
</div>
</div>

<?php elseif ($p === 'meraki'):
    $mks = meraki_accounts();
    $medit = $mks[(string)($_GET['id'] ?? '')] ?? null;
    $ms = meraki_settings();
    $mpub = array_column(meraki_public(), null, 'id'); ?>
<div class="card">
  <h2>Cisco Meraki <span class="muted">– organizations on the front page, devices in monitoring</span> <?= help("The portal reads your Meraki organizations every " . ($ms['interval'] / 60) . " min (linkportal-meraki.timer) through the official Meraki Dashboard API v1. One API key automatically discovers every organization the account can access (or only the organization IDs you list).\nDevices are added to Monitoring with automatic MX/Z/MG gateway dependencies and maintenance windows.\nAlerting devices and firmware mismatches also show up in Security.") ?></h2>
  <?php if (!$mks): ?><p class="muted small">No Meraki accounts yet. Add one below.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Endpoint / Orgs</th><th class="r">Orgs</th><th class="r">Networks</th><th class="r">Online</th><th>Status</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($mks as $id => $a): $x = $mpub[$id] ?? ['orgs' => 0, 'networks' => [], 'fetched' => 0, 'error' => '', 'stale' => true];
        $tot = array_sum(array_column($x['networks'], 'devices')); $on = array_sum(array_column($x['networks'], 'online'));
        $al = array_sum(array_column($x['networks'], 'alerting')); ?>
      <tr><td><strong><?= h($a['name']) ?></strong></td>
        <td class="mono small"><?= h($a['url'] ?: MERAKI_DEFAULT_URL) ?><?= !empty($a['orgs']) ? ' <span class="tag" title="Filtered organization IDs">' . count($a['orgs']) . ' org filter</span>' : ' <span class="tag">all orgs</span>' ?></td>
        <td class="r small"><?= $x['fetched'] ? (int)$x['orgs'] : '–' ?></td>
        <td class="r small"><?= $x['fetched'] ? count($x['networks']) : '–' ?></td>
        <td class="r small"><?= $x['fetched'] ? "$on / $tot" . ($al ? " · $al alert" : '') : '–' ?></td>
        <td class="small"><?php if ($x['error'] !== ''): ?><span class="dot down"></span> <span class="txt-err" title="<?= h($x['error']) ?>"><?= h(str_cut($x['error'], 70)) ?></span>
          <?php elseif ($x['fetched']): ?><span class="dot <?= $x['stale'] ? 'warn' : 'up' ?>"></span> read <?= h(date('d.m H:i', $x['fetched'])) ?>
          <?php else: ?><span class="muted">not read yet</span><?php endif; ?></td>
        <td class="acts"><span class="acts-in">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="meraki_test"><input type="hidden" name="p" value="meraki"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small">Test</button></form>
          <a class="btn small" href="?p=meraki&amp;id=<?= h($id) ?>#mk-form">Edit</a>
          <form method="post" class="inline" data-confirm="Remove <?= h($a['name']) ?>? Its devices leave Monitoring and its findings are marked resolved."><?= csrf_field() ?><input type="hidden" name="a" value="meraki_delete"><input type="hidden" name="p" value="meraki"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small danger">Remove</button></form>
        </span></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card" id="mk-form">
  <h2><?= $medit ? 'Edit ' . h($medit['name']) : 'Add Meraki API account' ?></h2>
  <form method="post" class="grid c4" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="meraki_save"><input type="hidden" name="p" value="meraki">
    <?php if ($medit): ?><input type="hidden" name="id" value="<?= h($medit['id']) ?>"><?php endif; ?>
    <label>Name<input name="name" required maxlength="60" value="<?= h($medit['name'] ?? '') ?>" placeholder="E.g. Meraki Cloud"></label>
    <label class="s2">API key<input name="key" class="mono" autocomplete="off" <?= $medit ? '' : 'required' ?> placeholder="<?= $medit ? 'Saved – leave blank to keep it' : 'Meraki Dashboard API key' ?>"></label>
    <label>Org IDs (optional)<input name="orgs" class="mono" value="<?= h(implode(', ', (array)($medit['orgs'] ?? []))) ?>" placeholder="Blank = all orgs"></label>
    <label class="s2">API base URL<input name="url" class="mono" value="<?= h($medit['url'] ?? MERAKI_DEFAULT_URL) ?>" placeholder="https://api.meraki.com/api/v1"></label>
    <div class="wide form-actions"><button class="btn primary"><?= $medit ? 'Save' : 'Add and read' ?></button><?php if ($medit): ?> <a class="btn ghost" href="?p=meraki">Cancel</a><?php endif; ?></div>
  </form>
  <p class="muted small">The API key is stored only on the server (in <code>meraki.json</code>, mode 0600) and is never sent to the browser. Regional shards (<code>n*.meraki.com</code>) are followed automatically.</p>
</div>

<div class="sec-cols stretch">
<div class="sec-col">
  <div class="card">
    <h2>Display and monitoring</h2>
    <form method="post" class="grid c2">
      <?= csrf_field() ?><input type="hidden" name="a" value="meraki_settings"><input type="hidden" name="p" value="meraki">
      <label>Read Meraki every<select name="interval"><?php foreach ([120 => '2 min', 300 => '5 min', 600 => '10 min'] as $k => $v): ?><option value="<?= $k ?>" <?= $ms['interval'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Add to Monitoring<select name="monitor">
        <option value="all" <?= $ms['monitor'] === 'all' ? 'selected' : '' ?>>All devices</option>
        <option value="infra" <?= $ms['monitor'] === 'infra' ? 'selected' : '' ?>>Gateways (MX/Z/MG) and switches only</option>
        <option value="off" <?= $ms['monitor'] === 'off' ? 'selected' : '' ?>>Nothing</option></select></label>
      <label class="check wide"><input type="checkbox" name="front" <?= $ms['front'] ? 'checked' : '' ?>> Show Meraki Fleet on the front page</label>
      <div class="wide form-actions"><button class="btn primary">Save</button></div>
    </form>
    <p class="muted small">Each device becomes a check under Monitoring, grouped by organization/network, with automatic MX/Z/MG gateway dependencies. In a maintenance window, <code>meraki</code>, an organization name or a network name covers the devices.</p>
  </div>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Create a Meraki API key</h2>
    <ol class="small steps">
      <li>In <strong>Meraki Dashboard</strong>, enable API access per organization: <strong>Organization → Configure → Settings → Dashboard API access</strong>.</li>
      <li>Open your profile icon (top right) → <strong>My Profile → API access → Generate new API key</strong>.</li>
      <li>Copy the key (shown only once) and paste it above.</li>
      <li>Leave <em>Org IDs</em> blank to monitor every organization your account has access to, or list specific org IDs separated by commas.</li>
    </ol>
    <p class="muted small">A Read-only organization admin account is sufficient – Link Portal only performs read requests.</p>
  </div>
</div>
</div>

<?php elseif ($p === 'snmp'):
    $shs = snmph_hosts();
    $sedit = $shs[(string)($_GET['id'] ?? '')] ?? null;
    $sst = snmph_settings();
    $stype = $sedit['type'] ?? (($_GET['type'] ?? '') === 'proxmox' ? 'proxmox' : 'synology'); ?>
<div class="card">
  <h2>Synology &amp; Proxmox <span class="muted">– over SNMP, read every minute</span> <?= help('linkportal-snmp.timer reads every host once a minute as the portal user (v3 recommended, v2c supported). The pages only read the stored result – nothing is polled from the browser. Proxmox can additionally use a read-only API token for VMs, Proxmox VE version, pending updates and ZFS health.') ?></h2>
  <?= tls_pin_alerts('pve', array_column($shs, 'name', 'id'), 'snmp') ?>
  <?php if (!$shs): ?><p class="muted small">No hosts yet. Add one below.</p><?php else: ?>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Type</th><th>Address</th><th>SNMP</th><th>Status</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($shs as $id => $hh): $vv = snmph_view($hh); ?>
      <tr><td><strong><?= h($hh['name']) ?></strong><?= $hh['site'] !== '' ? ' <span class="muted small">' . h($hh['site']) . '</span>' : '' ?></td>
        <td class="small"><?= h(SNMPH_TYPES[$hh['type']]) ?><?= $hh['type'] === 'proxmox' ? ($hh['api_id'] !== '' ? ' <span class="tag new">API</span>' : ' <span class="tag">SNMP only</span>') : '' ?><?= $hh['api_id'] !== '' && !$hh['api_verify'] ? tls_pin_html('pve:' . $id) : '' ?></td>
        <td class="mono small"><?= h($hh['host']) ?>:<?= (int)$hh['port'] ?></td>
        <td class="small"><?= $hh['ver'] === 'v3' ? 'v3 · ' . h($hh['user']) : 'v2c' ?></td>
        <td class="small"><?php if (!$vv['ts']): ?><span class="muted">not read yet</span>
          <?php elseif (!$vv['ok']): ?><span class="dot down"></span> <span class="txt-err" title="<?= h($vv['error']) ?>"><?= h(str_cut($vv['error'], 70)) ?></span>
          <?php else: ?><span class="dot <?= $vv['stale'] ? 'warn' : ['ok' => 'up', 'wn' => 'warn', 'dn' => 'down'][$vv['level']] ?? 'up' ?>"></span> <?= h(trim(($vv['model'] ?? '') . ' ' . ($vv['version'] ?? ''))) ?: 'answering' ?> · <?= h(date('d.m H:i', $vv['ts'])) ?><?php endif; ?></td>
        <td class="acts"><span class="acts-in">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="snmp_test"><input type="hidden" name="p" value="snmp"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small">Test</button></form>
          <a class="btn small" href="?p=snmp&amp;id=<?= h($id) ?>#sh-form">Edit</a>
          <form method="post" class="inline" data-confirm="Remove <?= h($hh['name']) ?>? Its history is deleted, its checks leave Monitoring and its findings are marked resolved."><?= csrf_field() ?><input type="hidden" name="a" value="snmp_delete"><input type="hidden" name="p" value="snmp"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small danger">Remove</button></form>
        </span></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<div class="card" id="sh-form">
  <h2><?= $sedit ? 'Edit ' . h($sedit['name']) : 'Add Synology NAS or Proxmox VE host' ?></h2>
  <form method="post" class="grid c4" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="snmp_save"><input type="hidden" name="p" value="snmp"><input type="hidden" name="id" value="<?= h($sedit['id'] ?? '') ?>">
    <label>Type<select name="type"><?php foreach (SNMPH_TYPES as $k => $v): ?><option value="<?= h($k) ?>" <?= $stype === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
    <label>Name<input name="name" maxlength="60" value="<?= h($sedit['name'] ?? '') ?>" placeholder="NAS-01 / pve1"></label>
    <label>Site <span class="muted">(optional)</span><input name="site" maxlength="60" value="<?= h($sedit['site'] ?? '') ?>" placeholder="Home, Cabin …"></label>
    <label>Address (IP or FQDN)<input name="host" required class="mono" value="<?= h($sedit['host'] ?? '') ?>" placeholder="192.168.10.20"></label>
    <label>UDP port<input type="number" name="port" min="1" max="65535" value="<?= (int)($sedit['port'] ?? 161) ?>"></label>
    <label>SNMP version<select name="ver"><option value="v3" <?= ($sedit['ver'] ?? 'v3') === 'v3' ? 'selected' : '' ?>>v3 (authPriv – recommended)</option><option value="v2c" <?= ($sedit['ver'] ?? '') === 'v2c' ? 'selected' : '' ?>>v2c (community)</option></select></label>
    <label>SNMPv3 user<input name="user" class="mono" value="<?= h($sedit['user'] ?? '') ?>" placeholder="linkportal"></label>
    <label>Community <span class="muted">(v2c only)</span><input type="password" name="community" class="mono" autocomplete="new-password" placeholder="<?= !empty($sedit['community']) ? 'unchanged' : 'read-only community' ?>"></label>
    <label>Authentication<select name="auth_proto"><?php foreach (FGT_AUTH_PROTOS as $x): ?><option <?= ($sedit['auth_proto'] ?? 'SHA') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Authentication password<input type="password" name="auth_pass" autocomplete="new-password" placeholder="<?= !empty($sedit['auth_pass']) ? 'unchanged' : 'at least 8 characters' ?>"></label>
    <label>Encryption<select name="priv_proto"><?php foreach (FGT_PRIV_PROTOS as $x): ?><option <?= ($sedit['priv_proto'] ?? 'AES128') === $x ? 'selected' : '' ?>><?= $x ?></option><?php endforeach; ?></select></label>
    <label>Encryption password<input type="password" name="priv_pass" autocomplete="new-password" placeholder="<?= !empty($sedit['priv_pass']) ? 'unchanged' : 'at least 8 characters' ?>"></label>
    <fieldset class="wide sl-fields">
      <legend>Proxmox API <span class="muted">(optional, Proxmox only – VMs, version, updates, ZFS)</span></legend>
      <div class="grid c4">
        <label class="s2">Token ID<input name="api_id" class="mono" value="<?= h($sedit['api_id'] ?? '') ?>" placeholder="linkportal@pve!monitor"></label>
        <label>Token secret<input type="password" name="api_secret" class="mono" autocomplete="new-password" placeholder="<?= !empty($sedit['api_secret']) ? 'unchanged' : 'UUID' ?>"></label>
        <label>API port<input type="number" name="api_port" min="1" max="65535" value="<?= (int)($sedit['api_port'] ?? 8006) ?>"></label>
        <label class="check s2"><input type="checkbox" name="api_verify" <?= !empty($sedit['api_verify']) ? 'checked' : '' ?>> Verify the TLS certificate <span class="muted">(off for the default self-signed certificate – it is remembered the first time, and the token is not sent if it changes)</span></label>
        <?php if (!empty($sedit['api_id'])): ?><label class="check s2"><input type="checkbox" name="api_clear"> Remove the API token</label><?php endif; ?>
      </div>
    </fieldset>
    <div class="wide row">
      <button class="btn primary">Save</button>
      <button class="btn" name="test" value="1">Save and test</button>
      <?php if ($sedit): ?><a class="btn ghost" href="?p=snmp">Cancel</a><?php endif; ?>
    </div>
  </form>
  <p class="muted small">Passwords, community and the API token are stored only on the server (<code>snmphosts.json</code>, mode 0600) and are never sent to the browser or written to the log. Leave a password field empty to keep the saved one.</p>
</div>

<div class="sec-cols stretch">
<div class="sec-col">
  <div class="card">
    <h2>Monitoring</h2>
    <form method="post" class="grid c2">
      <?= csrf_field() ?><input type="hidden" name="a" value="snmp_settings"><input type="hidden" name="p" value="snmp">
      <label class="wide">Add to Monitoring<select name="monitor">
        <option value="hosts" <?= $sst['monitor'] === 'hosts' ? 'selected' : '' ?>>Hosts (answering SNMP)</option>
        <option value="all" <?= $sst['monitor'] === 'all' ? 'selected' : '' ?>>Hosts and Proxmox VMs/containers that have been running</option>
        <option value="off" <?= $sst['monitor'] === 'off' ? 'selected' : '' ?>>Nothing</option></select></label>
      <div class="wide form-actions"><button class="btn primary">Save</button></div>
    </form>
    <p class="muted small">Each host becomes a check under Monitoring; VMs and containers depend on their host, so a host outage shows them as <em>Unreachable</em>. A VM that was never running is not monitored. In a maintenance window, <code>synology</code>, <code>proxmox</code> or the host name covers them. Use <a href="index.php#fleet">Fleet</a> (★) to put a host on the Overview. Findings (DSM updates, failed disks, degraded RAID, Proxmox updates, ZFS health, Proxmox VE end of life) appear under Security &amp; EOL.</p>
  </div>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Set up SNMP</h2>
    <p class="small"><strong>Synology (DSM 7):</strong> Control Panel → Terminal &amp; SNMP → SNMP → enable SNMPv3 service (user, SHA + AES). Allow UDP 161 from this server in the DSM firewall.</p>
    <p class="small"><strong>Proxmox VE</strong> (on each node):</p>
<pre class="mono small">apt install snmpd
systemctl stop snmpd
net-snmp-create-v3-user -ro -a SHA -A '&lt;auth-pass&gt;' -x AES -X '&lt;priv-pass&gt;' linkportal
# /etc/snmp/snmpd.conf:
#   agentaddress udp:161          (instead of 127.0.0.1)
#   view all included .1          (the default only shows "systemonly")
#   rouser linkportal authpriv -V all
systemctl restart snmpd</pre>
    <p class="muted small">If the host only shows uptime and no CPU, memory, disks or network, the SNMP user is limited to the <code>systemonly</code> view – add the two lines above (for v2c: <code>rocommunity &lt;community&gt; &lt;portal-ip&gt; -V all</code>).</p>
    <p class="small"><strong>Proxmox API token</strong> (read-only):</p>
<pre class="mono small">pveum user add linkportal@pve
pveum aclmod / -user linkportal@pve -role PVEAuditor
pveum user token add linkportal@pve monitor --privsep 0</pre>
    <p class="muted small">Copy the token ID (<code>linkportal@pve!monitor</code>) and the secret (UUID) above. PVEAuditor can only read.</p>
  </div>
</div>
</div>

<?php elseif ($p === 'notify'):
    require __DIR__ . '/views/adm-notify.php'; ?>

<?php endif;
page_foot();
