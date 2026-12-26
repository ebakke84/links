<?php
// Link Portal – Sikkerhet: samlet sårbarhetsoversikt (nettverksskann, agenter og senere flere kilder)
// Krever admin-innlogging. Resultatene er sensitive og vises aldri på forsiden utover antall.
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/scanner.php';
require __DIR__ . '/agents.php';
require __DIR__ . '/agent_pull.php';
require __DIR__ . '/sec_core.php';
require_once __DIR__ . '/status.php';
require_once __DIR__ . '/backup.php';
require_once __DIR__ . '/fortigate.php';
require_once __DIR__ . '/store.php';
require_once __DIR__ . '/dns.php';
admin_session_start();
$GLOBALS['LP_LANG'] = 'en';   // Sikkerhet er kun på engelsk

const SEC_TABS = ['oversikt' => 'Overview', 'funn' => 'Findings', 'enheter' => 'Devices', 'net' => 'Network scan', 'web' => 'Web services', 'traffic' => 'Web traffic', 'agents' => 'Agents', 'rapport' => 'Report', 'innst' => 'Settings'];
$t = isset(SEC_TABS[$_GET['t'] ?? '']) ? $_GET['t'] : 'oversikt';
$authed = !empty($_SESSION['admin']);
$a = (string)($_POST['a'] ?? '');

// ---------- Live status (JSON) ----------
if (isset($_GET['json'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$authed) { http_response_code(401); echo '{"error":"log in"}'; exit; }
    session_write_close();
    if ($_GET['json'] === 'scan') {
        $st = scan_read('status.json') ?? [];
        $trg = data_file('scan-now.trigger');
        $pending = is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0) && ($st['state'] ?? '') !== 'running';
        echo json_encode(['state' => $st['state'] ?? 'idle', 'pending' => $pending, 'phase' => (string)($st['phase'] ?? ''), 'pct' => (int)($st['pct'] ?? 0),
            'target' => (int)($st['target'] ?? 0), 'targets' => (int)($st['targets'] ?? 0), 'started' => (int)($st['started'] ?? 0),
            'finished' => (int)($st['finished'] ?? 0), 'message' => (string)($st['message'] ?? ''), 'now' => time(), 'detail' => (string)($st['detail'] ?? ''),
            'updated' => (int)($st['updated'] ?? 0), 'started_txt' => scan_fmt_time($st['started'] ?? null, true)]);
        exit;
    }
    if ($_GET['json'] === 'agent') {
        $id = (string)($_GET['id'] ?? '');
        $ag = agents_conf()['agents'][$id] ?? null;
        if (!$ag) { http_response_code(404); echo '{"error":"unknown agent"}'; exit; }
        $d = agent_data($id) ?? [];
        echo json_encode(['live' => live_quick($id), 'check_req' => (int)($ag['check_req'] ?? 0), 'last_seen' => (int)($ag['last_seen'] ?? 0),
            'received' => (int)($d['received'] ?? 0), 'processing' => !empty($d['processing']), 'now' => time()]);
        exit;
    }
    http_response_code(404); echo '{}'; exit;
}

if (!$authed) redirect('admin.php?next=' . rawurlencode('security.php' . ($_SERVER['QUERY_STRING'] ?? '' ? '?' . $_SERVER['QUERY_STRING'] : '')));

// Nye data fra kildene tas inn når siden åpnes (billig når ingenting er endret)
try { sec_sync(); } catch (Throwable $e) { error_log('linkportal sec_sync: ' . $e->getMessage()); }

// ---------- Eksport (CSV) ----------
if (($_GET['export'] ?? '') === 'csv') {
    $rows = sec_findings(sec_filter_from($_GET));
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="security-findings-' . date('Ymd') . '.csv"');
    $o = fopen('php://output', 'w');
    fwrite($o, "\xEF\xBB\xBF");   // BOM for Excel
    fputcsv($o, ['Severity', 'Title', 'Device', 'Customer', 'Site', 'Source', 'Status', 'CVE', 'KEV', 'EPSS', 'Risk', 'First seen', 'Last seen', 'Due', 'Overdue', 'Owner', 'Note', 'Fix'], ';');
    $orgs = sec_orgs();
    foreach ($rows as $x) fputcsv($o, [VULN_SEV_EN[$x['severity']], $x['title'], $x['asset_name'], $orgs['customers'][$x['customer'] ?? '']['name'] ?? '',
        $orgs['sites'][$x['site'] ?? '']['name'] ?? '', sec_sources(true)[$x['src']]['label'] ?? $x['src'], SEC_STATUS[$x['status']], implode(' ', $x['cves']),
        $x['kev'] ? 'yes' : '', $x['epss'] !== null ? round($x['epss'] * 100, 1) . ' %' : '', $x['risk'], date('Y-m-d', $x['first_seen']), date('Y-m-d', $x['last_seen']),
        date('Y-m-d', $x['due']), $x['overdue'] ? 'yes' : '', $x['owner'], $x['note'], $x['fix']], ';');
    exit;
}

function sec_filter_from(array $g): array {
    $f = ['status' => in_array($g['status'] ?? '', ['open', 'accepted', 'resolved', 'all'], true) ? $g['status'] : 'open'];
    foreach (['sev', 'src', 'customer', 'site', 'q'] as $k) if (($g[$k] ?? '') !== '') $f[$k] = str_cut((string)$g[$k], 100);
    if (!empty($g['kev'])) $f['kev'] = 1;
    if (!empty($g['overdue'])) $f['overdue'] = 1;
    if (!empty($g['asset'])) $f['asset'] = (string)$g['asset'];
    return $f;
}

// ---------- Handlinger ----------
if ($a !== '') {
    csrf_check();
    $tb = isset(SEC_TABS[$_POST['t'] ?? '']) ? $_POST['t'] : 'oversikt';
    $back = 'security.php?t=' . $tb;
    if ($tb === 'agents' && preg_match('/^[a-f0-9]{12}$/', (string)($_POST['id'] ?? ''))) $back .= '&id=' . $_POST['id'];
    if (preg_match('/^[a-f0-9]{12}$/', (string)($_POST['asset'] ?? '')) && $tb === 'enheter') $back .= '&a=' . $_POST['asset'];
    if (preg_match('/^[a-f0-9]{16}$/', (string)($_POST['fid'] ?? '')) && $tb === 'funn') $back .= '&f=' . $_POST['fid'];
    if (($_POST['qs'] ?? '') !== '' && preg_match('/^[\w=&%.\-:+]*$/', (string)$_POST['qs'])) $back = 'security.php?' . $_POST['qs'];
    try {
        switch ($a) {
            // --- Funn ---
            case 'accept':
                accept_finding((string)($_POST['key'] ?? ''), (string)($_POST['note'] ?? ''), (string)($_POST['title'] ?? ''), (string)($_POST['sev'] ?? ''),
                               (string)($_POST['where'] ?? ''), (string)($_POST['reason'] ?? 'risk'), accept_until_from((string)($_POST['until'] ?? '')));
                flash('The finding is accepted and no longer counted. You will find it under “Accepted”.');
                break;
            case 'unaccept':
                unaccept_finding((string)($_POST['key'] ?? ''));
                flash('The acceptance has been removed.');
                break;
            case 'f_bulk':
                $fids = array_values(array_filter((array)($_POST['fids'] ?? []), fn($x) => is_string($x) && preg_match('/^[a-f0-9]{16}$/', $x)));
                if (!$fids) throw new RuntimeException('Choose at least one finding.');
                if (($_POST['op'] ?? '') === 'reopen') { sec_reopen($fids); flash(count($fids) . ' finding(s) reopened.'); }
                else { sec_accept($fids, (string)($_POST['note'] ?? ''), (string)($_POST['reason'] ?? 'risk'), accept_until_from((string)($_POST['until'] ?? ''))); flash(count($fids) . ' finding(s) accepted.'); }
                break;
            case 'f_note':
                sec_set_note((string)($_POST['fid'] ?? ''), (string)($_POST['note'] ?? ''), (string)($_POST['owner'] ?? ''));
                flash('Saved.');
                break;

            // --- Enheter ---
            case 'asset_save':
                sec_asset_save((string)($_POST['asset'] ?? ''), $_POST);
                flash('Device saved.');
                break;
            case 'asset_delete':
                sec_asset_delete((string)($_POST['asset'] ?? ''));
                flash('Device removed. If it shows up in a scan or report again, it comes back.');
                $back = 'security.php?t=enheter';
                break;

            // --- Nettverksskann ---
            case 'scan_target_add':
                $c = scan_config();
                $tg = scan_clean_target($_POST + ['enabled' => 1]);
                foreach ($c['targets'] as $x) if ($x['cidr'] === $tg['cidr']) throw new RuntimeException("{$tg['cidr']} is already a target.");
                $c['targets'][] = $tg;
                scan_save_config($c);
                flash("{$tg['name']} ({$tg['cidr']}) added.");
                break;
            case 'scan_target_toggle':
            case 'scan_target_delete':
                $c = scan_config();
                $id = (string)($_POST['id'] ?? '');
                $c['targets'] = array_values(array_filter(array_map(function ($x) use ($id, $a) {
                    if ($x['id'] !== $id) return $x;
                    return $a === 'scan_target_delete' ? null : array_merge($x, ['enabled' => empty($x['enabled'])]);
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
                flash('Schedule and options saved.');
                break;
            case 'device_name':
                set_device_name((string)($_POST['ip'] ?? ''), (string)($_POST['name'] ?? ''));
                flash('Name saved.');
                break;
            case 'scan_stop':
                scan_stop();
                flash('The scan is stopping – the results from the last completed scan are kept.');
                break;
            case 'scan_now':
                if (!scan_enabled()) throw new RuntimeException('The scanner is not installed.');
                if (!array_filter(scan_config()['targets'], fn($x) => !empty($x['enabled']))) throw new RuntimeException('Add at least one active target first.');
                scan_trigger();
                flash('The scan starts in a few seconds.');
                break;

            // --- Agenter ---
            case 'agent_rename':
                agent_rename((string)($_POST['id'] ?? ''), (string)($_POST['name'] ?? ''));
                flash('Name saved.');
                break;
            case 'agent_delete':
                agent_delete((string)($_POST['id'] ?? ''));
                flash('Agent deleted.');
                $back = 'security.php?t=agents';
                break;
            case 'agent_check':
                $ids = ($_POST['id'] ?? '') === 'all' ? array_keys(agents_conf()['agents']) : [(string)($_POST['id'] ?? '')];
                agents_request_check($ids);
                agent_wake($ids);
                flash(count($ids) > 1 ? 'All agents make a new report now. Those without a live connection do it within a couple of minutes.' : 'The agent starts on a new report ' . live_when($ids[0]) . '. The page updates by itself.');
                if (count($ids) > 1) $back = 'security.php?t=agents';
                break;
            case 'agent_action':
                $ai = (string)($_POST['id'] ?? '');
                $arg = (string)($_POST['when'] ?? '') === 'now' ? 'now' : (string)($_POST['time'] ?? '');
                $ax = act_order($ai, (string)($_POST['kind'] ?? ''), $arg, sec_who());
                agent_wake([$ai]);
                flash(act_label($ax) . ' is ordered. The machine picks it up ' . live_when($ai) . '.');
                $back .= '#actions';
                break;
            case 'agent_mute':
                health_mute((string)($_POST['id'] ?? ''), (string)($_POST['key'] ?? ''), ($_POST['op'] ?? '') === 'mute');
                flash(($_POST['op'] ?? '') === 'mute' ? 'The warning is ignored on this machine. It still shows on this page.' : 'The warning counts again.');
                $back = $tb === 'traffic' && preg_match('/^[a-f0-9]{12}$/', (string)($_POST['site'] ?? '')) ? 'security.php?t=traffic&site=' . $_POST['site'] : $back . '#health';
                break;
            // Webtrafikk (webtraffic.php)
            case 'wt_set':
                $on = ($_POST['on'] ?? '') === '1'; $ids = ($_POST['id'] ?? '') === 'web' ? array_filter((array)($_POST['ids'] ?? []), 'is_string') : [(string)($_POST['id'] ?? '')];
                foreach ($ids as $wi) wt_set((string)$wi, $on);
                agent_wake($ids);
                flash($on ? 'Turned on. The first numbers come within a few minutes.' : 'Turned off. The agent stops reading the logs within a couple of minutes.');
                // Landdatabasen hentes ellers av jobben hver time
                if ($on && !geo_ready()) { @set_time_limit(100); try { geo_refresh(true); wt_geo_fill(); } catch (Throwable $e) { flash('The country database could not be downloaded: ' . $e->getMessage() . ' The portal tries again every hour.', 'warn'); } }
                $back = 'security.php?t=traffic#machines';
                break;
            case 'wt_forget':
                wt_forget((string)($_POST['id'] ?? '')); flash('The web traffic numbers from the machine are deleted.');
                $back = 'security.php?t=traffic#machines';
                break;
            case 'wt_save':
                $wd = (int)($_POST['days'] ?? 0); if (!in_array($wd, WT_DAYS, true)) throw new RuntimeException('Choose one of the periods.');
                save_settings(['web_days' => $wd]); wt_prune(); flash('Saved. Older addresses and pages are deleted.');
                $back = 'security.php?t=traffic#machines';
                break;
            case 'wt_geo':
                @set_time_limit(100);
                flash('Country database: ' . geo_refresh(true) . '. ' . (($wn = wt_geo_fill()) ? "$wn addresses got a country." : ''));
                $back = 'security.php?t=traffic#machines';
                break;
            // Portalen kobler til agenten (agent_pull.php)
            case 'agent_pull_add':
                $back = 'security.php?t=agents&id=' . pull_add($_POST);
                flash('Added. Follow the steps below to install the agent.');
                break;
            case 'agent_pull_save':
                pull_save((string)($_POST['id'] ?? ''), $_POST);
                pull_trigger();
                flash('Address saved. The portal connects there from now on.');
                break;
            case 'agent_pull_renew':
                pull_renew((string)($_POST['id'] ?? ''), $_POST);
                flash('A new install file is ready. The portal reaches the agent again when you have run it on the server.');
                break;
            case 'agent_pull_test':
                $pe = pull_collect((string)($_POST['id'] ?? ''));
                pull_trigger();   // regner ut funnene hvis det kom en ny rapport
                if ($pe !== '') throw new RuntimeException($pe);
                flash('The portal reaches the agent.');
                break;
            case 'agent_pull_file':
                $pa = agents_conf()['agents'][(string)($_POST['id'] ?? '')] ?? [];
                if (!$pa || !pull_file_open($pa)) throw new RuntimeException('The install file can only be downloaded until the agent has answered. Create a new one below.');
                [$pf, $pb] = pull_installer($pa);
                lplog('admin', 'info', LOG_ACTIONS['agent_pull_file'], ['agent' => agent_display($pa)]);
                header('Content-Type: application/octet-stream');
                header('Cache-Control: no-store');
                header('Content-Disposition: attachment; filename="' . $pf . '"');
                header('Content-Length: ' . strlen($pb));
                echo $pb; exit;
            case 'agent_allow':
                $list = agents_clean_allow((string)($_POST['allow'] ?? ''));
                agents_set_allow($list);
                $back = 'security.php?t=agents&add=1#allow';
                flash($list ? 'Agents are now accepted only from: ' . implode(', ', $list) . '.' : 'Agents are accepted from any network that reaches the portal (with a valid token).');
                break;
            case 'agent_rotate':
                agents_enroll_key(true);
                $back = 'security.php?t=agents&add=1';
                flash('A new enrolment key has been created. Use the new commands for new machines.');
                break;

            // --- Innstillinger ---
            case 'sla_save':
                $sla = [];
                foreach (VULN_SEVERITIES as $s) $sla[$s] = max(1, min(730, (int)($_POST['sla'][$s] ?? SEC_SLA_DEFAULT[$s])));
                sec_save_settings(['sla' => $sla]);
                sec_trend_update();
                flash('Deadlines saved.');
                break;
            case 'notify_save':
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
                sec_notify_send('Link Portal: test notification', ['Notifications from Security work 👍', 'Sent ' . date('d.m.Y H:i')], [], 'webhook');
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
            case 'web_save':
                require_once __DIR__ . '/webcheck.php';
                webc_save((array)($_POST['links'] ?? []));
                $n = count(webc_targets());
                if ($n) webc_trigger();
                flash($n ? "Saved. $n service" . ($n === 1 ? ' is' : 's are') . ' being checked now – reload the page in a few minutes.' : 'Saved. No services are checked.');
                break;
            case 'web_srv':
                require_once __DIR__ . '/webcheck.php';
                $ref = (string)($_POST['ref'] ?? '');
                if (!isset(webc_targets()[$ref])) throw new RuntimeException('The service is no longer in the list.');
                webs_set($ref, (string)($_POST['srv'] ?? ''));
                sec_sync('web', null, true);
                flash('Server type saved.');
                $back = 'security.php?t=web&pqc=' . rawurlencode($ref) . '#pqc';
                break;
            case 'web_now':
                require_once __DIR__ . '/webcheck.php';
                if (!webc_targets()) throw new RuntimeException('Choose at least one service first.');
                webc_trigger();
                flash('The services are being checked now – reload the page in a few minutes.');
                break;
            case 'feeds_save':
                sec_save_settings(['feeds' => ['kev' => isset($_POST['kev']), 'epss' => isset($_POST['epss'])] + sec_settings()['feeds']]);
                flash('Saved.');
                break;
            case 'vendor_save':
                require_once __DIR__ . '/fgt_vulns.php';
                $nh = (int)($_POST['nvd_hours'] ?? 24);
                sec_save_settings(['feeds' => ['fortios' => isset($_POST['fortios']), 'unifi' => isset($_POST['unifi']), 'meraki' => isset($_POST['meraki']), 'snmp' => isset($_POST['snmp']), 'eol' => isset($_POST['eol']), 'nvd_hours' => in_array($nh, FGTV_TTLS, true) ? $nh : 24] + sec_settings()['feeds']]);
                if (isset($_POST['nvd_clear'])) nvd_key_save('');
                elseif (trim((string)($_POST['nvd_key'] ?? '')) !== '') nvd_key_save(trim((string)$_POST['nvd_key']));
                lplog('sikkerhet', 'info', 'Vendor vulnerability settings saved');
                flash('Saved.');
                break;
            case 'vendor_now':
                require_once __DIR__ . '/fgt_vulns.php';
                @set_time_limit(300);
                $msg = [];
                if (sec_settings()['feeds']['fortios'] && fgt_devices()) {
                    try { $msg[] = 'FortiOS: ' . fgtv_refresh(true); } catch (Throwable $e) { $msg[] = 'FortiOS failed: ' . $e->getMessage(); }
                }
                if (sec_settings()['feeds']['eol'] ?? true) {
                    require_once __DIR__ . '/eol.php';
                    try { $msg[] = 'End of life: ' . eol_refresh(true); } catch (Throwable $e) { $msg[] = 'End of life failed: ' . $e->getMessage(); }
                }
                require_once __DIR__ . '/unifi.php';
                if (sec_settings()['feeds']['unifi'] && unifi_controllers()) {
                    try { $msg[] = 'UniFi: ' . unifi_refresh(true); } catch (Throwable $e) { $msg[] = 'UniFi failed: ' . $e->getMessage(); }
                }
                require_once __DIR__ . '/meraki.php';
                if ((sec_settings()['feeds']['meraki'] ?? true) && meraki_accounts()) {
                    try { $msg[] = 'Meraki: ' . meraki_refresh(true); } catch (Throwable $e) { $msg[] = 'Meraki failed: ' . $e->getMessage(); }
                }
                sec_sync(null, null, true);
                flash($msg ? implode(' · ', $msg) : 'Nothing to fetch – no FortiGates, UniFi or Meraki accounts are set up, or the sources are off.');
                break;
            case 'feeds_now':
                @set_time_limit(120);
                $msg = [];
                if (sec_settings()['feeds']['kev']) $msg[] = 'KEV: ' . sec_kev_refresh(true);
                if (sec_settings()['feeds']['epss']) $msg[] = 'EPSS: ' . sec_epss_refresh();
                sec_trend_update();
                flash($msg ? implode(' · ', $msg) : 'No sources are enabled.');
                break;
            case 'sync_now':
                $ev = sec_sync(null, null, true);
                flash('Synced. ' . count($ev) . ' changes.');
                break;
            case 'customer_add':
                $name = str_cut(trim((string)($_POST['name'] ?? '')), 80);
                if ($name === '') throw new RuntimeException('Enter a name.');
                foreach (sec_orgs()['customers'] as $cx) if (mb_strtolower($cx['name']) === mb_strtolower($name)) throw new RuntimeException("$name already exists.");
                sec_orgs_update(function ($o) use ($name) { $o['customers'][bin2hex(random_bytes(4))] = ['name' => $name]; return $o; });
                flash("$name added.");
                break;
            case 'customer_delete':
                $cid = (string)($_POST['cid'] ?? '');
                sec_orgs_update(function ($o) use ($cid) {
                    unset($o['customers'][$cid]);
                    foreach ($o['sites'] as &$s) if (($s['customer'] ?? '') === $cid) $s['customer'] = '';
                    return $o;
                });
                break;
            case 'site_add':
            case 'site_save':
                $name = str_cut(trim((string)($_POST['name'] ?? '')), 80);
                if ($name === '') throw new RuntimeException('Enter a name.');
                $cidrs = [];
                foreach (preg_split('/[\s,]+/', (string)($_POST['cidrs'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) as $c) {
                    if (!preg_match('#^[0-9a-fA-F:.]+/\d{1,3}$#', $c) || !filter_var(explode('/', $c)[0], FILTER_VALIDATE_IP)) throw new RuntimeException("“$c” is not a valid network (e.g. 10.1.0.0/16).");
                    $cidrs[] = $c;
                }
                $sid = $a === 'site_save' ? (string)($_POST['sid'] ?? '') : bin2hex(random_bytes(4));
                sec_orgs_update(function ($o) use ($sid, $name, $cidrs) {
                    $cid = (string)($_POST['customer'] ?? '');
                    $o['sites'][$sid] = ['name' => $name, 'customer' => isset($o['customers'][$cid]) ? $cid : '', 'cidrs' => array_values(array_unique($cidrs))];
                    return $o;
                });
                flash("$name saved.");
                break;
            case 'site_delete':
                $sid = (string)($_POST['sid'] ?? '');
                sec_orgs_update(function ($o) use ($sid) { unset($o['sites'][$sid]); return $o; });
                break;
        }
        lplog_action('sikkerhet', $a);
    } catch (Throwable $e) {
        flash($e instanceof RuntimeException ? $e->getMessage() : 'Error: ' . $e->getMessage(), 'err');
        lplog_action('sikkerhet', $a, $e);
    }
    redirect($back);
}

// =====================================================================
//  Visning
// =====================================================================
$orgs = sec_orgs();
$srcs = sec_sources();
$assets = sec_assets();
$ago = function (?int $ts): string {
    if (!$ts) return 'never';
    $d = time() - $ts;
    return $d < 90 ? 'just now' : ($d < 5400 ? round($d / 60) . ' min ago' : ($d < 172800 ? round($d / 3600) . ' h ago' : round($d / 86400) . ' d ago'));
};
$sevPill = fn(string $s) => '<span class="sev-pill sev-' . h($s) . '">' . h(VULN_SEV_EN[$s] ?? $s) . '</span>';
$srcLabel = fn(string $s) => sec_sources(true)[$s]['label'] ?? $s;
$assetLink = fn(?string $aid, string $label) => $aid && isset($assets[$aid]) ? '<a href="?t=enheter&amp;a=' . h($aid) . '">' . h($label) . '</a>' : h($label);
/** Enhet (fra funndatabasen) for en IP – brukes i nettverksskannet for å vise at maskinen har agent */
$assetByIp = function (string $ip) use ($assets): ?array {
    foreach ($assets as $x) if (isset($x['ips'][$ip])) return $x;
    return null;
};
$dueTxt = function (array $x): string {
    if ($x['status'] !== 'open') return '';
    $d = (int)floor(($x['due'] - time()) / 86400);
    return $x['overdue'] ? '<span class="tag gone">' . (-$d) . ' d overdue</span>' : '<span class="muted small">' . ($d <= 0 ? 'today' : "in $d d") . '</span>';
};
$kevTag = fn(array $x) => $x['kev'] ? '<span class="tag kev" title="' . h('CISA KEV: actively exploited' . (!empty($x['kev']['ransomware']) ? ' – also by ransomware' : '') . (!empty($x['kev']['due']) ? ', due ' . $x['kev']['due'] : '')) . '">KEV</span>' : '';
$epssTag = fn(array $x) => $x['epss'] !== null && $x['epss'] >= 0.01 ? '<span class="tag" title="EPSS: probability of exploitation in the next 30 days">EPSS ' . h(number_format($x['epss'] * 100, $x['epss'] < 0.1 ? 1 : 0, '.', '')) . ' %</span>' : '';

$hasStarlink = false;
foreach (fgt_devices() as $fd) if (fgt_starlink($fd)) { $hasStarlink = true; break; }
$sm = status_model();
$scnt = $sm['count'];
$railStatus = [
    'lvl' => $scnt['fail'] ? 'fail' : ($scnt['warn'] || ($sm['stale'] && $sm['t']) ? 'warn' : ($sm['t'] ? 'ok' : 'idle')),
    'label' => $scnt['fail'] ? $scnt['fail'] . ' failed' : ($scnt['warn'] ? $scnt['warn'] . ' warning' . ($scnt['warn'] > 1 ? 's' : '') : ($sm['t'] ? ($scnt['ok'] + $scnt['run']) . ' jobs/svcs OK' : 'Status pending')),
];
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
$secSumHead = $srcs ? sec_summary() : null;
$right = '<form method="post" action="admin.php" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="logout"><button class="btn small">Log out</button></form>';
page_head('Security & EOL', '', $right, [
    'page' => 'security',
    'rail_starlink' => $hasStarlink,
    'rail_dns' => dns_enabled(),
    'rail_sec' => true,
    'rail_sec_grade' => $secSumHead ? (string)$secSumHead['score']['grade'] : '',
    'rail_news' => news_unseen(),
    'rail_status' => $railStatus,
    'rail_telemetry' => $railTelemetry,
]);
foreach (flash() as [$ft, $fm]): ?><div class="flash <?= h($ft) ?>"><?= h($fm) ?></div><?php endforeach; ?>

<div class="adminbar sec-bar">
  <nav class="seg">
    <?php foreach (SEC_TABS as $k => $lbl):
      if ($k === 'net' && !isset(sec_sources(true)['net'])) continue; ?>
    <a href="?t=<?= $k ?>" class="<?= $t === $k ? 'on' : '' ?>"><?= h($lbl) ?></a>
    <?php endforeach; ?>
  </nav>
</div>

<?php
// =====================================================================
if ($t === 'oversikt'):
    $sum = sec_summary();
    $open = sec_findings(['status' => 'open']);
    $trend = read_json('sec-trend.json', []);
    if (!$srcs): ?>
<div class="card">
  <h2>Get started</h2>
  <p>Security gathers vulnerabilities from several sources in one overview. No sources are in use yet:</p>
  <ul class="small">
    <li><strong>Network scan</strong> – nmap + Nuclei from the portal: <code>sudo ./install.sh --scanner</code>, then add targets under <a href="?t=net">Network scan</a>.</li>
    <li><strong>Agents</strong> – a small agent on Linux/Windows that reports packages, updates and hardening: <a href="?t=agents&amp;add=1">Add agent</a>.</li>
  </ul>
</div>
<?php else:
    $sc = $sum['score'];
    $byAsset = [];
    foreach ($open as $x) if ($x['asset']) { $byAsset[$x['asset']]['risk'] = ($byAsset[$x['asset']]['risk'] ?? 0) + $x['risk'] * ($x['kind'] === 'update' ? 0.25 : 1); $byAsset[$x['asset']]['n'] = ($byAsset[$x['asset']]['n'] ?? 0) + 1; $byAsset[$x['asset']]['top'] = sev_max($byAsset[$x['asset']]['top'] ?? 'low', $x['severity']); }
    uasort($byAsset, fn($p, $q) => $q['risk'] <=> $p['risk']);
    // Dekning: maskiner bare sett i nettverksskann, som ser ut som servere/PC-er (SSH, RDP, SMB, WinRM)
    $noAgent = array_filter($assets, function ($x) {
        if (!empty($x['agent_id']) || empty($x['links']['net'])) return false;
        $ports = array_column((array)($x['data']['net']['ports'] ?? []), 'port');
        return (bool)array_intersect($ports, [22, 3389, 445, 5985, 5986]);
    });
    $agOff = array_filter(agents_active(), fn($x) => !$x['online']); ?>
<div class="sec-hero-grid">
  <?php // Dekning: andel av maskinene som har agent eller ikke ser ut som en server/PC uten agent. Sist vurdert: nyeste «sist sett» i funnlageret.
  $cov = $assets ? (int)round(100 * (count($assets) - count($noAgent)) / count($assets)) : null;
  $lastEval = 0; foreach (sec_store() as $e) $lastEval = max($lastEval, (int)($e['last_seen'] ?? 0)); ?>
  <div class="card sec-score sec-posture grade-<?= h($sc['grade']) ?>">
    <div class="sp-head">
      <div class="sp-head-l">
        <span class="ss-lbl">Security Posture <?= help('100 = no open findings. Each open finding pulls the score down by severity, twice as much if it is actively exploited (KEV) and 50 % more if it is overdue. Pending updates count less each. The number is scaled by the number of devices. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, otherwise E.') ?></span>
        <span class="muted small"><?= $cov === null ? 'No devices yet' : $cov . '% coverage' ?><?= $lastEval ? ' · Evaluated ' . h(date('d.m H:i', $lastEval)) : '' ?></span>
      </div>
      <a class="kev-pill<?= $sum['kev'] ? ' hot' : '' ?>" href="?t=funn&amp;kev=1" title="Actively exploited vulnerabilities (CISA KEV)"><?= (int)$sum['kev'] ?> CISA KEV</a>
    </div>
    <div class="sp-body-v2">
      <?= sec_grade_ring($sc['grade'], (int)$sc['score'], 116) ?>
      <div class="sev-tiles sp-tiles">
        <?php foreach (VULN_SEVERITIES as $s): ?>
        <a class="sev-tile sev-<?= $s ?><?= (int)$sum['counts'][$s] ? '' : ' zero' ?>" href="?t=funn&amp;sev=<?= $s ?>"><b><?= (int)$sum['counts'][$s] ?></b><span><?= VULN_SEV_EN[$s] ?></span></a>
        <?php endforeach; ?>
      </div>
    </div>
    <div class="sp-foot muted small">
      <span><?= (int)$sum['assets'] ?> device<?= $sum['assets'] === 1 ? '' : 's' ?> · <?= count($srcs) ?> source<?= count($srcs) === 1 ? '' : 's' ?></span>
      <span><a href="?t=funn&amp;overdue=1" class="<?= $sum['overdue'] ? 'bad' : '' ?>"><?= (int)$sum['overdue'] ?> overdue</a> · <a href="?t=funn&amp;status=accepted"><?= (int)$sum['accepted'] ?> accepted</a></span>
    </div>
  </div>
  <div class="card sec-trend-card">
    <div class="card-head">
      <h2>Open Findings Trend <span class="h-sub">(90 days)</span></h2>
      <span class="muted small"><?= count($open) ?> unresolved</span>
    </div>
    <?= sec_trend_svg($trend, 90) ?>
  </div>
</div>

<div class="sec-cols">
<div class="sec-col">
  <div class="card">
    <div class="card-head"><h2>Fix First <?= help('The open findings with the highest risk. Single findings are shown before pending updates, since updates are usually solved together with one apt upgrade / Windows Update.') ?> <span class="h-sub">Highest risk first</span></h2><a class="small" href="?t=funn">All findings →</a></div>
    <?php // Enkeltfunn først – ventende oppdateringer fyller på (de løses gjerne samlet)
    $top = array_slice(array_merge(array_filter($open, fn($x) => $x['kind'] !== 'update' || $x['kev']), array_filter($open, fn($x) => $x['kind'] === 'update' && !$x['kev'])), 0, 8);
    if (!$top): ?><p class="muted small">No open findings. Everything looks clean.</p><?php else: ?>
    <?php // Ikon og kort handling per type funn
    $fixKind = fn(string $k) => match ($k) {
        'update' => ['download', 'Install updates'], 'eol' => ['warn', 'Plan upgrade'], 'firmware' => ['wifi', 'Update firmware'],
        'check', 'web' => ['lock', 'Harden'], 'port', 'net' => ['grid', 'Review exposure'], default => ['shield', 'Patch'],
    }; ?>
    <table class="list admin sec-list mini fix-first"><tbody>
    <?php foreach ($top as $x): [$fxIco, $fxAct] = $fixKind((string)$x['kind']); ?>
      <tr><td class="fx-ico sev-<?= h($x['severity']) ?>"><span><?= icon($fxIco) ?></span></td>
        <td class="fx-main"><a href="?t=funn&amp;f=<?= h($x['id']) ?>"><?= h($x['title']) ?></a>
          <div class="fx-meta"><?= $sevPill($x['severity']) ?> <?= $kevTag($x) ?> <?= $epssTag($x) ?> <span class="muted small"><?= h($x['asset_name']) ?> · <?= h($srcLabel($x['src'])) ?></span></div></td>
        <td class="r nowrap fx-risk"><span class="risk" title="Risk 0–10: severity, KEV, EPSS, due date and how critical the device is"><?= h(number_format($x['risk'], 1, '.', '')) ?></span><div><?= $dueTxt($x) ?></div></td>
        <td class="r fx-act"><a class="btn small ghost" href="?t=funn&amp;f=<?= h($x['id']) ?>" title="<?= h(str_cut((string)($x['fix'] ?? ''), 200)) ?>"><?= h($fxAct) ?> →</a></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php endif; ?>
  </div>

  <div class="card">
    <div class="card-head"><h2>Most exposed devices</h2><a class="small" href="?t=enheter">All devices →</a></div>
    <?php if (!$byAsset): ?><p class="muted small">No devices with open findings.</p><?php else: ?>
    <table class="list admin sec-list"><tbody>
    <?php foreach (array_slice($byAsset, 0, 7, true) as $aid => $v): $x = $assets[$aid] ?? null; if (!$x) continue; ?>
      <tr><td><?= $assetLink($aid, sec_asset_label($x)) ?> <?= sec_asset_badges($x) ?><div class="muted small mono"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></div></td>
        <td class="r nowrap"><?= $sevPill($v['top']) ?> <span class="muted small"><?= (int)$v['n'] ?> findings</span></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php endif; ?>
  </div>

  <div class="card">
    <h2>Recent events</h2>
    <?php $ev = sec_events(time() - 14 * 86400, 1000, fn($e) => in_array($e['type'], ['new', 'resolved', 'reopened', 'expired', 'offline'], true));
    // Mange hendelser samtidig på samme enhet (f.eks. første agentrapport) slås sammen til én linje
    $grp = [];
    foreach ($ev as $e) { $k = $e['type'] . '|' . ($e['asset'] ?? '') . '|' . intdiv((int)$e['t'], 600); $grp[$k][] = $e; }
    $ev = [];
    foreach ($grp as $g) {
        if (count($g) <= 3) { array_push($ev, ...$g); continue; }
        $e = $g[0]; $e['title'] = count($g) . ' findings'; unset($e['fid']); $e['many'] = true; $ev[] = $e;
    }
    usort($ev, fn($p, $q) => $q['t'] <=> $p['t']);
    $ev = array_slice($ev, 0, 14);
    if (!$ev): ?><p class="muted small">No events in the last 14 days.</p><?php else: ?>
    <ul class="sec-events">
      <?php foreach ($ev as $e): ?>
      <li><span class="muted small nowrap"><?= h(date('d.m H:i', (int)$e['t'])) ?></span>
        <span class="ev-<?= h($e['type']) ?>"><?= h(SEC_EVENT_EN[$e['type']] ?? $e['type']) ?></span>
        <?php if (!empty($e['fid'])): ?><a href="?t=funn&amp;f=<?= h($e['fid']) ?>"><?= h(str_cut((string)($e['title'] ?? ''), 70)) ?></a><?php else: ?><?= h((string)($e['title'] ?? '')) ?><?php endif; ?>
        <?php if (!empty($e['asset']) && isset($assets[$e['asset']])): ?><span class="muted small">· <?= h(sec_asset_label($assets[$e['asset']])) ?></span><?php endif; ?></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </div>
</div>
<div class="sec-col">
  <?php $rs = sec_resolution_stats(90); ?>
  <div class="card">
    <div class="card-head">
      <h2>Sources, MTTR &amp; Agents <?= help("Time to resolve (MTTR): from a finding was opened (or reopened) until it was resolved, for findings resolved in the last 90 days. The median is less affected by a few very old findings.\nAccepted findings are not counted.\nOpen findings per source shows where the work is.") ?></h2>
      <span class="vc-pill ok"><?= count($srcs) ?> connected</span>
    </div>
    <?php if ($rs['all']): ?>
    <div class="mttr">
      <div class="mttr-all"><span>Median time to resolve</span><b><?= h(sec_fmt_dur($rs['all']['median'])) ?></b><small>mean <?= h(sec_fmt_dur($rs['all']['mean'])) ?> · <?= $rs['all']['n'] ?> resolved in 90 days</small></div>
      <?php foreach (VULN_SEVERITIES as $sv): $x = $rs['sev'][$sv]; $sla = (int)(sec_settings()['sla'][$sv] ?? 0) * 86400; ?>
      <div class="mttr-s sev-<?= $sv ?>" title="<?= h(VULN_SEV_NO[$sv] . ($x ? ': median ' . sec_fmt_dur($x['median']) . ', mean ' . sec_fmt_dur($x['mean']) : '') . ($sla ? ' · deadline ' . ($sla / 86400) . ' days' : '')) ?>"><span><?= h(VULN_SEV_NO[$sv]) ?></span><b class="<?= $x && $sla && $x['median'] > $sla ? 'bad' : '' ?>"><?= $x ? h(sec_fmt_dur($x['median'])) : '–' ?></b><small><?= $x ? $x['n'] . ' resolved' : 'none' ?></small></div>
      <?php endforeach; ?>
    </div>
    <?php else: ?><p class="muted small">No findings resolved in the last 90 days yet.</p><?php endif; ?>
    <?php if ($rs['src']): $smax = max(array_map('array_sum', $rs['src'])); $sall = array_sum(array_map('array_sum', $rs['src'])); ?>
    <h3 class="sub">Open findings per source</h3>
    <div class="src-rows">
      <?php foreach ($rs['src'] as $sid => $c): $tot = array_sum($c); $m = $rs['src_mttr'][$sid] ?? null; ?>
      <div class="src-row"><span class="src-ico"><?= icon(['agent' => 'term', 'unifi' => 'wifi', 'net' => 'pulse', 'fortinet' => 'shield'][$sid] ?? ($rs['icons'][$sid] ?? 'shield')) ?></span>
        <span class="src-n"><?= h($rs['labels'][$sid] ?? $sid) ?><small><?= $tot ?> open</small></span>
        <span class="src-track"><?php foreach (VULN_SEVERITIES as $sv): if (!$c[$sv]) continue; ?><i class="sb-<?= $sv ?>" data-w="<?= round(100 * $c[$sv] / $smax, 2) ?>" title="<?= h(VULN_SEV_NO[$sv] . ': ' . $c[$sv]) ?>"></i><?php endforeach; ?></span>
        <span class="src-pct mono"><?= $sall ? round(100 * $tot / $sall) : 0 ?> %</span>
        <span class="src-mttr" title="Median time to resolve for this source, last 90 days"><?= $m ? h(sec_fmt_dur($m['median'])) . ' <small>MTTR</small>' : '<small>no MTTR</small>' ?></span></div>
      <?php endforeach; ?>
    </div>
    <?php endif; ?>
    <h3 class="sub">Coverage &amp; feeds</h3>
    <ul class="sec-src">
      <?php foreach ($srcs as $sid => $s): $stt = ($s['status'])(); ?>
      <li><span class="dot <?= ['ok' => 'up', 'wn' => 'wn', 'dn' => 'down'][$stt['level'] ?? ''] ?? '' ?>"></span><a href="<?= h($stt['link'] ?? '#') ?>"><strong><?= h($s['label']) ?></strong></a> <span class="muted small"><?= h($stt['text'] ?? '') ?></span></li>
      <?php endforeach; ?>
      <?php $kevMeta = read_json('sec-kev.json', []); ?>
      <li><span class="dot <?= ($kevMeta['fetched'] ?? 0) > time() - 3 * 86400 ? 'up' : 'wn' ?>"></span><strong>CISA KEV</strong> <span class="muted small"><?= !empty($kevMeta['fetched']) ? count((array)$kevMeta['cves']) . ' known exploited · ' . h($ago((int)$kevMeta['fetched'])) : 'not fetched yet' ?></span></li>
    </ul>
    <?php if ($noAgent): ?>
    <p class="small"><strong><?= count($noAgent) ?> <?= count($noAgent) === 1 ? 'machine' : 'machines' ?> without agent</strong> <span class="muted">– answering on SSH/RDP/SMB in the scan.</span></p>
    <div class="chg-list"><?php foreach (array_slice($noAgent, 0, 12, true) as $aid => $x): ?><a class="tag" href="?t=enheter&amp;a=<?= h($aid) ?>"><?= h(sec_asset_label($x)) ?></a><?php endforeach; ?><?= count($noAgent) > 12 ? '<span class="muted small">…</span>' : '' ?></div>
    <?php endif; ?>
    <?php $agHttp = array_filter(agents_list(), fn($x) => in_array($x['transport'] ?? '', ['http', 'https-unverified'], true));
    if ($agHttp): ?><p class="small bad"><?= count($agHttp) ?> <?= count($agHttp) > 1 ? 'agents report' : 'agent reports' ?> unencrypted or without certificate check: <?= h(implode(', ', array_map('agent_display', array_slice($agHttp, 0, 6)))) ?> – <a href="?t=agents&amp;add=1">reinstall with HTTPS</a>.</p><?php endif; ?>
    <?php if ($agOff): ?><p class="small bad"><?= count($agOff) ?> <?= count($agOff) > 1 ? 'agents have' : 'agent has' ?> had no contact for over 10 minutes: <?= h(implode(', ', array_map('agent_display', array_slice($agOff, 0, 6)))) ?></p><?php endif; ?>
  </div>

  <?php
  // Kommende EOL-nedtelling (OS fra agenter + FortiOS fra brannmurer), sortert etter færrest dager igjen
  require_once __DIR__ . '/eol.php';
  $eolRows = [];
  foreach (agents_list() as $ag) {
      $ad = agent_data($ag['id']) ?? [];
      $meta = (array)($ad['meta'] ?? []);
      if (!$meta && !empty($ad['os'])) {
          $os = (array)$ad['os'];
          $meta = ['os_family' => 'linux', 'os_id' => strtolower((string)($os['name'] ?? '')), 'os_version' => (string)($os['ver'] ?? ''), 'os_name' => trim(($os['name'] ?? '') . ' ' . ($os['ver'] ?? ''))];
      }
      if ($meta && ($eo = agent_eol($meta))) {
          $left = (int)floor(($eo['ts'] - time()) / 86400);
          $eolRows[] = ['name' => agent_display($ag), 'what' => trim((string)($meta['os_name'] ?? '') ?: ucfirst((string)($eo['product'] ?? '')) . ' ' . (string)($eo['cycle'] ?? '')),
                        'date' => $eo['date'], 'ts' => $eo['ts'], 'left' => $left, 'href' => '?t=agents&id=' . $ag['id']];
      }
  }
  foreach (fgt_devices() as $fd) {
      $fc = read_json('fgt-cache-' . preg_replace('/[^a-z0-9]/', '', $fd['id']) . '.json', []);
      $ver = (string)($fc['view']['version'] ?? '');
      if ($ver !== '' && preg_match('/v?(\d+\.\d+)/', $ver, $br) && ($eo = eol_lookup('fortios', $br[1]))) {
          $left = (int)floor(($eo['ts'] - time()) / 86400);
          $eolRows[] = ['name' => $fd['name'], 'what' => 'FortiOS ' . ltrim($ver, 'v'), 'date' => $eo['date'], 'ts' => $eo['ts'], 'left' => $left, 'href' => 'admin.php?p=fgt'];
      }
  }
  usort($eolRows, fn($a, $b) => $a['left'] <=> $b['left']);
  if ($eolRows): ?>
  <div class="card sec-eol-card">
    <div class="card-head">
      <h2>Upcoming EOL <?= help('End-of-life countdown for agent operating systems and FortiOS branches (from endoflife.date + built-in fallback table).') ?></h2>
      <span class="muted small"><?= count($eolRows) ?> tracked</span>
    </div>
    <ul class="eol-list">
      <?php foreach (array_slice($eolRows, 0, 8) as $er):
        $cls = $er['left'] < 0 ? 'bad' : ($er['left'] <= 90 ? 'warn' : ($er['left'] <= 180 ? 'info' : 'ok'));
        $rem = $er['left'] < 0 ? 'Ended ' . abs($er['left']) . ' d ago'
             : ($er['left'] >= 730 ? round($er['left'] / 365, 1) . ' yr left'
             : ($er['left'] >= 120 ? (int)round($er['left'] / 30) . ' mo left' : $er['left'] . ' d left')); ?>
      <li class="eol-row">
        <div class="eol-l">
          <a href="<?= h($er['href']) ?>"><strong><?= h($er['name']) ?></strong></a>
          <span class="muted small"><?= h($er['what']) ?> · <?= h(date('d.m.Y', $er['ts'])) ?></span>
        </div>
        <span class="eol-pill <?= $cls ?> mono"><?= h($rem) ?></span>
      </li>
      <?php endforeach; ?>
    </ul>
  </div>
  <?php endif; ?>

  <?php if ($orgs['customers']):
    $perC = [];
    foreach ($open as $x) { $c = $x['customer'] ?? ''; $perC[$c][$x['severity']] = ($perC[$c][$x['severity']] ?? 0) + 1; } ?>
  <div class="card">
    <h2>Per customer</h2>
    <table class="list admin"><tbody>
    <?php foreach ($orgs['customers'] + ['' => ['name' => 'No customer']] as $cid => $c): if ($cid === '' && empty($perC[''])) continue; ?>
      <tr><td><a href="?t=funn&amp;customer=<?= h((string)$cid) ?>"><?= h($c['name']) ?></a></td>
        <td class="r nowrap"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (empty($perC[$cid][$s])) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$perC[$cid][$s] ?></b> <?= VULN_SEV_EN[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">None</span>' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  </div>
  <?php endif; ?>
</div>
</div>
<?php endif; ?>
<?php
// Under panseret · System status (kun vist til innlogget admin)
$dd = data_dir();
$free = @disk_free_space($dd); $tot = @disk_total_space($dd);
$dbSz = @filesize(data_file(STORE_FILE));
$bk = fullbk_list()[0] ?? null; $bkc = fullbk_conf();
$tls = portal_tls();
$certLeft = (int)($tls['cert_not_after'] ?? 0) ? (int)$tls['cert_not_after'] - time() : null;
$stCls = ['ok' => 'up', 'warn' => 'warn', 'fail' => 'down', 'idle' => 'idle'][$railStatus['lvl']] ?? 'idle';
$hoodUnits = array_merge($sm['jobs'], $sm['svcs']);
?>
<div class="card sec-hood no-print">
  <div class="hood-top">
    <div class="hood-brand">
      <span class="dot <?= h($stCls) ?>"></span>
      <span class="hood-eyebrow">Under the hood · System status</span>
    </div>
    <div class="hood-units">
      <?php foreach (array_slice($hoodUnits, 0, 7) as $u):
        $uDot = $u['lvl'] === 'fail' ? 'down' : ($u['lvl'] === 'warn' ? 'warn' : ($u['lvl'] === 'run' ? 'run pulse' : 'up'));
        $uCls = $u['lvl'] === 'fail' ? 'dn' : ($u['lvl'] === 'warn' ? 'wn' : ($u['lvl'] === 'run' ? 'run' : 'ok'));
        $uLabel = str_replace('.service', '', $u['id']); ?>
      <span class="hood-pill <?= $uCls ?>" title="<?= h($u['name'] . ': ' . ($u['active'] ?: '?')) ?>"><span class="dot <?= $uDot ?>"></span><?= h($uLabel) ?></span>
      <?php endforeach; ?>
      <a class="btn small ghost hood-open" href="admin.php?p=status">Open Status <?= icon('right') ?></a>
    </div>
  </div>
  <div class="hood-meta small muted">
    <span>SQLite <b class="mono"><?= $dbSz !== false ? h(status_bytes((int)$dbSz)) : '–' ?></b></span>
    <span>Disk <b<?= $free !== false && $tot && $free / $tot < 0.1 ? ' class="wn"' : '' ?>><?= $free !== false ? h(status_bytes((int)$free)) : '–' ?> free</b></span>
    <span>Backup <b<?= $bk && time() - $bk['mtime'] > 2 * 86400 ? ' class="wn"' : '' ?>><?= $bk ? ($bk['enc'] ? 'AES-256 · ' : '') . h(status_ago($bk['mtime'])) : ($bkc['dir'] !== '' ? 'Pending' : 'Off') ?></b></span>
    <span>TLS <b<?= $certLeft !== null && $certLeft < 30 * 86400 ? ($certLeft <= 0 ? ' class="dn"' : ' class="wn"') : '' ?>><?= $certLeft !== null ? ($certLeft > 0 ? 'valid ' . h(status_dur($certLeft)) : 'expired') : h($tls['mode'] !== '' ? $tls['mode'] : 'external') ?></b></span>
    <span>Agents <b<?= $rAg && $rAgOn < count($rAg) ? ' class="wn"' : '' ?>><?= $rAg ? $rAgOn . '/' . count($rAg) . ' online' : '0' ?></b></span>
    <span><?= $sm['t'] ? 'Collected ' . h(status_ago($sm['t'])) : 'Not collected yet' ?></span>
  </div>
</div>

<?php
// =====================================================================
elseif ($t === 'funn' && preg_match('/^[a-f0-9]{16}$/', (string)($_GET['f'] ?? '')) && isset(sec_store()[$_GET['f']])):
    $fid = (string)$_GET['f'];
    $x = sec_enrich(sec_store()[$fid], $fid);
    $as = $assets[$x['asset'] ?? ''] ?? null; ?>
<p><a href="?t=funn" class="back-link"><?= icon('left') ?> All findings</a></p>
<div class="card f-detail-head sev-<?= h($x['severity']) ?>">
  <div class="card-head">
    <h2><?= $sevPill($x['severity']) ?> <?= h($x['title']) ?> <?= $kevTag($x) ?> <?= $epssTag($x) ?></h2>
    <span class="tag st-<?= h($x['status']) ?>"><?= h(SEC_STATUS[$x['status']]) ?></span>
  </div>
  <dl class="agent-meta">
    <div><dt>Device</dt><dd><?= $assetLink($x['asset'], $x['asset_name']) ?><?= $as ? ' ' . sec_asset_badges($as) : '' ?></dd></div>
    <div><dt>Source</dt><dd><?= h($srcLabel($x['src'])) ?><?php if ($x['src'] === 'agent'): ?> · <a href="?t=agents&amp;id=<?= h($x['ref']) ?>">agent page</a><?php elseif ($x['src'] === 'net'): ?> · <a href="?t=net#funn">scan</a><?php endif; ?></dd></div>
    <div><dt>Where</dt><dd class="mono small"><?= h($x['where']) ?></dd></div>
    <div><dt>First seen</dt><dd><?= h(date('d.m.Y H:i', $x['first_seen'])) ?></dd></div>
    <div><dt>Last seen</dt><dd><?= h(date('d.m.Y H:i', $x['last_seen'])) ?></dd></div>
    <div><dt>Due</dt><dd><?= h(date('d.m.Y', $x['due'])) ?> <?= $dueTxt($x) ?></dd></div>
    <div><dt>Risk</dt><dd><span class="risk"><?= h(number_format($x['risk'], 1, '.', '')) ?></span> <span class="muted small">of 10</span></dd></div>
    <?php if ($x['customer'] || $x['site']): ?><div><dt>Customer / site</dt><dd><?= h($orgs['customers'][$x['customer']]['name'] ?? '–') ?> / <?= h($orgs['sites'][$x['site']]['name'] ?? '–') ?></dd></div><?php endif; ?>
    <?php if ($x['reopened']): ?><div><dt>Reopened</dt><dd><?= (int)$x['reopened'] ?> times</dd></div><?php endif; ?>
  </dl>
  <?php if ($x['kev']): ?><p class="flash err small"><strong>Actively exploited</strong> (CISA KEV, <?= h($x['kev']['cve']) ?>): <?= h($x['kev']['name']) ?><?= !empty($x['kev']['ransomware']) ? ' – used by ransomware' : '' ?>. Added <?= h($x['kev']['added']) ?>.</p><?php endif; ?>
  <?php if ($x['cves']): ?><p class="small"><?php foreach (array_slice($x['cves'], 0, 30) as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?></p><?php endif; ?>
  <?php if ($x['detail'] !== ''): ?><p class="small f-detail"><?= nl2br(h($x['detail'])) ?></p><?php endif; ?>
  <?php if ($x['fix'] !== ''): ?><p class="small"><strong>Fix:</strong> <?= nl2br(h($x['fix'])) ?></p><?php endif; ?>
  <?php if ($x['refs']): ?><p class="small muted"><?php foreach ($x['refs'] as $r): if (!preg_match('#^https?://#i', (string)$r)) continue; ?><a href="<?= h($r) ?>" target="_blank" rel="noopener noreferrer"><?= h(parse_url($r, PHP_URL_HOST) ?: $r) ?></a> · <?php endforeach; ?></p><?php endif; ?>
</div>

<div class="sec-cols two">
  <div class="card">
    <h2>Follow-up</h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="f_note"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>">
      <label>Owner<input name="owner" maxlength="80" value="<?= h($x['owner']) ?>" placeholder="Who takes this?"></label>
      <label class="wide">Note<textarea name="note" rows="3" maxlength="2000" placeholder="Status, ticket number, agreements …"><?= h($x['note']) ?></textarea></label>
      <div class="wide"><button class="btn primary">Save</button></div>
    </form>
    <?php if ($x['status'] === 'open'): ?>
    <h3>Accept</h3>
    <form method="post" class="accept-form"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>"><input type="hidden" name="fids[]" value="<?= h($fid) ?>">
      <?= accept_fields() ?><button class="btn small"><?= icon('check') ?> Accept</button></form>
    <?php elseif ($x['status'] === 'accepted'): ?>
    <p class="small">Accepted <?= h(date('d.m.Y', (int)$x['acc']['at'])) ?><?= !empty($x['acc']['by']) ? ' by ' . h($x['acc']['by']) : '' ?> – <?= h(SEC_REASONS[$x['acc']['reason']] ?? '') ?><?= $x['acc']['note'] !== '' ? ': «' . h($x['acc']['note']) . '»' : '' ?><?= !empty($x['acc']['until']) ? ' · valid until ' . h(date('d.m.Y', (int)$x['acc']['until'])) : ' · no expiry' ?></p>
    <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="op" value="reopen"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>"><input type="hidden" name="fids[]" value="<?= h($fid) ?>"><button class="btn small">Undo acceptance</button></form>
    <?php endif; ?>
  </div>
  <div class="card">
    <h2>History</h2>
    <ul class="sec-events">
      <?php foreach (array_reverse($x['hist']) as $hh): [$ts, $what, $txt] = $hh; $who = (string)($hh[3] ?? ''); ?>
      <li><span class="muted small nowrap"><?= h(date('d.m.Y H:i', (int)$ts)) ?></span> <span class="ev-<?= h($what) ?>"><?= h(SEC_EVENT_EN[$what] ?? $what) ?></span> <span class="small"><?= h($txt) ?></span><?= $who !== '' ? ' <span class="muted small">by ' . h($who) . '</span>' : '' ?></li>
      <?php endforeach; ?>
    </ul>
  </div>
</div>

<?php
// =====================================================================
elseif ($t === 'funn'):
    $flt = sec_filter_from($_GET);
    $rows = sec_findings($flt);
    $qs = http_build_query(array_filter($flt + ['t' => 'funn'], fn($v) => $v !== '' && $v !== null));
    $max = 400; ?>
<form method="get" class="card sec-filter">
  <input type="hidden" name="t" value="funn">
  <select name="status"><?php foreach (['open' => 'Open', 'accepted' => 'Accepted', 'resolved' => 'Resolved', 'all' => 'All'] as $k => $v): ?><option value="<?= $k ?>" <?= $flt['status'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <select name="sev"><option value="">All severities</option><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= ($flt['sev'] ?? '') === $s ? 'selected' : '' ?>><?= VULN_SEV_EN[$s] ?></option><?php endforeach; ?></select>
  <select name="src"><option value="">All sources</option><?php foreach (sec_sources(true) as $sid => $s): ?><option value="<?= h($sid) ?>" <?= ($flt['src'] ?? '') === $sid ? 'selected' : '' ?>><?= h($s['label']) ?></option><?php endforeach; ?></select>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">All customers</option><?php foreach ($orgs['customers'] as $cid => $c): ?><option value="<?= h((string)$cid) ?>" <?= ($flt['customer'] ?? '') === (string)$cid ? 'selected' : '' ?>><?= h($c['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <?php if ($orgs['sites']): ?><select name="site"><option value="">All sites</option><?php foreach ($orgs['sites'] as $sid => $s): ?><option value="<?= h((string)$sid) ?>" <?= ($flt['site'] ?? '') === (string)$sid ? 'selected' : '' ?>><?= h($s['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <input name="q" value="<?= h($flt['q'] ?? '') ?>" placeholder="Search: title, CVE, device, owner …">
  <label class="check small"><input type="checkbox" name="kev" value="1" <?= !empty($flt['kev']) ? 'checked' : '' ?>> KEV</label>
  <label class="check small"><input type="checkbox" name="overdue" value="1" <?= !empty($flt['overdue']) ? 'checked' : '' ?>> Overdue</label>
  <button class="btn small primary">Filter</button>
  <a class="btn small ghost" href="?t=funn">Reset</a>
  <a class="btn small" href="?<?= h($qs) ?>&amp;export=csv">CSV</a>
</form>

<form method="post" class="card" id="bulk"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="qs" value="<?= h($qs) ?>">
  <div class="card-head">
    <h2><?= count($rows) ?> findings<?= count($rows) > $max ? " <span class=\"muted\">– showing the $max most important</span>" : '' ?></h2>
  </div>
  <?php if (!$rows): ?><p class="muted small">No findings match this filter. 👍</p><?php else: ?>
  <div class="bulk-bar" hidden>
    <span class="small"><b class="bulk-n">0</b> selected</span>
    <?php if ($flt['status'] !== 'accepted'): ?><?= accept_fields() ?><button class="btn small" name="op" value="accept"><?= icon('check') ?> Accept selected</button><?= help('Accepted findings are no longer counted, but are kept under status “Accepted” and shown in the report as accepted risk. With a duration, the finding opens again when the time runs out.') ?><?php endif; ?>
    <?php if ($flt['status'] !== 'open'): ?><button class="btn small" name="op" value="reopen">Reopen selected</button><?php endif; ?>
  </div>
  <table class="list admin sec-list findings-tbl tt" data-filter="Filter the list: title, CVE, device …">
    <thead><tr><th class="nosort"><input type="checkbox" class="bulk-all" title="Select all"></th><th>Severity</th><th>Finding</th><th>Device</th><th>First seen</th><th>Due</th><th class="r">Risk <?= help('0–10: severity, plus whether the vulnerability is actively exploited (CISA KEV), the probability of exploitation (EPSS) and whether the due date has passed – adjusted for how critical the device is.') ?></th></tr></thead>
    <tbody>
    <?php foreach (array_slice($rows, 0, $max) as $x): ?>
      <tr class="<?= $x['status'] !== 'open' ? 'off' : '' ?>">
        <td><?php if ($x['status'] !== 'resolved'): ?><input type="checkbox" name="fids[]" value="<?= h($x['id']) ?>" class="bulk-cb"><?php endif; ?></td>
        <td class="nowrap" data-v="<?= sev_rank($x['severity']) ?>"><?= $sevPill($x['severity']) ?></td>
        <td><a href="?t=funn&amp;f=<?= h($x['id']) ?>"><?= h($x['title']) ?></a> <?= $kevTag($x) ?> <?= $epssTag($x) ?>
          <?= $x['status'] !== 'open' ? '<span class="tag st-' . h($x['status']) . '">' . h(SEC_STATUS[$x['status']]) . '</span>' : '' ?>
          <?= $x['owner'] !== '' ? '<span class="tag">' . h($x['owner']) . '</span>' : '' ?>
          <div class="muted small"><?= h($srcLabel($x['src'])) ?><?= $x['cves'] ? ' · ' . h(implode(', ', array_slice($x['cves'], 0, 3))) . (count($x['cves']) > 3 ? ' +' . (count($x['cves']) - 3) : '') : '' ?></div></td>
        <td class="small"><?= $assetLink($x['asset'], $x['asset_name']) ?></td>
        <td class="small nowrap" data-v="<?= (int)$x['first_seen'] ?>"><?= h(date('d.m.Y', $x['first_seen'])) ?></td>
        <td class="nowrap" data-v="<?= (int)$x['due'] ?>"><?= $x['status'] === 'resolved' ? '<span class="muted small">resolved ' . h(date('d.m', (int)($x['resolved_at'] ?? 0))) . '</span>' : $dueTxt($x) ?></td>
        <td class="r"><span class="risk"><?= h(number_format($x['risk'], 1, '.', '')) ?></span></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</form>

<?php
// =====================================================================
elseif ($t === 'enheter' && preg_match('/^[a-f0-9]{12}$/', (string)($_GET['a'] ?? '')) && isset($assets[$_GET['a']])):
    $aid = (string)$_GET['a'];
    $x = $assets[$aid];
    $fs = sec_findings(['status' => 'all', 'asset' => $aid]);
    $openF = array_filter($fs, fn($f) => $f['status'] === 'open');
    $ag = !empty($x['agent_id']) ? (agents_conf()['agents'][$x['agent_id']] ?? null) : null;
    $siteAuto = sec_site_for_ips(array_keys((array)$x['ips']));
    $ports = (array)($x['data']['net']['ports'] ?? []); ?>
<p><a href="?t=enheter" class="back-link"><?= icon('left') ?> All devices</a></p>
<div class="card agent-head">
  <div class="ah-title">
    <span class="dot <?= $ag ? (agent_online($ag) ? 'up' : 'down') : '' ?>"></span>
    <div>
      <h2><?= h(sec_asset_label($x)) ?> <?= sec_asset_badges($x) ?></h2>
      <div class="muted small"><?= h($x['os'] ?? '') ?><?= !empty($x['os']) ? ' · ' : '' ?>last seen <?= h($ago($x['last_seen'] ?? 0)) ?> · first seen <?= h(date('d.m.Y', (int)$x['first_seen'])) ?></div>
    </div>
  </div>
  <?php if (!$ag && !empty($x['links']['net'])): ?>
  <p class="flash warn small">This device has only been seen in the network scan. <?= array_intersect(array_column($ports, 'port'), [22, 3389, 445, 5985]) ? 'It looks like a server or PC – ' : '' ?>with an <a href="?t=agents&amp;add=1">agent</a> you also get packages, updates and hardening.</p>
  <?php endif; ?>
  <dl class="agent-meta">
    <div><dt>IP</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['ips']))) ?: '–' ?></dd></div>
    <div><dt>Hostname</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['hostnames']))) ?: '–' ?></dd></div>
    <?php if (!empty($x['macs'])): ?><div><dt>MAC</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['macs']))) ?></dd></div><?php endif; ?>
    <div><dt>Sources</dt><dd><?php foreach ((array)$x['links'] as $s => $ref): ?>
      <?php if ($s === 'agent'): ?><a class="tag" href="?t=agents&amp;id=<?= h($ref) ?>">Agent</a>
      <?php elseif ($s === 'net'): ?><a class="tag" href="?t=net">Scan <?= h($ago($x['seen']['net'] ?? 0)) ?></a>
      <?php else: ?><span class="tag"><?= h($srcLabel($s)) ?></span><?php endif; ?>
    <?php endforeach; ?></dd></div>
    <?php if ($ag): $dd = $x['data']['agent'] ?? []; ?>
    <div><dt>Updates</dt><dd><?= (int)($dd['updates_security'] ?? 0) ?> security · <?= (int)($dd['updates_total'] ?? 0) ?> total<?= !empty($dd['reboot']) ? ' · <span class="tag warn">reboot</span>' : '' ?></dd></div>
    <?php endif; ?>
  </dl>
</div>

<div class="sec-cols two">
  <div class="card">
    <h2>Details</h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="asset_save"><input type="hidden" name="t" value="enheter"><input type="hidden" name="asset" value="<?= h($aid) ?>">
      <label>Name<input name="name" maxlength="80" value="<?= h($x['name'] ?? '') ?>" placeholder="<?= h(sec_asset_label(['name' => ''] + $x)) ?>"></label>
      <label>Criticality <?= help('Affects the risk of the device findings: Low ×0.7, Normal ×1, High ×1.2, Critical ×1.4. Set e.g. firewalls, domain controllers and internet-facing servers to High or Critical.') ?><select name="crit"><?php foreach (SEC_CRIT as $k => $v): ?><option value="<?= $k ?>" <?= ($x['crit'] ?? 'normal') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Site <?= help('Automatic = the site with the most specific network the IP is in (Settings → Customers and sites).') ?><select name="site"><option value="">Automatic<?= $siteAuto ? ' (' . h($orgs['sites'][$siteAuto]['name']) . ')' : '' ?></option>
        <?php foreach ($orgs['sites'] as $sid => $s): ?><option value="<?= h((string)$sid) ?>" <?= ($x['site'] ?? '') === (string)$sid ? 'selected' : '' ?>><?= h($s['name']) ?><?= !empty($s['customer']) ? ' – ' . h($orgs['customers'][$s['customer']]['name'] ?? '') : '' ?></option><?php endforeach; ?></select></label>
      <label>Tags<input name="tags" maxlength="200" value="<?= h(implode(', ', (array)($x['tags'] ?? []))) ?>" placeholder="prod, dmz, …"></label>
      <label class="wide">Note<textarea name="note" rows="2" maxlength="1000"><?= h($x['note'] ?? '') ?></textarea></label>
      <div class="wide"><button class="btn primary">Save</button> <span class="muted small">“Criticality” affects the risk score of the findings.</span></div>
    </form>
  </div>
  <div class="card">
    <div class="card-head"><h2>Open ports</h2><?php $ip0 = array_key_first((array)$x['ips']); if ($ip0): ?><a class="small" href="admin.php?p=mon&amp;pick=<?= h(rawurlencode((string)$ip0)) ?>#pick">Monitor services →</a><?php endif; ?></div>
    <?php $aports = (array)($x['data']['agent']['ports'] ?? []);
    if (!$ports && !$aports): ?><p class="muted small">No data.</p><?php endif; ?>
    <?php if ($ports): ?><p class="small muted">Seen from outside (scan):</p><div class="port-list"><?php foreach ($ports as $pp): ?><span class="port" title="<?= h(trim($pp['service'] . ' ' . $pp['version'])) ?>"><b><?= (int)$pp['port'] ?></b> <?= h($pp['service']) ?><?= $pp['version'] !== '' ? ' <i>' . h($pp['version']) . '</i>' : '' ?></span><?php endforeach; ?></div><?php endif; ?>
    <?php if ($aports): ?><p class="small muted">Listening on the machine (agent):</p><div class="port-list"><?php foreach ($aports as $pt): if (preg_match('/^(127\.|::1$|localhost)/', (string)$pt['address'])) continue; ?><span class="port"><b><?= h($pt['port']) ?></b>/<?= h($pt['proto']) ?> <?= h($pt['process']) ?></span><?php endforeach; ?></div><?php endif; ?>
    <?php if ($ports && $aports):
      $seen = array_map('intval', array_column($ports, 'port'));
      $listen = array_unique(array_map(fn($p) => (int)$p['port'], array_filter($aports, fn($p) => ($p['proto'] ?? '') === 'tcp' && !preg_match('/^(127\.|::1$|localhost)/', (string)$p['address']))));
      $hidden = array_diff($listen, $seen); ?>
      <?php if ($hidden): ?><p class="small muted">Listening, but not reached by the scan (firewall or outside the most common ports): <span class="mono"><?= h(implode(', ', $hidden)) ?></span></p><?php endif; ?>
    <?php endif; ?>
  </div>
</div>

<div class="card">
  <h2>Findings <span class="muted">– <?= count($openF) ?> open of <?= count($fs) ?></span></h2>
  <?php if (!$fs): ?><p class="muted small">No findings. 👍</p><?php else: ?>
  <table class="list admin sec-list"><tbody>
  <?php foreach ($fs as $f): ?>
    <tr class="<?= $f['status'] !== 'open' ? 'off' : '' ?>"><td class="nowrap"><?= $sevPill($f['severity']) ?></td>
      <td><a href="?t=funn&amp;f=<?= h($f['id']) ?>"><?= h($f['title']) ?></a> <?= $kevTag($f) ?> <?= $f['status'] !== 'open' ? '<span class="tag st-' . h($f['status']) . '">' . h(SEC_STATUS[$f['status']]) . '</span>' : '' ?><div class="muted small"><?= h($srcLabel($f['src'])) ?></div></td>
      <td class="r nowrap"><?= $dueTxt($f) ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php endif; ?>
</div>

<div class="card danger-zone">
  <h2>Remove the device</h2>
  <p class="muted small">Removes the device and its findings from the overview. Name, criticality and note are lost. If the machine shows up again in a scan or agent report, it comes back as new.</p>
  <form method="post" data-confirm="Remove <?= h(sec_asset_label($x)) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="asset_delete"><input type="hidden" name="t" value="enheter"><input type="hidden" name="asset" value="<?= h($aid) ?>"><button class="btn danger">Remove</button></form>
</div>

<?php
// =====================================================================
elseif ($t === 'enheter'):
    $q = strtolower(trim((string)($_GET['q'] ?? '')));
    $fCust = (string)($_GET['customer'] ?? '');
    $fCov = (string)($_GET['cov'] ?? '');
    $openAll = sec_findings(['status' => 'open']);
    $cnt = [];
    foreach ($openAll as $f) if ($f['asset']) $cnt[$f['asset']][$f['severity']] = ($cnt[$f['asset']][$f['severity']] ?? 0) + 1;
    $fSev = isset(VULN_SEV_EN[$_GET['sev'] ?? '']) ? (string)$_GET['sev'] : '';
    $fSite = isset($orgs['sites'][$_GET['site'] ?? '']) ? (string)$_GET['site'] : '';
    $list = array_filter($assets, function ($x) use ($q, $fCust, $fCov, $fSev, $fSite, $cnt) {
        $c = $cnt[$x['id']] ?? [];
        if ($fCov === 'net' && (!empty($x['agent_id']) || empty($x['links']['net']))) return false;
        if ($fCov === 'findings' && !array_sum($c)) return false;
        if ($fCov === 'clean' && array_sum($c)) return false;
        if ($fSev !== '' && !array_filter($c, fn($n, $sv) => $n && sev_rank($sv) >= sev_rank($fSev), ARRAY_FILTER_USE_BOTH)) return false;
        if ($fSite !== '' && sec_asset_site($x) !== $fSite) return false;
        if ($q !== '' && !str_contains(strtolower(sec_asset_label($x) . ' ' . implode(' ', array_keys((array)$x['ips'])) . ' ' . implode(' ', array_keys((array)$x['hostnames'])) . ' ' . ($x['os'] ?? '') . ' ' . implode(' ', (array)$x['tags'])), $q)) return false;
        if ($fCust !== '' && sec_asset_customer($x) !== $fCust) return false;
        if ($fCov === 'noagent' && !empty($x['agent_id'])) return false;
        if ($fCov === 'agent' && empty($x['agent_id'])) return false;
        return true;
    });
    $rank = function (string $aid) use ($cnt): array {
        $c = $cnt[$aid] ?? [];
        $worst = 0; foreach ($c as $sv => $n) if ($n) $worst = max($worst, sev_rank($sv));
        return [$worst, array_sum($c)];
    };
    uksort($list, fn($p, $r) => [...$rank($r), strtolower(sec_asset_label($list[$p]))] <=> [...$rank($p), strtolower(sec_asset_label($list[$r]))]); ?>
<form method="get" class="card sec-filter">
  <input type="hidden" name="t" value="enheter">
  <input name="q" value="<?= h($q) ?>" placeholder="Search: name, IP, OS, tag …">
  <select name="cov"><?php foreach (['' => 'All devices', 'agent' => 'With agent', 'noagent' => 'Without agent', 'net' => 'Seen in scan only', 'findings' => 'With open findings', 'clean' => 'Without open findings'] as $k => $v): ?><option value="<?= $k ?>" <?= $fCov === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <select name="sev"><option value="">All severities</option><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= $fSev === $s ? 'selected' : '' ?>><?= VULN_SEV_EN[$s] ?><?= $s !== 'critical' ? ' or higher' : '' ?></option><?php endforeach; ?></select>
  <?php if ($orgs['sites']): ?><select name="site"><option value="">All sites</option><?php foreach ($orgs['sites'] as $sid => $sx): ?><option value="<?= h((string)$sid) ?>" <?= $fSite === (string)$sid ? 'selected' : '' ?>><?= h($sx['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">All customers</option><?php foreach ($orgs['customers'] as $cid => $c): ?><option value="<?= h((string)$cid) ?>" <?= $fCust === (string)$cid ? 'selected' : '' ?>><?= h($c['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <button class="btn small primary">Filter</button>
  <?php if ($q !== '' || $fCov !== '' || $fSev !== '' || $fSite !== '' || $fCust !== ''): ?><a class="btn small ghost" href="?t=enheter">Reset</a><?php endif; ?>
</form>
<div class="card">
  <h2>Devices <span class="muted">– <?= count($list) ?> · merged from scans and agents (same IP, MAC or hostname = same machine)</span></h2>
  <?php if (!$list): ?><p class="muted small">No devices yet. They show up after the first scan or agent report.</p><?php else: ?>
  <table class="list admin sec-list tt">
    <thead><tr><th>Device</th><th>IP</th><th>OS</th><th>Sources</th><?= $orgs['sites'] ? '<th>Site</th>' : '' ?><th>Open findings</th><th>Last seen</th></tr></thead>
    <tbody>
    <?php foreach ($list as $aid => $x): $sid = sec_asset_site($x); ?>
      <tr><td><a href="?t=enheter&amp;a=<?= h($aid) ?>"><strong><?= h(sec_asset_label($x)) ?></strong></a> <?= ($x['crit'] ?? 'normal') !== 'normal' ? '<span class="tag crit-' . h($x['crit']) . '">' . h(SEC_CRIT[$x['crit']]) . '</span>' : '' ?>
          <?php foreach ((array)$x['tags'] as $tg): ?><span class="tag"><?= h($tg) ?></span><?php endforeach; ?></td>
        <td class="mono small" data-v="<?= h(sprintf('%010u', ip2long((string)array_key_first((array)$x['ips'])) ?: 0)) ?>"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></td>
        <td class="small"><?= h(str_cut((string)($x['os'] ?? ''), 40)) ?></td>
        <td class="nowrap" data-v="<?= (!empty($x['agent_id']) ? 2 : 0) + (!empty($x['links']['net']) ? 1 : 0) ?>"><?= sec_asset_badges($x) ?></td>
        <?= $orgs['sites'] ? '<td class="small">' . h($orgs['sites'][$sid]['name'] ?? '') . '</td>' : '' ?>
        <td class="nowrap" data-v="<?= $rank($aid)[0] * 10000 + $rank($aid)[1] ?>"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (empty($cnt[$aid][$s])) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$cnt[$aid][$s] ?></b> <?= VULN_SEV_EN[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">None</span>' ?></td>
        <td class="small nowrap" data-v="<?= (int)($x['last_seen'] ?? 0) ?>"><?= h($ago($x['last_seen'] ?? 0)) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php
// =====================================================================
elseif ($t === 'net'):
    include __DIR__ . '/views/sec-net.php';

// =====================================================================
elseif ($t === 'web'):
    include __DIR__ . '/views/sec-web.php';

// =====================================================================
elseif ($t === 'traffic'):
    require_once __DIR__ . '/views/agent-ops.php';
    include __DIR__ . '/views/sec-traffic.php';

// =====================================================================
elseif ($t === 'agents'):
    include __DIR__ . '/views/sec-agents.php';

// =====================================================================
elseif ($t === 'rapport'):
    $days = in_array((int)($_GET['days'] ?? 30), [7, 30, 90, 365], true) ? (int)($_GET['days'] ?? 30) : 30;
    $fCust = isset($orgs['customers'][$_GET['customer'] ?? '']) ? (string)$_GET['customer'] : '';
    $flt = $fCust !== '' ? ['customer' => $fCust] : [];
    $open = sec_findings(['status' => 'open'] + $flt);
    $accd = sec_findings(['status' => 'accepted'] + $flt);
    $inScope = fn($e) => $fCust === '' || (!empty($e['asset']) && isset($assets[$e['asset']]) && sec_asset_customer($assets[$e['asset']]) === $fCust);
    $since = time() - $days * 86400;
    $evNew = sec_events($since, 5000, fn($e) => in_array($e['type'], ['new', 'reopened'], true) && $inScope($e));
    $evRes = sec_events($since, 5000, fn($e) => $e['type'] === 'resolved' && $inScope($e));
    $scopeAssets = array_filter($assets, fn($x) => $fCust === '' || sec_asset_customer($x) === $fCust);
    $sc = sec_score($open, count($scopeAssets));
    $c = array_fill_keys(VULN_SEVERITIES, 0); $kev = 0; $over = 0;
    foreach ($open as $x) { $c[$x['severity']]++; if ($x['kev']) $kev++; if ($x['overdue']) $over++; }
    $trend = read_json('sec-trend.json', []); ?>
<form method="get" class="card sec-filter no-print">
  <input type="hidden" name="t" value="rapport">
  <select name="days"><?php foreach ([7 => 'Last week', 30 => 'Last 30 days', 90 => 'Last quarter', 365 => 'Last year'] as $k => $v): ?><option value="<?= $k ?>" <?= $days === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">All customers</option><?php foreach ($orgs['customers'] as $cid => $cc): ?><option value="<?= h((string)$cid) ?>" <?= $fCust === (string)$cid ? 'selected' : '' ?>><?= h($cc['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <button class="btn small primary">Show</button>
  <button type="button" class="btn small" data-print>Print / PDF</button>
  <a class="btn small" href="?t=funn&amp;status=all<?= $fCust !== '' ? '&amp;customer=' . h($fCust) : '' ?>&amp;export=csv">CSV (all findings)</a>
</form>

<article class="card report">
  <header class="rp-head">
    <div><h2>Security report<?= $fCust !== '' ? ' – ' . h($orgs['customers'][$fCust]['name']) : '' ?></h2>
      <div class="muted small"><?= h(date('d.m.Y', $since)) ?> – <?= h(date('d.m.Y')) ?> · <?= count($scopeAssets) ?> devices · sources: <?= h(implode(', ', array_map(fn($s) => $s['label'], $srcs))) ?></div></div>
    <div class="sec-score grade-<?= h($sc['grade']) ?>"><?= sec_grade_ring($sc['grade'], (int)$sc['score'], 96) ?></div>
  </header>
  <h3>Summary</h3>
  <p><?= array_sum($c) ? 'There are <strong>' . array_sum($c) . ' open findings</strong>: ' . h(implode(', ', array_filter(array_map(fn($s) => $c[$s] ? $c[$s] . ' ' . mb_strtolower(VULN_SEV_EN[$s]) : '', VULN_SEVERITIES)))) . '.' : 'No open findings.' ?>
    <?= $kev ? " <strong>$kev</strong> concern actively exploited vulnerabilities (CISA KEV)." : '' ?>
    <?= $over ? " <strong>$over</strong> are overdue." : '' ?>
    In the period, <?= count($evNew) ?> new findings appeared and <?= count($evRes) ?> were resolved. <?= count($accd) ?> findings are accepted as accepted risk.</p>
  <div class="sev-tiles">
    <?php foreach (VULN_SEVERITIES as $s): ?><div class="sev-tile sev-<?= $s ?>"><b><?= $c[$s] ?></b><span><?= VULN_SEV_EN[$s] ?></span></div><?php endforeach; ?>
    <div class="sev-tile"><b><?= $kev ?></b><span>KEV</span></div><div class="sev-tile"><b><?= $over ?></b><span>Overdue</span></div>
    <div class="sev-tile"><b><?= count($evNew) ? '+' . count($evNew) : '0' ?></b><span>New</span></div><div class="sev-tile"><b><?= count($evRes) ? '−' . count($evRes) : '0' ?></b><span>Resolved</span></div>
  </div>
  <?php if ($fCust === ''): ?><h3>Trend</h3><?= sec_trend_svg($trend, min($days, 365)) ?><?php endif; ?>
  <h3>Most important open findings</h3>
  <?php if (!$open): ?><p class="muted small">None.</p><?php else: ?>
  <table class="list admin"><thead><tr><th>Severity</th><th>Finding</th><th>Device</th><th>Due</th><th>Owner</th></tr></thead><tbody>
  <?php foreach (array_slice($open, 0, 25) as $x): ?>
    <tr><td><?= $sevPill($x['severity']) ?></td><td class="small"><?= h($x['title']) ?> <?= $kevTag($x) ?><?= $x['fix'] !== '' ? '<div class="muted">' . h(str_cut($x['fix'], 160)) . '</div>' : '' ?></td>
      <td class="small"><?= h($x['asset_name']) ?></td><td class="small nowrap"><?= h(date('d.m.Y', $x['due'])) ?><?= $x['overdue'] ? ' <span class="bad">!</span>' : '' ?></td><td class="small"><?= h($x['owner']) ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php if (count($open) > 25): ?><p class="muted small">+ <?= count($open) - 25 ?> more – see CSV.</p><?php endif; ?>
  <?php endif; ?>
  <h3>Devices</h3>
  <table class="list admin"><thead><tr><th>Device</th><th>IP</th><th>Agent</th><th>Open findings</th></tr></thead><tbody>
  <?php $cnt = []; foreach ($open as $x) if ($x['asset']) $cnt[$x['asset']][$x['severity']] = ($cnt[$x['asset']][$x['severity']] ?? 0) + 1;
  foreach ($scopeAssets as $aid => $x): ?>
    <tr><td class="small"><?= h(sec_asset_label($x)) ?></td><td class="mono small"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></td><td class="small"><?= !empty($x['agent_id']) ? 'yes' : '–' ?></td>
      <td class="small"><?= h(implode(', ', array_filter(array_map(fn($s) => !empty($cnt[$aid][$s]) ? $cnt[$aid][$s] . ' ' . mb_strtolower(VULN_SEV_EN[$s]) : '', VULN_SEVERITIES))) ?: '–') ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php if ($accd): ?>
  <h3>Accepted risk</h3>
  <table class="list admin"><thead><tr><th>Finding</th><th>Device</th><th>Reason</th><th>Valid until</th></tr></thead><tbody>
  <?php foreach ($accd as $x): ?>
    <tr><td class="small"><?= $sevPill($x['severity']) ?> <?= h($x['title']) ?></td><td class="small"><?= h($x['asset_name']) ?></td>
      <td class="small"><?= h(SEC_REASONS[$x['acc']['reason'] ?? 'risk'] ?? '') ?><?= ($x['acc']['note'] ?? '') !== '' ? ': ' . h($x['acc']['note']) : '' ?><?= !empty($x['acc']['by']) ? ' <span class="muted">· ' . h($x['acc']['by']) . '</span>' : '' ?></td>
      <td class="small nowrap"><?= !empty($x['acc']['until']) ? h(date('d.m.Y', (int)$x['acc']['until'])) : 'no expiry' ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php endif; ?>
  <p class="muted small">Generated <?= h(date('d.m.Y H:i')) ?> by <?= h(site_title()) ?>.</p>
</article>

<?php
// =====================================================================
elseif ($t === 'innst'):
    $ss = sec_settings();
    $kevMeta = read_json('sec-kev.json', []);
    $epssMeta = read_json('sec-epss.json', []);
    $state = read_json('sec-state.json', []); ?>
<!-- skjult: knapper i andre skjema peker hit med form="…" -->
<form method="post" id="f-feeds-now" hidden><?= csrf_field() ?><input type="hidden" name="a" value="feeds_now"><input type="hidden" name="t" value="innst"></form>
<form method="post" id="f-sync" hidden><?= csrf_field() ?><input type="hidden" name="a" value="sync_now"><input type="hidden" name="t" value="innst"></form>
<form method="post" id="f-notify-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="notify_test"><input type="hidden" name="t" value="innst"></form>

<div class="sec-cols">
<div class="sec-col">
  <div class="card">
    <h2>Deadlines <?= help('Days from when a finding was discovered until it should be resolved. Findings still open after the deadline are shown as “overdue”, count more in the score and are moved up in the lists.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="sla_save"><input type="hidden" name="t" value="innst">
      <?php foreach (VULN_SEVERITIES as $s): ?><label><?= VULN_SEV_EN[$s] ?><input type="number" name="sla[<?= $s ?>]" min="1" max="730" value="<?= (int)$ss['sla'][$s] ?>"></label><?php endforeach; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button> <span class="muted small">If the vulnerability is in CISA KEV, the KEV due date applies when it is shorter.</span></div>
    </form>
  </div>

  <div class="card">
    <h2>Prioritisation <?= help('KEV and EPSS put vulnerabilities that are actually being exploited at the top. Fetched by the hourly job.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="feeds_save"><input type="hidden" name="t" value="innst">
      <label class="check wide"><input type="checkbox" name="kev" <?= $ss['feeds']['kev'] ? 'checked' : '' ?>> <span><strong>CISA KEV</strong> – list of actively exploited vulnerabilities. Fetched daily from cisa.gov.
        <span class="muted small">Status: <?= !empty($kevMeta['fetched']) ? count((array)$kevMeta['cves']) . ' CVEs, fetched ' . h($ago((int)$kevMeta['fetched'])) : 'not fetched' ?></span></span></label>
      <label class="check wide"><input type="checkbox" name="epss" <?= $ss['feeds']['epss'] ? 'checked' : '' ?>> <span><strong>EPSS</strong> – probability that a CVE is exploited in the next 30 days (FIRST). Only your CVE numbers are sent, no other data.
        <span class="muted small">Status: <?= !empty($epssMeta['fetched']) ? count((array)$epssMeta['cves']) . ' CVEs, updated ' . h($ago((int)$epssMeta['fetched'])) : 'not fetched' ?></span></span></label>
      <div class="wide form-actions"><button class="btn primary">Save</button>
        <button class="btn small" form="f-feeds-now">Fetch now</button> <button class="btn small" form="f-sync">Sync all sources</button> <?= help('Fetch now: fetches KEV and EPSS right away. Sync: reads the latest scan and all agent reports again – this otherwise happens by itself when there is new data.') ?></div>
    </form>
    <p class="muted small card-foot">Risk (0–10) = severity + KEV + EPSS + overdue, adjusted for how critical the device is. Last synced <?= h($ago((int)($state['synced'] ?? 0))) ?>.</p>
  </div>

  <?php require_once __DIR__ . '/fgt_vulns.php'; $fgDevs = fgtv_devices(); ?>
  <div class="card" id="vendor">
    <h2>Vendor vulnerabilities <?= help('Finds known vulnerabilities in the firmware of network equipment you already monitor. FortiOS: the version is read over SNMP (Admin → FortiGate) and looked up in NIST NVD once a day per version – only the version number is sent. Findings get KEV/EPSS, deadlines and notifications like everything else. Fetched by the hourly job.') ?></h2>
    <form method="post" class="grid c2"><?= csrf_field() ?><input type="hidden" name="a" value="vendor_save"><input type="hidden" name="t" value="innst">
      <label class="check wide"><input type="checkbox" name="fortios" <?= $ss['feeds']['fortios'] ? 'checked' : '' ?>> <span><strong>FortiOS (Fortinet PSIRT via NVD)</strong> – CVEs that affect the FortiOS version on each FortiGate.
        <span class="muted small">Status: <?php
          if (!$fgDevs) echo 'no FortiGates set up (Admin → FortiGate)';
          else foreach ($fgDevs as $d) {
              $vd = $d['version'] !== '' ? fgtv_for($d['version']) : null;
              echo '<br>' . h($d['name']) . ': ' . ($d['version'] === '' ? 'version not known yet' : 'FortiOS ' . h($d['version']) . ' · ' . ($vd && !empty($vd['fetched']) ? count((array)$vd['cves']) . ' CVEs, checked ' . h($ago((int)$vd['fetched'])) : 'not checked yet'))
                 . (!empty($vd['error']) ? ' · <span class="txt-err">last lookup failed: ' . h(str_cut((string)$vd['error'], 120)) . '</span>' : '');
          } ?></span></span></label>
      <?php require_once __DIR__ . '/unifi.php'; require_once __DIR__ . '/meraki.php'; ?>
      <?php require_once __DIR__ . '/eol.php'; $eolD = eol_data(); $eolN = count((array)($eolD['products'] ?? [])); ?>
      <label class="check wide"><input type="checkbox" name="eol" <?= ($ss['feeds']['eol'] ?? true) ? 'checked' : '' ?>> <span><strong>End of life (endoflife.date)</strong> – support dates for the operating systems the agents report (Ubuntu, Debian, RHEL, Rocky, Alma, Windows, Windows Server) and the FortiOS branch on each FortiGate. A finding when support has ended (high), ends within 90 days (medium) or within 180 days (low). Fetched weekly – only product names are sent.
        <span class="muted small">Status: <?= !empty($eolD['fetched']) ? $eolN . ' products, fetched ' . h($ago((int)$eolD['fetched'])) : 'not fetched yet – the built-in table for Ubuntu, Debian and Windows is used meanwhile' ?><?= !empty($eolD['error']) ? ' · <span class="txt-err">' . h(str_cut((string)$eolD['error'], 120)) . '</span>' : '' ?></span></span></label>
      <label class="check wide"><input type="checkbox" name="unifi" <?= $ss['feeds']['unifi'] ? 'checked' : '' ?>> <span><strong>UniFi</strong> – devices with a firmware update available, from the controllers under <a href="admin.php?p=unifi">Admin → UniFi</a>.
        <span class="muted small">Status: <?= unifi_vendor_status() ?></span></span></label>
      <label class="check wide"><input type="checkbox" name="meraki" <?= ($ss['feeds']['meraki'] ?? true) ? 'checked' : '' ?>> <span><strong>Cisco Meraki</strong> – devices alerting or out of sync with configured firmware, from the accounts under <a href="admin.php?p=meraki">Admin → Meraki</a>.
        <span class="muted small">Status: <?= meraki_vendor_status() ?></span></span></label>
      <label class="check wide"><input type="checkbox" name="snmp" <?= ($ss['feeds']['snmp'] ?? true) ? 'checked' : '' ?>> <span><strong>Synology &amp; Proxmox</strong> – DSM updates, failed disks, degraded RAID, power/fan faults, Proxmox package updates, ZFS pool health and Proxmox VE end of life, from the hosts under <a href="admin.php?p=snmp">Admin → Synology &amp; Proxmox</a>.</span></label>
      <label>Check FortiOS against NVD every<select name="nvd_hours"><?php foreach (FGTV_TTLS as $hh): ?><option value="<?= $hh ?>" <?= (int)($ss['feeds']['nvd_hours'] ?? 24) === $hh ? 'selected' : '' ?>><?= $hh ?> hours</option><?php endforeach; ?></select></label>
      <label>NVD API key (optional)<input name="nvd_key" class="mono" autocomplete="off" placeholder="<?= nvd_key() !== '' ? 'Saved – leave blank to keep it' : 'Not set – works without, just slower' ?>"></label>
      <?php if (nvd_key() !== ''): ?><label class="check wide"><input type="checkbox" name="nvd_clear"> Remove the saved API key</label><?php endif; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button> <button class="btn small" form="f-vendor-now">Check now</button>
        <?= help('Without a key NVD allows 5 requests per 30 seconds, which is plenty for a few FortiOS versions. A free key is available from nvd.nist.gov/developers/request-an-api-key. The key is stored only on the server.') ?></div>
    </form>
  </div>
<form method="post" id="f-vendor-now" hidden><?= csrf_field() ?><input type="hidden" name="a" value="vendor_now"><input type="hidden" name="t" value="innst"></form>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Notifications <?= help('Teams: create a Workflow “Post to a channel when a webhook request is received” and paste the address. Slack: Incoming Webhook. Notifications are sent batched once an hour from linkportal-sec.timer. The webhook address is stored only on the server. You can also send by e-mail (below).') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="notify_save"><input type="hidden" name="t" value="innst">
      <label class="wide">Webhook address<input name="url" class="mono" value="<?= h($ss['notify']['url']) ?>" placeholder="https://… (Teams Workflows, Slack or custom)"></label>
      <label>Type<select name="type"><?php foreach (['teams' => 'Microsoft Teams (Workflows)', 'slack' => 'Slack', 'json' => 'Generic JSON'] as $k => $v): ?><option value="<?= $k ?>" <?= $ss['notify']['type'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Notify about new findings from<select name="min_sev"><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= $ss['notify']['min_sev'] === $s ? 'selected' : '' ?>><?= VULN_SEV_EN[$s] ?> and above</option><?php endforeach; ?></select></label>
      <label>Daily summary at<select name="digest_hour"><option value="">Off</option><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (string)$ss['notify']['digest_hour'] === (string)$hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
      <label>Server offline (live connection)<select name="offline_min"><?php foreach (LIVE_ALERT as $m): ?><option value="<?= $m ?>" <?= $m === (int)$ss['notify']['offline_min'] ? 'selected' : '' ?>><?= $m ? "after $m min" : 'off' ?></option><?php endforeach; ?></select></label>
      <label>Agent missing for (hours, 0 = off)<input type="number" name="offline_hours" min="0" max="720" value="<?= (int)$ss['notify']['offline_hours'] ?>"></label>
      <label class="check wide"><input type="checkbox" name="kev" <?= !empty($ss['notify']['kev']) ? 'checked' : '' ?>> Always notify about actively exploited vulnerabilities (KEV), regardless of severity</label>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if ($ss['notify']['url'] !== ''): ?> <button class="btn small" form="f-notify-test">Send test notification</button><?php endif; ?></div>
    </form>
  </div>

  <?php require_once __DIR__ . '/push.php'; $pc = push_conf(); $pq = count((array)read_json(PUSH_QUEUE, [])); ?>
  <div class="card" id="push">
    <h2>Push to your phone <?= help("Sends the same notifications as webhook and e-mail to an app on your phone.\nntfy: install the ntfy app, choose Subscribe to topic and enter the topic below. On ntfy.sh anyone who knows the topic can read it, so use a long random name – or your own server with an access token.\nPushover: create an application on pushover.net and paste its token and your user key.\nQuiet hours: messages wait and arrive together when they are over. Outages, stopped jobs and critical findings can still come through.") ?></h2>
    <form method="post" class="grid" id="push-form"><?= csrf_field() ?><input type="hidden" name="a" value="push_save"><input type="hidden" name="t" value="innst">
      <label class="check wide"><input type="checkbox" name="enabled" <?= !empty($pc['enabled']) ? 'checked' : '' ?>> Send push notifications</label>
      <label class="wide">Service<select name="type" id="push-type"><?php foreach (PUSH_TYPES as $k => $v): ?><option value="<?= $k ?>" <?= $pc['type'] === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
      <label data-push="ntfy">Server<input name="server" class="mono" value="<?= h($pc['server']) ?>" placeholder="https://ntfy.sh"></label>
      <label data-push="ntfy">Topic<input name="topic" class="mono" maxlength="64" autocomplete="off" value="<?= h($pc['topic'] !== '' ? $pc['topic'] : 'linkportal-' . bin2hex(random_bytes(9))) ?>"></label>
      <label class="wide" data-push="ntfy">Access token <span class="muted">(only for protected topics)</span><input type="password" name="token" autocomplete="new-password" placeholder="<?= $pc['token'] !== '' ? 'unchanged' : 'tk_…' ?>"></label>
      <?php if ($pc['token'] !== ''): ?><label class="check wide" data-push="ntfy"><input type="checkbox" name="clear_token"> Remove the stored token</label><?php endif; ?>
      <label data-push="pushover">Application token<input type="password" name="app" autocomplete="new-password" placeholder="<?= $pc['app'] !== '' ? 'unchanged' : '30 characters' ?>"></label>
      <label data-push="pushover">User key<input type="password" name="user" autocomplete="new-password" placeholder="<?= $pc['user'] !== '' ? 'unchanged' : '30 characters' ?>"></label>
      <label class="check wide"><input type="checkbox" name="quiet" <?= !empty($pc['quiet']) ? 'checked' : '' ?>> Quiet hours</label>
      <label>From<input type="time" name="from" value="<?= h($pc['from']) ?>" required></label>
      <label>To<input type="time" name="to" value="<?= h($pc['to']) ?>" required></label>
      <label class="check wide"><input type="checkbox" name="urgent" <?= !empty($pc['urgent']) ? 'checked' : '' ?>> Let outages and critical findings through in quiet hours</label>
      <?php if ($pq): ?><p class="wide muted small"><?= $pq ?> message<?= $pq === 1 ? '' : 's' ?> waiting for the quiet hours to end.</p><?php endif; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if (push_ready($pc)): ?> <button class="btn small" form="f-push-test">Send test</button><?php endif; ?></div>
    </form>
    <form method="post" id="f-push-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="push_test"><input type="hidden" name="t" value="innst"></form>
  </div>

  <?php require_once __DIR__ . '/mail.php'; $ml = mail_conf(); ?>
  <div class="card" id="mail">
    <h2>E-mail (SMTP) <?= help("Notifications are also sent by e-mail when this is on: new findings and the daily summary from Security, and down/up from monitoring. The same rules as above decide what is sent.\nMicrosoft 365: smtp.office365.com, STARTTLS 587, a mailbox with SMTP AUTH allowed. Google: smtp.gmail.com with an app password. Internal relay: port 25 without sign-in.\nThe password is stored only on the server (mail.json, 0600) and is never shown again.") ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="mail_save"><input type="hidden" name="t" value="innst">
      <label class="check wide"><input type="checkbox" name="enabled" <?= !empty($ml['enabled']) ? 'checked' : '' ?>> Send notifications by e-mail</label>
      <label>SMTP server<input name="host" class="mono" value="<?= h($ml['host']) ?>" placeholder="smtp.office365.com"></label>
      <label>Encryption<select name="security"><?php foreach (MAIL_SECURITY as $k => $v): ?><option value="<?= $k ?>" <?= $ml['security'] === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
      <label>Port<input type="number" name="port" min="1" max="65535" value="<?= (int)$ml['port'] ?>"></label>
      <label class="check"><input type="checkbox" name="verify" <?= !empty($ml['verify']) ? 'checked' : '' ?>> Verify the server certificate</label>
      <label>User name <span class="muted">(empty = no sign-in)</span><input name="user" autocomplete="off" value="<?= h($ml['user']) ?>"></label>
      <label>Password<input type="password" name="pass" autocomplete="new-password" placeholder="<?= $ml['pass'] !== '' ? 'unchanged' : '' ?>"></label>
      <label>From<input name="from" value="<?= h($ml['from']) ?>" placeholder="portal@example.com"></label>
      <label>To <span class="muted">(comma-separated)</span><input name="to" value="<?= h(implode(', ', (array)$ml['to'])) ?>" placeholder="noc@example.com"></label>
      <?php if ($ml['pass'] !== ''): ?><label class="check wide"><input type="checkbox" name="clear_pass"> Remove the stored password</label><?php endif; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if ($ml['host'] !== '' && $ml['to']): ?> <button class="btn small" form="f-mail-test">Send test e-mail</button><?php endif; ?></div>
    </form>
    <form method="post" id="f-mail-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="mail_test"><input type="hidden" name="t" value="innst"></form>
  </div>

  <div class="card">
    <h2>Sources <?= help('Everything that finds vulnerabilities is plugged in as a source in sources/ and ends up in the same findings database, with the same deadlines, acceptance, notifications and report. See sources/README.md for how to add a new source (e.g. UniFi).') ?></h2>
    <table class="list admin src-list"><tbody>
      <?php foreach (sec_sources(true) as $sid => $sx): $on = ($sx['enabled'])(); $stt = $on ? ($sx['status'])() : []; ?>
      <tr><td class="nowrap"><span class="dot <?= $on ? 'up' : '' ?>"></span> <strong><?= h($sx['label']) ?></strong></td>
        <td class="small muted"><?= $on ? h($stt['text'] ?? 'in use') : 'not set up' ?></td>
        <td class="r mono small muted"><?= h($sid) ?></td></tr>
      <?php endforeach; ?>
    </tbody></table>
  </div>
</div>
</div>

<?php $editSite = $orgs['sites'][$_GET['site'] ?? ''] ?? null; $editSid = $editSite ? (string)$_GET['site'] : '';
$siteCount = [];
foreach ($assets as $ax) if ($sx = sec_asset_site($ax)) $siteCount[$sx] = ($siteCount[$sx] ?? 0) + 1; ?>
<div class="card" id="lok">
  <div class="card-head"><h2>Customers and sites <?= help('Optional. Gives filtering and reports per customer. A customer can have several sites, and a site several networks. Devices are linked automatically to the site with the most specific network the IP is in, or manually on the device.') ?></h2></div>
  <div class="org-grid">
    <div>
      <h3>Customers</h3>
      <?php if (!$orgs['customers']): ?><p class="muted small">No customers yet.</p><?php else: ?>
      <ul class="org-list">
        <?php foreach ($orgs['customers'] as $cid => $cc): $n = count(array_filter($orgs['sites'], fn($x) => ($x['customer'] ?? '') === (string)$cid)); ?>
        <li><span><strong><?= h($cc['name']) ?></strong> <span class="muted small"><?= $n ?> site<?= $n === 1 ? '' : 's' ?></span></span>
          <form method="post" class="inline" data-confirm="Remove <?= h($cc['name']) ?>? The sites are kept, but lose the customer."><?= csrf_field() ?><input type="hidden" name="a" value="customer_delete"><input type="hidden" name="t" value="innst"><input type="hidden" name="cid" value="<?= h((string)$cid) ?>"><button class="btn small ghost icon-btn" title="Remove the customer">✕</button></form></li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
      <form method="post" class="row-form"><?= csrf_field() ?><input type="hidden" name="a" value="customer_add"><input type="hidden" name="t" value="innst">
        <input name="name" maxlength="80" placeholder="New customer" required><button class="btn small">Add</button></form>
    </div>
    <div>
      <h3>Sites</h3>
      <?php if (!$orgs['sites']): ?><p class="muted small">No sites yet.</p><?php else: ?>
      <table class="list admin">
        <thead><tr><th>Site</th><th>Customer</th><th>Networks</th><th class="r">Devices</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($orgs['sites'] as $sid => $sx): ?>
          <tr class="<?= $editSid === (string)$sid ? 'sel' : '' ?>"><td><strong><?= h($sx['name']) ?></strong></td>
            <td class="small"><?= h($orgs['customers'][$sx['customer'] ?? '']['name'] ?? '–') ?></td>
            <td class="mono small"><?= h(implode(', ', (array)$sx['cidrs'])) ?: '–' ?></td>
            <td class="r small"><?= (int)($siteCount[$sid] ?? 0) ?></td>
            <td class="r nowrap"><a class="btn small ghost" href="?t=innst&amp;site=<?= h((string)$sid) ?>#lok">Edit</a>
              <form method="post" class="inline" data-confirm="Remove the site <?= h($sx['name']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="site_delete"><input type="hidden" name="t" value="innst"><input type="hidden" name="sid" value="<?= h((string)$sid) ?>"><button class="btn small ghost danger-t">Remove</button></form></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
      <form method="post" class="site-edit"><?= csrf_field() ?><input type="hidden" name="a" value="<?= $editSite ? 'site_save' : 'site_add' ?>"><input type="hidden" name="t" value="innst"><?= $editSite ? '<input type="hidden" name="sid" value="' . h($editSid) . '">' : '' ?>
        <h4><?= $editSite ? 'Edit ' . h($editSite['name']) : 'New site' ?></h4>
        <div class="site-row">
          <label>Name<input name="name" maxlength="80" required value="<?= h($editSite['name'] ?? '') ?>" placeholder="Head office"></label>
          <label>Customer<select name="customer"><option value="">–</option><?php foreach ($orgs['customers'] as $cid => $cc): ?><option value="<?= h((string)$cid) ?>" <?= ($editSite['customer'] ?? '') === (string)$cid ? 'selected' : '' ?>><?= h($cc['name']) ?></option><?php endforeach; ?></select></label>
          <label class="grow">Networks <span class="muted">(comma-separated)</span><input name="cidrs" class="mono" value="<?= h(implode(', ', (array)($editSite['cidrs'] ?? []))) ?>" placeholder="10.10.0.0/16, 192.168.50.0/24"></label>
          <div class="site-btns"><button class="btn primary"><?= $editSite ? 'Save' : 'Add' ?></button><?php if ($editSite): ?> <a class="btn ghost" href="?t=innst#lok">Cancel</a><?php endif; ?></div>
        </div>
      </form>
    </div>
  </div>
</div>
<?php endif;
page_foot();
