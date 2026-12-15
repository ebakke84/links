<?php
// Link Portal – Sikkerhet: samlet sårbarhetsoversikt (nettverksskann, agenter og senere flere kilder)
// Krever admin-innlogging. Resultatene er sensitive og vises aldri på forsiden utover antall.
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/scanner.php';
require __DIR__ . '/agents.php';
require __DIR__ . '/sec_core.php';
admin_session_start();

const SEC_TABS = ['oversikt' => 'Oversikt', 'funn' => 'Funn', 'enheter' => 'Enheter', 'net' => 'Nettverksskann', 'agents' => 'Agenter', 'rapport' => 'Rapport', 'innst' => 'Innstillinger'];
$t = isset(SEC_TABS[$_GET['t'] ?? '']) ? $_GET['t'] : 'oversikt';
$authed = !empty($_SESSION['admin']);
$a = (string)($_POST['a'] ?? '');

// ---------- Live status (JSON) ----------
if (isset($_GET['json'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    if (!$authed) { http_response_code(401); echo '{"error":"logg inn"}'; exit; }
    session_write_close();
    if ($_GET['json'] === 'scan') {
        $st = scan_read('status.json') ?? [];
        $trg = data_file('scan-now.trigger');
        $pending = is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0) && ($st['state'] ?? '') !== 'running';
        echo json_encode(['state' => $st['state'] ?? 'idle', 'pending' => $pending, 'phase' => (string)($st['phase'] ?? ''), 'pct' => (int)($st['pct'] ?? 0),
            'target' => (int)($st['target'] ?? 0), 'targets' => (int)($st['targets'] ?? 0), 'started' => (int)($st['started'] ?? 0),
            'finished' => (int)($st['finished'] ?? 0), 'message' => (string)($st['message'] ?? ''), 'now' => time(), 'detail' => (string)($st['detail'] ?? ''),
            'updated' => (int)($st['updated'] ?? 0), 'started_txt' => scan_fmt_time($st['started'] ?? null)]);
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

if (!$authed) redirect('admin.php?next=' . rawurlencode('security.php' . ($_SERVER['QUERY_STRING'] ?? '' ? '?' . $_SERVER['QUERY_STRING'] : '')));

// Nye data fra kildene tas inn når siden åpnes (billig når ingenting er endret)
try { sec_sync(); } catch (Throwable $e) { error_log('linkportal sec_sync: ' . $e->getMessage()); }

// ---------- Eksport (CSV) ----------
if (($_GET['export'] ?? '') === 'csv') {
    $rows = sec_findings(sec_filter_from($_GET));
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="sikkerhet-funn-' . date('Ymd') . '.csv"');
    $o = fopen('php://output', 'w');
    fwrite($o, "\xEF\xBB\xBF");   // BOM for Excel
    fputcsv($o, ['Alvorlighet', 'Tittel', 'Enhet', 'Kunde', 'Lokasjon', 'Kilde', 'Status', 'CVE', 'KEV', 'EPSS', 'Risiko', 'Først sett', 'Sist sett', 'Frist', 'Over frist', 'Ansvarlig', 'Notat', 'Tiltak'], ';');
    $orgs = sec_orgs();
    foreach ($rows as $x) fputcsv($o, [VULN_SEV_NO[$x['severity']], $x['title'], $x['asset_name'], $orgs['customers'][$x['customer'] ?? '']['name'] ?? '',
        $orgs['sites'][$x['site'] ?? '']['name'] ?? '', sec_sources(true)[$x['src']]['label'] ?? $x['src'], SEC_STATUS[$x['status']], implode(' ', $x['cves']),
        $x['kev'] ? 'ja' : '', $x['epss'] !== null ? round($x['epss'] * 100, 1) . ' %' : '', $x['risk'], date('Y-m-d', $x['first_seen']), date('Y-m-d', $x['last_seen']),
        date('Y-m-d', $x['due']), $x['overdue'] ? 'ja' : '', $x['owner'], $x['note'], $x['fix']], ';');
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
                flash('Funnet er godkjent og telles ikke lenger. Du finner det under «Godkjent».');
                break;
            case 'unaccept':
                unaccept_finding((string)($_POST['key'] ?? ''));
                flash('Godkjenningen er fjernet.');
                break;
            case 'f_bulk':
                $fids = array_values(array_filter((array)($_POST['fids'] ?? []), fn($x) => is_string($x) && preg_match('/^[a-f0-9]{16}$/', $x)));
                if (!$fids) throw new RuntimeException('Velg minst ett funn.');
                if (($_POST['op'] ?? '') === 'reopen') { sec_reopen($fids); flash(count($fids) . ' funn er åpne igjen.'); }
                else { sec_accept($fids, (string)($_POST['note'] ?? ''), (string)($_POST['reason'] ?? 'risk'), accept_until_from((string)($_POST['until'] ?? ''))); flash(count($fids) . ' funn er godkjent.'); }
                break;
            case 'f_note':
                sec_set_note((string)($_POST['fid'] ?? ''), (string)($_POST['note'] ?? ''), (string)($_POST['owner'] ?? ''));
                flash('Lagret.');
                break;

            // --- Enheter ---
            case 'asset_save':
                sec_asset_save((string)($_POST['asset'] ?? ''), $_POST);
                flash('Enheten er lagret.');
                break;
            case 'asset_delete':
                sec_asset_delete((string)($_POST['asset'] ?? ''));
                flash('Enheten er fjernet. Dukker den opp i en skanning eller rapport igjen, kommer den tilbake.');
                $back = 'security.php?t=enheter';
                break;

            // --- Nettverksskann ---
            case 'scan_target_add':
                $c = scan_config();
                $tg = scan_clean_target($_POST + ['enabled' => 1]);
                foreach ($c['targets'] as $x) if ($x['cidr'] === $tg['cidr']) throw new RuntimeException("{$tg['cidr']} er allerede et mål.");
                $c['targets'][] = $tg;
                scan_save_config($c);
                flash("{$tg['name']} ({$tg['cidr']}) er lagt til.");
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
                flash('Tidsplan og valg er lagret.');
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
                if (!array_filter(scan_config()['targets'], fn($x) => !empty($x['enabled']))) throw new RuntimeException('Legg til minst ett aktivt mål først.');
                scan_trigger();
                flash('Skanningen starter om noen sekunder.');
                break;

            // --- Agenter ---
            case 'agent_rename':
                agent_rename((string)($_POST['id'] ?? ''), (string)($_POST['name'] ?? ''));
                flash('Navnet er lagret.');
                break;
            case 'agent_delete':
                agent_delete((string)($_POST['id'] ?? ''));
                flash('Agenten er slettet.');
                $back = 'security.php?t=agents';
                break;
            case 'agent_check':
                $ids = ($_POST['id'] ?? '') === 'all' ? array_keys(agents_conf()['agents']) : [(string)($_POST['id'] ?? '')];
                agents_request_check($ids);
                flash(count($ids) > 1 ? 'Alle agenter sjekker innen et par minutter.' : 'Agenten sjekker innen et par minutter. Siden oppdateres av seg selv.');
                if (count($ids) > 1) $back = 'security.php?t=agents';
                break;
            case 'agent_allow':
                $list = agents_clean_allow((string)($_POST['allow'] ?? ''));
                agents_set_allow($list);
                $back = 'security.php?t=agents&add=1#allow';
                flash($list ? 'Agenter godtas nå bare fra: ' . implode(', ', $list) . '.' : 'Agenter godtas fra alle nett som når portalen (med gyldig token).');
                break;
            case 'agent_rotate':
                agents_enroll_key(true);
                $back = 'security.php?t=agents&add=1';
                flash('Ny registreringsnøkkel er laget. Bruk de nye kommandoene for nye maskiner.');
                break;

            // --- Innstillinger ---
            case 'sla_save':
                $sla = [];
                foreach (VULN_SEVERITIES as $s) $sla[$s] = max(1, min(730, (int)($_POST['sla'][$s] ?? SEC_SLA_DEFAULT[$s])));
                sec_save_settings(['sla' => $sla]);
                sec_trend_update();
                flash('Fristene er lagret.');
                break;
            case 'notify_save':
                $url = trim((string)($_POST['url'] ?? ''));
                if ($url !== '' && (!preg_match('#^https://[^\s]+$#', $url) || strlen($url) > 1000)) throw new RuntimeException('Webhook-adressen må starte med https://');
                sec_save_settings(['notify' => ['url' => $url, 'type' => in_array($_POST['type'] ?? '', ['teams', 'slack', 'json'], true) ? $_POST['type'] : 'teams',
                    'min_sev' => in_array($_POST['min_sev'] ?? '', VULN_SEVERITIES, true) ? $_POST['min_sev'] : 'high', 'kev' => isset($_POST['kev']),
                    'digest_hour' => ($_POST['digest_hour'] ?? '') === '' ? '' : max(0, min(23, (int)$_POST['digest_hour'])),
                    'offline_hours' => max(0, min(720, (int)($_POST['offline_hours'] ?? 24)))]]);
                flash('Varsling er lagret.');
                break;
            case 'notify_test':
                sec_notify_send('Link Portal: testvarsel', ['Varsling fra Sikkerhet virker 👍', 'Sendt ' . date('d.m.Y H:i')]);
                flash('Testvarsel sendt.');
                break;
            case 'feeds_save':
                sec_save_settings(['feeds' => ['kev' => isset($_POST['kev']), 'epss' => isset($_POST['epss'])]]);
                flash('Lagret.');
                break;
            case 'feeds_now':
                @set_time_limit(120);
                $msg = [];
                if (sec_settings()['feeds']['kev']) $msg[] = 'KEV: ' . sec_kev_refresh(true);
                if (sec_settings()['feeds']['epss']) $msg[] = 'EPSS: ' . sec_epss_refresh();
                sec_trend_update();
                flash($msg ? implode(' · ', $msg) : 'Ingen kilder er slått på.');
                break;
            case 'sync_now':
                $ev = sec_sync(null, null, true);
                flash('Synket. ' . count($ev) . ' endringer.');
                break;
            case 'customer_add':
                $name = str_cut(trim((string)($_POST['name'] ?? '')), 80);
                if ($name === '') throw new RuntimeException('Skriv et navn.');
                foreach (sec_orgs()['customers'] as $cx) if (mb_strtolower($cx['name']) === mb_strtolower($name)) throw new RuntimeException("$name finnes allerede.");
                sec_orgs_update(function ($o) use ($name) { $o['customers'][bin2hex(random_bytes(4))] = ['name' => $name]; return $o; });
                flash("$name er lagt til.");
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
                if ($name === '') throw new RuntimeException('Skriv et navn.');
                $cidrs = [];
                foreach (preg_split('/[\s,]+/', (string)($_POST['cidrs'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) as $c) {
                    if (!preg_match('#^[0-9a-fA-F:.]+/\d{1,3}$#', $c) || !filter_var(explode('/', $c)[0], FILTER_VALIDATE_IP)) throw new RuntimeException("«$c» er ikke et gyldig nett (f.eks. 10.1.0.0/16).");
                    $cidrs[] = $c;
                }
                $sid = $a === 'site_save' ? (string)($_POST['sid'] ?? '') : bin2hex(random_bytes(4));
                sec_orgs_update(function ($o) use ($sid, $name, $cidrs) {
                    $cid = (string)($_POST['customer'] ?? '');
                    $o['sites'][$sid] = ['name' => $name, 'customer' => isset($o['customers'][$cid]) ? $cid : '', 'cidrs' => array_values(array_unique($cidrs))];
                    return $o;
                });
                flash("$name er lagret.");
                break;
            case 'site_delete':
                $sid = (string)($_POST['sid'] ?? '');
                sec_orgs_update(function ($o) use ($sid) { unset($o['sites'][$sid]); return $o; });
                break;
        }
        lplog_action('sikkerhet', $a);
    } catch (Throwable $e) {
        flash($e instanceof RuntimeException ? $e->getMessage() : 'Feil: ' . $e->getMessage(), 'err');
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
    if (!$ts) return 'aldri';
    $d = time() - $ts;
    return $d < 90 ? 'nå nettopp' : ($d < 5400 ? round($d / 60) . ' min siden' : ($d < 172800 ? round($d / 3600) . ' t siden' : round($d / 86400) . ' d siden'));
};
$sevPill = fn(string $s) => '<span class="sev-pill sev-' . h($s) . '">' . h(VULN_SEV_NO[$s] ?? $s) . '</span>';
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
    return $x['overdue'] ? '<span class="tag gone">' . (-$d) . ' d over frist</span>' : '<span class="muted small">' . ($d <= 0 ? 'i dag' : "om $d d") . '</span>';
};
$kevTag = fn(array $x) => $x['kev'] ? '<span class="tag kev" title="' . h('CISA KEV: utnyttes aktivt' . (!empty($x['kev']['ransomware']) ? ' – også i løsepengevirus' : '') . (!empty($x['kev']['due']) ? ', frist ' . $x['kev']['due'] : '')) . '">KEV</span>' : '';
$epssTag = fn(array $x) => $x['epss'] !== null && $x['epss'] >= 0.01 ? '<span class="tag" title="EPSS: sannsynlighet for utnyttelse de neste 30 dagene">EPSS ' . h(number_format($x['epss'] * 100, $x['epss'] < 0.1 ? 1 : 0, ',', '')) . ' %</span>' : '';

$nav = '<nav class="seg"><a href="index.php">Portal</a><a href="security.php" class="on">Sikkerhet</a><a href="admin.php">Admin</a></nav>';
$right = '<form method="post" action="admin.php" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="logout"><button class="btn small">Logg ut</button></form>';
page_head('Sikkerhet', $nav, $right);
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
  <h2>Kom i gang</h2>
  <p>Sikkerhet samler sårbarheter fra flere kilder i én oversikt. Ingen kilder er i bruk ennå:</p>
  <ul class="small">
    <li><strong>Nettverksskann</strong> – nmap + Nuclei fra portalen: <code>sudo ./install.sh --scanner</code>, legg så til mål under <a href="?t=net">Nettverksskann</a>.</li>
    <li><strong>Agenter</strong> – liten agent på Linux/Windows som rapporterer pakker, oppdateringer og herding: <a href="?t=agents&amp;add=1">Legg til agent</a>.</li>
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
    $agOff = array_filter(agents_list(), fn($x) => !$x['online']); ?>
<div class="sec-top">
  <div class="card sec-score grade-<?= h($sc['grade']) ?>">
    <div class="ss-grade"><?= h($sc['grade']) ?></div>
    <div><div class="ss-num"><?= (int)$sc['score'] ?><small>/100</small></div>
      <div class="ss-lbl">Sikkerhetsscore <?= help('100 = ingen åpne funn. Hvert åpent funn trekker ned etter alvorlighet, og dobbelt så mye hvis det utnyttes aktivt (KEV) og 50 % mer hvis det er over frist. Ventende oppdateringer teller mindre hver for seg. Tallet skaleres etter antall enheter. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, ellers E.') ?></div><div class="muted small"><?= (int)$sum['assets'] ?> enheter · <?= count($srcs) ?> kilder</div></div>
  </div>
  <div class="sev-tiles sec-tiles">
    <?php foreach (VULN_SEVERITIES as $s): ?>
    <a class="sev-tile sev-<?= $s ?>" href="?t=funn&amp;sev=<?= $s ?>"><b><?= (int)$sum['counts'][$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></a>
    <?php endforeach; ?>
    <a class="sev-tile tile-kev<?= $sum['kev'] ? ' hot' : '' ?>" href="?t=funn&amp;kev=1" title="Sårbarheter som utnyttes aktivt (CISA KEV)"><b><?= (int)$sum['kev'] ?></b><span>Aktivt utnyttet</span></a>
    <a class="sev-tile<?= $sum['overdue'] ? ' hot' : '' ?>" href="?t=funn&amp;overdue=1"><b><?= (int)$sum['overdue'] ?></b><span>Over frist</span></a>
    <a class="sev-tile" href="?t=funn&amp;status=accepted"><b><?= (int)$sum['accepted'] ?></b><span>Godkjent</span></a>
  </div>
</div>

<div class="sec-cols">
<div class="sec-col">
  <div class="card">
    <div class="card-head"><h2>Prioriter først <?= help('De åpne funnene med høyest risiko. Enkeltfunn vises foran ventende oppdateringer, siden oppdateringer gjerne løses samlet med én apt upgrade / Windows Update.') ?></h2><a class="small" href="?t=funn">Alle funn →</a></div>
    <?php // Enkeltfunn først – ventende oppdateringer fyller på (de løses gjerne samlet)
    $top = array_slice(array_merge(array_filter($open, fn($x) => $x['kind'] !== 'update' || $x['kev']), array_filter($open, fn($x) => $x['kind'] === 'update' && !$x['kev'])), 0, 8);
    if (!$top): ?><p class="muted small">Ingen åpne funn. 👍</p><?php else: ?>
    <table class="list admin sec-list mini"><tbody>
    <?php foreach ($top as $x): ?>
      <tr><td class="nowrap"><?= $sevPill($x['severity']) ?></td>
        <td><a href="?t=funn&amp;f=<?= h($x['id']) ?>"><?= h($x['title']) ?></a> <?= $kevTag($x) ?> <?= $epssTag($x) ?><div class="muted small"><?= h($x['asset_name']) ?> · <?= h($srcLabel($x['src'])) ?></div></td>
        <td class="r nowrap"><span class="risk" title="Risiko 0–10: alvorlighet, KEV, EPSS, frist og hvor kritisk enheten er"><?= h(number_format($x['risk'], 1, ',', '')) ?></span><div><?= $dueTxt($x) ?></div></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php endif; ?>
  </div>

  <div class="card">
    <div class="card-head"><h2>Mest utsatte enheter</h2><a class="small" href="?t=enheter">Alle enheter →</a></div>
    <?php if (!$byAsset): ?><p class="muted small">Ingen enheter med åpne funn.</p><?php else: ?>
    <table class="list admin sec-list"><tbody>
    <?php foreach (array_slice($byAsset, 0, 7, true) as $aid => $v): $x = $assets[$aid] ?? null; if (!$x) continue; ?>
      <tr><td><?= $assetLink($aid, sec_asset_label($x)) ?> <?= sec_asset_badges($x) ?><div class="muted small mono"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></div></td>
        <td class="r nowrap"><?= $sevPill($v['top']) ?> <span class="muted small"><?= (int)$v['n'] ?> funn</span></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php endif; ?>
  </div>

  <div class="card">
    <h2>Siste hendelser</h2>
    <?php $ev = sec_events(time() - 14 * 86400, 1000, fn($e) => in_array($e['type'], ['new', 'resolved', 'reopened', 'expired', 'offline'], true));
    // Mange hendelser samtidig på samme enhet (f.eks. første agentrapport) slås sammen til én linje
    $grp = [];
    foreach ($ev as $e) { $k = $e['type'] . '|' . ($e['asset'] ?? '') . '|' . intdiv((int)$e['t'], 600); $grp[$k][] = $e; }
    $ev = [];
    foreach ($grp as $g) {
        if (count($g) <= 3) { array_push($ev, ...$g); continue; }
        $e = $g[0]; $e['title'] = count($g) . ' funn'; unset($e['fid']); $e['many'] = true; $ev[] = $e;
    }
    usort($ev, fn($p, $q) => $q['t'] <=> $p['t']);
    $ev = array_slice($ev, 0, 14);
    if (!$ev): ?><p class="muted small">Ingen hendelser siste 14 dager.</p><?php else: ?>
    <ul class="sec-events">
      <?php foreach ($ev as $e): ?>
      <li><span class="muted small nowrap"><?= h(date('d.m H:i', (int)$e['t'])) ?></span>
        <span class="ev-<?= h($e['type']) ?>"><?= h(SEC_EVENT_NO[$e['type']] ?? $e['type']) ?></span>
        <?php if (!empty($e['fid'])): ?><a href="?t=funn&amp;f=<?= h($e['fid']) ?>"><?= h(str_cut((string)($e['title'] ?? ''), 70)) ?></a><?php else: ?><?= h((string)($e['title'] ?? '')) ?><?php endif; ?>
        <?php if (!empty($e['asset']) && isset($assets[$e['asset']])): ?><span class="muted small">· <?= h(sec_asset_label($assets[$e['asset']])) ?></span><?php endif; ?></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </div>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Utvikling <span class="muted">– åpne funn siste 90 dager</span></h2>
    <?= sec_trend_svg($trend, 90) ?>
  </div>

  <div class="card">
    <h2>Dekning og kilder <?= help('Hvor dataene kommer fra, og hva som mangler: maskiner som svarer på SSH, RDP eller SMB i skannet men ikke har agent, og agenter som ikke har hatt kontakt med portalen de siste 10 minuttene.') ?></h2>
    <ul class="sec-src">
      <?php foreach ($srcs as $sid => $s): $stt = ($s['status'])(); ?>
      <li><span class="dot <?= ['ok' => 'up', 'wn' => 'wn', 'dn' => 'down'][$stt['level'] ?? ''] ?? '' ?>"></span><a href="<?= h($stt['link'] ?? '#') ?>"><strong><?= h($s['label']) ?></strong></a> <span class="muted small"><?= h($stt['text'] ?? '') ?></span></li>
      <?php endforeach; ?>
      <?php $kevMeta = read_json('sec-kev.json', []); ?>
      <li><span class="dot <?= ($kevMeta['fetched'] ?? 0) > time() - 3 * 86400 ? 'up' : 'wn' ?>"></span><strong>CISA KEV</strong> <span class="muted small"><?= !empty($kevMeta['fetched']) ? count((array)$kevMeta['cves']) . ' kjente utnyttede · ' . h($ago((int)$kevMeta['fetched'])) : 'ikke hentet ennå' ?></span></li>
    </ul>
    <?php if ($noAgent): ?>
    <p class="small"><strong><?= count($noAgent) ?> <?= count($noAgent) === 1 ? 'maskin' : 'maskiner' ?> uten agent</strong> <span class="muted">– svarer på SSH/RDP/SMB i skann, men har ingen agent. Med agent ser du pakker, oppdateringer og herding.</span></p>
    <div class="chg-list"><?php foreach (array_slice($noAgent, 0, 12, true) as $aid => $x): ?><a class="tag" href="?t=enheter&amp;a=<?= h($aid) ?>"><?= h(sec_asset_label($x)) ?></a><?php endforeach; ?><?= count($noAgent) > 12 ? '<span class="muted small">…</span>' : '' ?></div>
    <?php endif; ?>
    <?php $agHttp = array_filter(agents_list(), fn($x) => in_array($x['transport'] ?? '', ['http', 'https-unverified'], true));
    if ($agHttp): ?><p class="small bad"><?= count($agHttp) ?> agent<?= count($agHttp) > 1 ? 'er' : '' ?> rapporterer ukryptert eller uten sertifikatsjekk: <?= h(implode(', ', array_map('agent_display', array_slice($agHttp, 0, 6)))) ?> – <a href="?t=agents&amp;add=1">installer på nytt med HTTPS</a>.</p><?php endif; ?>
    <?php if ($agOff): ?><p class="small bad"><?= count($agOff) ?> agent<?= count($agOff) > 1 ? 'er' : '' ?> har ikke hatt kontakt på over 10 minutter: <?= h(implode(', ', array_map('agent_display', array_slice($agOff, 0, 6)))) ?></p><?php endif; ?>
  </div>

  <?php if ($orgs['customers']):
    $perC = [];
    foreach ($open as $x) { $c = $x['customer'] ?? ''; $perC[$c][$x['severity']] = ($perC[$c][$x['severity']] ?? 0) + 1; } ?>
  <div class="card">
    <h2>Per kunde</h2>
    <table class="list admin"><tbody>
    <?php foreach ($orgs['customers'] + ['' => ['name' => 'Uten kunde']] as $cid => $c): if ($cid === '' && empty($perC[''])) continue; ?>
      <tr><td><a href="?t=funn&amp;customer=<?= h((string)$cid) ?>"><?= h($c['name']) ?></a></td>
        <td class="r nowrap"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (empty($perC[$cid][$s])) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$perC[$cid][$s] ?></b> <?= VULN_SEV_NO[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">Ingen</span>' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  </div>
  <?php endif; ?>
</div>
</div>
<?php endif; ?>

<?php
// =====================================================================
elseif ($t === 'funn' && preg_match('/^[a-f0-9]{16}$/', (string)($_GET['f'] ?? '')) && isset(sec_store()[$_GET['f']])):
    $fid = (string)$_GET['f'];
    $x = sec_enrich(sec_store()[$fid], $fid);
    $as = $assets[$x['asset'] ?? ''] ?? null; ?>
<p><a href="?t=funn" class="back-link"><?= icon('left') ?> Alle funn</a></p>
<div class="card f-detail-head sev-<?= h($x['severity']) ?>">
  <div class="card-head">
    <h2><?= $sevPill($x['severity']) ?> <?= h($x['title']) ?> <?= $kevTag($x) ?> <?= $epssTag($x) ?></h2>
    <span class="tag st-<?= h($x['status']) ?>"><?= h(SEC_STATUS[$x['status']]) ?></span>
  </div>
  <dl class="agent-meta">
    <div><dt>Enhet</dt><dd><?= $assetLink($x['asset'], $x['asset_name']) ?><?= $as ? ' ' . sec_asset_badges($as) : '' ?></dd></div>
    <div><dt>Kilde</dt><dd><?= h($srcLabel($x['src'])) ?><?php if ($x['src'] === 'agent'): ?> · <a href="?t=agents&amp;id=<?= h($x['ref']) ?>">agentside</a><?php elseif ($x['src'] === 'net'): ?> · <a href="?t=net#funn">skann</a><?php endif; ?></dd></div>
    <div><dt>Hvor</dt><dd class="mono small"><?= h($x['where']) ?></dd></div>
    <div><dt>Først sett</dt><dd><?= h(date('d.m.Y H:i', $x['first_seen'])) ?></dd></div>
    <div><dt>Sist sett</dt><dd><?= h(date('d.m.Y H:i', $x['last_seen'])) ?></dd></div>
    <div><dt>Frist</dt><dd><?= h(date('d.m.Y', $x['due'])) ?> <?= $dueTxt($x) ?></dd></div>
    <div><dt>Risiko</dt><dd><span class="risk"><?= h(number_format($x['risk'], 1, ',', '')) ?></span> <span class="muted small">av 10</span></dd></div>
    <?php if ($x['customer'] || $x['site']): ?><div><dt>Kunde / lokasjon</dt><dd><?= h($orgs['customers'][$x['customer']]['name'] ?? '–') ?> / <?= h($orgs['sites'][$x['site']]['name'] ?? '–') ?></dd></div><?php endif; ?>
    <?php if ($x['reopened']): ?><div><dt>Gjenåpnet</dt><dd><?= (int)$x['reopened'] ?> ganger</dd></div><?php endif; ?>
  </dl>
  <?php if ($x['kev']): ?><p class="flash err small"><strong>Utnyttes aktivt</strong> (CISA KEV, <?= h($x['kev']['cve']) ?>): <?= h($x['kev']['name']) ?><?= !empty($x['kev']['ransomware']) ? ' – brukt i løsepengevirus' : '' ?>. Lagt til <?= h($x['kev']['added']) ?>.</p><?php endif; ?>
  <?php if ($x['cves']): ?><p class="small"><?php foreach (array_slice($x['cves'], 0, 30) as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?></p><?php endif; ?>
  <?php if ($x['detail'] !== ''): ?><p class="small f-detail"><?= nl2br(h($x['detail'])) ?></p><?php endif; ?>
  <?php if ($x['fix'] !== ''): ?><p class="small"><strong>Tiltak:</strong> <?= nl2br(h($x['fix'])) ?></p><?php endif; ?>
  <?php if ($x['refs']): ?><p class="small muted"><?php foreach ($x['refs'] as $r): if (!preg_match('#^https?://#i', (string)$r)) continue; ?><a href="<?= h($r) ?>" target="_blank" rel="noopener noreferrer"><?= h(parse_url($r, PHP_URL_HOST) ?: $r) ?></a> · <?php endforeach; ?></p><?php endif; ?>
</div>

<div class="sec-cols two">
  <div class="card">
    <h2>Oppfølging</h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="f_note"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>">
      <label>Ansvarlig<input name="owner" maxlength="80" value="<?= h($x['owner']) ?>" placeholder="Hvem tar dette?"></label>
      <label class="wide">Notat<textarea name="note" rows="3" maxlength="2000" placeholder="Status, saksnummer, avtaler …"><?= h($x['note']) ?></textarea></label>
      <div class="wide"><button class="btn primary">Lagre</button></div>
    </form>
    <?php if ($x['status'] === 'open'): ?>
    <h3>Godkjenn</h3>
    <form method="post" class="accept-form"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>"><input type="hidden" name="fids[]" value="<?= h($fid) ?>">
      <?= accept_fields() ?><button class="btn small"><?= icon('check') ?> Godkjenn</button></form>
    <?php elseif ($x['status'] === 'accepted'): ?>
    <p class="small">Godkjent <?= h(date('d.m.Y', (int)$x['acc']['at'])) ?> – <?= h(SEC_REASONS[$x['acc']['reason']] ?? '') ?><?= $x['acc']['note'] !== '' ? ': «' . h($x['acc']['note']) . '»' : '' ?><?= !empty($x['acc']['until']) ? ' · gjelder til ' . h(date('d.m.Y', (int)$x['acc']['until'])) : ' · uten utløp' ?></p>
    <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="op" value="reopen"><input type="hidden" name="t" value="funn"><input type="hidden" name="fid" value="<?= h($fid) ?>"><input type="hidden" name="fids[]" value="<?= h($fid) ?>"><button class="btn small">Angre godkjenning</button></form>
    <?php endif; ?>
  </div>
  <div class="card">
    <h2>Historikk</h2>
    <ul class="sec-events">
      <?php foreach (array_reverse($x['hist']) as [$ts, $what, $txt]): ?>
      <li><span class="muted small nowrap"><?= h(date('d.m.Y H:i', (int)$ts)) ?></span> <span class="ev-<?= h($what) ?>"><?= h(SEC_EVENT_NO[$what] ?? $what) ?></span> <span class="small"><?= h($txt) ?></span></li>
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
  <select name="status"><?php foreach (['open' => 'Åpne', 'accepted' => 'Godkjente', 'resolved' => 'Løste', 'all' => 'Alle'] as $k => $v): ?><option value="<?= $k ?>" <?= $flt['status'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <select name="sev"><option value="">Alle alvorlighetsgrader</option><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= ($flt['sev'] ?? '') === $s ? 'selected' : '' ?>><?= VULN_SEV_NO[$s] ?></option><?php endforeach; ?></select>
  <select name="src"><option value="">Alle kilder</option><?php foreach (sec_sources(true) as $sid => $s): ?><option value="<?= h($sid) ?>" <?= ($flt['src'] ?? '') === $sid ? 'selected' : '' ?>><?= h($s['label']) ?></option><?php endforeach; ?></select>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">Alle kunder</option><?php foreach ($orgs['customers'] as $cid => $c): ?><option value="<?= h((string)$cid) ?>" <?= ($flt['customer'] ?? '') === (string)$cid ? 'selected' : '' ?>><?= h($c['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <?php if ($orgs['sites']): ?><select name="site"><option value="">Alle lokasjoner</option><?php foreach ($orgs['sites'] as $sid => $s): ?><option value="<?= h((string)$sid) ?>" <?= ($flt['site'] ?? '') === (string)$sid ? 'selected' : '' ?>><?= h($s['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <input name="q" value="<?= h($flt['q'] ?? '') ?>" placeholder="Søk: tittel, CVE, enhet, ansvarlig …">
  <label class="check small"><input type="checkbox" name="kev" value="1" <?= !empty($flt['kev']) ? 'checked' : '' ?>> KEV</label>
  <label class="check small"><input type="checkbox" name="overdue" value="1" <?= !empty($flt['overdue']) ? 'checked' : '' ?>> Over frist</label>
  <button class="btn small primary">Filtrer</button>
  <a class="btn small ghost" href="?t=funn">Nullstill</a>
  <a class="btn small" href="?<?= h($qs) ?>&amp;export=csv">CSV</a>
</form>

<form method="post" class="card" id="bulk"><?= csrf_field() ?><input type="hidden" name="a" value="f_bulk"><input type="hidden" name="qs" value="<?= h($qs) ?>">
  <div class="card-head">
    <h2><?= count($rows) ?> funn<?= count($rows) > $max ? " <span class=\"muted\">– viser de $max viktigste</span>" : '' ?></h2>
  </div>
  <?php if (!$rows): ?><p class="muted small">Ingen funn med dette filteret. 👍</p><?php else: ?>
  <div class="bulk-bar" hidden>
    <span class="small"><b class="bulk-n">0</b> valgt</span>
    <?php if ($flt['status'] !== 'accepted'): ?><?= accept_fields() ?><button class="btn small" name="op" value="accept"><?= icon('check') ?> Godkjenn valgte</button><?= help('Godkjente funn telles ikke lenger, men ligger under status «Godkjente» og vises i rapporten som akseptert risiko. Med varighet blir funnet åpent igjen når tiden går ut.') ?><?php endif; ?>
    <?php if ($flt['status'] !== 'open'): ?><button class="btn small" name="op" value="reopen">Gjenåpne valgte</button><?php endif; ?>
  </div>
  <table class="list admin sec-list findings-tbl tt" data-filter="Filtrer i listen: tittel, CVE, enhet …">
    <thead><tr><th class="nosort"><input type="checkbox" class="bulk-all" title="Velg alle"></th><th>Alvorlighet</th><th>Funn</th><th>Enhet</th><th>Først sett</th><th>Frist</th><th class="r">Risiko <?= help('0–10: alvorlighet, pluss om sårbarheten utnyttes aktivt (CISA KEV), sannsynlighet for utnyttelse (EPSS) og om fristen er passert – justert for hvor kritisk enheten er.') ?></th></tr></thead>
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
        <td class="nowrap" data-v="<?= (int)$x['due'] ?>"><?= $x['status'] === 'resolved' ? '<span class="muted small">løst ' . h(date('d.m', (int)($x['resolved_at'] ?? 0))) . '</span>' : $dueTxt($x) ?></td>
        <td class="r"><span class="risk"><?= h(number_format($x['risk'], 1, ',', '')) ?></span></td>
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
<p><a href="?t=enheter" class="back-link"><?= icon('left') ?> Alle enheter</a></p>
<div class="card agent-head">
  <div class="ah-title">
    <span class="dot <?= $ag ? (agent_online($ag) ? 'up' : 'down') : '' ?>"></span>
    <div>
      <h2><?= h(sec_asset_label($x)) ?> <?= sec_asset_badges($x) ?></h2>
      <div class="muted small"><?= h($x['os'] ?? '') ?><?= !empty($x['os']) ? ' · ' : '' ?>sist sett <?= h($ago($x['last_seen'] ?? 0)) ?> · først sett <?= h(date('d.m.Y', (int)$x['first_seen'])) ?></div>
    </div>
  </div>
  <?php if (!$ag && !empty($x['links']['net'])): ?>
  <p class="flash warn small">Denne enheten er bare sett i nettverksskann. <?= array_intersect(array_column($ports, 'port'), [22, 3389, 445, 5985]) ? 'Den ser ut som en server eller PC – ' : '' ?>med en <a href="?t=agents&amp;add=1">agent</a> får du også pakker, oppdateringer og herding.</p>
  <?php endif; ?>
  <dl class="agent-meta">
    <div><dt>IP</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['ips']))) ?: '–' ?></dd></div>
    <div><dt>Vertsnavn</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['hostnames']))) ?: '–' ?></dd></div>
    <?php if (!empty($x['macs'])): ?><div><dt>MAC</dt><dd class="mono small"><?= h(implode(', ', array_keys((array)$x['macs']))) ?></dd></div><?php endif; ?>
    <div><dt>Kilder</dt><dd><?php foreach ((array)$x['links'] as $s => $ref): ?>
      <?php if ($s === 'agent'): ?><a class="tag" href="?t=agents&amp;id=<?= h($ref) ?>">Agent</a>
      <?php elseif ($s === 'net'): ?><a class="tag" href="?t=net">Skann <?= h($ago($x['seen']['net'] ?? 0)) ?></a>
      <?php else: ?><span class="tag"><?= h($srcLabel($s)) ?></span><?php endif; ?>
    <?php endforeach; ?></dd></div>
    <?php if ($ag): $dd = $x['data']['agent'] ?? []; ?>
    <div><dt>Oppdateringer</dt><dd><?= (int)($dd['updates_security'] ?? 0) ?> sikkerhet · <?= (int)($dd['updates_total'] ?? 0) ?> totalt<?= !empty($dd['reboot']) ? ' · <span class="tag warn">omstart</span>' : '' ?></dd></div>
    <?php endif; ?>
  </dl>
</div>

<div class="sec-cols two">
  <div class="card">
    <h2>Detaljer</h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="asset_save"><input type="hidden" name="t" value="enheter"><input type="hidden" name="asset" value="<?= h($aid) ?>">
      <label>Navn<input name="name" maxlength="80" value="<?= h($x['name'] ?? '') ?>" placeholder="<?= h(sec_asset_label(['name' => ''] + $x)) ?>"></label>
      <label>Hvor kritisk <?= help('Påvirker risikoen på enhetens funn: Lav ×0,7, Normal ×1, Høy ×1,2, Kritisk ×1,4. Sett f.eks. brannmurer, domenekontrollere og servere som eksponeres mot internett til Høy eller Kritisk.') ?><select name="crit"><?php foreach (SEC_CRIT as $k => $v): ?><option value="<?= $k ?>" <?= ($x['crit'] ?? 'normal') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Lokasjon <?= help('Automatisk = lokasjonen som har det mest spesifikke nettet som IP-en ligger i (Innstillinger → Kunder og lokasjoner).') ?><select name="site"><option value="">Automatisk<?= $siteAuto ? ' (' . h($orgs['sites'][$siteAuto]['name']) . ')' : '' ?></option>
        <?php foreach ($orgs['sites'] as $sid => $s): ?><option value="<?= h((string)$sid) ?>" <?= ($x['site'] ?? '') === (string)$sid ? 'selected' : '' ?>><?= h($s['name']) ?><?= !empty($s['customer']) ? ' – ' . h($orgs['customers'][$s['customer']]['name'] ?? '') : '' ?></option><?php endforeach; ?></select></label>
      <label>Merker<input name="tags" maxlength="200" value="<?= h(implode(', ', (array)($x['tags'] ?? []))) ?>" placeholder="prod, dmz, …"></label>
      <label class="wide">Notat<textarea name="note" rows="2" maxlength="1000"><?= h($x['note'] ?? '') ?></textarea></label>
      <div class="wide"><button class="btn primary">Lagre</button> <span class="muted small">«Hvor kritisk» påvirker risikoscoren på funnene.</span></div>
    </form>
  </div>
  <div class="card">
    <div class="card-head"><h2>Åpne porter</h2><?php $ip0 = array_key_first((array)$x['ips']); if ($ip0): ?><a class="small" href="admin.php?p=mon&amp;pick=<?= h(rawurlencode((string)$ip0)) ?>#pick">Overvåk tjenester →</a><?php endif; ?></div>
    <?php $aports = (array)($x['data']['agent']['ports'] ?? []);
    if (!$ports && !$aports): ?><p class="muted small">Ingen data.</p><?php endif; ?>
    <?php if ($ports): ?><p class="small muted">Sett utenfra (skann):</p><div class="port-list"><?php foreach ($ports as $pp): ?><span class="port" title="<?= h(trim($pp['service'] . ' ' . $pp['version'])) ?>"><b><?= (int)$pp['port'] ?></b> <?= h($pp['service']) ?><?= $pp['version'] !== '' ? ' <i>' . h($pp['version']) . '</i>' : '' ?></span><?php endforeach; ?></div><?php endif; ?>
    <?php if ($aports): ?><p class="small muted">Lytter på maskinen (agent):</p><div class="port-list"><?php foreach ($aports as $pt): if (preg_match('/^(127\.|::1$|localhost)/', (string)$pt['address'])) continue; ?><span class="port"><b><?= h($pt['port']) ?></b>/<?= h($pt['proto']) ?> <?= h($pt['process']) ?></span><?php endforeach; ?></div><?php endif; ?>
    <?php if ($ports && $aports):
      $seen = array_map('intval', array_column($ports, 'port'));
      $listen = array_unique(array_map(fn($p) => (int)$p['port'], array_filter($aports, fn($p) => ($p['proto'] ?? '') === 'tcp' && !preg_match('/^(127\.|::1$|localhost)/', (string)$p['address']))));
      $hidden = array_diff($listen, $seen); ?>
      <?php if ($hidden): ?><p class="small muted">Lytter, men ikke nådd av skannet (brannmur eller utenfor de vanligste portene): <span class="mono"><?= h(implode(', ', $hidden)) ?></span></p><?php endif; ?>
    <?php endif; ?>
  </div>
</div>

<div class="card">
  <h2>Funn <span class="muted">– <?= count($openF) ?> åpne av <?= count($fs) ?></span></h2>
  <?php if (!$fs): ?><p class="muted small">Ingen funn. 👍</p><?php else: ?>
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
  <h2>Fjern enheten</h2>
  <p class="muted small">Fjerner enheten og funnene den har fra oversikten. Navn, kritikalitet og notat forsvinner. Dukker maskinen opp igjen i skann eller agentrapport, kommer den tilbake som ny.</p>
  <form method="post" data-confirm="Fjerne <?= h(sec_asset_label($x)) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="asset_delete"><input type="hidden" name="t" value="enheter"><input type="hidden" name="asset" value="<?= h($aid) ?>"><button class="btn danger">Fjern</button></form>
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
    $fSev = isset(VULN_SEV_NO[$_GET['sev'] ?? '']) ? (string)$_GET['sev'] : '';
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
  <input name="q" value="<?= h($q) ?>" placeholder="Søk: navn, IP, OS, merke …">
  <select name="cov"><?php foreach (['' => 'Alle enheter', 'agent' => 'Med agent', 'noagent' => 'Uten agent', 'net' => 'Bare sett i skann', 'findings' => 'Med åpne funn', 'clean' => 'Uten åpne funn'] as $k => $v): ?><option value="<?= $k ?>" <?= $fCov === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <select name="sev"><option value="">Alle alvorlighetsgrader</option><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= $fSev === $s ? 'selected' : '' ?>><?= VULN_SEV_NO[$s] ?><?= $s !== 'critical' ? ' eller høyere' : '' ?></option><?php endforeach; ?></select>
  <?php if ($orgs['sites']): ?><select name="site"><option value="">Alle lokasjoner</option><?php foreach ($orgs['sites'] as $sid => $sx): ?><option value="<?= h((string)$sid) ?>" <?= $fSite === (string)$sid ? 'selected' : '' ?>><?= h($sx['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">Alle kunder</option><?php foreach ($orgs['customers'] as $cid => $c): ?><option value="<?= h((string)$cid) ?>" <?= $fCust === (string)$cid ? 'selected' : '' ?>><?= h($c['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <button class="btn small primary">Filtrer</button>
  <?php if ($q !== '' || $fCov !== '' || $fSev !== '' || $fSite !== '' || $fCust !== ''): ?><a class="btn small ghost" href="?t=enheter">Nullstill</a><?php endif; ?>
</form>
<div class="card">
  <h2>Enheter <span class="muted">– <?= count($list) ?> · satt sammen fra skann og agenter (samme IP, MAC eller vertsnavn = samme maskin)</span></h2>
  <?php if (!$list): ?><p class="muted small">Ingen enheter ennå. De dukker opp etter første skanning eller agentrapport.</p><?php else: ?>
  <table class="list admin sec-list tt">
    <thead><tr><th>Enhet</th><th>IP</th><th>OS</th><th>Kilder</th><?= $orgs['sites'] ? '<th>Lokasjon</th>' : '' ?><th>Åpne funn</th><th>Sist sett</th></tr></thead>
    <tbody>
    <?php foreach ($list as $aid => $x): $sid = sec_asset_site($x); ?>
      <tr><td><a href="?t=enheter&amp;a=<?= h($aid) ?>"><strong><?= h(sec_asset_label($x)) ?></strong></a> <?= ($x['crit'] ?? 'normal') !== 'normal' ? '<span class="tag crit-' . h($x['crit']) . '">' . h(SEC_CRIT[$x['crit']]) . '</span>' : '' ?>
          <?php foreach ((array)$x['tags'] as $tg): ?><span class="tag"><?= h($tg) ?></span><?php endforeach; ?></td>
        <td class="mono small" data-v="<?= h(sprintf('%010u', ip2long((string)array_key_first((array)$x['ips'])) ?: 0)) ?>"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></td>
        <td class="small"><?= h(str_cut((string)($x['os'] ?? ''), 40)) ?></td>
        <td class="nowrap" data-v="<?= (!empty($x['agent_id']) ? 2 : 0) + (!empty($x['links']['net']) ? 1 : 0) ?>"><?= sec_asset_badges($x) ?></td>
        <?= $orgs['sites'] ? '<td class="small">' . h($orgs['sites'][$sid]['name'] ?? '') . '</td>' : '' ?>
        <td class="nowrap" data-v="<?= $rank($aid)[0] * 10000 + $rank($aid)[1] ?>"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (empty($cnt[$aid][$s])) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$cnt[$aid][$s] ?></b> <?= VULN_SEV_NO[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">Ingen</span>' ?></td>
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
  <select name="days"><?php foreach ([7 => 'Siste uke', 30 => 'Siste 30 dager', 90 => 'Siste kvartal', 365 => 'Siste år'] as $k => $v): ?><option value="<?= $k ?>" <?= $days === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select>
  <?php if ($orgs['customers']): ?><select name="customer"><option value="">Alle kunder</option><?php foreach ($orgs['customers'] as $cid => $cc): ?><option value="<?= h((string)$cid) ?>" <?= $fCust === (string)$cid ? 'selected' : '' ?>><?= h($cc['name']) ?></option><?php endforeach; ?></select><?php endif; ?>
  <button class="btn small primary">Vis</button>
  <button type="button" class="btn small" data-print>Skriv ut / PDF</button>
  <a class="btn small" href="?t=funn&amp;status=all<?= $fCust !== '' ? '&amp;customer=' . h($fCust) : '' ?>&amp;export=csv">CSV (alle funn)</a>
</form>

<article class="card report">
  <header class="rp-head">
    <div><h2>Sikkerhetsrapport<?= $fCust !== '' ? ' – ' . h($orgs['customers'][$fCust]['name']) : '' ?></h2>
      <div class="muted small"><?= h(date('d.m.Y', $since)) ?> – <?= h(date('d.m.Y')) ?> · <?= count($scopeAssets) ?> enheter · kilder: <?= h(implode(', ', array_map(fn($s) => $s['label'], $srcs))) ?></div></div>
    <div class="sec-score grade-<?= h($sc['grade']) ?>"><div class="ss-grade"><?= h($sc['grade']) ?></div><div class="ss-num"><?= (int)$sc['score'] ?><small>/100</small></div></div>
  </header>
  <h3>Sammendrag</h3>
  <p><?= array_sum($c) ? 'Det er <strong>' . array_sum($c) . ' åpne funn</strong>: ' . h(implode(', ', array_filter(array_map(fn($s) => $c[$s] ? $c[$s] . ' ' . mb_strtolower(VULN_SEV_NO[$s]) : '', VULN_SEVERITIES)))) . '.' : 'Ingen åpne funn.' ?>
    <?= $kev ? " <strong>$kev</strong> gjelder sårbarheter som utnyttes aktivt (CISA KEV)." : '' ?>
    <?= $over ? " <strong>$over</strong> er over fristen." : '' ?>
    I perioden kom det <?= count($evNew) ?> nye funn, og <?= count($evRes) ?> ble løst. <?= count($accd) ?> funn er godkjent som akseptert risiko.</p>
  <div class="sev-tiles">
    <?php foreach (VULN_SEVERITIES as $s): ?><div class="sev-tile sev-<?= $s ?>"><b><?= $c[$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></div><?php endforeach; ?>
    <div class="sev-tile"><b><?= $kev ?></b><span>KEV</span></div><div class="sev-tile"><b><?= $over ?></b><span>Over frist</span></div>
    <div class="sev-tile"><b><?= count($evNew) ? '+' . count($evNew) : '0' ?></b><span>Nye</span></div><div class="sev-tile"><b><?= count($evRes) ? '−' . count($evRes) : '0' ?></b><span>Løst</span></div>
  </div>
  <?php if ($fCust === ''): ?><h3>Utvikling</h3><?= sec_trend_svg($trend, min($days, 365)) ?><?php endif; ?>
  <h3>Viktigste åpne funn</h3>
  <?php if (!$open): ?><p class="muted small">Ingen.</p><?php else: ?>
  <table class="list admin"><thead><tr><th>Alvorlighet</th><th>Funn</th><th>Enhet</th><th>Frist</th><th>Ansvarlig</th></tr></thead><tbody>
  <?php foreach (array_slice($open, 0, 25) as $x): ?>
    <tr><td><?= $sevPill($x['severity']) ?></td><td class="small"><?= h($x['title']) ?> <?= $kevTag($x) ?><?= $x['fix'] !== '' ? '<div class="muted">' . h(str_cut($x['fix'], 160)) . '</div>' : '' ?></td>
      <td class="small"><?= h($x['asset_name']) ?></td><td class="small nowrap"><?= h(date('d.m.Y', $x['due'])) ?><?= $x['overdue'] ? ' <span class="bad">!</span>' : '' ?></td><td class="small"><?= h($x['owner']) ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php if (count($open) > 25): ?><p class="muted small">+ <?= count($open) - 25 ?> til – se CSV.</p><?php endif; ?>
  <?php endif; ?>
  <h3>Enheter</h3>
  <table class="list admin"><thead><tr><th>Enhet</th><th>IP</th><th>Agent</th><th>Åpne funn</th></tr></thead><tbody>
  <?php $cnt = []; foreach ($open as $x) if ($x['asset']) $cnt[$x['asset']][$x['severity']] = ($cnt[$x['asset']][$x['severity']] ?? 0) + 1;
  foreach ($scopeAssets as $aid => $x): ?>
    <tr><td class="small"><?= h(sec_asset_label($x)) ?></td><td class="mono small"><?= h(implode(', ', array_slice(array_keys((array)$x['ips']), 0, 2))) ?></td><td class="small"><?= !empty($x['agent_id']) ? 'ja' : '–' ?></td>
      <td class="small"><?= h(implode(', ', array_filter(array_map(fn($s) => !empty($cnt[$aid][$s]) ? $cnt[$aid][$s] . ' ' . mb_strtolower(VULN_SEV_NO[$s]) : '', VULN_SEVERITIES))) ?: '–') ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php if ($accd): ?>
  <h3>Akseptert risiko</h3>
  <table class="list admin"><thead><tr><th>Funn</th><th>Enhet</th><th>Begrunnelse</th><th>Gjelder til</th></tr></thead><tbody>
  <?php foreach ($accd as $x): ?>
    <tr><td class="small"><?= $sevPill($x['severity']) ?> <?= h($x['title']) ?></td><td class="small"><?= h($x['asset_name']) ?></td>
      <td class="small"><?= h(SEC_REASONS[$x['acc']['reason'] ?? 'risk'] ?? '') ?><?= ($x['acc']['note'] ?? '') !== '' ? ': ' . h($x['acc']['note']) : '' ?></td>
      <td class="small nowrap"><?= !empty($x['acc']['until']) ? h(date('d.m.Y', (int)$x['acc']['until'])) : 'uten utløp' ?></td></tr>
  <?php endforeach; ?>
  </tbody></table>
  <?php endif; ?>
  <p class="muted small">Laget <?= h(date('d.m.Y H:i')) ?> av <?= h(site_title()) ?>.</p>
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
    <h2>Frister <?= help('Dager fra funnet ble oppdaget til det bør være løst. Funn som er åpne etter fristen, vises som «over frist», teller mer i scoren og løftes opp i listene.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="sla_save"><input type="hidden" name="t" value="innst">
      <?php foreach (VULN_SEVERITIES as $s): ?><label><?= VULN_SEV_NO[$s] ?><input type="number" name="sla[<?= $s ?>]" min="1" max="730" value="<?= (int)$ss['sla'][$s] ?>"></label><?php endforeach; ?>
      <div class="wide form-actions"><button class="btn primary">Lagre</button> <span class="muted small">Står sårbarheten i CISA KEV, gjelder KEV-fristen hvis den er kortere.</span></div>
    </form>
  </div>

  <div class="card">
    <h2>Prioritering <?= help('KEV og EPSS gjør at sårbarheter som faktisk blir utnyttet, kommer øverst. Hentes av timen-jobben.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="feeds_save"><input type="hidden" name="t" value="innst">
      <label class="check wide"><input type="checkbox" name="kev" <?= $ss['feeds']['kev'] ? 'checked' : '' ?>> <span><strong>CISA KEV</strong> – liste over sårbarheter som utnyttes aktivt. Hentes daglig fra cisa.gov.
        <span class="muted small">Status: <?= !empty($kevMeta['fetched']) ? count((array)$kevMeta['cves']) . ' CVE-er, hentet ' . h($ago((int)$kevMeta['fetched'])) : 'ikke hentet' ?></span></span></label>
      <label class="check wide"><input type="checkbox" name="epss" <?= $ss['feeds']['epss'] ? 'checked' : '' ?>> <span><strong>EPSS</strong> – sannsynlighet for at en CVE utnyttes de neste 30 dagene (FIRST). Bare CVE-numrene dine sendes, ingen andre data.
        <span class="muted small">Status: <?= !empty($epssMeta['fetched']) ? count((array)$epssMeta['cves']) . ' CVE-er, oppdatert ' . h($ago((int)$epssMeta['fetched'])) : 'ikke hentet' ?></span></span></label>
      <div class="wide form-actions"><button class="btn primary">Lagre</button>
        <button class="btn small" form="f-feeds-now">Hent nå</button> <button class="btn small" form="f-sync">Synk alle kilder</button> <?= help('Hent nå: henter KEV og EPSS med en gang. Synk: leser inn siste skann og alle agentrapporter på nytt – skjer ellers av seg selv når det er nye data.') ?></div>
    </form>
    <p class="muted small card-foot">Risiko (0–10) = alvorlighet + KEV + EPSS + over frist, justert for hvor kritisk enheten er. Sist synket <?= h($ago((int)($state['synced'] ?? 0))) ?>.</p>
  </div>
</div>
<div class="sec-col">
  <div class="card">
    <h2>Varsling <?= help('Teams: lag en Workflow «Post to a channel when a webhook request is received» og lim inn adressen. Slack: Incoming Webhook. Varsler sendes samlet én gang i timen fra linkportal-sec.timer. Webhook-adressen lagres bare på serveren.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="notify_save"><input type="hidden" name="t" value="innst">
      <label class="wide">Webhook-adresse<input name="url" class="mono" value="<?= h($ss['notify']['url']) ?>" placeholder="https://… (Teams Workflows, Slack eller egen)"></label>
      <label>Type<select name="type"><?php foreach (['teams' => 'Microsoft Teams (Workflows)', 'slack' => 'Slack', 'json' => 'Generisk JSON'] as $k => $v): ?><option value="<?= $k ?>" <?= $ss['notify']['type'] === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Varsle om nye funn fra<select name="min_sev"><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= $ss['notify']['min_sev'] === $s ? 'selected' : '' ?>><?= VULN_SEV_NO[$s] ?> og over</option><?php endforeach; ?></select></label>
      <label>Daglig oppsummering kl.<select name="digest_hour"><option value="">Av</option><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (string)$ss['notify']['digest_hour'] === (string)$hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
      <label>Agent borte i (timer, 0 = av)<input type="number" name="offline_hours" min="0" max="720" value="<?= (int)$ss['notify']['offline_hours'] ?>"></label>
      <label class="check wide"><input type="checkbox" name="kev" <?= !empty($ss['notify']['kev']) ? 'checked' : '' ?>> Varsle alltid om sårbarheter som utnyttes aktivt (KEV), uansett alvorlighet</label>
      <div class="wide form-actions"><button class="btn primary">Lagre</button><?php if ($ss['notify']['url'] !== ''): ?> <button class="btn small" form="f-notify-test">Send testvarsel</button><?php endif; ?></div>
    </form>
  </div>

  <div class="card">
    <h2>Kilder <?= help('Alt som finner sårbarheter, kobles inn som en kilde i sources/ og havner i samme funndatabase, med samme frister, godkjenning, varsling og rapport. Se sources/README.md for hvordan en ny kilde (f.eks. UniFi) legges til.') ?></h2>
    <table class="list admin kv"><tbody>
      <?php foreach (sec_sources(true) as $sid => $sx): $on = ($sx['enabled'])(); $stt = $on ? ($sx['status'])() : []; ?>
      <tr><td class="nowrap"><span class="dot <?= $on ? 'up' : '' ?>"></span> <strong><?= h($sx['label']) ?></strong></td>
        <td class="small muted"><?= $on ? h($stt['text'] ?? 'i bruk') : 'ikke satt opp' ?></td>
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
  <div class="card-head"><h2>Kunder og lokasjoner <?= help('Valgfritt. Gir filtrering og rapport per kunde. En kunde kan ha flere lokasjoner, og en lokasjon flere nett. Enheter knyttes automatisk til lokasjonen med det mest spesifikke nettet som IP-en ligger i, eller manuelt på enheten.') ?></h2></div>
  <div class="org-grid">
    <div>
      <h3>Kunder</h3>
      <?php if (!$orgs['customers']): ?><p class="muted small">Ingen kunder ennå.</p><?php else: ?>
      <ul class="org-list">
        <?php foreach ($orgs['customers'] as $cid => $cc): $n = count(array_filter($orgs['sites'], fn($x) => ($x['customer'] ?? '') === (string)$cid)); ?>
        <li><span><strong><?= h($cc['name']) ?></strong> <span class="muted small"><?= $n ?> lokasjon<?= $n === 1 ? '' : 'er' ?></span></span>
          <form method="post" class="inline" data-confirm="Fjerne <?= h($cc['name']) ?>? Lokasjonene beholdes, men mister kunden."><?= csrf_field() ?><input type="hidden" name="a" value="customer_delete"><input type="hidden" name="t" value="innst"><input type="hidden" name="cid" value="<?= h((string)$cid) ?>"><button class="btn small ghost icon-btn" title="Fjern kunden">✕</button></form></li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
      <form method="post" class="row-form"><?= csrf_field() ?><input type="hidden" name="a" value="customer_add"><input type="hidden" name="t" value="innst">
        <input name="name" maxlength="80" placeholder="Ny kunde" required><button class="btn small">Legg til</button></form>
    </div>
    <div>
      <h3>Lokasjoner</h3>
      <?php if (!$orgs['sites']): ?><p class="muted small">Ingen lokasjoner ennå.</p><?php else: ?>
      <table class="list admin">
        <thead><tr><th>Lokasjon</th><th>Kunde</th><th>Nett</th><th class="r">Enheter</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($orgs['sites'] as $sid => $sx): ?>
          <tr class="<?= $editSid === (string)$sid ? 'sel' : '' ?>"><td><strong><?= h($sx['name']) ?></strong></td>
            <td class="small"><?= h($orgs['customers'][$sx['customer'] ?? '']['name'] ?? '–') ?></td>
            <td class="mono small"><?= h(implode(', ', (array)$sx['cidrs'])) ?: '–' ?></td>
            <td class="r small"><?= (int)($siteCount[$sid] ?? 0) ?></td>
            <td class="r nowrap"><a class="btn small ghost" href="?t=innst&amp;site=<?= h((string)$sid) ?>#lok">Endre</a>
              <form method="post" class="inline" data-confirm="Fjerne lokasjonen <?= h($sx['name']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="site_delete"><input type="hidden" name="t" value="innst"><input type="hidden" name="sid" value="<?= h((string)$sid) ?>"><button class="btn small ghost danger-t">Fjern</button></form></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
      <form method="post" class="site-edit"><?= csrf_field() ?><input type="hidden" name="a" value="<?= $editSite ? 'site_save' : 'site_add' ?>"><input type="hidden" name="t" value="innst"><?= $editSite ? '<input type="hidden" name="sid" value="' . h($editSid) . '">' : '' ?>
        <h4><?= $editSite ? 'Endre ' . h($editSite['name']) : 'Ny lokasjon' ?></h4>
        <div class="site-row">
          <label>Navn<input name="name" maxlength="80" required value="<?= h($editSite['name'] ?? '') ?>" placeholder="Hovedkontor"></label>
          <label>Kunde<select name="customer"><option value="">–</option><?php foreach ($orgs['customers'] as $cid => $cc): ?><option value="<?= h((string)$cid) ?>" <?= ($editSite['customer'] ?? '') === (string)$cid ? 'selected' : '' ?>><?= h($cc['name']) ?></option><?php endforeach; ?></select></label>
          <label class="grow">Nett <span class="muted">(kommaseparert)</span><input name="cidrs" class="mono" value="<?= h(implode(', ', (array)($editSite['cidrs'] ?? []))) ?>" placeholder="10.10.0.0/16, 192.168.50.0/24"></label>
          <div class="site-btns"><button class="btn primary"><?= $editSite ? 'Lagre' : 'Legg til' ?></button><?php if ($editSite): ?> <a class="btn ghost" href="?t=innst#lok">Avbryt</a><?php endif; ?></div>
        </div>
      </form>
    </div>
  </div>
</div>
<?php endif;
page_foot();
