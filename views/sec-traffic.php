<?php
// Sikkerhet › Webtrafikk: alle nettsidene, én nettside, og én adresse (inkluderes fra security.php). Dataene er i webtraffic.php.
declare(strict_types=1);

$wNow = time(); $wAg = agents_conf()['agents']; $wHave = is_file(data_file(WT_DB));
$nf = fn($n) => number_format((float)$n, 0, '', ' ');
$pc = fn($a, $b) => $b > 0 ? ($a * 100 / $b >= 10 || $a == 0 ? round($a * 100 / $b) : max(.1, round($a * 100 / $b, 1))) . '%' : '–';
$short = fn($n) => $n >= 1e6 ? round($n / 1e6, 1) . ' M' : ($n >= 1e4 ? round($n / 1e3) . ' k' : number_format((float)$n, 0, '', ' '));
$bytes = fn($b) => $b > 0 ? health_size($b / 1024) : '–';
$cc = function (string $c): string { return '<span class="wt-fl" aria-hidden="true">' . geo_flag($c) . '</span> ' . h(geo_name($c)); };

// Tidsrommet: siste time/døgn/uke/måned, eller én bestemt dag (d) eller time (h) fra kurven
$R = ['1h' => 'Hour', '24h' => '24 hours', '7d' => '7 days', '30d' => '30 days']; $r = isset($R[$_GET['r'] ?? '']) ? $_GET['r'] : '24h';
$today = (int)strtotime('today'); $gh = (int)($_GET['h'] ?? 0); $gd = (int)($_GET['d'] ?? 0); $tq = ['r' => $r];
if ($gh > $wNow - WT_SUM_DAYS * 86400 && $gh <= $wNow) { $from = $gh - $gh % 3600; $to = $from + 3600; $step = $from > $wNow - WT_MIN_KEEP ? 60 : 3600; $lbl = date('d.m H:i', $from) . '–' . date('H:i', $to); $tq['h'] = $from; $next = ''; }
elseif ($gd > $wNow - WT_SUM_DAYS * 86400 && $gd <= $wNow) { $from = (int)strtotime('today', $gd); $to = $from + 86400; $step = 3600; $lbl = date('d.m.Y', $from); $tq['d'] = $from; $next = 'h'; }
elseif ($r === '1h') { $to = $wNow - $wNow % 60; $from = $to - 3600; $step = 60; $lbl = 'last hour'; $next = ''; }
elseif ($r === '24h') { $to = $wNow - $wNow % 900 + 900; $from = $to - 86400; $step = 900; $lbl = 'last 24 hours'; $next = 'h'; }
else { $n = $r === '7d' ? 7 : 30; $from = $today - ($n - 1) * 86400; $to = $today + 86400; $step = $r === '7d' ? 7200 : 28800; $lbl = "last $n days"; $next = 'd'; }
$src = $step < 3600 ? 'mi' : 'hr'; $hf = $from - $from % 3600;   // adresser og sider er lagret per time
$gip = filter_var($_GET['ip'] ?? '', FILTER_VALIDATE_IP) ?: ''; $gcc = preg_match('/^([A-Z]{2}|LAN|-)$/', (string)($_GET['cc'] ?? '')) ? $_GET['cc'] : '';
$gc = in_array($_GET['c'] ?? '', ['4', '5'], true) || preg_match('/^[1-5]\d\d$/', (string)($_GET['c'] ?? '')) ? (string)$_GET['c'] : ''; $gk = isset(WT_KINDS[$_GET['k'] ?? '']) || ($_GET['k'] ?? '') === 'all' ? $_GET['k'] : ''; $gp = str_cut((string)($_GET['p'] ?? ''), 160);

$sites = $wHave ? array_column(wt_all('SELECT * FROM site'), null, 'id') : []; $live = [];
foreach ($wAg as $id => $a) foreach (wt_state((string)$id)['sites'] as $sid => $x) $live[$sid] = $x;
$sid = isset($sites[$_GET['site'] ?? '']) ? $_GET['site'] : '';
$url = function (array $q = [], bool $time = true) use ($sid, $tq): string { $q += ($sid !== '' ? ['site' => $sid] : []) + ($time ? $tq : []); return '?' . h(http_build_query(['t' => 'traffic'] + array_filter($q, fn($v) => $v !== ''))); };
$stat = function (string $id) use ($sites, $live, $wAg): string {
    $s = $sites[$id]; $a = $wAg[$s['agent']] ?? null; if (!$a || !wt_want($a) || $s['seen'] < time() - 1800) return 'off';
    $p = array_filter($live[$id]['p'] ?? [], fn($p) => !isset($a['mute']["web:$id:{$p['k']}"])); $st = $live[$id]['st'] ?? 'quiet';
    return !$p && !in_array($st, ['ok', 'quiet'], true) ? ($s['last'] > time() - 3600 ? 'ok' : 'quiet') : $st;
};
$rangeNav = function () use ($R, $r, $tq, $url, $lbl): void {
    $zoom = isset($tq['h']) || isset($tq['d']); echo '<div class="wt-bar"><nav class="seg subnav" aria-label="Period">';
    foreach ($R as $k => $l) echo '<a href="' . $url(['r' => $k], false) . '"' . (!$zoom && $k === $r ? ' class="on"' : '') . '>' . h($l) . '</a>';
    echo '</nav>' . ($zoom ? '<span class="tag">' . h($lbl) . '</span>' . (isset($tq['h']) ? '<a class="small" href="' . $url(['r' => $r, 'd' => (int)strtotime('today', $tq['h'])], false) . '">Whole day</a>' : '') : '') . '</div>';
};
/** Stolper med feil nederst, så de kan sammenlignes. Hver stolpe er en lenke inn i tiden. */
$chart = function (string $where, array $par) use ($src, $from, $to, $step, $next, $url, $nf): void {
    $b = []; foreach (wt_all("SELECT (t - $from) / $step i, sum(h) h, sum(e4) e4, sum(e5) e5 FROM $src WHERE $where AND t >= ? AND t < ? GROUP BY i", [...$par, $from, $to]) as $x) $b[(int)$x['i']] = $x;
    $n = max(1, intdiv($to - $from, $step)); $mx = $b ? max(1, max(array_column($b, 'h'))) : 1; $w = 1000 / $n; $f = fn($v) => number_format($v, 2, '.', '');
    $day = $to - $from > 90000; $fmt = $day ? 'd.m H:i' : 'H:i'; $per = $step === 60 ? 'minute' : ($step < 3600 ? $step / 60 . ' minutes' : ($step === 3600 ? 'hour' : $step / 3600 . ' hours'));
    echo '<div class="wt-ch" data-wt-chart><div class="wt-lg small"><span class="ok">Answered</span><span class="e4">4xx</span><span class="e5">5xx</span><span class="wt-read muted" aria-live="off">requests per ' . $per . ', highest ' . $nf($mx) . '</span></div>';
    if (!$b) { echo '<p class="muted small wt-none">No requests in this period.</p></div>'; return; }
    echo '<svg viewBox="0 0 1000 200" preserveAspectRatio="none" role="img" aria-label="Requests over time"><path class="gr" d="M0 50H1000M0 100H1000M0 150H1000"/>';
    for ($i = 0; $i < $n; $i++) {
        $t = $from + $i * $step; $x = $b[$i] ?? ['h' => 0, 'e4' => 0, 'e5' => 0]; if ($t > time()) break;
        $tip = date($fmt, $t) . ($step > 60 ? '–' . date('H:i', $t + $step) : '') . ': ' . $nf($x['h']) . ' requests' . ($x['e4'] ? ', ' . $nf($x['e4']) . ' × 4xx' : '') . ($x['e5'] ? ', ' . $nf($x['e5']) . ' × 5xx' : '');
        $o = ''; $y = 200.0;
        foreach (['e5' => (int)$x['e5'], 'e4' => (int)$x['e4'], 'ok' => $x['h'] - $x['e4'] - $x['e5']] as $k => $v) if ($v > 0) { $hh = max(1.5, $v / $mx * 196); $y -= $hh; $o .= '<rect class="' . $k . '" x="' . $f($i * $w + $w * .12) . '" y="' . $f(max(0, $y)) . '" width="' . $f($w * .76) . '" height="' . $f($hh) . '"/>'; }
        $o .= '<rect class="hit" x="' . $f($i * $w) . '" y="0" width="' . $f($w) . '" height="200" data-tip="' . h($tip) . '"><title>' . h($tip) . '</title></rect>';
        echo $next !== '' && $x['h'] ? '<a href="' . $url(['r' => $_GET['r'] ?? '24h', $next => $next === 'h' ? $t - $t % 3600 : $t], false) . '">' . $o . '</a>' : $o;
    }
    echo '</svg><div class="wt-ax small muted">'; for ($i = 0; $i <= 4; $i++) echo '<span>' . date($day ? 'd.m' : 'H:i', $from + (int)(($to - $from) * $i / 4)) . '</span>'; echo '</div></div>';
};
/** Liste med stolper. $rows = [[html, tall, lenke, tillegg, klasse], …] */
$bars = function (array $rows, int $sum, string $empty = 'Nothing in this period.') use ($nf, $pc): void {
    if (!$rows) { echo '<p class="muted small">' . h($empty) . '</p>'; return; }
    $mx = max(1, max(array_column($rows, 1))); echo '<div class="wt-l">';
    foreach ($rows as [$l, $n, $u, $x, $c]) echo ($u !== '' ? '<a href="' . $u . '"' : '<div') . ' class="wt-r ' . $c . '"><span class="nm">' . $l . ($x !== '' ? '<small class="muted">' . $x . '</small>' : '') . '</span><b>' . $nf($n) . '</b><span class="muted small">' . $pc($n, $sum) . '</span>' . ops_meter($n * 100 / $mx, $c) . ($u !== '' ? '</a>' : '</div>');
    echo '</div>';
};
$map = function (array $g) use ($url, $nf, $pc): void {   // $g = land => treff
    $w = geo_world(); $sum = array_sum($g); $k = array_diff_key($g, ['' => 1, 'LAN' => 1]); $mx = $k ? max($k) : 1;
    echo '<svg class="wt-map" viewBox="20 22 960 420" role="img" aria-label="Requests by country">';
    foreach ($w['map'] as $c => $d) {
        $n = (int)($g[$c] ?? 0); $p = '<path' . ($n ? ' class="m' . max(1, (int)ceil(5 * log(1 + $n) / log(1 + $mx))) . '"' : '') . ' d="' . $d . '"><title>' . h(geo_name($c) . ($n ? ': ' . $nf($n) . ' (' . $pc($n, $sum) . ')' : '')) . '</title></path>';
        echo $n ? '<a href="' . $url(['cc' => $c]) . '#addresses">' . $p . '</a>' : $p;
    }
    echo '</svg>';
};
$geoCard = function (string $where, array $par) use ($hf, $to, $map, $bars, $cc, $url, $gcc): void {
    $g = array_map('intval', array_column(wt_all("SELECT k, sum(h) h FROM geo WHERE $where AND t >= ? AND t < ? GROUP BY k ORDER BY h DESC", [...$par, $hf, $to]), 'h', 'k')); $sum = array_sum($g);
    $at = array_column(wt_all("SELECT k, sum(a) a FROM geo WHERE $where AND t >= ? AND t < ? GROUP BY k", [...$par, $hf, $to]), 'a', 'k'); ?>
<div class="card" id="countries"><h2>Where from <?= help("Country is looked up in a database on the portal. Nothing is sent out.\nVPN, Tor and cloud services hide where people really are, so “the Netherlands” may just be a rented server there.\nIf you use Cloudflare or another proxy, the web server must log the real address; otherwise you see the proxy.") ?></h2>
  <?php if (!geo_ready()): ?><p class="flash warn small">The country database is not downloaded yet<?= geo_status()['error'] !== '' ? ': ' . h(geo_status()['error']) : '. It comes within an hour, or use Download now under Machines on the Web traffic page' ?>.</p><?php endif; ?>
  <?php $map($g); $rows = []; $sel = $gcc === '-' ? '' : $gcc; foreach ($g as $c => $n) $rows[] = [$cc((string)$c), $n, $url(['cc' => $c === '' ? '-' : $c]) . '#addresses', !empty($at[$c]) ? number_format($at[$c], 0, '', ' ') . ' attack sign' . ($at[$c] > 1 ? 's' : '') : '', $gcc !== '' && $sel === (string)$c ? 'sel' : ''];
  $bars(array_slice($rows, 0, 10), $sum);
  if (count($rows) > 10): ?><details class="ops-hist"<?= $gcc !== '' && !in_array($sel, array_map('strval', array_keys(array_slice($g, 0, 10, true))), true) ? ' open' : '' ?>><summary><?= count($rows) - 10 ?> more countries</summary><?php $bars(array_slice($rows, 10, 100), $sum); ?></details><?php endif; ?>
  <p class="wt-src small"><a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a></p>
</div>
<?php };
/** Hva som skjedde: adresse, side og kode i 10-minutters biter */
$det = function (string $where, array $par, string $title, string $help) use ($hf, $from, $to, $url, $cc, $nf, $gip, $sites, $sid): void {
    $max = isset($_GET['all']) ? 300 : 25;
    $l = wt_all("SELECT * FROM det WHERE $where AND t >= ? AND t < ? ORDER BY t DESC, k <> '' DESC, h DESC LIMIT " . ($max + 1), [...$par, $to - $from <= 3600 ? $from - $from % 600 : $hf, $to]); $more = count($l) > $max; $l = array_slice($l, 0, $max); $gs = []; ?>
<div class="card" id="details"><h2><?= $title ?> <?= help($help) ?></h2>
  <?php if (!$l): ?><p class="muted small">Nothing in this period.</p><?php else: ?>
  <table class="list admin wt-det"><thead><tr><th>Time</th><?php if ($gip === ''): ?><th>Address</th><?php endif; ?><th>Request</th><th>Answer</th><th class="num">Times</th></tr></thead><tbody>
  <?php foreach ($l as $x): $c = $gs[$x['ip']] ??= geo_ip($x['ip'])['cc']; ?>
    <tr><td class="nowrap muted small"><?= date('d.m H:i', (int)$x['t']) ?></td><?php if ($gip === ''): ?><td><a class="mono" href="<?= $url(['ip' => $x['ip']]) ?>"><?= h($x['ip']) ?></a> <span class="small"><?= $cc($c) ?></span></td><?php endif; ?>
      <td><?= $sid === '' ? '<span class="muted small">' . h($sites[$x['site']]['label'] ?? '') . '</span> ' : '' ?><span class="mono"><?= h($x['m'] . ' ' . $x['p']) ?></span><?= $x['k'] !== '' ? ' <span class="tag ' . (WT_KINDS[$x['k']][1] === 'dn' ? 'gone' : 'warn') . '">' . h(WT_KINDS[$x['k']][0]) . '</span>' : '' ?></td>
      <td><span class="wt-c c<?= intdiv((int)$x['c'], 100) ?>"><?= (int)$x['c'] ?></span></td><td class="num"><?= $nf($x['h']) ?></td></tr>
  <?php endforeach; ?></tbody></table>
  <?php if ($more && $max < 300): ?><p><a class="btn small" href="<?= $url(array_intersect_key($_GET, ['c' => 1, 'k' => 1, 'p' => 1, 'ip' => 1]) + ['all' => 1]) ?>#details">Show more</a></p>
  <?php elseif ($more): ?><p class="muted small">Only the newest 300 rows are shown. Choose a shorter period to see the rest.</p><?php endif; endif; ?>
</div>
<?php };
const WT_DET_HELP = "Grouped in 10-minute parts. All errors and attack signs are included as long as there are not extremely many; of ordinary requests only the most common are listed, so this is not a complete log.\nEverything after “?” is cut on the server and never sent to the portal. A * replaces parts that look like keys or e-mail addresses.";

// =====================================================================
if ($gip !== ''):   // én adresse
    $g = geo_ip($gip); $par = $sid !== '' ? [$sid, $gip] : [$gip]; $wh = ($sid !== '' ? 'site = ? AND ' : '') . 'ip = ?';
    $s = $wHave ? wt_one("SELECT total(h) h, total(e4) e4, total(e5) e5, total(b) b, total(a) a, max(pk) pk, min(t) f, max(t) l FROM ip WHERE $wh AND t >= ? AND t < ?", [...$par, $hf, $to]) : ['h' => 0]; ?>
<p class="back-row"><a href="<?= $url() ?>#addresses" class="back-link"><svg class="i"><use href="#i-left"/></svg> <?= $sid !== '' ? h($sites[$sid]['label']) : 'Web traffic' ?></a></p>
<div class="card"><h2 class="mono"><?= h($gip) ?></h2>
  <p><?= $cc($g['cc']) ?><?= $g['asn'] ? ' · ' . h($g['org']) . ' <span class="muted small">AS' . (int)$g['asn'] . '</span>' : '' ?></p>
  <?php $rangeNav(); ?>
  <?php if ($s['h']): ?><div class="wt-t"><div><b><?= $nf($s['h']) ?></b><span>Requests</span></div><div><b><?= $nf($s['pk']) ?></b><span>Most in a minute</span></div><div><b><?= $pc($s['e4'] + $s['e5'], $s['h']) ?></b><span>Errors</span></div><div><b><?= $nf($s['a']) ?></b><span>Attack signs</span></div><div><b><?= $bytes($s['b']) ?></b><span>Data</span></div></div>
  <p class="muted small">First seen <?= date('d.m H', (int)$s['f']) ?>:00, last seen <?= date('d.m H', (int)$s['l']) ?>:00 in this period. The portal does not block anything; do that in the firewall.</p><?php endif; ?>
  <?php if ($sid !== ''): ?><p class="small"><a href="?<?= h(http_build_query(['t' => 'traffic', 'ip' => $gip] + $tq)) ?>">Show on all websites</a></p><?php endif; ?>
</div>
<?php if ($wHave) $det($wh, $par, 'What it did', WT_DET_HELP); ?>
<p class="wt-src small"><a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a></p>
<?php
// =====================================================================
elseif ($sid !== ''):   // én nettside
    $s = $sites[$sid]; $a = ($wAg[$s['agent']] ?? []) + ['id' => $s['agent']]; $st = $stat($sid); $day = $wNow - $wNow % 3600 - wt_days() * 86400;
    $x = wt_one("SELECT total(h) h, total(e4) e4, total(nf) nf, total(e5) e5, total(b) b, total(ms) ms, total(mn) mn, total(a) a, total(r) r FROM $src WHERE site = ? AND t >= ? AND t < ?", [$sid, $from, $to]);
    $u = wt_one("SELECT count(DISTINCT ip) n, max(ip = '*') m FROM ip WHERE site = ? AND t >= ? AND t < ?", [$sid, $hf, $to]); $un = (int)$u['n'] - (int)$u['m']; $h = (int)$x['h']; ?>
<p class="back-row"><a href="?t=traffic" class="back-link"><svg class="i"><use href="#i-left"/></svg> Web traffic</a></p>
<div class="card">
  <h2><?= h($s['label']) ?> <span class="tag <?= WT_STATUS[$st][1] ?>"><?= WT_STATUS[$st][0] ?></span></h2>
  <p class="muted small"><a href="?t=agents&amp;id=<?= h($s['agent']) ?>"><?= h(agent_display($a)) ?></a> · <?= h(['nginx' => 'nginx', 'apache' => 'Apache', 'iis' => 'IIS'][$s['srv']] ?? 'log file') ?> · <span class="mono"><?= h($s['file']) ?></span> · last request <?= $s['last'] ? h(status_ago((int)$s['last'])) : 'not seen yet' ?></p>
  <?php foreach ($live[$sid]['p'] ?? [] as $p): $key = "web:$sid:{$p['k']}"; $mu = isset($a['mute'][$key]); ?>
  <div class="ops-p <?= $mu ? 'mute' : $p['l'] ?>"><span class="dot <?= $mu ? '' : ($p['l'] === 'dn' ? 'down' : 'warn') ?>"></span><span><?= h($p['t']) ?> <span class="muted small">· since <?= date($p['s'] > $today ? 'H:i' : 'd.m H:i', (int)$p['s']) ?><?= $mu ? ' – ignored' : '' ?></span></span>
    <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="agent_mute"><input type="hidden" name="t" value="traffic"><input type="hidden" name="site" value="<?= h($sid) ?>"><input type="hidden" name="id" value="<?= h($s['agent']) ?>"><input type="hidden" name="key" value="<?= h($key) ?>"><input type="hidden" name="op" value="<?= $mu ? 'show' : 'mute' ?>"><button class="btn small ghost"><?= $mu ? 'Count again' : 'Ignore' ?></button></form></div>
  <?php endforeach; ?>
  <?php if ($s['err'] === 'missing'): ?><p class="flash warn small">The agent cannot find this log file.</p><?php elseif ($s['err'] === 'format'): ?><p class="flash warn small">This website does not log in the W3C format, so it cannot be read. Choose W3C under Logging in IIS Manager.</p>
  <?php elseif ($s['lines'] >= 1 && $s['bad'] > $s['lines'] / 2): ?><p class="flash warn small"><?= $nf($s['bad']) ?> of the last <?= $nf($s['lines']) ?> lines could not be read. The log must be in the normal format (“combined”), not JSON or a custom one.</p><?php endif; ?>
  <?php $rangeNav(); $chart('site = ?', [$sid]); ?>
  <div class="wt-t">
    <div><b><?= $short($h) ?></b><span>Requests</span></div>
    <div><b><?= $from < $day ? '–' : ($u['m'] ? '≥ ' : '') . $short($un) ?></b><span>Addresses</span></div>
    <div><b class="<?= $x['e5'] >= 10 && $x['e5'] >= $h * .05 ? 'txt-err' : '' ?>"><?= $pc($x['e5'], $h) ?></b><span>Server errors (5xx)</span></div>
    <div><b><?= $pc($x['nf'], $h) ?></b><span>Not found (404)</span></div>
    <div><b><?= $x['mn'] ? $nf($x['ms'] / $x['mn']) . ' ms' : '–' ?></b><span>Response time</span></div>
    <div><b><?= $bytes($x['b']) ?></b><span>Data sent</span></div>
    <div><b><?= $pc($x['r'], $h) ?></b><span>Bots and tools</span></div>
  </div>
  <?php if ($from < $day): ?><p class="muted small">Addresses and pages are deleted after <?= wt_days() ?> days, so the lists below only cover that part of the period.</p><?php endif; ?>
</div>

<div class="wt-2">
<div>
<?php $geoCard('site = ?', [$sid]); ?>
<div class="card" id="pages"><h2>Pages</h2>
  <?php $l = wt_all('SELECT p, sum(h) h, sum(e4) e4, sum(e5) e5, sum(ms) ms, sum(mn) mn FROM page WHERE site = ? AND t >= ? AND t < ? GROUP BY p ORDER BY p = ?, h DESC LIMIT 16', [$sid, $hf, $to, '*']);
  $bars(array_map(fn($i) => [$i['p'] === '*' ? '<span class="muted">All other pages</span>' : '<span class="mono">' . h($i['p']) . '</span>', (int)$i['h'], $i['p'] === '*' ? '' : $url(['p' => $i['p']]) . '#details', ($i['mn'] ? $nf($i['ms'] / $i['mn']) . ' ms' : '') . ($i['e4'] + $i['e5'] ? ($i['mn'] ? ' · ' : '') . $pc($i['e4'] + $i['e5'], $i['h']) . ' errors' : ''), $i['e5'] ? 'dn' : 'ok'], $l), $h); ?>
  <?php $l = wt_all('SELECT p, sum(e5) h FROM page WHERE site = ? AND t >= ? AND t < ? AND e5 > 0 GROUP BY p ORDER BY h DESC LIMIT 6', [$sid, $hf, $to]); if ($l): ?><h3>Pages with server errors</h3>
  <?php $bars(array_map(fn($i) => ['<span class="mono">' . h($i['p'] === '*' ? 'Other pages' : $i['p']) . '</span>', (int)$i['h'], $i['p'] === '*' ? '' : $url(['p' => $i['p'], 'c' => '5']) . '#details', '', 'dn'], $l), (int)array_sum(array_column($l, 'h'))); endif; ?>
</div>
</div>
<div>
<div class="card" id="attacks"><h2>Attack signs <?= help('Found by the agent in the addresses that were asked for. It shows attempts, not whether they succeeded, and an attacker who looks like a normal visitor is not found.') ?></h2>
  <?php $k = array_map('intval', array_column(wt_all('SELECT k, sum(h) h FROM kind WHERE site = ? AND t >= ? AND t < ? GROUP BY k', [$sid, $hf, $to]), 'h', 'k')); $rows = [];
  foreach (WT_KINDS as $kk => [$l, $lv]) if (!empty($k[$kk])) $rows[] = [h($l), $k[$kk], $url(['k' => $kk]) . '#details', '', ($lv ?: 'ok') . ($gk === $kk ? ' sel' : '')];
  $bars($rows, array_sum($k), 'No attack signs in this period.');
  if ($rows): ?><details class="ops-hist"><summary>What these mean</summary><dl class="wt-dl"><?php foreach (WT_KINDS as $kk => $v) if (!empty($k[$kk])) echo '<dt>' . h($v[0]) . '</dt><dd>' . h($v[2]) . '</dd>'; ?></dl></details><?php endif; ?>
  <h3>Answers</h3>
  <?php $co = wt_all('SELECT k, sum(h) h FROM code WHERE site = ? AND t >= ? AND t < ? GROUP BY k ORDER BY h DESC LIMIT 8', [$sid, $hf, $to]); $cn = [200 => 'OK', 206 => 'Part of a file', 301 => 'Moved', 302 => 'Redirect', 304 => 'Not changed', 400 => 'Bad request', 401 => 'Login needed', 403 => 'Refused', 404 => 'Not found', 429 => 'Too many requests', 499 => 'Visitor gave up', 500 => 'Server error', 502 => 'No answer from the application', 503 => 'Not available', 504 => 'Application too slow'];
  $bars(array_map(fn($c) => ['<span class="wt-c c' . intdiv((int)$c['k'], 100) . '">' . (int)$c['k'] . '</span> ' . h($cn[$c['k']] ?? ''), (int)$c['h'], $url(['c' => $c['k']]) . '#details', '', ($c['k'] >= 500 ? 'dn' : ($c['k'] >= 400 ? 'wn' : 'ok')) . ($gc === (string)$c['k'] ? ' sel' : '')], $co), $h); ?>
</div>
<div class="card" id="addresses"><h2>Addresses<?= $gcc !== '' ? ' – ' . $cc($gcc === '-' ? '' : $gcc) . ' <a class="small" href="' . $url() . '#addresses">Show all</a>' : '' ?></h2>
  <?php $w2 = $gcc !== '' ? ' AND cc = ?' : ''; $p2 = $gcc !== '' ? [$gcc === '-' ? '' : $gcc] : [];
  $l = wt_all("SELECT ip, max(cc) cc, max(asn) asn, sum(h) h, sum(a) a, sum(e4 + e5) e FROM ip WHERE site = ? AND t >= ? AND t < ? AND ip <> '*'$w2 GROUP BY ip ORDER BY h DESC LIMIT 15", [$sid, $hf, $to, ...$p2]); $org = array_column($l ? wt_all('SELECT asn, n FROM org WHERE asn IN (' . implode(',', array_map('intval', array_column($l, 'asn'))) . ')') : [], 'n', 'asn');
  $bars(array_map(fn($i) => ['<span class="mono">' . h($i['ip']) . '</span>', (int)$i['h'], $url(['ip' => $i['ip']]), geo_flag((string)$i['cc']) . ' ' . h($org[$i['asn']] ?? geo_name((string)$i['cc'])) . ($i['a'] ? ' · ' . $nf($i['a']) . ' attack sign' . ($i['a'] > 1 ? 's' : '') : ''), $i['a'] ? 'wn' : 'ok'], $l), $h); ?>
  <h3>Networks</h3>
  <?php $l = wt_all("SELECT asn, sum(h) h, count(DISTINCT ip) n FROM ip WHERE site = ? AND t >= ? AND t < ? AND asn > 0$w2 GROUP BY asn ORDER BY h DESC LIMIT 8", [$sid, $hf, $to, ...$p2]); $org = array_column($l ? wt_all('SELECT asn, n FROM org WHERE asn IN (' . implode(',', array_map('intval', array_column($l, 'asn'))) . ')') : [], 'n', 'asn'); $asn = $l;
  $bars(array_map(fn($i) => [h($org[$i['asn']] ?? "AS{$i['asn']}"), (int)$i['h'], '', $nf($i['n']) . ' address' . ($i['n'] > 1 ? 'es' : ''), 'ok'], $l), $h); ?>
</div>
</div>
</div>
<?php
    $wh = 'site = ?'; $par = [$sid]; $ti = 'Details';
    if ($gc !== '') { [$c1, $c2] = strlen($gc) === 1 ? [$gc * 100, $gc * 100 + 99] : [(int)$gc, (int)$gc]; $wh .= ' AND c BETWEEN ? AND ?'; array_push($par, $c1, $c2); $ti .= ' – ' . h(strlen($gc) === 1 ? "{$gc}xx" : $gc); }
    if ($gk !== '') { $wh .= $gk === 'all' ? " AND k <> ''" : ' AND k = ?'; if ($gk !== 'all') $par[] = $gk; $ti .= ' – ' . h($gk === 'all' ? 'attack signs' : WT_KINDS[$gk][0]); }
    if ($gp !== '') { $wh .= ' AND p = ?'; $par[] = $gp; $ti .= ' – <span class="mono">' . h($gp) . '</span>'; }
    if ($gc . $gk . $gp === '') { $wh .= " AND (c >= 400 OR k <> '')"; $ti = 'Errors and attack signs'; } else $ti .= ' <a class="small" href="' . $url() . '#details">Show errors and attack signs</a>';
    $det($wh, $par, $ti, WT_DET_HELP);
    // Råd om loggoppsettet, bare når det trengs
    $prox = 0; foreach ($asn as $i) if (in_array((int)$i['asn'], [13335, 209242], true)) $prox += $i['h']; $lan = (int)wt_one("SELECT total(h) h FROM geo WHERE site = ? AND t >= ? AND t < ? AND k = 'LAN'", [$sid, $hf, $to])['h'];
    $noMs = $h && !$x['mn'] && in_array($s['srv'], ['nginx', 'apache'], true); $many = $s['host'] === '' && !wt_same(array_filter(explode(',', $s['names'])));
    if ($noMs || $many || $prox > $h * .5 || ($h > 50 && $lan > $h * .9)): ?>
<div class="card" id="setup"><h2>Get more out of it</h2>
  <?php if ($prox > $h * .5): ?><h3>The visitors are hidden behind Cloudflare</h3><p class="small">The log has Cloudflare’s addresses, not the visitors’. <?= $s['srv'] === 'nginx' ? 'Add <code>set_real_ip_from</code> for Cloudflare’s networks (cloudflare.com/ips) and <code>real_ip_header CF-Connecting-IP;</code> to nginx.' : ($s['srv'] === 'apache' ? 'Turn on <code>mod_remoteip</code> with <code>RemoteIPHeader CF-Connecting-IP</code> and <code>RemoteIPTrustedProxy</code> for Cloudflare’s networks, and use <code>%a</code> instead of <code>%h</code> in LogFormat.' : 'Add <code>X-Forwarded-For</code> as a custom field under Logging in IIS Manager.') ?></p>
  <?php elseif ($h > 50 && $lan > $h * .9): ?><h3>Only local addresses</h3><p class="small">Almost all requests come from the local network. That is right for an internal website. If it is open to the internet through a proxy or load balancer, the real address must be logged: <?= $s['srv'] === 'nginx' ? '<code>set_real_ip_from</code> your proxy and <code>real_ip_header X-Forwarded-For;</code>' : ($s['srv'] === 'apache' ? '<code>mod_remoteip</code> with <code>RemoteIPHeader X-Forwarded-For</code>, <code>RemoteIPTrustedProxy</code>, and <code>%a</code> instead of <code>%h</code> in LogFormat' : 'add <code>X-Forwarded-For</code> as a custom field under Logging in IIS Manager') ?>.</p><?php endif; ?>
  <?php if ($noMs || $many): ?><h3><?= $noMs && $many ? 'Response time and one status per website' : ($noMs ? 'Response time' : 'One status per website') ?></h3>
  <p class="small"><?= $many ? 'Several websites write to this log, and it does not say which one each line is for. ' : '' ?><?= $noMs ? 'The normal log format has no response time. ' : '' ?><?= $s['srv'] === 'nginx' ? 'Put <code>log_format</code> in the <code>http</code> block, and replace the <code>access_log</code> line that writes to this file:' : 'Add <code>LogFormat</code>, and replace the <code>CustomLog</code> line that writes to this file:' ?></p>
  <pre class="mono small code"><?= $s['srv'] === 'nginx' ? h("log_format portal '\$remote_addr - \$remote_user [\$time_local] \"\$request\" \$status \$body_bytes_sent \"\$http_referer\" \"\$http_user_agent\" rt=\$request_time host=\$host';\naccess_log " . $s['file'] . ' portal;') : h("LogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\" rtus=%D host=%v\" portal\nCustomLog " . $s['file'] . ' portal') ?></pre>
  <p class="muted small">Test with <code><?= $s['srv'] === 'nginx' ? 'sudo nginx -t && sudo systemctl reload nginx' : 'sudo apachectl configtest && sudo apachectl graceful' ?></code>. Other programs that read the log, such as fail2ban, normally handle the extra fields at the end of the line.</p><?php endif; ?>
</div>
<?php endif;
// =====================================================================
else:   // oversikten
    $isWeb = function (string $id): bool { foreach ((agent_data($id)['report']['ports'] ?? []) as $p) if (preg_match('/^(nginx|apache2|httpd|w3wp)/i', $p['process']) || (in_array($p['port'], ['80', '443'], true) && strcasecmp($p['process'], 'System') === 0)) return true; return false; };
    $on = array_filter($wAg, 'wt_want'); $d1 = $wNow - 86400;
    $sum = array_column($wHave ? wt_all('SELECT site, sum(h) h, sum(e5) e5, sum(a) a, sum(ms) ms, sum(mn) mn FROM mi WHERE t > ? GROUP BY site', [$d1]) : [], null, 'site');
    $show = array_filter($sites, fn($s) => isset($wAg[$s['agent']]) && (wt_want($wAg[$s['agent']]) || isset($sum[$s['id']])));
    if ($on || $show):
    $tot = fn($k) => array_sum(array_column(array_intersect_key($sum, $show), $k)); $un = $wHave ? (int)wt_one("SELECT count(DISTINCT ip) n FROM ip WHERE t >= ? AND ip <> '*'", [$d1 - $d1 % 3600])['n'] : 0; $sts = array_map($stat, array_combine(array_keys($show), array_keys($show))); $bad = count(array_filter($sts, fn($x) => in_array($x, ['attack', 'fail', 'stopped', 'high'], true))); ?>
<div class="sev-tiles">
  <div class="sev-tile"><b><?= count(array_filter($sts, fn($x) => $x !== 'quiet' && $x !== 'off')) ?><small>/<?= count($show) ?></small></b><span>Websites in use</span></div>
  <div class="sev-tile<?= $bad ? ' sev-high' : '' ?>"><b><?= $bad ?></b><span>Need a look</span></div>
  <div class="sev-tile"><b><?= $short($tot('h')) ?></b><span>Requests, 24 h</span></div>
  <div class="sev-tile"><b><?= $short($un) ?></b><span>Addresses, 24 h</span></div>
  <div class="sev-tile"><b><?= $pc($tot('e5'), $tot('h')) ?></b><span>Server errors</span></div>
  <div class="sev-tile"><b><?= $short($tot('a')) ?></b><span>Attack signs</span></div>
</div>
<div class="card" id="sites"><h2>Websites <?= help("Possible attack: password guessing, many injection attempts, a flood of requests, or a file that should not be public.\nFailing: at least 5% of the requests ended with a server error the last 15 minutes.\nStopped: no visits for half an hour, at a time when there has been traffic every day.\nQuiet: no visits the last hour. That is normal for many websites.\nYou are notified about problems that last 5 minutes.") ?></h2>
  <?php if (!$show): ?><p class="muted small">Waiting for the first numbers. They come within a few minutes, and the last 24 hours of the logs are included.</p><?php else:
  $rank = array_flip(array_keys(WT_STATUS)); uksort($show, fn($p, $q) => [$rank[$sts[$p]], -($sum[$p]['h'] ?? 0), $show[$p]['label']] <=> [$rank[$sts[$q]], -($sum[$q]['h'] ?? 0), $show[$q]['label']]);
  $sp = []; foreach (wt_all('SELECT site, t / 1800 i, sum(h) h FROM mi WHERE t > ? GROUP BY site, i', [$d1]) as $q) $sp[$q['site']][(int)$q['i']] = (int)$q['h'];
  $top = []; foreach (wt_all("SELECT site, k, sum(h) h FROM geo WHERE t > ? AND k NOT IN ('', 'LAN') GROUP BY site, k ORDER BY h DESC", [$d1]) as $q) if (count($top[$q['site']] ?? []) < 3) $top[$q['site']][] = $q['k'];
  $i1 = intdiv($wNow, 1800); ?>
  <div class="wt-s">
  <?php foreach ($show as $id => $s): $y = $sum[$id] ?? ['h' => 0, 'e5' => 0, 'a' => 0, 'ms' => 0, 'mn' => 0]; $pr = array_filter($live[$id]['p'] ?? [], fn($p) => !isset($wAg[$s['agent']]['mute']["web:$id:{$p['k']}"])); $v = []; for ($i = 47; $i >= 0; $i--) $v[] = $sp[$id][$i1 - $i] ?? 0; $mx = max(1, max($v)); ?>
    <a href="?t=traffic&amp;site=<?= h($id) ?>" class="s-<?= $sts[$id] ?>">
      <span class="nm"><b><?= h($s['label']) ?></b><small class="muted"><?= h(agent_display($wAg[$s['agent']])) ?><?= isset($top[$id]) ? ' · ' . implode(' ', array_map('geo_flag', $top[$id])) : '' ?></small></span>
      <span class="tag <?= WT_STATUS[$sts[$id]][1] ?>"><?= WT_STATUS[$sts[$id]][0] ?></span>
      <svg viewBox="0 0 96 24" preserveAspectRatio="none" aria-hidden="true"><?php foreach ($v as $i => $q) if ($q) echo '<rect x="' . ($i * 2 + .2) . '" y="' . number_format(24 - max(1, $q / $mx * 24), 1, '.', '') . '" width="1.6" height="' . number_format(max(1, $q / $mx * 24), 1, '.', '') . '"/>'; ?></svg>
      <span class="v"><b><?= $short($y['h']) ?></b><small class="muted">requests</small></span>
      <span class="v"><b class="<?= $y['e5'] >= 10 && $y['e5'] >= $y['h'] * .05 ? 'txt-err' : '' ?>"><?= $pc($y['e5'], $y['h']) ?></b><small class="muted">5xx</small></span>
      <?php if ($pr): ?><span class="p small"><?= h(current($pr)['t']) ?></span><?php endif; ?>
    </a>
  <?php endforeach; ?></div>
  <?php endif; ?>
</div>
<?php if ($show): $rangeNav(); ?>
<div class="wt-2">
<div><?php $geoCard('1 = 1', []); ?></div>
<div><div class="card" id="addresses"><h2><?= $gcc !== '' ? 'Addresses – ' . $cc($gcc === '-' ? '' : $gcc) . ' <a class="small" href="' . $url() . '#addresses">Show attack signs</a>' : 'Addresses with attack signs' ?></h2>
  <?php [$w2, $p2, $o] = $gcc !== '' ? ['cc = ?', [$gcc === '-' ? '' : $gcc], 'h'] : ['a > 0', [], 'a'];
  $l = wt_all("SELECT ip, max(cc) cc, max(asn) asn, sum(h) h, sum(a) a, count(DISTINCT site) n FROM ip WHERE t >= ? AND t < ? AND ip <> '*' AND $w2 GROUP BY ip ORDER BY $o DESC LIMIT 15", [$hf, $to, ...$p2]); $org = array_column($l ? wt_all('SELECT asn, n FROM org WHERE asn IN (' . implode(',', array_map('intval', array_column($l, 'asn'))) . ')') : [], 'n', 'asn');
  $bars(array_map(fn($i) => ['<span class="mono">' . h($i['ip']) . '</span>', (int)$i[$o], $url(['ip' => $i['ip']]), geo_flag((string)$i['cc']) . ' ' . h($org[$i['asn']] ?? geo_name((string)$i['cc'])) . ($i['n'] > 1 ? ' · ' . (int)$i['n'] . ' websites' : ''), $i['a'] ? 'wn' : 'ok'], $l), (int)array_sum(array_column($l, $o)), 'No attack signs in this period.'); ?>
</div></div></div>
<?php endif; endif; ?>

<div class="card" id="machines"><h2>Machines <?= help("Off by default. When you turn it on, the agent reads new lines in the logs of nginx, Apache and IIS every minute, and sends summaries: numbers per minute and the most active addresses and pages.\nWhole log lines, browsers, user names and everything after “?” in addresses never leave the machine.\nTo make sure the portal can never turn it on, run on the machine: sudo linkportal-agent --web block") ?></h2>
  <?php if (!$on): ?><p class="small">See whether your websites are in use, failing or under attack, and where the visitors come from. Turn it on for the machines you want. Visitors’ addresses are personal data: they are deleted after <?= wt_days() ?> days.</p><?php endif; ?>
  <?php $rows = []; foreach ($wAg as $id => $a) { $id = (string)$id; $c = agent_contact($id); $rows[] = [$id, $a, $c, (int)($c['version'] ?? 0), wt_want($a), $isWeb($id)]; }
  usort($rows, fn($p, $q) => [!$p[4], !$p[5], agent_display($p[1])] <=> [!$q[4], !$q[5], agent_display($q[1])]); $main = array_filter($rows, fn($q) => $q[4] || $q[5]); $rest = array_filter($rows, fn($q) => !$q[4] && !$q[5]);
  $line = function (array $q) use ($sites): void { [$id, $a, $c, $v, $w, $web] = $q; $st = (string)($c['web'] ?? ''); $n = count(array_filter($sites, fn($s) => $s['agent'] === $id));
    $txt = match (true) { $st === 'block' => 'Blocked on the machine', $v && $v < WT_AGENT => "Needs agent v" . WT_AGENT . " (has v$v). It updates itself", $w && $st === 'unsafe' || !$w && $st === 'unsafe' => 'Needs HTTPS with a verified certificate', $w && $st !== 'on' => 'Turned on, waiting for the machine', $w => $n ? "$n website" . ($n > 1 ? 's' : '') : 'On, no logs found yet', $n > 0 => 'Off, older numbers are kept', $web => 'Has a web server', default => '' }; ?>
    <div class="wt-m"><span><a href="?t=agents&amp;id=<?= h($id) ?>"><?= h(agent_display($a)) ?></a> <small class="muted"><?= h($txt) ?></small></span>
      <?php if (!$w && $n): ?><form method="post" data-confirm="Delete all web traffic numbers from <?= h(agent_display($a)) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="wt_forget"><input type="hidden" name="t" value="traffic"><input type="hidden" name="id" value="<?= h($id) ?>"><button class="btn small ghost">Delete numbers</button></form><?php endif; ?>
      <?php if ($w || !in_array($st, ['block', 'unsafe'], true)): ?><form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="wt_set"><input type="hidden" name="t" value="traffic"><input type="hidden" name="id" value="<?= h($id) ?>"><input type="hidden" name="on" value="<?= $w ? 0 : 1 ?>"><button class="btn small<?= $w ? '' : ' primary' ?>"><?= $w ? 'Turn off' : 'Turn on' ?></button></form><?php endif; ?></div>
  <?php };
  foreach ($main as $q) $line($q);
  if (!$main && $rest): ?><p class="muted small">No machine has reported nginx, Apache or IIS. If one uses another setup, open the list below.</p><?php elseif (!$rows): ?><p class="muted small">No agents yet. Add one under <a href="?t=agents">Agents</a>.</p><?php endif;
  if ($rest): ?><details class="ops-hist"><summary>Other machines (<?= count($rest) ?>)</summary><?php foreach ($rest as $q) $line($q); ?></details><?php endif; ?>
  <?php $can = array_filter($main, fn($q) => !$q[4] && !in_array($q[2]['web'] ?? '', ['block', 'unsafe'], true)); if (count($can) > 1): ?><form method="post" class="wt-all"><?= csrf_field() ?><input type="hidden" name="a" value="wt_set"><input type="hidden" name="t" value="traffic"><input type="hidden" name="id" value="web"><input type="hidden" name="on" value="1"><?php foreach ($can as $q): ?><input type="hidden" name="ids[]" value="<?= h($q[0]) ?>"><?php endforeach; ?><button class="btn small">Turn on for all <?= count($can) ?> with a web server</button></form><?php endif; ?>
  <?php $gs = geo_status(); ?>
  <div class="wt-set">
    <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="wt_save"><input type="hidden" name="t" value="traffic">
      <label>Keep addresses and pages for<select name="days"><?php foreach (WT_DAYS as $d): ?><option value="<?= $d ?>" <?= $d === wt_days() ? 'selected' : '' ?>><?= $d ?> days</option><?php endforeach; ?></select></label><button class="btn small">Save</button></form>
    <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="wt_geo"><input type="hidden" name="t" value="traffic"><span class="small muted">Country database: <?= $gs['month'] !== '' ? h($gs['month']) : 'not downloaded' ?><?= $gs['error'] !== '' ? ' · <span class="txt-err">' . h($gs['error']) . '</span>' : '' ?></span><button class="btn small"><?= $gs['month'] !== '' ? 'Update now' : 'Download now' ?></button></form>
  </div>
</div>
<?php endif; ?>
