<?php
// Sikkerhet › Agenter: helse, handlinger, containere og endringer (inkluderes fra views/sec-agents.php)
declare(strict_types=1);

/** Måler som SVG (ingen inline style på grunn av CSP) */
function ops_meter(float $pct, string $lvl): string {
    $w = number_format(max(0, min(100, $pct)), 1, '.', '');
    return '<svg class="ops-m ' . $lvl . '" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="bg" width="100" height="6"/><rect class="fg" width="' . $w . '" height="6"/></svg>';
}
/** Liten kurve. $pts = [[tid, verdi], …], $max = toppen av skalaen */
function ops_curve(array $pts, float $max, int $from, int $to, string $label): string {
    $pts = array_values(array_filter($pts, fn($p) => $p[1] !== null && $p[0] >= $from));
    if (count($pts) < 3) return '<p class="muted small">The curve comes after about half an hour.</p>';
    $xy = array_map(fn($p) => [($p[0] - $from) / max(1, $to - $from) * 300, 48 - min(1, $p[1] / max(.01, $max)) * 44], $pts);
    $d = sec_smooth_path($xy, 48.0);
    return '<svg class="ops-c" viewBox="0 0 300 50" preserveAspectRatio="none" role="img" aria-label="' . h($label) . '"><path class="a" d="' . $d . 'L' . number_format(end($xy)[0], 1, '.', '') . ',50L' . number_format($xy[0][0], 1, '.', '') . ',50Z"/><path class="l" d="' . $d . '"/></svg>';
}

function ops_health_card(array $ag, ?array $contact): void {
    $id = (string)$ag['id']; $hh = $contact['h'] ?? null; $calc = $hh ? health_calc($id) : null; $pr = $hh ? health_problems($ag, $contact, $calc) : [];
    $act = array_filter($pr, fn($p) => !$p['mute']); $worst = array_filter($act, fn($p) => $p['l'] === 'dn') ? 'gone' : ($act ? 'warn' : 'ok-t'); $on = agent_online($ag); ?>
<div class="card" id="health">
  <h2>Health <?php if ($hh): ?><span class="tag <?= $on ? $worst : '' ?>"><?= !$on ? 'Last known' : ($act ? count($act) . ' problem' . (count($act) > 1 ? 's' : '') : 'OK') ?></span><?php endif; ?>
    <?= help("Measured with every contact, once a minute (Windows: every 2 minutes).\nA server that loses its live connection is reported after 3 minutes. Change it under Security → Settings.\nYou are notified when a problem has lasted 5 minutes, and when it is solved, through the channels under Settings → Notifications. It also shows on the Overview under “Needs a look”.\nA disk warns at 90% when there is less than 50 GB left, and when it will be full within " . HEALTH_FULL_DAYS . ' days at the current pace.') ?></h2>
  <?php if (!$hh): ?><p class="muted small">Needs agent v16. The agent updates itself, and the numbers come within a few minutes after that.</p></div><?php return; endif; ?>
  <?php foreach ($pr as $p): ?>
  <div class="ops-p <?= $p['mute'] ? 'mute' : $p['l'] ?>"><span class="dot <?= $p['mute'] ? '' : ($p['l'] === 'dn' ? 'down' : 'warn') ?>"></span><span><?= h($p['t']) ?><?= $p['mute'] ? ' <span class="muted small">– ignored</span>' : '' ?></span>
    <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="agent_mute"><input type="hidden" name="t" value="agents"><input type="hidden" name="id" value="<?= h($id) ?>"><input type="hidden" name="key" value="<?= h($p['k']) ?>"><input type="hidden" name="op" value="<?= $p['mute'] ? 'show' : 'mute' ?>">
      <button class="btn small ghost"><?= $p['mute'] ? 'Count again' : 'Ignore' ?></button></form></div>
  <?php endforeach; ?>
  <div class="ops-grid">
    <?php foreach ($hh['disks'] as $d): $pc = health_pct($d); $days = $calc['full'][$d[0]] ?? null; $lv = 'ok'; foreach ($pr as $p) if ($p['k'] === "disk:{$d[0]}") $lv = $p['l']; ?>
    <div class="ops-t"><div class="ops-k"><span class="mono"><?= h($d[0]) ?></span><b><?= floor($pc) ?>%</b></div><?= ops_meter($pc, $lv) ?>
      <div class="muted small"><?= h(health_size($d[1] - $d[2])) ?> of <?= h(health_size($d[1])) ?> left<?= $days !== null && $days <= 365 ? ' · full in about ' . max(1, (int)round($days)) . ' d' : '' ?></div></div>
    <?php endforeach; ?>
    <?php if ($hh['mem']): ?><div class="ops-t"><div class="ops-k"><span>Memory</span><b><?= (int)$hh['mem'][0] ?>%</b></div><?= ops_meter($hh['mem'][0], $hh['mem'][0] >= 95 ? 'wn' : 'ok') ?>
      <div class="muted small">of <?= h(health_size($hh['mem'][1] * 1024)) ?><?= $hh['mem'][2] ? ' · swap ' . (int)$hh['mem'][2] . '%' : '' ?></div></div><?php endif; ?>
    <?php if ($hh['cpu'] !== null): ?><div class="ops-t"><div class="ops-k"><span>CPU</span><b><?= (int)$hh['cpu'] ?>%</b></div><?= ops_meter($hh['cpu'], $hh['cpu'] >= 95 ? 'wn' : 'ok') ?></div>
    <?php elseif ($hh['load']): $lp = $hh['load'][1] * 100 / $hh['load'][2]; ?><div class="ops-t"><div class="ops-k"><span>Load</span><b><?= h($hh['load'][1]) ?></b></div><?= ops_meter($lp, $lp >= 200 ? 'wn' : 'ok') ?>
      <div class="muted small"><?= (int)$hh['load'][2] ?> core<?= $hh['load'][2] > 1 ? 's' : '' ?> · average over 5 min</div></div><?php endif; ?>
    <div class="ops-t"><div class="ops-k"><span>Services</span><b><?= $hh['failed'] ? count($hh['failed']) . ' failed' : 'OK' ?></b></div><div class="muted small"><?= $hh['failed'] ? h(implode(', ', $hh['failed'])) : 'none have failed' ?></div></div>
    <?php if ($hh['ctr']): ?><div class="ops-t"><div class="ops-k"><span>Containers</span><b><?= (int)$hh['ctr'][0] ?>/<?= (int)$hh['ctr'][1] ?></b></div><div class="muted small">running</div></div><?php endif; ?>
  </div>
  <?php $s = health_hist($id)['s']; $to = time(); $from = $s ? max($to - 7 * 86400, (int)$s[0][0]) : $to; $big = '';   // disken med et problem, ellers den fulleste
    $rank = fn($d) => (in_array("disk:{$d[0]}", array_column($act, 'k'), true) ? 1000 : 0) + health_pct($d);
    if ($hh['disks']) { $by = $hh['disks']; usort($by, fn($x, $y) => $rank($y) <=> $rank($x)); $big = $by[0][0]; } ?>
  <details class="ops-hist"><summary>Last <?= $to - $from > 2 * 86400 ? round(($to - $from) / 86400) . ' days' : (($hr = max(1, (int)round(($to - $from) / 3600))) === 1 ? 'hour' : "$hr hours") ?></summary>
    <div class="ops-grid">
      <?php $isCpu = $hh['cpu'] !== null; $vals = array_filter(array_column($s, 1), fn($v) => $v !== null); $mx = $isCpu ? 100 : max(1, (float)($vals ? max($vals) : 1), (float)($hh['load'][2] ?? 1)); ?>
      <div><div class="small muted"><?= $isCpu ? 'CPU, 0–100%' : 'Load, 0–' . h(round($mx, 1)) ?></div><?= ops_curve(array_map(fn($x) => [$x[0], $x[1]], $s), $mx, $from, $to, 'CPU') ?></div>
      <div><div class="small muted">Memory, 0–100%</div><?= ops_curve(array_map(fn($x) => [$x[0], $x[2]], $s), 100, $from, $to, 'Memory') ?></div>
      <?php if ($big !== ''): ?><div><div class="small muted">Disk <?= h($big) ?>, 0–100%</div><?= ops_curve(array_map(fn($x) => [$x[0], $x[3][$big] ?? null], $s), 100, $from, $to, 'Disk') ?></div><?php endif; ?>
    </div>
  </details>
</div>
<?php }

function ops_actions_card(array $ag, ?array $contact, array $data): void {
    $id = (string)$ag['id']; $win = ($ag['os_family'] ?? '') === 'windows'; $v = (int)($contact['version'] ?? 0); $on = !empty($contact['actions']);
    $x = act_get($id); $busy = act_busy($x); $live = agent_online($ag); $http = in_array($ag['transport'] ?? '', ['http', 'https-unverified'], true);
    $hid = csrf_field() . '<input type="hidden" name="a" value="agent_action"><input type="hidden" name="t" value="agents"><input type="hidden" name="id" value="' . h($id) . '">';
    $n = (int)($data['updates_security'] ?? 0); $rb = (int)($contact['reboot_at'] ?? 0); $name = agent_display($ag); ?>
<div class="card" id="actions">
  <h2>Actions <?php if ($v >= 16): ?><span class="tag <?= $on ? 'ok-t' : '' ?>"><?= $on ? 'On' : 'Off' ?></span><?php endif; ?>
    <?= help("Off by default, and only turned on locally on the machine. The portal cannot turn it on by itself.\nThe agent only accepts these fixed actions, never commands. They need HTTPS with a verified certificate, or an agent the portal connects to.\nAnyone who can log in to Security can then use them, so use a good password.") ?></h2>
  <?php if ($x): $tx = ['queued' => ['', 'Waiting for the machine to pick it up'], 'sent' => ['', 'Waiting for the machine to pick it up'], 'running' => ['', 'Working on it'], 'ok' => ['ok-t', 'Done'], 'failed' => ['gone', 'Failed'], 'expired' => ['warn', 'Not done']][$x['state']]; ?>
  <p class="small ops-last"><?php if ($busy): ?><span class="dot wn pulse"></span><?php else: ?><span class="tag <?= $tx[0] ?>"><?= $tx[1] ?></span><?php endif; ?> <b><?= h(act_label($x)) ?></b><?= $busy ? ' – ' . $tx[1] : '' ?>
    <span class="muted">· <?= h(date('d.m H:i', $x['t2'] ?? $x['t'])) ?></span><?php if ($x['msg'] !== '' && !$busy): ?><br><?= h(ucfirst($x['msg'])) ?><?php endif; ?></p>
  <?php endif; ?>
  <?php if ($v < 16): ?><p class="muted small">Needs agent v16. The agent updates itself within a few minutes.</p>
  <?php elseif (!$on): ?>
  <p class="small">The portal can only read from this machine and run ping and traceroute from it. To let it install security updates and restart it, run this on the machine:</p>
  <pre class="mono small code"><?= $win ? 'powershell -ExecutionPolicy Bypass -File "C:\ProgramData\LinkPortalAgent\linkportal-agent.ps1" -Actions on' : 'sudo linkportal-agent --actions on' ?></pre>
  <?php if ($http): ?><p class="flash warn small">This agent uses <?= $ag['transport'] === 'http' ? 'plain HTTP' : 'HTTPS without checking the certificate' ?>, so it refuses actions. Reinstall it with the command under Add agent first.</p><?php endif; ?>
  <?php else: ?>
  <?php if ($rb > time()): ?><p class="flash warn small">The machine restarts <?= h(date('d.m H:i', $rb)) ?>.</p><?php endif; ?>
  <div class="ops-act">
    <form method="post" data-confirm="Install security updates on <?= h($name) ?> now? Services may restart while it runs. The machine itself is not restarted."><?= $hid ?><input type="hidden" name="kind" value="security">
      <button class="btn<?= $n ? ' primary' : '' ?>"<?= $busy || !$live ? ' disabled' : '' ?>>Install security updates<?= $n ? " ($n)" : '' ?></button></form>
    <form method="post" class="ops-re" data-confirm="Restart <?= h($name) ?> at the chosen time?"><?= $hid ?><input type="hidden" name="kind" value="reboot">
      <label class="small muted">Restart at <input type="time" name="time" value="03:00" required></label><button class="btn"<?= $busy || !$live ? ' disabled' : '' ?>>Book</button></form>
    <form method="post" data-confirm="Restart <?= h($name) ?> NOW?"><?= $hid ?><input type="hidden" name="kind" value="reboot"><input type="hidden" name="when" value="now">
      <button class="btn danger"<?= $busy || !$live ? ' disabled' : '' ?>>Restart now</button></form>
    <?php if ($rb > time()): ?><form method="post"><?= $hid ?><input type="hidden" name="kind" value="cancel"><button class="btn"<?= $busy || !$live ? ' disabled' : '' ?>>Cancel the restart</button></form><?php endif; ?>
  </div>
  <p class="muted small">The time is the machine’s own clock. <?= $win ? 'Installs what Windows Update marks as security or critical.' : 'Existing configuration files are kept, and no packages are removed.' ?></p>
  <?php endif; ?>
</div>
<?php }

function ops_ctr_rows(array $list, bool $host): void { ?>
  <table class="list admin ops-ctr" data-sortable>
    <thead><tr><th>Container</th><?= $host ? '<th>Machine</th>' : '' ?><th>State</th><th>Image</th><th>Version</th></tr></thead><tbody>
    <?php foreach ($list as [$aid, $name, $c]): [$dot, $txt] = ctr_state($c); [$is, $it] = img_state($c); $since = strtotime($c['state'] === 'running' ? $c['started'] : $c['finished']) ?: 0; ?>
    <tr><td><b><?= h($c['name']) ?></b><?= $c['project'] !== '' ? '<br><span class="muted small">' . h($c['project']) . '</span>' : '' ?></td>
      <?php if ($host): ?><td class="small"><a href="?t=agents&amp;id=<?= h($aid) ?>#containers"><?= h($name) ?></a></td><?php endif; ?>
      <td class="small nowrap"><span class="dot <?= $dot === 'off' ? '' : $dot ?>"></span> <?= h($txt) ?><?= $since > 86400 ? '<br><span class="muted">since ' . h(date($since < time() - 300 * 86400 ? 'd.m.Y' : 'd.m H:i', $since)) . '</span>' : '' ?><?= (int)$c['restarts'] ? '<br><span class="muted">restarted ' . (int)$c['restarts'] . '×</span>' : '' ?></td>
      <td class="mono small"><?= h($c['image']) ?><?= $c['ports'] !== '' ? '<br><span class="muted">' . h(str_cut($c['ports'], 120)) . '</span>' : '' ?></td>
      <td class="small" data-v="<?= ['new' => 0, 'unknown' => 1, 'local' => 2, 'pinned' => 3, 'ok' => 4][$is] ?>"><span class="tag <?= ['new' => 'warn', 'ok' => 'ok-t'][$is] ?? '' ?>" title="<?= h($it) ?>"><?= ['new' => 'New version', 'ok' => 'Newest', 'local' => 'Local', 'pinned' => 'Locked', 'unknown' => 'Unknown'][$is] ?></span><?= $c['version'] !== '' ? ' <span class="muted">' . h($c['version']) . '</span>' : '' ?><?= $is === 'unknown' ? '<br><span class="muted">' . h($it) . '</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
<?php }
const OPS_IMG_HELP = "Once a day the portal asks the public registry (Docker Hub, GitHub, Quay and others) whether the same tag now points to another image than the one that runs. A tag such as 1.27.3 rarely changes, so newer version numbers are not found that way.\nPrivate images and your own registries are not asked. Environment variables and labels are never collected.";
function ops_containers_card(array $ag, array $rep): void {
    if (empty($rep['containers'])) return;
    $l = array_map(fn($c) => [(string)$ag['id'], '', $c], $rep['containers']); $new = count(array_filter($rep['containers'], fn($c) => img_state($c)[0] === 'new')); ?>
<div class="card" id="containers">
  <h2>Containers <span class="muted">– <?= count($l) ?></span><?= $new ? ' <span class="tag warn">' . $new . ' new version' . ($new > 1 ? 's' : '') . '</span>' : '' ?> <?= help(OPS_IMG_HELP) ?></h2>
  <?php ops_ctr_rows($l, false); ?>
</div>
<?php }
function ops_containers_page(): void {
    $l = ctr_all(); $rank = fn($c) => [['down' => 0, 'off' => 2, 'up' => 1][ctr_state($c)[0]], img_state($c)[0] === 'new' ? 0 : 1]; usort($l, fn($a, $b) => [$rank($a[2]), $a[1], $a[2]['name']] <=> [$rank($b[2]), $b[1], $b[2]['name']]);
    $run = count(array_filter($l, fn($x) => ctr_state($x[2])[0] === 'up')); $bad = count(array_filter($l, fn($x) => ctr_state($x[2])[0] === 'down')); $new = count(array_filter($l, fn($x) => img_state($x[2])[0] === 'new')); ?>
<div class="sev-tiles">
  <div class="sev-tile"><b><?= $run ?><small>/<?= count($l) ?></small></b><span>Running</span></div>
  <div class="sev-tile<?= $bad ? ' sev-high' : '' ?>"><b><?= $bad ?></b><span>With problems</span></div>
  <div class="sev-tile<?= $new ? ' sev-medium' : '' ?>"><b><?= $new ?></b><span>New versions</span></div>
</div>
<div class="card"><h2>Containers <?= help(OPS_IMG_HELP) ?></h2>
  <?php if (!$l): ?><p class="muted small">No containers yet. Machines with Docker and agent v16 show up here by themselves.</p><?php else: ops_ctr_rows($l, true); endif; ?>
</div>
<?php }

function ops_changes(array $list, bool $host): void {
    if (!$list) { echo '<p class="muted small">No changes' . ($host ? ' in this period' : ' yet') . '. The portal compares every new report with the one before.</p>'; return; }
    $day = ''; echo '<div class="ops-chg">';
    foreach ($list as $e) {
        $d = date('Y-m-d', $e['t']);
        if ($d !== $day) { echo ($day !== '' ? '</ul>' : '') . '<h3>' . h($d === date('Y-m-d') ? 'Today' : ($d === date('Y-m-d', time() - 86400) ? 'Yesterday' : date('d.m.Y', $e['t']))) . '</h3><ul>'; $day = $d; }
        echo '<li class="' . (empty($e['i']) ? '' : 'imp') . '"><span class="ops-tm mono small">' . date('H:i', $e['t']) . '</span><span class="tag">' . h(CHG_KINDS[$e['k']] ?? $e['k']) . '</span><div>'
            . ($host ? '<a href="?t=agents&amp;id=' . h($e['id']) . '#changes">' . h($e['name']) . '</a> · ' : '')
            . ($e['d'] !== '' ? '<details><summary>' . h($e['m']) . '</summary><pre class="mono small">' . h($e['d']) . '</pre></details>' : h($e['m'])) . '</div></li>';
    }
    echo '</ul></div>';
}
function ops_kind_nav(string $url, string $kind, string $hash): void {
    echo '<nav class="seg subnav ops-kn"><a href="' . h($url . $hash) . '"' . ($kind === '' ? ' class="on"' : '') . '>All</a>';
    foreach (CHG_KINDS as $k => $l) echo '<a href="' . h("$url&k=$k$hash") . '"' . ($kind === $k ? ' class="on"' : '') . '>' . h($l) . '</a>';
    echo '</nav>';
}
function ops_changes_card(array $ag): void {
    $id = (string)$ag['id']; $k = isset(CHG_KINDS[$_GET['k'] ?? '']) ? $_GET['k'] : ''; $l = chg_list($id, $k); $all = isset($_GET['all']); ?>
<div class="card" id="changes">
  <h2>What changed <?= help('The portal compares every report with the one before: packages, open ports, users, containers, hardening and system. Restarts and failed services come from the contact every minute. The time is when the portal saw it, so it can be up to an hour after it happened. Use Check now to compare right away.') ?></h2>
  <?php ops_kind_nav("?t=agents&id=$id", $k, '#changes'); ops_changes($all ? $l : array_slice($l, 0, 25), false);
  if (!$all && count($l) > 25): ?><p><a class="btn small" href="?t=agents&amp;id=<?= h($id) ?><?= $k ? "&amp;k=$k" : '' ?>&amp;all=1#changes">Show all <?= count($l) ?></a></p><?php endif; ?>
</div>
<?php }
function ops_changes_page(): void {
    $k = isset(CHG_KINDS[$_GET['k'] ?? '']) ? $_GET['k'] : ''; $l = chg_all($k, time() - 14 * 86400); ?>
<div class="card"><h2>What changed <span class="muted">– all machines, last 14 days</span> <?= help('The most important changes have a coloured edge: ports that opened to the network, new users, administrator rights, restarts and things that failed.') ?></h2>
  <?php ops_kind_nav('?t=agents&v=changes', $k, ''); ops_changes($l, true); ?>
</div>
<?php }
