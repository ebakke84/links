<?php
// Admin → Status: jobbene og tjenestene under panseret. Tas inn av admin.php (innlogget admin).
declare(strict_types=1);
require_once __DIR__ . '/../status.php';
require_once __DIR__ . '/../backup.php';
require_once __DIR__ . '/../agents.php';
require_once __DIR__ . '/../store.php';

$m = status_model();
$pill = ['ok' => ['ok', 'OK'], 'idle' => ['idle', 'Not run yet'], 'run' => ['run', 'Running'], 'warn' => ['wn', 'Check'], 'fail' => ['dn', 'Failed']];
$logLink = function (string $src): string {
    [$s] = explode(':', $src);
    return $s === '' ? '' : 'admin.php?p=log&amp;src=' . rawurlencode($s) . '&amp;lvl=warn';
};
$c = $m['count']; $nJobs = count($m['jobs']); $nSvcs = count($m['svcs']);

// Under panseret: portalen selv
$dd = data_dir();
$free = @disk_free_space($dd); $tot = @disk_total_space($dd);
$db = @filesize(data_file(STORE_FILE)); $bk = fullbk_list()[0] ?? null; $bkc = fullbk_conf();
$tls = portal_tls(); $ag = agents_active(); $agOn = count(array_filter($ag, fn($a) => $a['online']));
$certLeft = (int)($tls['cert_not_after'] ?? 0) ? (int)$tls['cert_not_after'] - time() : null;
?>
<div class="card st-head" data-autoreload="60">
  <div class="st-title">
    <div>
      <h2>Jobs and services <?= help("Everything that runs by itself under the hood: the scheduled jobs (systemd timers) and the services that run all the time.\nlinkportal-status.timer reads the state from systemd every minute as the portal user (read only) – the web server is not allowed to run commands. The page updates every minute.\nA failed job is also in the System log for its source; the newest warning from the last 24 hours is shown on the row.") ?></h2>
      <div class="muted small"><?= $m['t'] ? 'Collected ' . h(status_ago($m['t'])) . ($m['host'] !== '' ? ' on ' . h($m['host']) : '') : 'Not collected yet' ?></div>
    </div>
    <div class="st-tiles">
      <div class="st-tile <?= $c['fail'] ? 'dn' : 'zero' ?>"><b><?= (int)$c['fail'] ?></b><span>Failed</span></div>
      <div class="st-tile <?= $c['warn'] ? 'wn' : 'zero' ?>"><b><?= (int)$c['warn'] ?></b><span>Need a look</span></div>
      <div class="st-tile <?= $c['run'] ? 'run' : 'zero' ?>"><b><?= (int)$c['run'] ?></b><span>Running now</span></div>
      <div class="st-tile ok"><b><?= (int)$c['ok'] ?></b><span>OK</span></div>
    </div>
  </div>
  <?php if (!$m['t']): ?>
  <p class="flash warn small">No status yet. <code>linkportal-status.timer</code> collects it every minute – it is set up by <code>sudo ./install.sh</code>. Check it with <code>systemctl status linkportal-status.timer</code>.</p>
  <?php elseif ($m['stale']): ?>
  <p class="flash warn small">The status is <?= h(status_ago($m['t'])) ?> old – <code>linkportal-status.timer</code> does not seem to run. Check it with <code>systemctl status linkportal-status.timer linkportal-status.service</code>.</p>
  <?php endif; ?>
  <?php if ($m['err'] !== ''): ?><p class="flash bad small">The collector could not read systemd: <?= h($m['err']) ?></p><?php endif; ?>
</div>

<?php if ($m['jobs']): ?>
<div class="card">
  <h2>Scheduled jobs <span class="muted">– <?= $nJobs ?></span></h2>
  <table class="list admin st-tbl st-jobs">
    <thead><tr><th>Job</th><th>Schedule</th><th>Last run</th><th>Next run</th><th>Status</th></tr></thead>
    <tbody>
    <?php foreach ($m['jobs'] as $r): [$cls, $lbl] = $pill[$r['lvl']]; [$src, $mt] = array_pad(explode(':', $r['src'], 2), 2, ''); $pr = status_last_problem($src, $mt); ?>
      <tr class="st-<?= $cls ?>">
        <td><div class="st-name"><span class="dot <?= ['ok' => 'up', 'idle' => 'idle', 'run' => 'run pulse', 'wn' => 'warn', 'dn' => 'down'][$cls] ?>"></span><b><?= h($r['name']) ?></b></div>
          <div class="muted small st-what"><?= h($r['what']) ?> · <code><?= h($r['id']) ?></code></div></td>
        <td class="small nowrap"><?= h($r['sched']) ?></td>
        <td class="small nowrap"><?php if ($r['lvl'] === 'run'): ?>started <?= h(status_ago((int)($r['since'] ?? 0))) ?><?php else: ?><?= h(status_ago($r['start'])) ?><?php if ($r['dur'] !== null): ?><div class="muted">took <?= h(status_dur($r['dur'])) ?></div><?php endif; endif; ?></td>
        <td class="small nowrap"><?= $r['next'] ? h(status_in($r['next'])) . '<div class="muted">' . h(date('d.m H:i', $r['next'])) . '</div>' : '<span class="muted">' . (str_contains($r['sched'], 'on demand') ? 'when asked' : '–') . '</span>' ?></td>
        <td class="st-stat"><span class="st-pill <?= $cls ?>"><?= h($lbl) ?></span>
          <?php foreach ($r['issues'] as [$l, $t]): ?><div class="st-issue <?= $l === 'fail' ? 'dn' : 'wn' ?> small"><?= h($t) ?></div><?php endforeach; ?>
          <?php if ($pr): ?><a class="st-log small" href="<?= $logLink($r['src']) ?>" title="<?= h(date('d.m.Y H:i:s', (int)$pr['t'])) ?> – open the System log"><span class="lvl lvl-<?= h($pr['lvl']) ?>"><?= h(LOG_LEVELS[$pr['lvl']] ?? $pr['lvl']) ?></span> <?= h(status_ago((int)$pr['t'])) ?>: <?= h(str_cut((string)$pr['msg'], 140)) ?></a><?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<?php if ($m['svcs']): ?>
<div class="card">
  <h2>Services <span class="muted">– run all the time</span></h2>
  <table class="list admin st-tbl st-svcs">
    <thead><tr><th>Service</th><th>State</th><th>Up for</th><th>Memory</th><th>Restarts</th></tr></thead>
    <tbody>
    <?php foreach ($m['svcs'] as $r): [$cls, $lbl] = $pill[$r['lvl']]; ?>
      <tr class="st-<?= $cls ?>">
        <td><div class="st-name"><span class="dot <?= ['ok' => 'up', 'idle' => 'idle', 'run' => 'run pulse', 'wn' => 'warn', 'dn' => 'down'][$cls] ?>"></span><b><?= h($r['name']) ?></b></div>
          <div class="muted small st-what"><?= h($r['what']) ?> · <code><?= h($r['id']) ?></code></div></td>
        <td class="st-stat"><span class="st-pill <?= $cls ?>"><?= h($r['active'] === 'active' ? ($r['sub'] ?: 'active') : $r['active']) ?></span>
          <?php foreach ($r['issues'] as [$l, $t]): ?><div class="st-issue <?= $l === 'fail' ? 'dn' : 'wn' ?> small"><?= h($t) ?></div><?php endforeach; ?></td>
        <td class="small nowrap"><?= $r['active'] === 'active' && $r['since'] ? h(status_dur(time() - $r['since'])) : '–' ?></td>
        <td class="small nowrap mono"><?= h(status_bytes($r['mem'])) ?></td>
        <td class="small<?= $r['restarts'] ? ' wn' : '' ?>"><?= (int)$r['restarts'] ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<div class="card">
  <h2>Under the hood</h2>
  <dl class="st-facts">
    <div><dt>Portal version</dt><dd><?= h(news_latest() ?: '–') ?></dd></div>
    <div><dt>PHP</dt><dd><?= h(PHP_VERSION) ?></dd></div>
    <div><dt>Data folder</dt><dd class="mono small"><?= h($dd) ?></dd></div>
    <div><dt>Free disk</dt><dd class="<?= $free !== false && $tot && $free / $tot < 0.1 ? 'wn' : '' ?>"><?= $free !== false ? h(status_bytes((int)$free)) . ($tot ? ' <small>of ' . h(status_bytes((int)$tot)) . '</small>' : '') : '–' ?></dd></div>
    <div><dt>Database</dt><dd><?= $db !== false ? h(status_bytes((int)$db)) : '–' ?> <small><?= h(STORE_FILE) ?></small></dd></div>
    <div><dt>Last backup</dt><dd class="<?= $bk && time() - $bk['mtime'] > 2 * 86400 ? 'wn' : '' ?>"><?= $bk ? h(status_ago($bk['mtime'])) . ' <small>· ' . h(status_bytes($bk['size'])) . ($bk['enc'] ? ' · encrypted' : ' · not encrypted') . '</small>' : ($bkc['dir'] !== '' ? '<span class="wn">none yet</span>' : '<span class="muted">automatic backup is off</span>') ?></dd></div>
    <div><dt>TLS certificate</dt><dd class="<?= $certLeft !== null && $certLeft < 30 * 86400 ? 'wn' : '' ?>"><?= $certLeft !== null ? ($certLeft > 0 ? 'expires in ' . h(status_dur($certLeft)) : '<span class="dn">expired</span>') . ' <small>· ' . h(date('d.m.Y', (int)$tls['cert_not_after'])) . '</small>' : '<span class="muted">' . h($tls['mode'] !== '' ? $tls['mode'] : 'not managed by install.sh') . '</span>' ?></dd></div>
    <div><dt>Agents</dt><dd><?= $ag ? $agOn . ' of ' . count($ag) . ' online' : '<span class="muted">none</span>' ?></dd></div>
  </dl>
</div>
