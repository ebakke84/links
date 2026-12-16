<?php
// Sikkerhet › Nettverksskann (inkluderes fra security.php)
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
    $where = function (string $matched, string $ip) use ($assetByIp) {   // «https://10.0.0.5:443 (NAS)»
        $n = device_name($ip);
        if ($n === '' && ($as = $assetByIp($ip))) $n = (($as['name'] ?? '') !== '' || !empty($as['agent_id'])) ? sec_asset_label($as) : '';
        return $matched . ($n !== '' ? " ($n)" : '');
    };
    $newKeys = array_flip($ch['new_findings'] ?? []);
    $sevF = in_array($_GET['sev'] ?? '', SCAN_SEVERITIES, true) ? $_GET['sev'] : ''; ?>
<?php if (!scan_enabled()): ?>
<div class="card">
  <h2>The vulnerability scanner is not installed</h2>
  <p class="muted small">Install it with <code>sudo ./install.sh --scanner</code>. This sets up <strong>nmap</strong> and <strong>Nuclei</strong>, together with a dedicated system user and a systemd timer.
  The scan runs outside the web server, and the templates with known vulnerabilities are updated automatically before each run.</p>
</div>
<?php else: ?>
<?php $trg = data_file('scan-now.trigger');
      $pending = !$running && is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0); ?>
<div class="scan-head card<?= $running || $pending ? ' running' : '' ?>" id="scan-status" data-live="scan" data-active="<?= $running || $pending ? 1 : 0 ?>">
  <div class="scan-state">
    <span class="dot <?= $running || $pending ? 'wn pulse' : ($l ? 'up' : '') ?>" id="scan-dot"></span>
    <div>
      <strong id="scan-phase"><?= $pending ? 'Waiting for the scan to start …' : ($running ? h($st['phase'] ?: 'Scanning') : ($l ? 'Ready' : 'Not scanned yet')) ?></strong>
      <div class="muted small" id="scan-sub">
        <?php if ($running): ?>Started <?= h(scan_fmt_time($st['started'] ?? null, true)) ?><?= ($st['targets'] ?? 0) > 1 ? ' · target ' . (int)$st['target'] . ' of ' . (int)$st['targets'] : '' ?>
        <?php else: ?>Last: <?= h(scan_fmt_time($l['finished'] ?? null, true)) ?><?= $l ? ' (' . h(scan_fmt_dur((int)$l['duration'])) . ')' : '' ?> · Next: <?= $sch['mode'] === 'off' ? 'manual only' : h(scan_fmt_time($next, true)) ?><?php endif; ?>
      </div>
    </div>
  </div>
  <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_now"><input type="hidden" name="t" value="net">
    <button class="btn primary" id="scan-btn" <?= $running || $pending ? 'hidden' : '' ?>><svg class="i"><use href="#i-go"/></svg> Scan now</button><?= help('Starts a scan of all active targets right away. First nmap finds hosts and open ports, then Nuclei checks what answers against known vulnerabilities. Progress is shown here, and you can stop along the way – the results from the last completed scan are then kept.') ?></form>
  <form method="post" class="inline" id="scan-stop" <?= $running ? '' : 'hidden' ?> data-confirm="Stop the scan? The results from the last completed scan are kept."><?= csrf_field() ?><input type="hidden" name="a" value="scan_stop"><input type="hidden" name="t" value="net">
    <button class="btn danger">■ Stop</button></form>
  <div class="scan-prog" <?= $running ? '' : 'hidden' ?>><span id="scan-bar" data-pct="<?= (int)($st['pct'] ?? 0) ?>"></span></div>
</div>
<?php if (!empty($st['message']) && !$running): ?><div class="flash warn">Last run: <?= h($st['message']) ?></div><?php endif; ?>

<?php if ($l): ?>
<div class="sev-tiles">
  <?php foreach (SCAN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?t=net<?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= VULN_SEV_EN[$s] ?? $s ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($l['hosts']) ?></b><span>Hosts</span></div>
  <div class="sev-tile"><b><?= count($accNet) ?></b><span>Accepted</span></div>
</div>

<?php if (empty($ch['first'])):
    $chg = array_filter(['New findings' => count($ch['new_findings'] ?? []), 'Resolved' => count($ch['resolved'] ?? []), 'New hosts' => count($ch['new_hosts'] ?? []),
                         'Gone' => count($ch['gone_hosts'] ?? []), 'New ports' => count($ch['new_ports'] ?? []), 'Closed ports' => count($ch['closed_ports'] ?? [])]); ?>
<div class="card">
  <h2>Changes since the previous scan</h2>
  <?php if (!$chg): ?><p class="muted small">No changes.</p><?php else: ?>
  <div class="chg-list">
    <?php foreach ($ch['new_hosts'] ?? [] as $x): ?><span class="tag new">+ host <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['gone_hosts'] ?? [] as $x): ?><span class="tag gone">− host <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['new_ports'] ?? [] as $x): ?><span class="tag warn">+ port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['closed_ports'] ?? [] as $x): ?><span class="tag">− port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['resolved'] ?? [] as $x): ?><span class="tag new">✓ resolved: <?= h($x['name']) ?> (<?= h($x['matched']) ?>)</span><?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card" id="funn">
  <h2>Findings<?= $sevF ? ' – ' . (VULN_SEV_EN[$sevF] ?? $sevF) : '' ?> <span class="muted">– Nuclei <?= h($l['nuclei'] ?: '') ?>, templates <?= h($l['templates'] ?: '') ?></span></h2>
  <?php $list = array_filter($l['findings'], fn($f) => (!$sevF || $f['severity'] === $sevF) && !isset($accNet['net:' . $f['key']]));
  if (!$list): ?><p class="muted small">No findings<?= $sevF ? ' with this severity' : '' ?>. 👍</p><?php else: ?>
  <div class="findings">
  <?php foreach ($list as $f): ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= h(VULN_SEV_EN[$f['severity']] ?? ucfirst($f['severity'])) ?></span>
        <span class="f-name"><?= h($f['name']) ?><?= isset($newKeys[$f['key']]) ? ' <span class="tag new">new</span>' : '' ?></span>
        <span class="mono small f-where"><?= h($where($f['matched'], $f['ip'])) ?><?php $as = $f['ip'] !== '' ? $assetByIp($f['ip']) : null; if ($as && !empty($as['agent_id'])): ?> <a class="src-b b-agent" href="?t=agents&amp;id=<?= h($as['agent_id']) ?>" title="The machine has an agent – see packages and updates">agent</a><?php endif; ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cve'] || $f['cvss']): ?><p class="small">
          <?php foreach ($f['cve'] as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?>
          <?php if ($f['cvss']): ?><span class="tag">CVSS <?= h((string)$f['cvss']) ?></span><?php endif; ?></p><?php endif; ?>
        <?php if ($f['description']): ?><p class="small"><?= nl2br(h($f['description'])) ?></p><?php endif; ?>
        <?php if ($f['remediation']): ?><p class="small"><strong>Fix:</strong> <?= nl2br(h($f['remediation'])) ?></p><?php endif; ?>
        <?php if ($f['extracted']): ?><p class="small mono"><?= h(implode(', ', array_map('strval', $f['extracted']))) ?></p><?php endif; ?>
        <p class="small muted">Template: <span class="mono"><?= h($f['id']) ?></span>
        <?php foreach ($f['refs'] as $r): if (!preg_match('#^https?://#i', $r)) continue; ?> · <a href="<?= h($r) ?>" target="_blank" rel="noopener noreferrer"><?= h(parse_url($r, PHP_URL_HOST) ?: $r) ?></a><?php endforeach; ?></p>
        <?= accept_form('net:' . $f['key'], 'net', ['title' => $f['name'], 'severity' => $f['severity']], $where($f['matched'], $f['ip'])) ?>
      </div>
    </details>
  <?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>

<?= accepted_section($accNet, 'net') ?>

<?php $runs = scan_runs();
if (count($runs) >= 2):
    $rk = array_keys($runs);
    $ra = isset($runs[$_GET['ra'] ?? '']) ? $_GET['ra'] : $rk[1];
    $rb = isset($runs[$_GET['rb'] ?? '']) ? $_GET['rb'] : $rk[0];
    $cmp = isset($_GET['ra']) ? (($A = scan_run($ra)) && ($B = scan_run($rb)) ? scan_compare($A, $B) : null) : null; ?>
<details class="card" id="sammenlign"<?= isset($_GET['ra']) ? ' open' : '' ?>>
  <summary><h2>Compare scans <span class="muted">– <?= count($runs) ?> stored</span></h2></summary>
  <form method="get" class="sec-filter"><input type="hidden" name="t" value="net">
    <select name="ra"><?php foreach ($runs as $n => $ts): ?><option value="<?= h($n) ?>" <?= $n === $ra ? 'selected' : '' ?>><?= h(date('d.m.Y H:i', $ts)) ?></option><?php endforeach; ?></select>
    <span class="muted">→</span>
    <select name="rb"><?php foreach ($runs as $n => $ts): ?><option value="<?= h($n) ?>" <?= $n === $rb ? 'selected' : '' ?>><?= h(date('d.m.Y H:i', $ts)) ?></option><?php endforeach; ?></select>
    <button class="btn small primary">Compare</button></form>
  <?php if ($cmp !== null):
    $any = array_filter($cmp); ?>
    <?php if (!$any): ?><p class="muted small">No differences.</p><?php else: ?>
    <div class="chg-list">
      <?php foreach ($cmp['new_hosts'] as $x): ?><span class="tag new">+ host <?= h($x) ?></span><?php endforeach; ?>
      <?php foreach ($cmp['gone_hosts'] as $x): ?><span class="tag gone">− host <?= h($x) ?></span><?php endforeach; ?>
      <?php foreach ($cmp['new_ports'] as $x): ?><span class="tag warn">+ port <?= h($x) ?></span><?php endforeach; ?>
      <?php foreach ($cmp['closed_ports'] as $x): ?><span class="tag">− port <?= h($x) ?></span><?php endforeach; ?>
      <?php foreach ($cmp['new_findings'] as $x): ?><span class="tag gone">+ <?= h($x['name']) ?> (<?= h($x['matched']) ?>)</span><?php endforeach; ?>
      <?php foreach ($cmp['resolved'] as $x): ?><span class="tag new">✓ <?= h($x['name']) ?> (<?= h($x['matched']) ?>)</span><?php endforeach; ?>
    </div>
    <?php endif; ?>
  <?php endif; ?>
</details>
<?php endif; ?>

<div class="card">
  <h2>Hosts and open ports <span class="muted">– name the devices, and the names show in findings and across scans</span></h2>
  <?php if (!$l['hosts']): ?><p class="muted small">No hosts answered.</p><?php else: ?>
  <table class="list admin tt" data-filter="Filter hosts: IP, name, port, service …">
    <thead><tr><th>IP</th><th>Name</th><th>Device</th><th>Network</th><th>Open ports</th></tr></thead>
    <tbody>
    <?php foreach ($l['hosts'] as $ip => $hh): ?>
      <tr><td class="mono" data-v="<?= sprintf('%010u', ip2long((string)$ip) ?: 0) ?>"><?= h((string)$ip) ?><?= in_array((string)$ip, $ch['new_hosts'] ?? [], true) ? ' <span class="tag new">new</span>' : '' ?></td>
        <td class="small" data-v="<?= h(device_name((string)$ip) ?: (string)$hh['name']) ?>"><form method="post" class="name-form"><?= csrf_field() ?><input type="hidden" name="a" value="device_name"><input type="hidden" name="t" value="net"><input type="hidden" name="ip" value="<?= h((string)$ip) ?>">
          <input name="name" maxlength="80" value="<?= h(device_name((string)$ip)) ?>" placeholder="<?= h($hh['name'] ?: 'Name it …') ?>"><button class="btn small ghost" title="Save name"><svg class="i"><use href="#i-check"/></svg></button></form></td>
        <td class="small nowrap"><?php $as = $assetByIp((string)$ip);
          if ($as): ?><a href="?t=enheter&amp;a=<?= h($as['id']) ?>" title="Open the device"><?= h(sec_asset_label($as)) ?></a> <?= sec_asset_badges($as) ?>
          <?php if (!empty($as['agent_id'])): $agd = $as['data']['agent'] ?? []; ?><div class="muted small"><a href="?t=agents&amp;id=<?= h($as['agent_id']) ?>">Agent</a>: <?= (int)($agd['updates_security'] ?? 0) ?> security upd.<?= !empty($agd['reboot']) ? ' · reboot' : '' ?></div>
          <?php elseif (array_intersect(array_column($hh['ports'], 'port'), [22, 3389, 445, 5985])): ?><div class="muted small">no agent</div><?php endif; ?>
          <?php endif; ?></td>
        <td class="small muted"><?= h($hh['target']) ?><div><a class="small" href="admin.php?p=mon&amp;pick=<?= h(rawurlencode((string)$ip)) ?>#pick" title="Monitor the services on this device">Monitor →</a></div></td>
        <td class="ports" data-v="<?= count($hh['ports']) ?>"><?php foreach ($hh['ports'] as $pp): ?><span class="port" title="<?= h(trim($pp['service'] . ' ' . $pp['version'])) ?>"><b><?= (int)$pp['port'] ?></b> <?= h($pp['service']) ?><?= $pp['version'] !== '' ? ' <i>' . h($pp['version']) . '</i>' : '' ?></span><?php endforeach; ?><?= !$hh['ports'] ? '<span class="muted small">–</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card">
  <h2>Targets <span class="muted">– networks to scan (max /20 per target)</span> <?= help('Networks the portal scans. Use Exclusions for addresses that must not be touched (printers, old control systems and the like). Networks larger than /20 are split into several targets.') ?></h2>
  <?php if ($scfg['targets']): ?>
  <table class="list admin">
    <thead><tr><th>Name</th><th>Network</th><th>Exclusions</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($scfg['targets'] as $t): ?>
      <tr class="<?= empty($t['enabled']) ? 'off' : '' ?>"><td><strong><?= h($t['name']) ?></strong><?= empty($t['enabled']) ? ' <span class="tag">off</span>' : '' ?></td>
        <td class="mono small"><?= h($t['cidr']) ?></td><td class="mono small"><?= h($t['exclude'] ?: '–') ?></td>
        <td class="r nowrap">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_toggle"><input type="hidden" name="t" value="net"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small"><?= empty($t['enabled']) ? 'Turn on' : 'Turn off' ?></button></form>
          <form method="post" class="inline" data-confirm="Remove <?= h($t['cidr']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_delete"><input type="hidden" name="t" value="net"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small danger">Remove</button></form>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php else: ?><p class="muted small">No targets yet.</p><?php endif; ?>
  <h3>New target</h3>
  <form method="post" class="grid c4" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_target_add"><input type="hidden" name="t" value="net">
    <label>Name<input name="name" placeholder="Office LAN"></label>
    <label>Network (CIDR)<input name="cidr" required class="mono" placeholder="192.168.10.0/24"></label>
    <label class="s2">Exclusions <span class="muted">(optional – IPs or networks that must not be touched, comma-separated)</span><input name="exclude" class="mono" placeholder="192.168.10.1, 192.168.10.200/29"></label>
    <div class="wide"><button class="btn primary">Add</button></div>
  </form>
</div>

<div class="card">
  <h2>Schedule and options</h2>
  <form method="post" class="grid c5">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_schedule"><input type="hidden" name="t" value="net">
    <label>Run<select name="mode">
      <option value="daily" <?= $sch['mode'] === 'daily' ? 'selected' : '' ?>>Every night</option>
      <option value="weekly" <?= $sch['mode'] === 'weekly' ? 'selected' : '' ?>>Once a week</option>
      <option value="off" <?= $sch['mode'] === 'off' ? 'selected' : '' ?>>Manual only</option></select></label>
    <label>Weekday (weekly)<select name="weekday"><?php foreach (SCAN_WEEKDAYS as $n => $wd): ?><option value="<?= $n ?>" <?= (int)$sch['weekday'] === $n ? 'selected' : '' ?>><?= $wd ?></option><?php endforeach; ?></select></label>
    <label>Time<select name="hour"><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (int)$sch['hour'] === $hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
    <label>Ports per host <?= help('How many of the most common ports nmap checks on each host. 1000 gives the best coverage, 100 is much faster.') ?><select name="top_ports">
      <option value="1000" <?= (int)$scfg['options']['top_ports'] === 1000 ? 'selected' : '' ?>>1000 most common</option>
      <option value="100" <?= (int)$scfg['options']['top_ports'] === 100 ? 'selected' : '' ?>>100 most common (fast)</option></select></label>
    <label>Max packets per second <?= help('Limits how hard the scan hits the network (both nmap and Nuclei). Lower it over slow links or VPN.') ?><input type="number" name="rate" min="50" max="2000" value="<?= (int)$scfg['options']['rate'] ?>"></label>
    <label class="wide">Nuclei scope <?= help('Known vulnerabilities: CVEs, KEV, misconfiguration and exposed files – recommended and fastest. Smart: Nuclei picks templates based on the technology it finds. Everything: all templates, can take several hours on large networks.') ?><select name="scope"><?php foreach (SCAN_SCOPES as $k => [$lbl, $desc]): ?><option value="<?= $k ?>" <?= ($scfg['options']['scope'] ?? 'known') === $k ? 'selected' : '' ?>><?= h($lbl) ?> – <?= h($desc) ?></option><?php endforeach; ?></select></label>
    <label class="check wide"><input type="checkbox" name="default_login" <?= !empty($scfg['options']['default_login']) ? 'checked' : '' ?>> Test default passwords <span class="muted">(tries to log in – may lock accounts)</span> <?= help('Tries known default passwords (admin/admin and the like) against login pages. May lock accounts with lockout rules and trigger alerts in other systems – only enable it if you know it is OK.') ?></label>
    <div class="wide"><button class="btn primary">Save</button></div>
  </form>
  <p class="muted small">The scan is designed to be gentle: no DoS, fuzzing or intrusive templates, and no callbacks to external services (Nuclei runs with <code>-ni</code>). It checks known vulnerabilities (CVE), misconfiguration, outdated versions and exposed panels.</p>
</div>
<?php endif; ?>
