<?php
// Sikkerhet › Agenter (inkluderes fra security.php)
    require_once __DIR__ . '/agent-ops.php';
    $base = (($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'portal');
    $ago = function (?int $ts): string {
        if (!$ts) return 'never';
        $d = time() - $ts;
        return $d < 90 ? 'just now' : ($d < 5400 ? round($d / 60) . ' min ago' : ($d < 172800 ? round($d / 3600) . ' h ago' : round($d / 86400) . ' d ago'));
    };
    $aid = (string)($_GET['id'] ?? '');
    $conf = agents_conf();
    if ($aid !== '' && isset($conf['agents'][$aid])):
        $ag = $conf['agents'][$aid] + ['id' => $aid];
        $d  = agent_data($aid) ?? [];
        $rp = $d['report'] ?? ['meta' => [], 'packages' => [], 'updates' => [], 'ports' => [], 'users' => [], 'checks' => []];
        $m  = $rp['meta'];
        $online = agent_online($ag);
        $pull = agent_is_pull($ag);
        $contact = agent_contact($aid);
        $acc = array_filter(accepted_all(), fn($k) => str_starts_with((string)$k, "agt:$aid:"), ARRAY_FILTER_USE_KEY);
        $findings = array_filter((array)($d['findings'] ?? []), fn($f) => !isset($acc["agt:$aid:" . $f['key']]));
        $counts = agent_counts($aid, $d);
        $sevF = in_array($_GET['sev'] ?? '', VULN_SEVERITIES, true) ? $_GET['sev'] : '';
        $hid = '<input type="hidden" name="id" value="' . h($aid) . '">';
        $upt = (int)($m['uptime'] ?? 0); ?>
<p class="back-row"><a href="?t=agents" class="back-link"><svg class="i"><use href="#i-left"/></svg> All agents</a>
<?php $asx = current(array_filter(sec_assets(), fn($x) => ($x['agent_id'] ?? '') === $aid));
if ($asx): ?><a class="small" href="?t=enheter&amp;a=<?= h($asx['id']) ?>">Device and all findings (also from scans) →</a><?php endif; ?></p>
<div class="card agent-head">
  <div class="ah-title">
    <span class="dot <?= $online ? 'up' : ($pull && !$d && !$contact ? 'warn' : 'down') ?>"></span>
    <div>
      <h2><?= h(agent_display($ag)) ?> <span class="tag"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Windows' : 'Linux' ?></span><?php if (live_on($aid)): ?> <span class="tag ok-t" title="The machine holds a connection open to the portal, so it answers within seconds">Live</span><?php endif; ?></h2>
      <div class="muted small"><?= h($m['os_name'] ?? '') ?> · last contact <?= h($ago(agent_last_contact($ag))) ?> · last report <?= h($ago($ag['last_seen'] ?? 0)) ?><?= !empty($contact['boot']) ? ' · booted ' . h(date('d.m H:i', (int)$contact['boot'])) : '' ?><?= !empty($d['processing']) ? ' · computing findings …' : '' ?></div>
    </div>
    <form method="post" class="name-form ah-rename"><?= csrf_field() ?><input type="hidden" name="a" value="agent_rename"><input type="hidden" name="t" value="agents"><?= $hid ?>
      <input name="name" maxlength="80" value="<?= h($ag['name'] ?? '') ?>" placeholder="Display name (optional)"><button class="btn small ghost" title="Save name"><svg class="i"><use href="#i-check"/></svg></button></form>
    <?php $pend = agent_check_pending($ag); $av = (int)($m['agent_version'] ?? 1); ?>
    <div class="ah-check" data-live="agent" data-id="<?= h($aid) ?>" data-since="<?= (int)($d['received'] ?? 0) ?>" data-pending="<?= $pend ? 1 : 0 ?>">
      <?php if ($pull && !$d && !$contact): ?><span class="small muted">Not installed yet – follow the steps below.</span>
      <?php elseif ($pend): ?><span class="dot wn pulse"></span><span id="agent-live" class="small">Waiting for the agent …</span>
      <?php else: ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="t" value="agents"><?= $hid ?>
        <button class="btn small primary" title="The agent sends a new report <?= live_quick($aid) ? 'at once' : 'within ' . ($pull ? '2–4' : '1–2') . ' minutes' ?>">⟳ Check now</button></form><?= help('Asks the agent to send a new report right away, instead of waiting for the next hour. Useful right after you have updated the machine. On Linux the agent also refreshes the package lists first (apt-get update, or dnf --refresh), unless that was done in the last 10 minutes; Windows always asks Windows Update directly. The agent asks the portal every minute (Windows: every 2 minutes), so it takes 1–2 minutes. The page updates by itself.') ?><?php endif; ?>
    </div>
  </div>
  <?php $av = max($av, (int)($contact['version'] ?? 0));
  $setup = $pull && !$d && !$contact;   // lagt til, men ikke installert ennå
  if ($setup): elseif ($av < 2): ?><p class="flash warn small">The agent is v<?= $av ?> and cannot “Check now” or update itself. Run the install command (Add agent) once on the machine – after that it updates itself.</p>
  <?php elseif ($av < AGENT_LATEST): ?><p class="flash small">The agent is v<?= $av ?>, the newest is v<?= AGENT_LATEST ?>. It updates itself at the next contact with the portal (within a couple of minutes).<?= $online ? '' : ' It has no contact now – see Troubleshooting in the README to install the newest version by hand.' ?></p><?php endif; ?>
  <?php if (!empty($contact['error'])): ?><p class="flash warn small"><strong>The agent reported an error</strong> <?= h(date('d.m H:i', (int)strtok($contact['error'], ' '))) ?>: <?= h(preg_replace('/^\d+ /', '', $contact['error'])) ?></p><?php endif; ?>
  <?php if (!$online && !$pull): ?><p class="flash err small">No contact since <?= h(date('d.m H:i', agent_last_contact($ag))) ?>. Run <code>sudo /usr/local/sbin/linkportal-agent --status</code> on the machine to see why.</p><?php endif; ?>
  <?php if (!$setup): ?>
  <dl class="agent-meta">
    <div><dt>Hostname</dt><dd class="mono"><?= h($m['fqdn'] ?? $ag['hostname'] ?? '') ?></dd></div>
    <div><dt>IP</dt><dd class="mono"><?= h(str_replace(',', ', ', $m['ips'] ?? '')) ?: h($ag['ip'] ?? '') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Build' : 'Kernel' ?></dt><dd class="mono"><?= h($m['kernel'] ?? '') ?></dd></div>
    <div><dt>Uptime</dt><dd><?= $upt ? h(intdiv($upt, 86400) . ' d ' . intdiv($upt % 86400, 3600) . ' h') : '–' ?></dd></div>
    <div><dt>Machine</dt><dd><?= h($m['cpu'] ?? '') ?><?= !empty($m['mem_mb']) ? ' · ' . round((int)$m['mem_mb'] / 1024) . ' GB memory' : '' ?></dd></div>
    <div><dt>Disk</dt><dd><?= h($m['disk_root'] ?? '–') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Domain' : 'Platform' ?></dt><dd><?= h(($ag['os_family'] ?? '') === 'windows' ? ($m['domain'] ?? '') : ($m['virt'] ?? '')) ?></dd></div>
    <div><dt>Updates</dt><dd><?= (int)($d['updates_security'] ?? 0) ?> security · <?= (int)($d['updates_total'] ?? 0) ?> total<?= ($m['reboot_required'] ?? '0') === '1' ? ' · <span class="tag warn">reboot</span>' : '' ?></dd></div>
    <div><dt>Last updated</dt><dd><?= !empty($m['last_upgrade']) ? h(date('d.m.Y', (int)$m['last_upgrade'])) : '–' ?></dd></div>
    <div><dt>Supported until</dt><dd><?= !empty($d['eol']) ? h(date('d.m.Y', (int)$d['eol']['ts'])) : '<span class="muted">unknown</span>' ?></dd></div>
    <div><dt>CVE database</dt><dd><?= h(($d['osv']['status'] ?? '–') === 'ok' ? 'OSV · ' . ($d['osv']['eco'] ?? '') . ((int)($d['osv']['unfixed'] ?? 0) ? ' · ' . (int)$d['osv']['unfixed'] . ' without a fix yet' : '') : (($ag['os_family'] ?? '') === 'windows' ? 'Windows Update' : ($d['osv']['status'] ?? '–'))) ?><?php if (isset($d['osv']['kept'])): ?> <span class="muted small">· <?= (int)$d['osv']['kept'] ?> findings kept from the last successful lookup</span><?php endif; ?></dd></div>
    <?php $tp = AGENT_TRANSPORT[$ag['transport'] ?? ''] ?? null; ?>
    <div><dt>Connection</dt><dd><?php if ($tp): ?><span class="tag <?= $tp[0] === 'ok' ? 'ok-t' : $tp[0] ?>"><?= h($tp[1]) ?></span> <?= help($tp[2]) ?><?php else: ?><span class="muted">unknown until the next report</span><?php endif; ?></dd></div>
    <?php $sgn = (string)($contact['sign'] ?? ''); $sgp = agent_signing(); ?>
    <div><dt>Update signing</dt><dd><?php if (str_starts_with($sgn, 'pinned ')): $kfp = substr($sgn, 7); ?><span class="tag <?= $sgp['on'] && $kfp !== $sgp['fp'] ? 'gone' : 'ok-t' ?>">Key pinned</span> <span class="mono small muted"><?= h(substr($kfp, 0, 16)) ?>…</span><?= $sgp['on'] && $kfp !== $sgp['fp'] ? ' <span class="small bad">– another key than the portal’s, so updates are refused. Reinstall with the command under Add agent.</span>' : '' ?>
      <?php elseif ($sgn === 'none'): ?><span class="tag warn">No key pinned</span><?= help('Updates are installed without a signature check. The agent pins the key by itself at the next hourly report once the portal has one (bin/sign-agent.sh).') ?>
      <?php else: ?><span class="muted">unknown (agent older than v9)</span><?php endif; ?></dd></div>
    <div><dt>Agent</dt><dd>v<?= h($m['agent_version'] ?? '?') ?> · enrolled <?= h(date('d.m.Y', (int)($ag['created'] ?? 0))) ?></dd></div>
  </dl>
  <?php endif; ?>
</div>

<?php if ($pull): $ps = pull_state($aid); $pp = $ag['pull']; $open = !$ps['ok']; $isWin = ($ag['os_family'] ?? '') === 'windows'; $hidP = $hid . '<input type="hidden" name="t" value="agents">' . csrf_field();
  $signBad = agent_signing()['on'] && !agent_signing()['ok']; ?>
<div class="card" id="pull">
  <h2>The portal connects to this agent <?= help('The portal contacts the agent every minute, and at once when you press something here, through a port forward in the firewall where the server is. The agent never contacts the portal. The content is encrypted, and both sides prove who they are with a key that only this agent and the portal have. Anyone else who connects gets no answer.') ?></h2>
  <p class="small"><span class="dot <?= $ps['error'] !== '' && !$open ? 'down' : ($open ? 'warn' : 'up') ?>"></span>
    <span class="mono"><?= h($pp['host']) ?></span> port <b><?= (int)$pp['port'] ?></b> → port <b><?= (int)$pp['lport'] ?></b> on the server
    · <?= $ps['ok'] ? 'last answer ' . h($ago($ps['ok'])) : 'no answer yet' ?><?= $ps['tried'] ? ' · last tried ' . h($ago($ps['tried'])) : '' ?></p>
  <?php if ($ps['error'] !== ''): ?><p class="flash <?= $open ? 'warn' : 'err' ?> small"><?= h($ps['error']) ?></p><?php endif; ?>
  <?php if ($open): ?>
  <ol class="steps pull-steps">
    <li><b>Download the install file</b> and copy it to the server. It contains the key for this server, so do not share it.
      <?php if ($signBad): ?><p class="flash warn small">The agent scripts must be signed first: run <code>./bin/sign-agent.sh</code> on your trusted machine, commit the .sig files and deploy.</p>
      <?php else: ?><form method="post"><?= $hidP ?><input type="hidden" name="a" value="agent_pull_file"><button class="btn small primary">Download for <?= $isWin ? 'Windows' : 'Linux' ?></button></form><?php endif; ?></li>
    <li><b>Run it on the server</b> <?= $isWin ? '(PowerShell as administrator)' : '(needs systemd, openssl and gzip)' ?>
      <pre class="mono small code"><?= $isWin ? 'powershell -ExecutionPolicy Bypass -File .\\' : 'sudo bash ' ?><?= h(pull_file_name($ag)) ?></pre>
      <span class="muted small"><?= $isWin ? 'The installer opens the port in Windows Firewall. Delete the file afterwards.' : 'The file deletes itself afterwards. If ufw or firewalld is on, the installer shows the command that opens the port.' ?></span></li>
    <li><b>Forward the port in the firewall</b> where the server is: TCP <b><?= (int)$pp['port'] ?></b> on <span class="mono"><?= h($pp['host']) ?></span> → the server’s internal address, port <b><?= (int)$pp['lport'] ?></b>. Allow only the portal’s public address as source.</li>
    <li><b>Test the connection.</b></li>
  </ol>
  <?php endif; ?>
  <form method="post" class="inline"><?= $hidP ?><input type="hidden" name="a" value="agent_pull_test"><button class="btn small<?= $open ? ' primary' : '' ?>">Test connection</button></form>
  <details class="pull-edit"><summary>Change address or create a new install file</summary>
    <form method="post" class="pull-form"><?= $hidP ?><input type="hidden" name="a" value="agent_pull_save">
      <label>Address <input name="host" required maxlength="253" value="<?= h($pp['host']) ?>"></label>
      <label>Port <input name="port" required inputmode="numeric" pattern="[0-9]{1,5}" value="<?= (int)$pp['port'] ?>"></label>
      <button class="btn small">Save address</button></form>
    <form method="post" class="pull-form" data-confirm="Create a new install file? The portal loses contact with this agent until the new file has been run on the server."><?= $hidP ?><input type="hidden" name="a" value="agent_pull_renew">
      <label>Port on the server <input name="lport" required inputmode="numeric" pattern="[0-9]{1,5}" value="<?= (int)$pp['lport'] ?>"></label>
      <label>The agent answers only <input name="allow" value="<?= h(implode(', ', $pp['allow'])) ?>" placeholder="anyone with the key"></label>
      <button class="btn small">New install file</button></form>
    <p class="muted small">A new install file has a new key. Use it if the old file may have leaked, or to change the port or addresses on the server.</p>
  </details>
</div>
<?php endif; ?>
<?php if (!$pull || $d): // ikke satt opp ennå: ingenting å vise under ?>
<nav class="seg subnav ops-jump" aria-label="On this page"><a href="#health">Health</a><a href="#actions">Actions</a><a href="#funn">Findings</a><a href="#auto">Updates</a><?php if (!empty($rp['containers'])): ?><a href="#containers">Containers</a><?php endif; ?><a href="#changes">What changed</a><?php if (wt_want($ag)): ?><a href="?t=traffic">Web traffic</a><?php endif; ?><?php if (($contact['diag'] ?? '') === 'on'): ?><a href="index.php?from=<?= h($ag['id']) ?>#tools/agent">Ping &amp; traceroute</a><?php endif; ?></nav>
<?php ops_health_card($ag, $contact); ops_actions_card($ag, $contact, $d); ?>

<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?t=agents&amp;id=<?= h($aid) ?><?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($rp['packages']) ?></b><span><?= ($ag['os_family'] ?? '') === 'windows' ? 'Programs' : 'Packages' ?></span></div>
  <div class="sev-tile"><b><?= count($acc) ?></b><span>Accepted</span></div>
</div>

<div class="card" id="funn">
  <h2>Findings<?= $sevF ? ' – ' . VULN_SEV_NO[$sevF] : '' ?></h2>
  <?php $list = array_filter($findings, fn($f) => !$sevF || $f['severity'] === $sevF);
  if (!$d): ?><p class="muted small">Waiting for the first report from the agent.</p>
  <?php elseif (!$list): ?><p class="muted small">No findings<?= $sevF ? ' with this severity' : '' ?>. 👍</p>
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
    <summary><span class="sev-pill sev-<?= h($top) ?>"><?= VULN_SEV_NO[$top] ?></span><span class="f-name"><?= count($blk['items']) ?> security updates pending</span>
      <span class="small muted"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Install via Windows Update' : 'Solved with apt upgrade / dnf upgrade' ?></span></summary>
  <?php endif; ?>
  <div class="findings">
  <?php foreach ($blk['items'] as $f): $isNew = ($d['seen'][$f['key']] ?? 0) > time() - 86400 && ($d['seen'][$f['key']] ?? 0) > (int)($ag['created'] ?? 0) + 7200; ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= VULN_SEV_NO[$f['severity']] ?></span>
        <span class="f-name"><?= h($f['title']) ?><?= $isNew ? ' <span class="tag new">new</span>' : '' ?></span>
        <span class="small f-where"><?= h(['cve' => 'Vulnerable package', 'update' => 'Update', 'check' => 'Hardening', 'eol' => 'OS support'][$f['kind']] ?? '') ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cves']): ?><p class="small"><?php foreach (array_slice($f['cves'], 0, 20) as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?></p><?php endif; ?>
        <?php if ($f['detail'] !== ''): ?><p class="small f-detail"><?= nl2br(h($f['detail'])) ?></p><?php endif; ?>
        <?php if ($f['fix'] !== ''): ?><p class="small"><strong>Fix:</strong> <?= h($f['fix']) ?></p><?php endif; ?>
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

<?php ops_changes_card($ag); ops_containers_card($ag, $rp); ?>
<?php $au = agent_auto($rp); $isW = ($ag['os_family'] ?? '') === 'windows'; if ($d): ?>
<div class="card" id="auto">
  <h2>Automatic updates <?php if ($au): ?><span class="tag <?= AUTO_TAG[$au['state']] ?>"><?= h($au['label']) ?></span><?php endif; ?> <?= help($isW
    ? 'What Windows Update is set to do on this machine, read from policy, MDM and the machine’s own settings. Another tool (RMM, for example) can also install updates without it showing here as a setting, but what it installs through Windows Update shows in the list. Antivirus definitions are left out.'
    : 'What the machine is set to do by itself, as the system reads the settings. The list shows what was actually installed by the automatic job, not what you upgraded by hand. The portal only reads this and changes nothing.') ?></h2>
  <?php if (!$au): ?><p class="muted small">Needs agent v15. The agent updates itself, and the settings come with the next report.</p>
  <?php else: ?>
  <?php foreach ($au['why'] as $w): ?><p class="flash <?= $au['state'] === 'unknown' ? '' : 'warn' ?> small"><?= h($w) ?></p><?php endforeach; ?>
  <?php foreach ($au['notes'] as $w): ?><p class="muted small"><?= h($w) ?></p><?php endforeach; ?>
  <dl class="agent-meta auto-meta">
    <div><dt>What is <?= in_array($au['state'], ['on', 'warn'], true) ? 'installed' : 'set up' ?></dt><dd><?= h($au['what'] ?: '–') ?><?php if ($isW): foreach ($au['what_list'] as $x): ?><br><span class="small muted"><?= h($x) ?></span><?php endforeach; endif; ?></dd></div>
    <div><dt>When</dt><dd><?= h($au['when'] ?: '–') ?><?php if ($au['next'] && in_array($au['state'], ['on', 'warn', 'notify'], true)): ?><br><span class="small muted">next run <?= h(date('d.m H:i', $au['next'])) ?></span><?php endif; ?></dd></div>
    <div><dt>Automatic reboot</dt><dd><?= h($au['reboot_text'] ?: '–') ?><?php if ($au['reboot_at'] > time()): ?><br><span class="tag warn">restarts <?= h(date('d.m H:i', $au['reboot_at'])) ?></span><?php elseif (($m['reboot_required'] ?? '0') === '1'): ?><br><span class="tag warn">reboot pending</span><?php endif; ?></dd></div>
    <div><dt><?= $isW ? 'Last installed' : 'Last completed run' ?></dt><dd><?= $au['last'] ? h(date('d.m.Y H:i', $au['last'])) : '–' ?></dd></div>
    <?php if ($au['exclude']): ?><div><dt>Never updated automatically</dt><dd class="mono small"><?= h(implode(', ', $au['exclude'])) ?></dd></div><?php endif; ?>
    <?php if ($au['only']): ?><div><dt><?= $au['only_strict'] ? 'Only these packages' : 'Whitelist (not strict)' ?></dt><dd class="mono small"><?= h(implode(', ', $au['only'])) ?></dd></div><?php endif; ?>
    <?php if ($au['mail'] !== ''): ?><div><dt>Reports by e-mail to</dt><dd><?= h($au['mail']) ?></dd></div><?php endif; ?>
  </dl>
  <h3><?= $isW ? 'Installed through Windows Update' : 'Installed automatically' ?></h3>
  <?php if (!$au['done']): ?>
  <p class="muted small"><?= in_array($au['tool'], ['dnf-automatic', 'dnf5-automatic', 'yum-cron'], true) ? 'The agent cannot tell automatic installations from manual ones on this system. “Last updated” at the top shows when a package was last installed.' : ($isW ? 'Nothing in the history.' : 'Nothing in the apt history for this month and the last.') ?></p>
  <?php else: ?>
  <table class="list admin auto-log"><tbody>
    <?php foreach ($au['done'] as $x): $bad = !$x['ok']; ?>
    <tr><td class="nowrap small"><?= $x['ts'] ? h(date('d.m.Y', $x['ts'])) : '–' ?></td>
      <td class="nowrap small"><?= $bad ? '<span class="tag gone">failed</span>' : $x['n'] . ($isW ? ' update' : ' package') . ($x['n'] === 1 ? '' : 's') ?><?= $isW && $x['by'] !== '' ? '<br><span class="muted">' . h($x['by']) . '</span>' : '' ?></td>
      <td class="small muted"><?= h($x['text']) ?></td></tr>
    <?php endforeach; ?>
  </tbody></table>
  <?php endif; ?>
  <details class="auto-raw"><summary>All settings the agent read</summary>
    <table class="list admin"><tbody><?php foreach ($au['raw'] as [$k, $x]): ?><tr><td class="mono small"><?= h($k) ?></td><td class="mono small"><?= h(preg_match('/^(last_|next$|triggered|reboot_at)/', $k) && ctype_digit($x) ? date('d.m.Y H:i', (int)$x) : $x) ?></td></tr><?php endforeach; ?></tbody></table>
  </details>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="agent-grid">
  <div class="card">
    <h2>Hardening</h2>
    <?php if (!$rp['checks']): ?><p class="muted small">No data.</p><?php else: ?>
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
    <h2>Users <span class="muted">– <?= ($ag['os_family'] ?? '') === 'windows' ? 'local and members of Administrators' : 'with login or sudo' ?></span></h2>
    <?php if (!$rp['users']): ?><p class="muted small">No data.</p><?php else: ?>
    <table class="list admin tt">
      <thead><tr><th>User</th><th>Role</th><th>Details</th></tr></thead>
      <tbody>
      <?php foreach ($rp['users'] as $u): ?>
        <tr class="<?= $u['enabled'] === '1' ? '' : 'off' ?>"><td class="mono"><?= h($u['name']) ?></td>
          <td><?= $u['admin'] === '1' ? '<span class="tag warn">admin</span>' : '<span class="tag">user</span>' ?><?= $u['enabled'] === '1' ? '' : ' <span class="tag">disabled</span>' ?></td>
          <td class="small muted"><?= h($u['detail']) ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>
</div>

<div class="card">
  <h2>Listening ports <span class="muted">– <?= count($rp['ports']) ?></span></h2>
  <?php if (!$rp['ports']): ?><p class="muted small">No data.</p><?php else: ?>
  <div class="port-list">
    <?php foreach ($rp['ports'] as $pt):
      $local = preg_match('/^(127\.|::1$|localhost)/', $pt['address']);
      $all = in_array($pt['address'], ['0.0.0.0', '::', '*', '[::]'], true); ?>
    <span class="port<?= $local ? ' lo' : '' ?>" title="<?= h($pt['proto'] . ' ' . $pt['address'] . ':' . $pt['port']) ?>"><b><?= h($pt['port']) ?></b>/<?= h($pt['proto']) ?> <?= h($pt['process']) ?> <i><?= $local ? 'local' : ($all ? 'all' : h($pt['address'])) ?></i></span>
    <?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>

<?php if ($rp['updates']): ?>
<details class="card">
  <summary><h2>Pending updates <span class="muted">– <?= count($rp['updates']) ?>, <?= (int)($d['updates_security'] ?? 0) ?> security</span></h2></summary>
  <table class="list admin tt" data-filter="Filter updates …">
    <thead><tr><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'KB' : 'Package' ?></th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Title' : 'Version' ?></th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rp['updates'] as $u): ?>
      <tr><td class="mono small"><?= h($u['id']) ?></td>
        <td class="small"><?= h($u['title'] !== '' ? $u['title'] : $u['current'] . ' → ' . $u['new']) ?></td>
        <td class="r"><?= $u['security'] === '1' ? '<span class="tag gone">security' . ($u['severity'] !== '' ? ' · ' . h($u['severity']) : '') . '</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>
<?php endif; ?>

<details class="card">
  <summary><h2><?= ($ag['os_family'] ?? '') === 'windows' ? 'Installed programs' : 'Installed packages' ?> <span class="muted">– <?= count($rp['packages']) ?></span></h2></summary>
  <table class="list admin tt" data-filter="Filter packages: name, version …">
    <thead><tr><th>Name</th><th>Version</th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Publisher' : 'Source package' ?></th></tr></thead>
    <tbody>
    <?php foreach ($rp['packages'] as $pk): ?>
      <tr><td class="small"><?= h($pk['name']) ?></td><td class="mono small"><?= h($pk['version']) ?></td><td class="small muted"><?= h(($ag['os_family'] ?? '') === 'windows' ? $pk['extra'] : $pk['source']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>

<?php $lg = $rp['log'] ?? []; ?>
<details class="card agent-log"<?= $lg && preg_match('/\b(fail|error|invalid|denied|refused|timed out|hung|already running)\b/i', implode("\n", array_column(array_slice($lg, -15), 'msg'))) ? ' open' : '' ?>>
  <summary><h2>Agent log <span class="muted">– <?= $lg ? count($lg) . ' lines, as of the last report ' . h($ago($ag['last_seen'] ?? 0)) : 'none yet' ?></span></h2></summary>
  <?php if (!$lg): ?>
  <p class="muted small">The agent sends its own log with each report from v11<?= ($ag['os_family'] ?? '') === 'windows' ? ' (agent.log)' : ' (journalctl -u linkportal-agent)' ?>. Press <b>Check now</b> to get a fresh report.</p>
  <?php else: ?>
  <p class="muted small">The last <?= count($lg) ?> lines from <?= ($ag['os_family'] ?? '') === 'windows' ? '<code>agent.log</code>' : '<code>journalctl -u linkportal-agent</code>' ?> on the machine, newest at the top. Press <b>Check now</b> for a fresh copy. Anything that looks like a token or password is hidden.</p>
  <div class="agent-logbox" tabindex="0"><table class="mono small"><tbody>
  <?php foreach (array_reverse($lg) as $ln): $bad = preg_match('/\b(fail(ed|ure)?|error|invalid|denied|refused|timed out|hung|already running|unknown agent)\b/i', $ln['msg']); $ts = strtotime(str_replace('T', ' ', $ln['ts'])); ?>
    <tr<?= $bad ? ' class="bad"' : '' ?>><td class="lg-ts muted"><?= h($ts ? date('d.m H:i:s', $ts) : $ln['ts']) ?></td><td><?= h($ln['msg']) ?></td></tr>
  <?php endforeach; ?>
  </tbody></table></div>
  <?php endif; ?>
</details>

<?php endif; ?>
<div class="card danger-zone">
  <h2>Remove the agent</h2>
  <p class="muted small"><?= $pull ? 'Deletes all data and the key, and the portal stops connecting. Remember to remove the port forward too. Uninstall the agent on the machine with' : 'Deletes all data and revokes the token. The agent on the machine gets “unknown agent” at its next report – uninstall it with' ?> <code><?= ($ag['os_family'] ?? '') === 'windows' ? '-Uninstall' : 'linkportal-agent --uninstall' ?></code>.</p>
  <form method="post" data-confirm="Delete <?= h(agent_display($ag)) ?> and all its data?"><?= csrf_field() ?><input type="hidden" name="a" value="agent_delete"><input type="hidden" name="t" value="agents"><?= $hid ?><button class="btn danger">Delete the agent</button></form>
</div>

<?php elseif (in_array($_GET['v'] ?? '', ['containers', 'changes'], true)): $vv = $_GET['v']; ?>
<nav class="seg subnav"><a href="?t=agents">Machines</a><a href="?t=agents&amp;v=containers"<?= $vv === 'containers' ? ' class="on"' : '' ?>>Containers</a><a href="?t=agents&amp;v=changes"<?= $vv === 'changes' ? ' class="on"' : '' ?>>What changed</a></nav>
<?php $vv === 'containers' ? ops_containers_page() : ops_changes_page(); ?>

<?php else:
    $list = agents_list(); $hp = []; foreach (health_active() as [$hi, $hx]) $hp[$hi][] = $hx;
    $sum = agents_summary() ?? ['total' => 0, 'offline' => 0, 'security_updates' => 0, 'counts' => array_fill_keys(VULN_SEVERITIES, 0)];
    $key = agents_enroll_key();
    $adding = isset($_GET['add']) || !$list;
    $allowNow = agents_conf()['allow']; ?>
<?php if ($list): ?><nav class="seg subnav"><a href="?t=agents" class="on">Machines</a><a href="?t=agents&amp;v=containers">Containers</a><a href="?t=agents&amp;v=changes">What changed</a></nav>
<?php endif; ?>
<?php if ($list): ?>
<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?><div class="sev-tile sev-<?= $s ?>"><b><?= (int)$sum['counts'][$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></div><?php endforeach; ?>
  <div class="sev-tile"><b><?= (int)$sum['total'] - (int)$sum['offline'] ?><small>/<?= (int)$sum['total'] ?></small></b><span>Agents online</span></div>
  <div class="sev-tile"><b><?= (int)$sum['security_updates'] ?></b><span>Security updates</span></div>
</div>
<div class="card">
  <div class="card-head">
    <h2>Machines <span class="muted">– <?= count($list) ?></span></h2>
    <a class="muted small" href="?t=agents&amp;add=1#allow" title="Which networks the agents can report from">Allowed networks: <?= $allowNow ? h(implode(', ', array_slice($allowNow, 0, 3)) . (count($allowNow) > 3 ? ' …' : '')) : 'all' ?></a>
    <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="t" value="agents"><input type="hidden" name="id" value="all"><button class="btn small" title="All agents send a new report now">⟳ Check all</button></form><?= help('Asks all agents to send a new report. Machines with a live connection start at once, the others within a couple of minutes.') ?>
    <?php if (!$adding): ?><a class="btn primary small" href="?t=agents&amp;add=1"><svg class="i"><use href="#i-plus"/></svg> Add agent</a><?php endif; ?>
  </div>
  <table class="list admin agents tt" data-filter="Filter machines: name, OS, IP …">
    <thead><tr><th>Machine</th><th>OS</th><th>IP</th><th>Last contact</th><th>Findings</th><th>Updates</th><th>Automatic updates</th></tr></thead>
    <tbody>
    <?php foreach ($list as $ag): $dd = $ag['data'] ?? []; ?>
      <tr>
        <td><a href="?t=agents&amp;id=<?= h($ag['id']) ?>" class="agent-link"><span class="dot <?= $ag['online'] ? 'up' : (agent_is_pull($ag) && !$ag['contact'] ? 'warn' : 'down') ?>"></span><strong><?= h(agent_display($ag)) ?></strong></a>
          <?php if (($ag['name'] ?? '') !== ''): ?><span class="muted small mono"> <?= h($ag['hostname']) ?></span><?php endif; ?><?php if (agent_is_pull($ag)): ?> <span class="tag" title="The portal connects to <?= h($ag['pull']['host'] . ' port ' . $ag['pull']['port']) ?>">portal connects</span><?php endif; ?><?php foreach (array_slice(array_filter($hp[$ag['id']] ?? [], fn($x) => !isset($ag['mute'][$x['k']])), 0, 3) as $x): ?><br><a class="small ops-lp <?= $x['l'] ?>" href="?t=agents&amp;id=<?= h($ag['id']) ?>#health"><?= h($x['txt']) ?></a><?php endforeach; ?></td>
        <td class="small"><?= h(($dd['os_name'] ?? '') ?: ($ag['os'] ?? '')) ?><?= !empty($dd['eol']) && $dd['eol']['ts'] < time() ? ' <span class="tag gone">unsupported</span>' : '' ?></td>
        <td class="mono small"><?php $tp = AGENT_TRANSPORT[$ag['transport'] ?? ''] ?? null; if ($tp && $tp[0] !== 'ok'): ?><span class="tag <?= $tp[0] ?>" title="<?= h($tp[2]) ?>"><?= h($tp[1]) ?></span> <?php endif; ?><?= h($ag['ip'] ?? '') ?><?php foreach (sec_assets() as $asx) if (($asx['agent_id'] ?? '') === $ag['id']) { if (!empty($asx['links']['net'])) echo ' <span class="src-b b-net" title="Also seen in the network scan">scan</span>'; break; } ?></td>
        <td data-v="<?= (int)$ag['contact'] ?>" class="small<?= $ag['online'] || (agent_is_pull($ag) && !$ag['contact']) ? '' : ' bad' ?>" title="Last report: <?= h($ago($ag['last_seen'] ?? 0)) ?>"><?= agent_is_pull($ag) && !$ag['contact'] ? 'not connected yet' : h($ago($ag['contact'])) ?><?= agent_check_pending($ag) ? ' <span class="tag warn">checking …</span>' : '' ?></td>
        <td class="nowrap" data-v="<?= array_sum(array_map(fn($s) => (int)$ag['counts'][$s] * [1, 100, 10000, 1000000][sev_rank($s) - 1], VULN_SEVERITIES)) ?>"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (!$ag['counts'][$s]) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$ag['counts'][$s] ?></b> <?= VULN_SEV_NO[$s] ?></span> <?php endforeach; ?><?= $any ? '' : (agent_is_pull($ag) && !$ag['last_seen'] ? '–' : '<span class="vc-pill ok">None</span>') ?></td>
        <td class="small" data-v="<?= (int)($dd['updates_security'] ?? 0) * 100000 + (int)($dd['updates_total'] ?? 0) ?>"><?= (int)($dd['updates_security'] ?? 0) ?> sec. / <?= (int)($dd['updates_total'] ?? 0) ?><?= !empty($dd['reboot']) ? ' <span class="tag warn">reboot</span>' : '' ?></td>
        <?php $au = $dd['auto'] ?? null; ?>
        <td class="small" data-v="<?= $au ? ['off' => 1, 'notify' => 2, 'warn' => 3, 'unknown' => 4, 'on' => 5][$au['state']] : 0 ?>"><?php if ($au): ?><a href="?t=agents&amp;id=<?= h($ag['id']) ?>#auto" class="tag <?= AUTO_TAG[$au['state']] ?>" title="<?= h(implode(' ', $au['why']) ?: $au['what']) ?>"><?= h($au['state'] === 'notify' ? 'Manual' : $au['label']) ?></a><?= $au['reboot_short'] !== '' ? ' <span class="muted">' . h($au['reboot_short']) . '</span>' : '' ?><?php else: ?><span class="muted">–</span><?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php $sg = agent_signing();
  $pinned = 0; $mismatch = 0;
  foreach ($list as $ax) { $cx = (string)(agent_contact($ax['id'])['sign'] ?? ''); if (str_starts_with($cx, 'pinned ')) { $pinned++; if ($sg['on'] && substr($cx, 7) !== $sg['fp']) $mismatch++; } } ?>
<div class="card sign-card">
  <h2>Signed agent updates <?= help("Agents update themselves from the portal and run as root/SYSTEM. With signing, an agent only installs a new version that is signed with your key – so a compromised portal or repository cannot push code to the machines.\nThe private key never touches the portal: run ./bin/sign-agent.sh on a trusted machine (your Mac), commit the public key and the signatures, and deploy as usual.\nNew installs pin the key with the fingerprint in the commands under Add agent. Agents installed earlier pin it themselves at the next hourly report (first use).") ?></h2>
  <?php if (!$sg['on']): ?>
  <p class="small"><span class="tag warn">Not set up</span> Agents install updates without a signature check.
    To turn it on: run <code>./bin/sign-agent.sh</code> in the repo on a trusted machine, <code>git add agent/signing-pub.* agent/*.sig</code>, commit and push, then <code>git pull &amp;&amp; sudo ./install.sh</code> here.</p>
  <?php elseif (!$sg['ok']): ?>
  <p class="small bad"><span class="tag gone">Signatures do not match</span> <?= h(implode(', ', $sg['bad'])) ?> – agents are <strong>not offered updates</strong> until the scripts are signed again. Run <code>./bin/sign-agent.sh</code> after changing the agents, commit the .sig files and deploy.</p>
  <?php else: ?>
  <p class="small"><span class="tag ok-t">On</span> RSA-<?= (int)$sg['bits'] ?> · key <span class="mono"><?= h(implode(' ', str_split($sg['fp'], 8))) ?></span></p>
  <?php endif; ?>
  <?php if ($list): ?><p class="small muted"><?= $pinned ?> of <?= count($list) ?> agents have pinned a key<?= $mismatch ? ' · <b class="bad">' . $mismatch . ' with another key than the portal’s – reinstall them</b>' : '' ?>.</p><?php endif; ?>
</div>
<?php endif; ?>

<?php if ($adding): ?>
<div class="card add-agent">
  <div class="card-head">
    <h2>Add agent <span class="muted">– Linux (Debian/Ubuntu/RHEL) and Windows (10/11, Server 2016+)</span></h2>
    <?php if ($list): ?><a class="btn small ghost" href="?t=agents">Close</a><?php endif; ?>
  </div>
<?php
  // Riktig adresse og kommandoer ut fra hvordan portalen er satt opp (tls.json fra install.sh)
  $tls = portal_tls();
  $host = (string)($_SERVER['HTTP_HOST'] ?? 'portal');
  $httpsOk = in_array($tls['mode'], ['letsencrypt', 'custom', 'selfsigned'], true) || ($tls['mode'] === 'none' && in_array($tls['proxy'], ['cloudflare', 'other'], true))
             || str_starts_with($base, 'https://');
  $url = ($httpsOk ? 'https' : 'http') . '://' . $host;
  $self = $tls['mode'] === 'selfsigned' && preg_match('/^[A-F0-9]{64}$/', $tls['ca_sha256']);
  $fp = $tls['ca_sha256'];
  $allowHttp = $httpsOk ? '' : ' --allow-http';
?>
  <?php $via = ($_GET['via'] ?? '') === 'portal'; ?>
  <div class="seg via"><a href="?t=agents&amp;add=1"<?= $via ? '' : ' class="on"' ?>>The agent contacts the portal</a><a href="?t=agents&amp;add=1&amp;via=portal"<?= $via ? ' class="on"' : '' ?>>The portal connects to the agent</a></div>
<?php if ($via): ?>
  <p class="muted small">For a server that cannot reach the portal. The agent listens on one TCP port, the firewall there forwards the port to the server (NAT), and the portal connects every minute. The agent collects the same as always. Other agents are not affected.</p>
  <?php if (!$httpsOk): ?><p class="flash warn small"><strong>The portal has no HTTPS.</strong> The install file with the key then travels unencrypted when you download it. Do it from a network you trust.</p><?php endif; ?>
  <form method="post" class="pull-form"><?= csrf_field() ?><input type="hidden" name="a" value="agent_pull_add"><input type="hidden" name="t" value="agents"><input type="hidden" name="qs" value="t=agents&amp;add=1&amp;via=portal">
    <label>Name <input name="name" required maxlength="80" placeholder="web01 at the customer"></label>
    <label>System <select name="os"><option value="linux">Linux</option><option value="windows">Windows</option></select></label>
    <label>Address the portal connects to <input name="host" required maxlength="253" autocapitalize="none" spellcheck="false" placeholder="203.0.113.10 or a hostname"></label>
    <label>Port on that address <input name="port" required inputmode="numeric" pattern="[0-9]{1,5}" value="<?= PULL_PORT ?>"></label>
    <label>Port on the server <input name="lport" inputmode="numeric" pattern="[0-9]{1,5}" placeholder="the same"></label>
    <label>The agent answers only <input name="allow" autocapitalize="none" spellcheck="false" placeholder="the portal’s public IP"></label>
    <button class="btn primary">Add</button>
  </form>
  <p class="muted small">“The agent answers only” is the address the <em>server</em> sees: normally the public IP of the network the portal is in. If the firewall also translates the source address, it is the firewall’s internal address. Leave it empty to accept anyone with the key – then limit the source in the firewall rule instead. Several servers behind the same address need one port each.</p>
</div>
<?php else: ?>
  <p class="muted small">The agent collects OS, packages/programs, pending updates, hardening, users and ports, and sends them to the portal every hour. It only needs to reach <code><?= h($url) ?>/agent.php</code>. It runs as root/SYSTEM, but never sends passwords or file contents.</p>
  <?php if (!$httpsOk): ?>
  <div class="flash err small"><strong>The portal has no HTTPS.</strong> The enrolment key, the agent tokens and all reports then travel unencrypted over the network. Set up SSL with
    <code>sudo ./install.sh --tls selfsigned</code> (internal CA, no public DNS needed) or <code>--tls letsencrypt</code>. The commands below have <code>--allow-http</code> because the agent refuses otherwise.</div>
  <?php elseif ($self): ?>
  <p class="small tls-note"><span class="tag ok-t">Self-signed</span> The portal uses its own CA. The commands fetch the CA, check that the fingerprint matches
    (<span class="mono fp"><?= h(implode(' ', str_split($fp, 8))) ?></span>), and use it to verify the certificate. No <code>--insecure</code> needed.
    <?= help("The CA is name-constrained: it can only issue certificates for the portal's own names and IPs, so it is safe to trust.\nLinux: the CA is stored in /etc/linkportal-agent-ca.crt and used only by the agent.\nWindows: the CA is added to “Trusted Root Certification Authorities” on the machine (PowerShell 5.1 cannot use a custom CA any other way).") ?> <a class="small" href="agent/linkportal-ca.crt" download>Download the CA for your browser</a> <?= help("A green padlock in the browser:\nmacOS: double-click the file, open it in Keychain Access (System), choose “Always Trust”.\nWindows: double-click → Install Certificate → Local Machine → Trusted Root Certification Authorities.\nFirefox: Settings → Privacy & Security → Certificates → Import.\nThe CA can only be used for the portal's own names and IPs.") ?></p>
  <?php endif; ?>

<?php
  // Kommandoene settes sammen av byggeklosser: (CA) → (signaturkontroll) → installasjon
  $sg = agent_signing();
  $sfp = $sg['on'] && $sg['ok'] ? $sg['fp'] : '';
  $q = fn(string $x) => h($x);
  // --- Linux ---
  $lx = [];
  if ($self) {
      $lx[] = 'curl -fsSLko /tmp/lp-ca.crt ' . $url . '/agent/linkportal-ca.crt';
      $lx[] = '[ "$(sed \'/-----/d\' /tmp/lp-ca.crt | base64 -d | sha256sum | cut -d\' \' -f1 | tr a-f A-F)" = "' . $fp . '" ]';
  }
  $get = 'curl -fsSL' . ($self ? ' --cacert /tmp/lp-ca.crt' : '');
  $inst = ' --install --url ' . $url . ' --key ' . $key . ($self ? ' --ca /tmp/lp-ca.crt' : '') . $allowHttp;
  if ($sfp) {
      $lx[] = $get . ' -o /tmp/lpa.sh ' . $url . '/agent/linkportal-agent.sh';
      $lx[] = $get . ' -o /tmp/lpa.sig ' . $url . '/agent/linkportal-agent.sh.sig';
      $lx[] = $get . ' -o /tmp/lpa.pem ' . $url . '/agent/signing-pub.pem';
      $lx[] = '[ "$(printf %s "$(openssl rsa -pubin -in /tmp/lpa.pem -noout -modulus | cut -d= -f2 | sed \'s/^\(00\)*//\')" | openssl dgst -sha256 | awk \'{print toupper($NF)}\')" = "' . $sfp . '" ]';
      $lx[] = 'openssl base64 -d -A -in /tmp/lpa.sig | openssl dgst -sha256 -verify /tmp/lpa.pem -signature /dev/stdin /tmp/lpa.sh';
      $lx[] = 'sudo bash /tmp/lpa.sh' . $inst . ' --sign-fp ' . $sfp;
  } else {
      $lx[] = $get . ' ' . $url . '/agent/linkportal-agent.sh | sudo bash -s --' . $inst;
  }
  $linux = implode(" \\\n && ", $lx) . (count($lx) > 1 ? " \\\n || echo \"STOP: " . ($sfp ? ($self ? 'the CA, the signing key or the signature does not match' : 'the signing key or the signature does not match') : 'the CA does not match the fingerprint') . " – not installed\"" : '');
  // --- Windows (alt i én blokk, så en feil stopper hele kommandoen) ---
  $wx = [];
  if ($self) {
      $wx[] = "\$fp = '$fp'; \$ca = \"\$env:TEMP\\lp-ca.crt\"";
      $wx[] = "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'";
      $wx[] = "[Net.ServicePointManager]::ServerCertificateValidationCallback = { \$true }   # only to fetch the CA …";
      $wx[] = "iwr $url/agent/linkportal-ca.crt -UseBasicParsing -OutFile \$ca";
      $wx[] = "[Net.ServicePointManager]::ServerCertificateValidationCallback = \$null       # … then everything is verified again";
      $wx[] = "\$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 \$ca";
      $wx[] = "if (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash(\$c.RawData)) -replace '-') -ne \$fp) { throw 'STOP: the CA does not match the fingerprint' }";
      $wx[] = "Import-Certificate -FilePath \$ca -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null";
  }
  $wx[] = "iwr $url/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile \$env:TEMP\\lpa.ps1";
  if ($sfp) {
      $wx[] = "iwr $url/agent/linkportal-agent.ps1.sig -UseBasicParsing -OutFile \$env:TEMP\\lpa.sig";
      $wx[] = "iwr $url/agent/signing-pub.xml -UseBasicParsing -OutFile \$env:TEMP\\lpa.xml";
      $wx[] = "\$sfp = '$sfp'; \$kx = Get-Content \$env:TEMP\\lpa.xml -Raw";
      $wx[] = "\$m = ([BitConverter]::ToString([Convert]::FromBase64String(([xml]\$kx).RSAKeyValue.Modulus)) -replace '-') -replace '^(00)+'";
      $wx[] = "if (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes(\$m))) -replace '-') -ne \$sfp) { throw 'STOP: the signing key does not match the fingerprint' }";
      $wx[] = "\$rsa = New-Object Security.Cryptography.RSACryptoServiceProvider; \$rsa.FromXmlString(\$kx)";
      $wx[] = "if (-not \$rsa.VerifyData([IO.File]::ReadAllBytes(\"\$env:TEMP\\lpa.ps1\"), 'SHA256', [Convert]::FromBase64String((Get-Content \$env:TEMP\\lpa.sig -Raw).Trim()))) { throw 'STOP: the agent is not signed with this key' }";
  }
  $wx[] = "powershell -ExecutionPolicy Bypass -File \$env:TEMP\\lpa.ps1 -Install -Url $url -Key $key" . ($self ? ' -CaSha256 $fp' : '') . ($sfp ? ' -SignFp $sfp' : '') . ($httpsOk ? '' : ' -AllowHttp');
  $windows = count($wx) > 2 ? "& {\n" . implode("\n", $wx) . "\n}" : implode("\n", $wx);
?>
  <h3>Linux (as root)</h3>
  <pre class="mono small code"><?= h($linux) ?></pre>
  <h3>Windows (PowerShell as administrator)</h3>
  <pre class="mono small code"><?= h($windows) ?></pre>
<?php if ($sfp): ?>
  <p class="small"><span class="tag ok-t">Signed</span> The commands check that the agent is signed with the key <span class="mono fp"><?= h(implode(' ', str_split(substr($sfp, 0, 16), 4))) ?> …</span> before it runs, and the agent pins the key – later updates must be signed with it.</p>
<?php endif; ?>
  <p class="muted small">If the machines are in other networks than those allowed to reach the portal, let them in with <code>sudo ./install.sh --agent-allow 10.0.0.0/8,…</code>.
  The same hostname is enrolled as the same agent on reinstall, so you can run the command again to switch to HTTPS or a new CA.
  <?php if (!$self && $httpsOk): ?>If the portal has a certificate the machine does not trust, you can add <code>--insecure</code> / <code>-Insecure</code> – traffic is then encrypted, but the certificate is not verified.<?php endif; ?></p>
  <form method="post" class="inline" data-confirm="Create a new enrolment key? Agents already installed keep working."><?= csrf_field() ?><input type="hidden" name="a" value="agent_rotate"><input type="hidden" name="t" value="agents"><button class="btn small">Create new enrolment key</button></form><?= help('The enrolment key is only used when a new machine installs the agent. Each agent then gets its own token. Create a new key if the old one may have leaked – agents already installed work as before.') ?>
</div>

<div class="card" id="allow">
  <h2>Allowed networks <span class="muted">– where the agents can report from</span> <?= help('With networks in the list, the portal only accepts enrolment and reports from these addresses (403 otherwise). Empty list = anyone who reaches agent.php, but they still need a valid token.') ?></h2>
  <?php $allow = agents_conf()['allow']; $me = (string)($_SERVER['REMOTE_ADDR'] ?? ''); ?>
  <p class="muted small">Empty = all machines that reach <code>agent.php</code> (they still need a valid token).
  With networks in the list, reports and enrolment from other addresses are rejected with 403. Takes effect immediately – no restart.
  IPv4 and IPv6, with or without prefix.</p>
  <form method="post" class="allow-form"><?= csrf_field() ?><input type="hidden" name="a" value="agent_allow"><input type="hidden" name="t" value="agents">
    <textarea name="allow" rows="3" class="mono" placeholder="10.20.0.0/16&#10;172.16.5.0/24&#10;192.168.10.15"><?= h(implode("\n", $allow)) ?></textarea>
    <div class="row"><button class="btn primary">Save</button>
      <span class="muted small">One per line or comma-separated. Agents currently outside the list:
      <?php $out = array_filter(agents_list(), fn($a) => !empty($a['ip']) && !agent_is_pull($a) && $allow && !agent_ip_allowed((string)$a['ip']));
      echo $out ? '<b class="bad">' . h(implode(', ', array_map(fn($a) => agent_display($a) . ' (' . $a['ip'] . ')', $out))) . '</b>' : 'none'; ?></span></div>
  </form>
  <p class="muted small">This comes in addition to nginx: if the portal is behind <code>--site-allow</code>, the agent networks must also be let in there with <code>sudo ./install.sh --agent-allow …</code> (or leave <code>--agent-allow</code> empty and control everything from here if you do not use <code>--site-allow</code>).</p>
</div>
<?php endif; ?>
<?php endif; ?>
<?php endif; ?>
