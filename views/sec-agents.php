<?php
// Sikkerhet › Agenter (inkluderes fra security.php)
    $base = (($_SERVER['HTTPS'] ?? '') === 'on' || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' ? 'https' : 'http') . '://' . ($_SERVER['HTTP_HOST'] ?? 'portal');
    $ago = function (?int $ts): string {
        if (!$ts) return 'aldri';
        $d = time() - $ts;
        return $d < 90 ? 'nå nettopp' : ($d < 5400 ? round($d / 60) . ' min siden' : ($d < 172800 ? round($d / 3600) . ' t siden' : round($d / 86400) . ' d siden'));
    };
    $aid = (string)($_GET['id'] ?? '');
    $conf = agents_conf();
    if ($aid !== '' && isset($conf['agents'][$aid])):
        $ag = $conf['agents'][$aid] + ['id' => $aid];
        $d  = agent_data($aid) ?? [];
        $rp = $d['report'] ?? ['meta' => [], 'packages' => [], 'updates' => [], 'ports' => [], 'users' => [], 'checks' => []];
        $m  = $rp['meta'];
        $online = agent_online($ag);
        $contact = agent_contact($aid);
        $acc = array_filter(accepted_all(), fn($k) => str_starts_with((string)$k, "agt:$aid:"), ARRAY_FILTER_USE_KEY);
        $findings = array_filter((array)($d['findings'] ?? []), fn($f) => !isset($acc["agt:$aid:" . $f['key']]));
        $counts = agent_counts($aid, $d);
        $sevF = in_array($_GET['sev'] ?? '', VULN_SEVERITIES, true) ? $_GET['sev'] : '';
        $hid = '<input type="hidden" name="id" value="' . h($aid) . '">';
        $upt = (int)($m['uptime'] ?? 0); ?>
<p class="back-row"><a href="?t=agents" class="back-link"><svg class="i"><use href="#i-left"/></svg> Alle agenter</a>
<?php $asx = current(array_filter(sec_assets(), fn($x) => ($x['agent_id'] ?? '') === $aid));
if ($asx): ?><a class="small" href="?t=enheter&amp;a=<?= h($asx['id']) ?>">Enhet og alle funn (også fra skann) →</a><?php endif; ?></p>
<div class="card agent-head">
  <div class="ah-title">
    <span class="dot <?= $online ? 'up' : 'down' ?>"></span>
    <div>
      <h2><?= h(agent_display($ag)) ?> <span class="tag"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Windows' : 'Linux' ?></span></h2>
      <div class="muted small"><?= h($m['os_name'] ?? '') ?> · sist kontakt <?= h($ago(agent_last_contact($ag))) ?> · sist rapport <?= h($ago($ag['last_seen'] ?? 0)) ?><?= !empty($contact['boot']) ? ' · startet ' . h(date('d.m H:i', (int)$contact['boot'])) : '' ?><?= !empty($d['processing']) ? ' · regner ut funn …' : '' ?></div>
    </div>
    <form method="post" class="name-form ah-rename"><?= csrf_field() ?><input type="hidden" name="a" value="agent_rename"><input type="hidden" name="t" value="agents"><?= $hid ?>
      <input name="name" maxlength="80" value="<?= h($ag['name'] ?? '') ?>" placeholder="Visningsnavn (valgfritt)"><button class="btn small ghost" title="Lagre navn"><svg class="i"><use href="#i-check"/></svg></button></form>
    <?php $pend = agent_check_pending($ag); $av = (int)($m['agent_version'] ?? 1); ?>
    <div class="ah-check" data-live="agent" data-id="<?= h($aid) ?>" data-since="<?= (int)($d['received'] ?? 0) ?>" data-pending="<?= $pend ? 1 : 0 ?>">
      <?php if ($pend): ?><span class="dot wn pulse"></span><span id="agent-live" class="small">Venter på agenten …</span>
      <?php else: ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="t" value="agents"><?= $hid ?>
        <button class="btn small primary" title="Agenten sender ny rapport innen 1–2 minutter">⟳ Sjekk nå</button></form><?= help('Ber agenten sende en ny rapport med en gang, i stedet for å vente på neste time. Nyttig rett etter at du har oppdatert maskinen. Agenten spør portalen hvert minutt (Windows: hvert 2. minutt), så det tar 1–2 minutter. Siden oppdateres av seg selv.') ?><?php endif; ?>
    </div>
  </div>
  <?php $av = max($av, (int)($contact['version'] ?? 0));
  if ($av < 2): ?><p class="flash warn small">Agenten er v<?= $av ?> og kan ikke «Sjekk nå» eller oppdatere seg selv. Kjør installasjonskommandoen (Legg til agent) én gang på maskinen – etter det oppdaterer den seg selv.</p>
  <?php elseif ($av < AGENT_LATEST): ?><p class="flash small">Agenten er v<?= $av ?>, nyeste er v<?= AGENT_LATEST ?>. Den oppdaterer seg selv ved neste kontakt med portalen (innen et par minutter).<?= $online ? '' : ' Den har ikke kontakt nå – se Feilsøking i README for å legge inn nyeste versjon for hånd.' ?></p><?php endif; ?>
  <?php if (!empty($contact['error'])): ?><p class="flash warn small"><strong>Agenten meldte feil</strong> <?= h(date('d.m H:i', (int)strtok($contact['error'], ' '))) ?>: <?= h(preg_replace('/^\d+ /', '', $contact['error'])) ?></p><?php endif; ?>
  <?php if (!$online): ?><p class="flash err small">Ingen kontakt siden <?= h(date('d.m H:i', agent_last_contact($ag))) ?>. Kjør <code>sudo /usr/local/sbin/linkportal-agent --status</code> på maskinen for å se hvorfor.</p><?php endif; ?>
  <dl class="agent-meta">
    <div><dt>Vertsnavn</dt><dd class="mono"><?= h($m['fqdn'] ?? $ag['hostname'] ?? '') ?></dd></div>
    <div><dt>IP</dt><dd class="mono"><?= h(str_replace(',', ', ', $m['ips'] ?? '')) ?: h($ag['ip'] ?? '') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Bygg' : 'Kjerne' ?></dt><dd class="mono"><?= h($m['kernel'] ?? '') ?></dd></div>
    <div><dt>Oppetid</dt><dd><?= $upt ? h(intdiv($upt, 86400) . ' d ' . intdiv($upt % 86400, 3600) . ' t') : '–' ?></dd></div>
    <div><dt>Maskin</dt><dd><?= h($m['cpu'] ?? '') ?><?= !empty($m['mem_mb']) ? ' · ' . round((int)$m['mem_mb'] / 1024) . ' GB minne' : '' ?></dd></div>
    <div><dt>Disk</dt><dd><?= h($m['disk_root'] ?? '–') ?></dd></div>
    <div><dt><?= ($ag['os_family'] ?? '') === 'windows' ? 'Domene' : 'Plattform' ?></dt><dd><?= h(($ag['os_family'] ?? '') === 'windows' ? ($m['domain'] ?? '') : ($m['virt'] ?? '')) ?></dd></div>
    <div><dt>Oppdateringer</dt><dd><?= (int)($d['updates_security'] ?? 0) ?> sikkerhet · <?= (int)($d['updates_total'] ?? 0) ?> totalt<?= ($m['reboot_required'] ?? '0') === '1' ? ' · <span class="tag warn">omstart</span>' : '' ?></dd></div>
    <div><dt>Sist oppdatert</dt><dd><?= !empty($m['last_upgrade']) ? h(date('d.m.Y', (int)$m['last_upgrade'])) : '–' ?></dd></div>
    <div><dt>Støtte til</dt><dd><?= !empty($d['eol']) ? h(date('d.m.Y', (int)$d['eol']['ts'])) : '<span class="muted">ukjent</span>' ?></dd></div>
    <div><dt>CVE-database</dt><dd><?= h(($d['osv']['status'] ?? '–') === 'ok' ? 'OSV · ' . ($d['osv']['eco'] ?? '') . ((int)($d['osv']['unfixed'] ?? 0) ? ' · ' . (int)$d['osv']['unfixed'] . ' uten rettelse ennå' : '') : (($ag['os_family'] ?? '') === 'windows' ? 'Windows Update' : ($d['osv']['status'] ?? '–'))) ?></dd></div>
    <?php $tp = AGENT_TRANSPORT[$ag['transport'] ?? ''] ?? null; ?>
    <div><dt>Tilkobling</dt><dd><?php if ($tp): ?><span class="tag <?= $tp[0] === 'ok' ? 'ok-t' : $tp[0] ?>"><?= h($tp[1]) ?></span> <?= help($tp[2]) ?><?php else: ?><span class="muted">ukjent til neste rapport</span><?php endif; ?></dd></div>
    <div><dt>Agent</dt><dd>v<?= h($m['agent_version'] ?? '?') ?> · registrert <?= h(date('d.m.Y', (int)($ag['created'] ?? 0))) ?></dd></div>
  </dl>
</div>

<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?t=agents&amp;id=<?= h($aid) ?><?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($rp['packages']) ?></b><span><?= ($ag['os_family'] ?? '') === 'windows' ? 'Programmer' : 'Pakker' ?></span></div>
  <div class="sev-tile"><b><?= count($acc) ?></b><span>Godkjent</span></div>
</div>

<div class="card" id="funn">
  <h2>Funn<?= $sevF ? ' – ' . VULN_SEV_NO[$sevF] : '' ?></h2>
  <?php $list = array_filter($findings, fn($f) => !$sevF || $f['severity'] === $sevF);
  if (!$d): ?><p class="muted small">Venter på første rapport fra agenten.</p>
  <?php elseif (!$list): ?><p class="muted small">Ingen funn<?= $sevF ? ' med denne alvorlighetsgraden' : '' ?>. 👍</p>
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
    <summary><span class="sev-pill sev-<?= h($top) ?>"><?= VULN_SEV_NO[$top] ?></span><span class="f-name"><?= count($blk['items']) ?> sikkerhetsoppdateringer venter</span>
      <span class="small muted"><?= ($ag['os_family'] ?? '') === 'windows' ? 'Installer via Windows Update' : 'Løses med apt upgrade / dnf upgrade' ?></span></summary>
  <?php endif; ?>
  <div class="findings">
  <?php foreach ($blk['items'] as $f): $isNew = ($d['seen'][$f['key']] ?? 0) > time() - 86400 && ($d['seen'][$f['key']] ?? 0) > (int)($ag['created'] ?? 0) + 7200; ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= VULN_SEV_NO[$f['severity']] ?></span>
        <span class="f-name"><?= h($f['title']) ?><?= $isNew ? ' <span class="tag new">ny</span>' : '' ?></span>
        <span class="small f-where"><?= h(['cve' => 'Sårbar pakke', 'update' => 'Oppdatering', 'check' => 'Herding', 'eol' => 'OS-støtte'][$f['kind']] ?? '') ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cves']): ?><p class="small"><?php foreach (array_slice($f['cves'], 0, 20) as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?></p><?php endif; ?>
        <?php if ($f['detail'] !== ''): ?><p class="small f-detail"><?= nl2br(h($f['detail'])) ?></p><?php endif; ?>
        <?php if ($f['fix'] !== ''): ?><p class="small"><strong>Tiltak:</strong> <?= h($f['fix']) ?></p><?php endif; ?>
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

<div class="agent-grid">
  <div class="card">
    <h2>Herding</h2>
    <?php if (!$rp['checks']): ?><p class="muted small">Ingen data.</p><?php else: ?>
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
    <h2>Brukere <span class="muted">– <?= ($ag['os_family'] ?? '') === 'windows' ? 'lokale og medlemmer av Administratorer' : 'med innlogging eller sudo' ?></span></h2>
    <?php if (!$rp['users']): ?><p class="muted small">Ingen data.</p><?php else: ?>
    <table class="list admin tt">
      <thead><tr><th>Bruker</th><th>Rolle</th><th>Detaljer</th></tr></thead>
      <tbody>
      <?php foreach ($rp['users'] as $u): ?>
        <tr class="<?= $u['enabled'] === '1' ? '' : 'off' ?>"><td class="mono"><?= h($u['name']) ?></td>
          <td><?= $u['admin'] === '1' ? '<span class="tag warn">admin</span>' : '<span class="tag">bruker</span>' ?><?= $u['enabled'] === '1' ? '' : ' <span class="tag">deaktivert</span>' ?></td>
          <td class="small muted"><?= h($u['detail']) ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </div>
</div>

<div class="card">
  <h2>Porter som lytter <span class="muted">– <?= count($rp['ports']) ?></span></h2>
  <?php if (!$rp['ports']): ?><p class="muted small">Ingen data.</p><?php else: ?>
  <div class="port-list">
    <?php foreach ($rp['ports'] as $pt):
      $local = preg_match('/^(127\.|::1$|localhost)/', $pt['address']);
      $all = in_array($pt['address'], ['0.0.0.0', '::', '*', '[::]'], true); ?>
    <span class="port<?= $local ? ' lo' : '' ?>" title="<?= h($pt['proto'] . ' ' . $pt['address'] . ':' . $pt['port']) ?>"><b><?= h($pt['port']) ?></b>/<?= h($pt['proto']) ?> <?= h($pt['process']) ?> <i><?= $local ? 'lokal' : ($all ? 'alle' : h($pt['address'])) ?></i></span>
    <?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>

<?php if ($rp['updates']): ?>
<details class="card">
  <summary><h2>Ventende oppdateringer <span class="muted">– <?= count($rp['updates']) ?>, <?= (int)($d['updates_security'] ?? 0) ?> sikkerhet</span></h2></summary>
  <table class="list admin tt" data-filter="Filtrer oppdateringer …">
    <thead><tr><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'KB' : 'Pakke' ?></th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Tittel' : 'Versjon' ?></th><th></th></tr></thead>
    <tbody>
    <?php foreach ($rp['updates'] as $u): ?>
      <tr><td class="mono small"><?= h($u['id']) ?></td>
        <td class="small"><?= h($u['title'] !== '' ? $u['title'] : $u['current'] . ' → ' . $u['new']) ?></td>
        <td class="r"><?= $u['security'] === '1' ? '<span class="tag gone">sikkerhet' . ($u['severity'] !== '' ? ' · ' . h($u['severity']) : '') . '</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>
<?php endif; ?>

<details class="card">
  <summary><h2><?= ($ag['os_family'] ?? '') === 'windows' ? 'Installerte programmer' : 'Installerte pakker' ?> <span class="muted">– <?= count($rp['packages']) ?></span></h2></summary>
  <table class="list admin tt" data-filter="Filtrer pakker: navn, versjon …">
    <thead><tr><th>Navn</th><th>Versjon</th><th><?= ($ag['os_family'] ?? '') === 'windows' ? 'Utgiver' : 'Kildepakke' ?></th></tr></thead>
    <tbody>
    <?php foreach ($rp['packages'] as $pk): ?>
      <tr><td class="small"><?= h($pk['name']) ?></td><td class="mono small"><?= h($pk['version']) ?></td><td class="small muted"><?= h(($ag['os_family'] ?? '') === 'windows' ? $pk['extra'] : $pk['source']) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</details>

<div class="card danger-zone">
  <h2>Fjern agenten</h2>
  <p class="muted small">Sletter all data og tilbakekaller tokenet. Agenten på maskinen får «ukjent agent» ved neste rapport – avinstaller den med <code><?= ($ag['os_family'] ?? '') === 'windows' ? '-Uninstall' : 'linkportal-agent --uninstall' ?></code>.</p>
  <form method="post" data-confirm="Slette <?= h(agent_display($ag)) ?> og alle dataene?"><?= csrf_field() ?><input type="hidden" name="a" value="agent_delete"><input type="hidden" name="t" value="agents"><?= $hid ?><button class="btn danger">Slett agenten</button></form>
</div>

<?php else:
    $list = agents_list();
    $sum = agents_summary();
    $key = agents_enroll_key();
    $adding = isset($_GET['add']) || !$list;
    $allowNow = agents_conf()['allow']; ?>
<?php if ($list): ?>
<div class="sev-tiles">
  <?php foreach (VULN_SEVERITIES as $s): ?><div class="sev-tile sev-<?= $s ?>"><b><?= (int)$sum['counts'][$s] ?></b><span><?= VULN_SEV_NO[$s] ?></span></div><?php endforeach; ?>
  <div class="sev-tile"><b><?= (int)$sum['total'] - (int)$sum['offline'] ?><small>/<?= (int)$sum['total'] ?></small></b><span>Agenter på nett</span></div>
  <div class="sev-tile"><b><?= (int)$sum['security_updates'] ?></b><span>Sikkerhetsoppdat.</span></div>
</div>
<div class="card">
  <div class="card-head">
    <h2>Maskiner <span class="muted">– <?= count($list) ?></span></h2>
    <a class="muted small" href="?t=agents&amp;add=1#allow" title="Hvilke nett agentene kan rapportere fra">Tillatte nett: <?= $allowNow ? h(implode(', ', array_slice($allowNow, 0, 3)) . (count($allowNow) > 3 ? ' …' : '')) : 'alle' ?></a>
    <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="agent_check"><input type="hidden" name="t" value="agents"><input type="hidden" name="id" value="all"><button class="btn small" title="Alle agenter (v2+) sender ny rapport innen 1–2 minutter">⟳ Sjekk alle</button></form><?= help('Ber alle agenter (v2 og nyere) sende ny rapport innen et par minutter.') ?>
    <?php if (!$adding): ?><a class="btn primary small" href="?t=agents&amp;add=1"><svg class="i"><use href="#i-plus"/></svg> Legg til agent</a><?php endif; ?>
  </div>
  <table class="list admin agents tt" data-filter="Filtrer maskiner: navn, OS, IP …">
    <thead><tr><th>Maskin</th><th>OS</th><th>IP</th><th>Sist kontakt</th><th>Funn</th><th>Oppdateringer</th></tr></thead>
    <tbody>
    <?php foreach ($list as $ag): $dd = $ag['data'] ?? []; ?>
      <tr>
        <td><a href="?t=agents&amp;id=<?= h($ag['id']) ?>" class="agent-link"><span class="dot <?= $ag['online'] ? 'up' : 'down' ?>"></span><strong><?= h(agent_display($ag)) ?></strong></a>
          <?php if (($ag['name'] ?? '') !== ''): ?><span class="muted small mono"> <?= h($ag['hostname']) ?></span><?php endif; ?></td>
        <td class="small"><?= h(($dd['os_name'] ?? '') ?: ($ag['os'] ?? '')) ?><?= !empty($dd['eol']) && $dd['eol']['ts'] < time() ? ' <span class="tag gone">uten støtte</span>' : '' ?></td>
        <td class="mono small"><?php $tp = AGENT_TRANSPORT[$ag['transport'] ?? ''] ?? null; if ($tp && $tp[0] !== 'ok'): ?><span class="tag <?= $tp[0] ?>" title="<?= h($tp[2]) ?>"><?= h($tp[1]) ?></span> <?php endif; ?><?= h($ag['ip'] ?? '') ?><?php foreach (sec_assets() as $asx) if (($asx['agent_id'] ?? '') === $ag['id']) { if (!empty($asx['links']['net'])) echo ' <span class="src-b b-net" title="Også sett i nettverksskann">skann</span>'; break; } ?></td>
        <td data-v="<?= (int)$ag['contact'] ?>" class="small<?= $ag['online'] ? '' : ' bad' ?>" title="Sist rapport: <?= h($ago($ag['last_seen'] ?? 0)) ?>"><?= h($ago($ag['contact'])) ?><?= agent_check_pending($ag) ? ' <span class="tag warn">sjekker …</span>' : '' ?></td>
        <td class="nowrap" data-v="<?= array_sum(array_map(fn($s) => (int)$ag['counts'][$s] * [1, 100, 10000, 1000000][sev_rank($s) - 1], VULN_SEVERITIES)) ?>"><?php $any = false; foreach (VULN_SEVERITIES as $s): if (!$ag['counts'][$s]) continue; $any = true; ?><span class="vc-pill sev-<?= $s ?>"><b><?= (int)$ag['counts'][$s] ?></b> <?= VULN_SEV_NO[$s] ?></span> <?php endforeach; ?><?= $any ? '' : '<span class="vc-pill ok">Ingen</span>' ?></td>
        <td class="small" data-v="<?= (int)($dd['updates_security'] ?? 0) * 100000 + (int)($dd['updates_total'] ?? 0) ?>"><?= (int)($dd['updates_security'] ?? 0) ?> sikk. / <?= (int)($dd['updates_total'] ?? 0) ?><?= !empty($dd['reboot']) ? ' <span class="tag warn">omstart</span>' : '' ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<?php if ($adding): ?>
<div class="card add-agent">
  <div class="card-head">
    <h2>Legg til agent <span class="muted">– Linux (Debian/Ubuntu/RHEL) og Windows (10/11, Server 2016+)</span></h2>
    <?php if ($list): ?><a class="btn small ghost" href="?t=agents">Lukk</a><?php endif; ?>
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
  <p class="muted small">Agenten samler inn OS, pakker/programmer, ventende oppdateringer, herding, brukere og porter, og sender til portalen hver time. Den trenger bare å nå <code><?= h($url) ?>/agent.php</code>. Den kjører som root/SYSTEM, men sender aldri passord eller filinnhold.</p>
  <?php if (!$httpsOk): ?>
  <div class="flash err small"><strong>Portalen har ikke HTTPS.</strong> Da går registreringsnøkkelen, agentenes token og alle rapporter ukryptert over nettet. Sett opp SSL med
    <code>sudo ./install.sh --tls selfsigned</code> (intern CA, ingen offentlig DNS trengs) eller <code>--tls letsencrypt</code>. Kommandoene under har <code>--allow-http</code> fordi agenten ellers nekter.</div>
  <?php elseif ($self): ?>
  <p class="small tls-note"><span class="tag ok-t">Selvsignert</span> Portalen bruker sin egen CA. Kommandoene henter CA-en, sjekker at fingeravtrykket stemmer
    (<span class="mono fp"><?= h(implode(' ', str_split($fp, 8))) ?></span>), og bruker den til å sjekke sertifikatet. Ingen <code>--insecure</code> trengs.
    <?= help("CA-en er navnebegrenset: den kan bare lage sertifikater for portalens egne navn og IP-er, så det er trygt å stole på den.\nLinux: CA-en lagres i /etc/linkportal-agent-ca.crt og brukes bare av agenten.\nWindows: CA-en legges i «Klarerte rotsertifiseringsinstanser» på maskinen (PowerShell 5.1 kan ikke bruke en egen CA på annen måte).") ?> <a class="small" href="agent/linkportal-ca.crt" download>Last ned CA for nettleseren</a> <?= help("Grønn hengelås i nettleseren:\nmacOS: dobbeltklikk filen, åpne den i Nøkkelring (System), velg «Alltid stol på».\nWindows: dobbeltklikk → Installer sertifikat → Lokal maskin → Klarerte rotsertifiseringsinstanser.\nFirefox: Innstillinger → Personvern og sikkerhet → Sertifikater → Importer.\nCA-en kan bare brukes for portalens egne navn og IP-er.") ?></p>
  <?php endif; ?>

  <h3>Linux (som root)</h3>
<?php if ($self): ?>
  <pre class="mono small code">curl -fsSLko /tmp/lp-ca.crt <?= h($url) ?>/agent/linkportal-ca.crt \
 && [ "$(sed '/-----/d' /tmp/lp-ca.crt | base64 -d | sha256sum | cut -d' ' -f1 | tr a-f A-F)" = "<?= h($fp) ?>" ] \
 && curl -fsSL --cacert /tmp/lp-ca.crt <?= h($url) ?>/agent/linkportal-agent.sh | sudo bash -s -- --install --url <?= h($url) ?> --key <?= h($key) ?> --ca /tmp/lp-ca.crt \
 || echo "STOPP: CA-en stemmer ikke med fingeravtrykket – ikke installert"</pre>
<?php else: ?>
  <pre class="mono small code">curl -fsSL <?= h($url) ?>/agent/linkportal-agent.sh | sudo bash -s -- --install --url <?= h($url) ?> --key <?= h($key) ?><?= $allowHttp ?></pre>
<?php endif; ?>
  <h3>Windows (PowerShell som administrator)</h3>
<?php if ($self): ?>
  <pre class="mono small code">$fp = '<?= h($fp) ?>'; $ca = "$env:TEMP\lp-ca.crt"
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # bare for å hente CA-en …
iwr <?= h($url) ?>/agent/linkportal-ca.crt -UseBasicParsing -OutFile $ca
[Net.ServicePointManager]::ServerCertificateValidationCallback = $null       # … så sjekkes alt igjen
$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ca
if (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) -replace '-') -ne $fp) { throw 'STOPP: CA-en stemmer ikke med fingeravtrykket' }
Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
iwr <?= h($url) ?>/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url <?= h($url) ?> -Key <?= h($key) ?> -CaSha256 $fp</pre>
<?php else: ?>
  <pre class="mono small code">iwr <?= h($url) ?>/agent/linkportal-agent.ps1 -UseBasicParsing -OutFile $env:TEMP\lpa.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\lpa.ps1 -Install -Url <?= h($url) ?> -Key <?= h($key) ?><?= $httpsOk ? '' : ' -AllowHttp' ?></pre>
<?php endif; ?>
  <p class="muted small">Står maskinene i andre nett enn de som har tilgang til portalen, må de slippes inn med <code>sudo ./install.sh --agent-allow 10.0.0.0/8,…</code>.
  Samme vertsnavn registreres som samme agent ved reinstallasjon, så du kan kjøre kommandoen på nytt for å bytte til HTTPS eller ny CA.
  <?php if (!$self && $httpsOk): ?>Har portalen et sertifikat maskinen ikke stoler på, kan du legge til <code>--insecure</code> / <code>-Insecure</code> – da krypteres trafikken, men sertifikatet sjekkes ikke.<?php endif; ?></p>
  <form method="post" class="inline" data-confirm="Lage ny registreringsnøkkel? Agenter som alt er installert, fortsetter å virke."><?= csrf_field() ?><input type="hidden" name="a" value="agent_rotate"><input type="hidden" name="t" value="agents"><button class="btn small">Lag ny registreringsnøkkel</button></form><?= help('Registreringsnøkkelen brukes bare når en ny maskin installerer agenten. Hver agent får deretter sin egen token. Lag ny nøkkel hvis den gamle kan ha kommet på avveie – agentene som alt er installert, virker som før.') ?>
</div>

<div class="card" id="allow">
  <h2>Tillatte nett <span class="muted">– hvor agentene kan rapportere fra</span> <?= help('Med nett i listen godtar portalen bare registrering og rapporter fra disse adressene (403 ellers). Tom liste = alle som når agent.php, men de trenger fortsatt gyldig token.') ?></h2>
  <?php $allow = agents_conf()['allow']; $me = (string)($_SERVER['REMOTE_ADDR'] ?? ''); ?>
  <p class="muted small">Tomt = alle maskiner som når <code>agent.php</code> (de trenger fortsatt gyldig token).
  Med nett i listen avvises rapporter og registrering fra andre adresser med 403. Gjelder med en gang – ingen omstart.
  IPv4 og IPv6, med eller uten prefiks.</p>
  <form method="post" class="allow-form"><?= csrf_field() ?><input type="hidden" name="a" value="agent_allow"><input type="hidden" name="t" value="agents">
    <textarea name="allow" rows="3" class="mono" placeholder="10.20.0.0/16&#10;172.16.5.0/24&#10;192.168.10.15"><?= h(implode("\n", $allow)) ?></textarea>
    <div class="row"><button class="btn primary">Lagre</button>
      <span class="muted small">Én per linje eller kommaseparert. Agenter som står utenfor listen nå:
      <?php $out = array_filter(agents_list(), fn($a) => !empty($a['ip']) && $allow && !agent_ip_allowed((string)$a['ip']));
      echo $out ? '<b class="bad">' . h(implode(', ', array_map(fn($a) => agent_display($a) . ' (' . $a['ip'] . ')', $out))) . '</b>' : 'ingen'; ?></span></div>
  </form>
  <p class="muted small">Dette kommer i tillegg til nginx: står portalen bak <code>--site-allow</code>, må agentnettene også slippes inn der med <code>sudo ./install.sh --agent-allow …</code> (eller la <code>--agent-allow</code> stå tomt og styre alt herfra hvis du ikke bruker <code>--site-allow</code>).</p>
</div>
<?php endif; ?>
<?php endif; ?>
