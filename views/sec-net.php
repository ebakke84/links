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
  <h2>Sårbarhetsskanneren er ikke installert</h2>
  <p class="muted small">Den installeres med <code>sudo ./install.sh --scanner</code>. Da kommer <strong>nmap</strong> og <strong>Nuclei</strong> på plass, sammen med en egen systembruker og en systemd-timer.
  Skanningen kjører utenfor webserveren, og malene med kjente sårbarheter oppdateres automatisk før hver kjøring.</p>
</div>
<?php else: ?>
<?php $trg = data_file('scan-now.trigger');
      $pending = !$running && is_file($trg) && filemtime($trg) > (int)($st['started'] ?? 0); ?>
<div class="scan-head card<?= $running || $pending ? ' running' : '' ?>" id="scan-status" data-live="scan" data-active="<?= $running || $pending ? 1 : 0 ?>">
  <div class="scan-state">
    <span class="dot <?= $running || $pending ? 'wn pulse' : ($l ? 'up' : '') ?>" id="scan-dot"></span>
    <div>
      <strong id="scan-phase"><?= $pending ? 'Venter på at skanningen starter …' : ($running ? h($st['phase'] ?: 'Skanner') : ($l ? 'Klar' : 'Ikke skannet ennå')) ?></strong>
      <div class="muted small" id="scan-sub">
        <?php if ($running): ?>Startet <?= h(scan_fmt_time($st['started'] ?? null)) ?><?= ($st['targets'] ?? 0) > 1 ? ' · mål ' . (int)$st['target'] . ' av ' . (int)$st['targets'] : '' ?>
        <?php else: ?>Sist: <?= h(scan_fmt_time($l['finished'] ?? null)) ?><?= $l ? ' (' . h(scan_fmt_dur((int)$l['duration'])) . ')' : '' ?> · Neste: <?= $sch['mode'] === 'off' ? 'bare manuelt' : h(scan_fmt_time($next)) ?><?php endif; ?>
      </div>
    </div>
  </div>
  <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_now"><input type="hidden" name="t" value="net">
    <button class="btn primary" id="scan-btn" <?= $running || $pending ? 'hidden' : '' ?>><svg class="i"><use href="#i-go"/></svg> Skann nå</button><?= help('Starter en skanning av alle aktive mål med en gang. Først finner nmap verter og åpne porter, så sjekker Nuclei det som svarer mot kjente sårbarheter. Fremdriften vises her, og du kan stoppe underveis – da beholdes resultatene fra forrige fullførte skanning.') ?></form>
  <form method="post" class="inline" id="scan-stop" <?= $running ? '' : 'hidden' ?> data-confirm="Stoppe skanningen? Resultatene fra forrige fullførte skanning beholdes."><?= csrf_field() ?><input type="hidden" name="a" value="scan_stop"><input type="hidden" name="t" value="net">
    <button class="btn danger">■ Stopp</button></form>
  <div class="scan-prog" <?= $running ? '' : 'hidden' ?>><span id="scan-bar" data-pct="<?= (int)($st['pct'] ?? 0) ?>"></span></div>
</div>
<?php if (!empty($st['message']) && !$running): ?><div class="flash warn">Siste kjøring: <?= h($st['message']) ?></div><?php endif; ?>

<?php if ($l): ?>
<div class="sev-tiles">
  <?php foreach (SCAN_SEVERITIES as $s): ?>
  <a class="sev-tile sev-<?= $s ?><?= $sevF === $s ? ' on' : '' ?>" href="?t=net<?= $sevF === $s ? '' : '&amp;sev=' . $s ?>#funn"><b><?= (int)$counts[$s] ?></b><span><?= SCAN_SEV_NO[$s] ?></span></a>
  <?php endforeach; ?>
  <div class="sev-tile"><b><?= count($l['hosts']) ?></b><span>Verter</span></div>
  <div class="sev-tile"><b><?= count($accNet) ?></b><span>Godkjent</span></div>
</div>

<?php if (empty($ch['first'])):
    $chg = array_filter(['Nye funn' => count($ch['new_findings'] ?? []), 'Løst' => count($ch['resolved'] ?? []), 'Nye verter' => count($ch['new_hosts'] ?? []),
                         'Borte' => count($ch['gone_hosts'] ?? []), 'Nye porter' => count($ch['new_ports'] ?? []), 'Lukkede porter' => count($ch['closed_ports'] ?? [])]); ?>
<div class="card">
  <h2>Endringer siden forrige skanning</h2>
  <?php if (!$chg): ?><p class="muted small">Ingen endringer.</p><?php else: ?>
  <div class="chg-list">
    <?php foreach ($ch['new_hosts'] ?? [] as $x): ?><span class="tag new">+ vert <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['gone_hosts'] ?? [] as $x): ?><span class="tag gone">− vert <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['new_ports'] ?? [] as $x): ?><span class="tag warn">+ port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['closed_ports'] ?? [] as $x): ?><span class="tag">− port <?= h($x) ?></span><?php endforeach; ?>
    <?php foreach ($ch['resolved'] ?? [] as $x): ?><span class="tag new">✓ løst: <?= h($x['name']) ?> (<?= h($x['matched']) ?>)</span><?php endforeach; ?>
  </div>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card" id="funn">
  <h2>Funn<?= $sevF ? ' – ' . SCAN_SEV_NO[$sevF] : '' ?> <span class="muted">– Nuclei <?= h($l['nuclei'] ?: '') ?>, maler <?= h($l['templates'] ?: '') ?></span></h2>
  <?php $list = array_filter($l['findings'], fn($f) => (!$sevF || $f['severity'] === $sevF) && !isset($accNet['net:' . $f['key']]));
  if (!$list): ?><p class="muted small">Ingen funn<?= $sevF ? ' med denne alvorlighetsgraden' : '' ?>. 👍</p><?php else: ?>
  <div class="findings">
  <?php foreach ($list as $f): ?>
    <details class="finding sev-<?= h($f['severity']) ?>">
      <summary>
        <span class="sev-pill sev-<?= h($f['severity']) ?>"><?= SCAN_SEV_NO[$f['severity']] ?? h($f['severity']) ?></span>
        <span class="f-name"><?= h($f['name']) ?><?= isset($newKeys[$f['key']]) ? ' <span class="tag new">ny</span>' : '' ?></span>
        <span class="mono small f-where"><?= h($where($f['matched'], $f['ip'])) ?><?php $as = $f['ip'] !== '' ? $assetByIp($f['ip']) : null; if ($as && !empty($as['agent_id'])): ?> <a class="src-b b-agent" href="?t=agents&amp;id=<?= h($as['agent_id']) ?>" title="Maskinen har agent – se pakker og oppdateringer">agent</a><?php endif; ?></span>
      </summary>
      <div class="f-body">
        <?php if ($f['cve'] || $f['cvss']): ?><p class="small">
          <?php foreach ($f['cve'] as $c): ?><a class="tag chg" href="https://nvd.nist.gov/vuln/detail/<?= h(rawurlencode($c)) ?>" target="_blank" rel="noopener noreferrer"><?= h($c) ?></a><?php endforeach; ?>
          <?php if ($f['cvss']): ?><span class="tag">CVSS <?= h((string)$f['cvss']) ?></span><?php endif; ?></p><?php endif; ?>
        <?php if ($f['description']): ?><p class="small"><?= nl2br(h($f['description'])) ?></p><?php endif; ?>
        <?php if ($f['remediation']): ?><p class="small"><strong>Tiltak:</strong> <?= nl2br(h($f['remediation'])) ?></p><?php endif; ?>
        <?php if ($f['extracted']): ?><p class="small mono"><?= h(implode(', ', array_map('strval', $f['extracted']))) ?></p><?php endif; ?>
        <p class="small muted">Mal: <span class="mono"><?= h($f['id']) ?></span>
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
  <summary><h2>Sammenlign skanninger <span class="muted">– <?= count($runs) ?> lagret</span></h2></summary>
  <form method="get" class="sec-filter"><input type="hidden" name="t" value="net">
    <select name="ra"><?php foreach ($runs as $n => $ts): ?><option value="<?= h($n) ?>" <?= $n === $ra ? 'selected' : '' ?>><?= h(date('d.m.Y H:i', $ts)) ?></option><?php endforeach; ?></select>
    <span class="muted">→</span>
    <select name="rb"><?php foreach ($runs as $n => $ts): ?><option value="<?= h($n) ?>" <?= $n === $rb ? 'selected' : '' ?>><?= h(date('d.m.Y H:i', $ts)) ?></option><?php endforeach; ?></select>
    <button class="btn small primary">Sammenlign</button></form>
  <?php if ($cmp !== null):
    $any = array_filter($cmp); ?>
    <?php if (!$any): ?><p class="muted small">Ingen forskjeller.</p><?php else: ?>
    <div class="chg-list">
      <?php foreach ($cmp['new_hosts'] as $x): ?><span class="tag new">+ vert <?= h($x) ?></span><?php endforeach; ?>
      <?php foreach ($cmp['gone_hosts'] as $x): ?><span class="tag gone">− vert <?= h($x) ?></span><?php endforeach; ?>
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
  <h2>Verter og åpne porter <span class="muted">– gi enhetene navn, så vises de i funn og på tvers av skanninger</span></h2>
  <?php if (!$l['hosts']): ?><p class="muted small">Fant ingen verter som svarte.</p><?php else: ?>
  <table class="list admin tt" data-filter="Filtrer verter: IP, navn, port, tjeneste …">
    <thead><tr><th>IP</th><th>Navn</th><th>Enhet</th><th>Nett</th><th>Åpne porter</th></tr></thead>
    <tbody>
    <?php foreach ($l['hosts'] as $ip => $hh): ?>
      <tr><td class="mono" data-v="<?= sprintf('%010u', ip2long((string)$ip) ?: 0) ?>"><?= h((string)$ip) ?><?= in_array((string)$ip, $ch['new_hosts'] ?? [], true) ? ' <span class="tag new">ny</span>' : '' ?></td>
        <td class="small" data-v="<?= h(device_name((string)$ip) ?: (string)$hh['name']) ?>"><form method="post" class="name-form"><?= csrf_field() ?><input type="hidden" name="a" value="device_name"><input type="hidden" name="t" value="net"><input type="hidden" name="ip" value="<?= h((string)$ip) ?>">
          <input name="name" maxlength="80" value="<?= h(device_name((string)$ip)) ?>" placeholder="<?= h($hh['name'] ?: 'Gi navn …') ?>"><button class="btn small ghost" title="Lagre navn"><svg class="i"><use href="#i-check"/></svg></button></form></td>
        <td class="small nowrap"><?php $as = $assetByIp((string)$ip);
          if ($as): ?><a href="?t=enheter&amp;a=<?= h($as['id']) ?>" title="Åpne enheten"><?= h(sec_asset_label($as)) ?></a> <?= sec_asset_badges($as) ?>
          <?php if (!empty($as['agent_id'])): $agd = $as['data']['agent'] ?? []; ?><div class="muted small"><a href="?t=agents&amp;id=<?= h($as['agent_id']) ?>">Agent</a>: <?= (int)($agd['updates_security'] ?? 0) ?> sikkerhetsoppd.<?= !empty($agd['reboot']) ? ' · omstart' : '' ?></div>
          <?php elseif (array_intersect(array_column($hh['ports'], 'port'), [22, 3389, 445, 5985])): ?><div class="muted small">ingen agent</div><?php endif; ?>
          <?php endif; ?></td>
        <td class="small muted"><?= h($hh['target']) ?><div><a class="small" href="admin.php?p=mon&amp;pick=<?= h(rawurlencode((string)$ip)) ?>#pick" title="Overvåk tjenestene på denne enheten">Overvåk →</a></div></td>
        <td class="ports" data-v="<?= count($hh['ports']) ?>"><?php foreach ($hh['ports'] as $pp): ?><span class="port" title="<?= h(trim($pp['service'] . ' ' . $pp['version'])) ?>"><b><?= (int)$pp['port'] ?></b> <?= h($pp['service']) ?><?= $pp['version'] !== '' ? ' <i>' . h($pp['version']) . '</i>' : '' ?></span><?php endforeach; ?><?= !$hh['ports'] ? '<span class="muted small">–</span>' : '' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>
<?php endif; ?>

<div class="card">
  <h2>Mål <span class="muted">– nett som skannes (maks /20 per mål)</span> <?= help('Nett portalen skanner. Bruk Unntak for adresser som ikke skal røres (skrivere, gamle styringssystemer o.l.). Større nett enn /20 deles i flere mål.') ?></h2>
  <?php if ($scfg['targets']): ?>
  <table class="list admin">
    <thead><tr><th>Navn</th><th>Nett</th><th>Unntak</th><th></th></tr></thead>
    <tbody>
    <?php foreach ($scfg['targets'] as $t): ?>
      <tr class="<?= empty($t['enabled']) ? 'off' : '' ?>"><td><strong><?= h($t['name']) ?></strong><?= empty($t['enabled']) ? ' <span class="tag">av</span>' : '' ?></td>
        <td class="mono small"><?= h($t['cidr']) ?></td><td class="mono small"><?= h($t['exclude'] ?: '–') ?></td>
        <td class="r nowrap">
          <form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_toggle"><input type="hidden" name="t" value="net"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small"><?= empty($t['enabled']) ? 'Slå på' : 'Slå av' ?></button></form>
          <form method="post" class="inline" data-confirm="Fjerne <?= h($t['cidr']) ?>?"><?= csrf_field() ?><input type="hidden" name="a" value="scan_target_delete"><input type="hidden" name="t" value="net"><input type="hidden" name="id" value="<?= h($t['id']) ?>"><button class="btn small danger">Fjern</button></form>
        </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php else: ?><p class="muted small">Ingen mål ennå.</p><?php endif; ?>
  <h3>Nytt mål</h3>
  <form method="post" class="grid" autocomplete="off">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_target_add"><input type="hidden" name="t" value="net">
    <label>Navn<input name="name" placeholder="Kontor-LAN"></label>
    <label>Nett (CIDR)<input name="cidr" required class="mono" placeholder="192.168.10.0/24"></label>
    <label class="wide">Unntak <span class="muted">(valgfritt – IP-er eller nett som ikke skal røres, kommaseparert)</span><input name="exclude" class="mono" placeholder="192.168.10.1, 192.168.10.200/29"></label>
    <div class="wide"><button class="btn primary">Legg til</button></div>
  </form>
</div>

<div class="card">
  <h2>Tidsplan og valg</h2>
  <form method="post" class="grid">
    <?= csrf_field() ?><input type="hidden" name="a" value="scan_schedule"><input type="hidden" name="t" value="net">
    <label>Kjør<select name="mode">
      <option value="daily" <?= $sch['mode'] === 'daily' ? 'selected' : '' ?>>Hver natt</option>
      <option value="weekly" <?= $sch['mode'] === 'weekly' ? 'selected' : '' ?>>Én gang i uka</option>
      <option value="off" <?= $sch['mode'] === 'off' ? 'selected' : '' ?>>Bare manuelt</option></select></label>
    <label>Ukedag (ukentlig)<select name="weekday"><?php foreach (SCAN_WEEKDAYS as $n => $wd): ?><option value="<?= $n ?>" <?= (int)$sch['weekday'] === $n ? 'selected' : '' ?>><?= $wd ?></option><?php endforeach; ?></select></label>
    <label>Klokkeslett<select name="hour"><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (int)$sch['hour'] === $hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
    <label>Porter per vert <?= help('Hvor mange av de vanligste portene nmap sjekker på hver vert. 1000 gir best dekning, 100 er mye raskere.') ?><select name="top_ports">
      <option value="1000" <?= (int)$scfg['options']['top_ports'] === 1000 ? 'selected' : '' ?>>1000 vanligste</option>
      <option value="100" <?= (int)$scfg['options']['top_ports'] === 100 ? 'selected' : '' ?>>100 vanligste (raskt)</option></select></label>
    <label>Maks pakker per sekund <?= help('Begrenser hvor hardt skanningen går mot nettet (både nmap og Nuclei). Senk den over trege linjer eller VPN.') ?><input type="number" name="rate" min="50" max="2000" value="<?= (int)$scfg['options']['rate'] ?>"></label>
    <label class="wide">Omfang for Nuclei <?= help('Kjente sårbarheter: CVE-er, KEV, feilkonfigurasjon og eksponerte filer – anbefalt og raskest. Smart: Nuclei velger maler ut fra teknologien den finner. Alt: alle maler, kan ta flere timer på store nett.') ?><select name="scope"><?php foreach (SCAN_SCOPES as $k => [$lbl, $desc]): ?><option value="<?= $k ?>" <?= ($scfg['options']['scope'] ?? 'known') === $k ? 'selected' : '' ?>><?= h($lbl) ?> – <?= h($desc) ?></option><?php endforeach; ?></select></label>
    <label class="check wide"><input type="checkbox" name="default_login" <?= !empty($scfg['options']['default_login']) ? 'checked' : '' ?>> Test standardpassord <span class="muted">(prøver innlogging – kan låse kontoer)</span> <?= help('Prøver kjente standardpassord (admin/admin o.l.) mot innloggingssider. Kan låse kontoer med lockout-regler og gi varsler i andre systemer – slå bare på hvis du vet det er greit.') ?></label>
    <div class="wide"><button class="btn primary">Lagre</button></div>
  </form>
  <p class="muted small">Skanningen er laget for å være skånsom: ingen DoS-, fuzzing- eller inntrengende maler, og ingen tilbakekall til eksterne tjenester (Nuclei kjører med <code>-ni</code>). Den sjekker kjente sårbarheter (CVE), feilkonfigurasjon, utdaterte versjoner og eksponerte paneler.</p>
</div>
<?php endif; ?>
