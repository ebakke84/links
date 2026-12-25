<?php
// Sikkerhet › Web services (inkluderes fra security.php): nettjenester fra Links som sjekkes utenfra
    require_once __DIR__ . '/../webcheck.php';
    $wst = webc_state(); $wres = (array)($wst['targets'] ?? []); $wint = (array)($wst['internal'] ?? []);
    $wall = webc_targets(false); $won = array_filter($wall, fn($x) => $x['on']);
    $wopen = [];
    foreach (sec_findings(['status' => 'open']) as $x) if ($x['src'] === 'web') $wopen[$x['ref']][] = $x; ?>
<div class="card">
  <div class="card-head"><h2>Web services <?= help("Checks the services you choose from Links once a day, seen from the portal server: certificate (expiry, name, issuer, key), TLS versions, quantum-safe key exchange, HSTS, access without encryption, security headers, cookies and shown software versions.\nIt only does what a browser does: a few connections and page views. It does not look for holes, try passwords or search for hidden pages.\nFindings get deadlines, acceptance and notifications like the rest of Security.") ?></h2>
    <?php if ($won): ?><form method="post" class="inline"><?= csrf_field() ?><input type="hidden" name="a" value="web_now"><input type="hidden" name="t" value="web"><button class="btn small primary"<?= webc_pending() ? ' disabled' : '' ?>><?= webc_pending() ? 'Checking …' : 'Check now' ?></button></form><?php endif; ?></div>
  <?php if (!$won): ?><p class="muted">No services are checked yet. Choose them from your links below.</p><?php else: ?>
  <table class="list admin tt web-tbl" data-filter="Filter services …">
    <thead><tr><th>Service</th><th>Findings</th><th>TLS</th><th>Certificate expires</th><th>Checked</th></tr></thead><tbody>
    <?php foreach ($won as $ref => $x): $r = $wres[$ref] ?? []; $fs = $wopen[$ref] ?? []; $end = (int)($r['cert']['end'] ?? 0); $days = (int)floor(($end - time()) / 86400);
      usort($fs, fn($a, $b) => sev_rank($b['severity']) <=> sev_rank($a['severity'])); ?>
    <tr><td><strong><?= h($x['name']) ?></strong><div class="muted small mono brk"><?= h($x['host'] . ':' . $x['port']) ?></div></td>
      <td data-s="<?= $fs ? sev_rank($fs[0]['severity']) * 100 + count($fs) : 0 ?>"><?php if ($fs): foreach ($fs as $f): ?><div class="web-f"><?= $sevPill($f['severity']) ?> <a href="?t=funn&amp;f=<?= h($f['id']) ?>"><?= h(explode(': ', $f['title'])[0]) ?></a></div><?php endforeach;
        elseif (!empty($r['ts'])): ?><span class="tag ok-t">Nothing found</span><?php else: ?><span class="muted">–</span><?php endif; ?></td>
      <td class="nowrap" data-l="TLS"><?= !$x['https'] ? '<span class="tag warn">http</span>' : (!empty($r['tls']['best']) ? h($r['tls']['best']) . (!empty($r['tls']['old']) ? ' <span class="tag warn" title="Also accepts ' . h(implode(' and ', $r['tls']['old'])) . '">+ ' . h(str_replace('TLS ', '', implode(', ', $r['tls']['old']))) . '</span>' : '') : '<span class="muted">–</span>') ?></td>
      <td class="nowrap" data-l="Certificate" data-s="<?= $end ?>"><?= $end ? h(date('d.m.Y', $end)) . ' <span class="muted small">' . ($days < 0 ? 'expired' : "$days d") . '</span>' : '<span class="muted">–</span>' ?></td>
      <td class="small" data-l="Checked" data-s="<?= (int)($r['ts'] ?? 0) ?>"><?= !empty($r['ts']) ? h($ago((int)$r['ts'])) : (empty($r) ? 'waiting' : 'never') ?><?php if (!empty($r['err'])): ?><div class="txt-err brk">Not reached: <?= h(str_cut((string)$r['err'], 120)) ?></div><?php endif; ?></td></tr>
    <?php endforeach; ?></tbody>
  </table><?php endif; ?>
</div>

<?php $wq = array_filter($won, fn($x) => $x['https']);
if ($wq): $wqn = ['ready' => 0, 'partial' => 0, 'no' => 0]; foreach ($wq as $ref => $x) if (!empty($wres[$ref]['pqc'])) $wqn[pqc_state($wres[$ref]['pqc'])]++; ?>
<div class="card" id="pqc">
  <h2>Quantum-safe encryption (PQC) <?= help("Someone can record encrypted traffic today and decrypt it when large enough quantum computers exist (“harvest now, decrypt later”). TLS 1.3 with the hybrid key exchange X25519MLKEM768 protects against that.\nThe portal asks the service the way a current browser does, and reads which key exchange and cipher it chooses.\nReady: browsers get quantum-safe key exchange. Partial: the service can do it, but chooses something else. Not ready: it cannot do it.") ?></h2>
  <p class="muted small">Measured against the recommendations from NSM: TLS 1.3, and ML-KEM-768 or ML-KEM-1024 combined with a classical key exchange. There is no official “PQC compliant” approval for websites. <b><?= $wqn['ready'] ?></b> ready · <b><?= $wqn['partial'] ?></b> partial · <b><?= $wqn['no'] ?></b> not ready</p>
  <?php foreach ($wq as $ref => $x): $q = $wres[$ref]['pqc'] ?? null; $sv = webs_effective($wres[$ref]['srv'] ?? null, $ref); $slb = webs_label($sv); $qs = $q ? pqc_state($q) : ''; ?>
  <details class="pqc"<?= ($_GET['pqc'] ?? '') === $ref ? ' open' : '' ?>><summary><span class="tag <?= ['ready' => 'ok-t', 'partial' => 'warn', 'no' => 'gone'][$qs] ?? '' ?>"><?= ['ready' => 'Ready', 'partial' => 'Partial', 'no' => 'Not ready'][$qs] ?? 'Not known' ?></span> <strong><?= h($x['name']) ?></strong> <span class="muted small mono brk"><?= h($q ? implode(' · ', array_filter([$q['tls13'] ? 'TLS 1.3' : 'no TLS 1.3', $q['group'], $q['cipher'], $sv['id'] !== '' ? WEBS_TYPES[$sv['id']] : ''])) : $x['host']) ?></span></summary>
    <?php if (!$q): ?><p class="muted small">The service has not been checked yet, or did not give a clear answer.</p><?php else: ?>
    <ul class="pqc-list"><?php foreach (pqc_list($q) as [$n, $lv, $seen, $do]): ?>
      <li><span class="tag <?= ['ok' => 'ok-t', 'bad' => 'gone', 'info' => ''][$lv] ?>"><?= ['ok' => 'OK', 'bad' => 'Missing', 'info' => 'Info'][$lv] ?></span><div><b><?= h($n) ?></b> – <?= h($seen) ?><?= $do !== '' && $lv !== 'bad' ? '<div class="muted small brk"><b>Optional:</b> ' . h($do) . '</div>' : '' ?></div></li>
    <?php endforeach; ?></ul>
    <div class="pqc-srv"><p><b>Server:</b> <?= $slb !== '' ? h($slb) : 'not known' ?> <span class="muted small"><?= h(['header' => 'the service says so itself' . ($sv['text'] !== '' ? " (“{$sv['text']}”)" : ''), 'agent' => 'from the agent on ' . ($sv['agent'] ?? ''), 'portal' => 'same address as ' . $sv['text'] . ' in the portal', 'manual' => 'chosen by you'][$sv['how']] ?? '') ?></span></p>
    <?php if ($qs !== 'ready'): $gd = webs_guide($sv, $q); ?>
      <?php if ($gd['why'] !== ''): ?><p><?= h($gd['why']) ?></p><?php endif; ?>
      <ol><?php foreach ($gd['steps'] as [$gt, $gc]): ?><li><?= h($gt) ?><?php if ($gc !== ''): ?><pre class="mono small"><?= h($gc) ?></pre><?php endif; ?></li><?php endforeach; ?></ol>
      <p class="muted small"><?php if ($sv['how'] === 'header' && !in_array($sv['id'], ['cloudflare', 'cloudfront', 'afd', 'akamai', 'alb'], true)): ?>If a firewall or proxy in front handles TLS, make the change there instead. <?php endif; ?>Press Check now afterwards.<?php if ($gd['url'] !== ''): ?> <a href="<?= h($gd['url']) ?>" target="_blank" rel="noopener noreferrer">Read more</a><?php endif; ?></p>
      <form method="post" class="pqc-set"><?= csrf_field() ?><input type="hidden" name="a" value="web_srv"><input type="hidden" name="t" value="web"><input type="hidden" name="ref" value="<?= h($ref) ?>">
        <?php $msel = (string)(((array)setting('webcheck_srv', []))[$ref] ?? ''); ?><select name="srv" aria-label="Server type"><option value="">Find automatically</option><?php foreach (WEBS_TYPES as $k => $n): ?><option value="<?= $k ?>" <?= $msel === $k ? 'selected' : '' ?>><?= h($n) ?></option><?php endforeach; ?></select><button class="btn small">Save server type</button></form>
    <?php endif; ?></div><?php endif; ?></details>
  <?php endforeach; ?>
</div>
<?php endif; ?>

<div class="card" id="web-pick">
  <h2>Choose from Links</h2>
  <p class="muted small">Choose services you run yourself. Findings on sites run by others cannot be fixed by you, and only pull the score down.</p>
  <?php if (!$wall): ?><p class="muted">There are no http or https links.</p><?php else:
    $wgr = []; foreach ($wall as $ref => $x) $wgr[$x['client'] !== '' ? $x['client'] : 'Other'][$ref] = $x; ksort($wgr, SORT_NATURAL | SORT_FLAG_CASE); ?>
  <form method="post"><?= csrf_field() ?><input type="hidden" name="a" value="web_save"><input type="hidden" name="t" value="web">
    <div class="web-pick-bar"><button type="button" class="btn small" data-web-pick="ext">Select all external</button> <button type="button" class="btn small" data-web-pick="none">Select none</button></div>
    <?php foreach ($wgr as $g => $xs): ?><h3><?= h((string)$g) ?></h3><div class="web-pick">
      <?php foreach ($xs as $x): $in = $wint[$x['host']] ?? null; ?>
      <label class="check"><input type="checkbox" name="links[]" value="<?= h($x['ids'][0]) ?>" data-net="<?= $in === null ? '' : ($in ? 'int' : 'ext') ?>" <?= $x['on'] ? 'checked' : '' ?>>
        <span><?= h($x['name']) ?> <?= $in === null ? '' : ($in ? '<span class="tag">internal</span>' : '<span class="tag ok-t">external</span>') ?><span class="muted small mono brk web-host"><?= h($x['host'] . ($x['port'] === ($x['https'] ? 443 : 80) ? '' : ':' . $x['port'])) ?></span></span></label>
      <?php endforeach; ?></div><?php endforeach; ?>
    <div class="form-actions"><button class="btn primary">Save and check</button></div>
  </form><?php endif; ?>
</div>
