<?php
// Sikkerhet › Web services (inkluderes fra security.php): nettjenester fra Links som sjekkes utenfra
    require_once __DIR__ . '/../webcheck.php';
    $wst = webc_state(); $wres = (array)($wst['targets'] ?? []); $wint = (array)($wst['internal'] ?? []);
    $wall = webc_targets(false); $won = array_filter($wall, fn($x) => $x['on']);
    $wopen = [];
    foreach (sec_findings(['status' => 'open']) as $x) if ($x['src'] === 'web') $wopen[$x['ref']][] = $x; ?>
<div class="card">
  <div class="card-head"><h2>Web services <?= help("Checks the services you choose from Links once a day, seen from the portal server: certificate (expiry, name, issuer, key), TLS versions, HSTS, access without encryption, security headers, cookies and shown software versions.\nIt only does what a browser does: a few connections and page views. It does not look for holes, try passwords or search for hidden pages.\nFindings get deadlines, acceptance and notifications like the rest of Security.") ?></h2>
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
