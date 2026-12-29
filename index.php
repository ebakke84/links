<?php
// Link Portal – lenker, monitor, kalkulatorer, nettverksverktøy og config-diff
require __DIR__ . '/lib.php';
require __DIR__ . '/fortigate.php';
require __DIR__ . '/agents.php';
require __DIR__ . '/sec_core.php';
require __DIR__ . '/fleet.php';

$right = '<button type="button" id="lock" class="icon" title="' . h(t('top.locked')) . '">'
       . '<span class="when-locked">' . icon('lock') . '</span><span class="when-unlocked">' . icon('unlock') . '</span></button>'
       . '<button type="button" id="live" class="icon" title="' . h(t('top.status')) . '">' . icon('pulse') . '</button>';

// Til JavaScript: tekster og innstillinger (data, ikke kjørbart skript – tillatt av CSP)
$isAdmin = admin_session_active();
$jsCfg = [
    'labels'        => labels(),
    'lockDefault'   => (bool)setting('lock_default', true),
    'liveDefault'   => (bool)setting('live_default', true),
    'gridInterval'  => max(10, (int)setting('grid_interval', 30)),
    'monInterval'   => max(3, (int)setting('monitor_interval', 5)),
    'isAdmin'       => $isAdmin,
    'csrf'          => $isAdmin ? csrf_token() : '',
    'fgt'           => null,
];
// Forsiden viser bare det som er stjernemerket i Fleet (alt annet finnes i Fleet)
$pins = pins_all();
$jsCfg['pins'] = array_keys($pins);
$fgtFront = array_values(array_filter(fgt_devices(), fn($d) => isset($pins['fgt:' . $d['id']])));
if (setting('fgt_front', true) && $fgtFront) {
    $jsCfg['fgt'] = ['interval' => max(5, (int)setting('fgt_interval', 10)), 'devices' => array_map(fn($d) => ['id' => $d['id'], 'name' => $d['name'], 'site' => (string)($d['site'] ?? ''), 'sl' => (bool)fgt_starlink($d)], $fgtFront)];
}
// Alle med Starlink (Monitor → Starlink viser alle, uansett stjerne)
$jsCfg['starlink'] = array_values(array_map(fn($d) => ['id' => $d['id'], 'name' => $d['name'], 'site' => (string)($d['site'] ?? ''), 'sl' => true], array_filter(fgt_devices(), fn($d) => (bool)fgt_starlink($d))));
require_once __DIR__ . '/satmap.php';
$sat = sat_settings();
$jsCfg['satmap'] = $sat['on'] ? ['min' => $sat['min'], 'places' => $sat['places'], 'world' => 'vendor/worldmap.json?v=' . asset_v('vendor/worldmap.json'),
    'js' => ['vendor/satellite.min.js?v=' . asset_v('vendor/satellite.min.js'), 'satmap.js?v=' . asset_v('satmap.js')]] : null;
$jsCfg['fleet'] = ['total' => count(fgt_devices()) + count(snmph_hosts()) + array_sum(array_map(fn($c) => count($c['sites']), unifi_public())) + array_sum(array_map(fn($a) => count($a['networks']), meraki_public()))];
require_once __DIR__ . '/unifi.php';
$ufFront = array_filter(unifi_controllers(), function ($c) use ($pins) { foreach (array_keys($pins) as $p) if (str_starts_with($p, 'uf:' . $c['id'] . ':')) return true; return false; });
$jsCfg['unifi'] = unifi_settings()['front'] && $ufFront
    ? ['interval' => 30, 'ctrls' => array_values(array_map(fn($c) => ['id' => $c['id'], 'name' => $c['name']], $ufFront))]
    : null;
require_once __DIR__ . '/meraki.php';
$mkFront = array_filter(meraki_accounts(), function ($a) use ($pins) { foreach (array_keys($pins) as $p) if (str_starts_with($p, 'mk:' . $a['id'] . ':')) return true; return false; });
$jsCfg['meraki'] = meraki_settings()['front'] && $mkFront
    ? ['interval' => 60, 'accts' => array_values(array_map(fn($a) => ['id' => $a['id'], 'name' => $a['name']], $mkFront))]
    : null;
$snmpFront = array_values(array_filter(snmph_hosts(), fn($h) => isset($pins['snmp:' . $h['id']])));
$jsCfg['snmp'] = $snmpFront ? ['interval' => 30, 'hosts' => array_map(fn($h) => ['id' => $h['id'], 'name' => $h['name'], 'type' => $h['type'], 'site' => (string)($h['site'] ?? '')], $snmpFront)] : null;
$vuln = vuln_summary();
$sec = null;
$naCounts = ['fortinet' => 0, 'unifi' => 0, 'meraki' => 0, 'eol' => 0];
if ($vuln || sec_sources()) {
    try {
        sec_sync();
        $sec = sec_summary();
        foreach (sec_findings(['status' => 'open']) as $fx) {
            if (($fx['kind'] ?? '') === 'eol') $naCounts['eol']++;
            elseif (($fx['src'] ?? '') === 'fortinet') $naCounts['fortinet']++;
            elseif (($fx['src'] ?? '') === 'unifi') $naCounts['unifi']++;
            elseif (($fx['src'] ?? '') === 'meraki') $naCounts['meraki']++;
        }
    } catch (Throwable $e) { error_log('linkportal sec: ' . $e->getMessage()); }
    if ($sec) { $vuln = ['agents' => $vuln['agents'] ?? null, 'counts' => $sec['counts'], 'accepted' => $sec['accepted']]; }   // samme tall som Sikkerhet-siden
}
$hasStarlink = false;
foreach (fgt_devices() as $fd) if (fgt_starlink($fd)) { $hasStarlink = true; break; }
$jsCfg['dashboard'] = setting('dashboard');

$GLOBALS['LP_LANG'] = 'en';   // forsiden er kun på engelsk
page_head('Overview', '', $right, [
    'page' => 'portal',
    'rail_starlink' => $hasStarlink,
    'rail_sec' => (bool)sec_sources(),
    'rail_sec_grade' => $sec ? (string)$sec['score']['grade'] : '',
    'rail_news' => news_unseen(),
    'site_bar' => true,
]);
?>
<script type="application/json" id="cfg"><?= json_encode($jsCfg, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>

<!-- ============ Lenker ============ -->
<section id="v-links">
  <div id="dash-bar" class="dash-bar" hidden>
    <span class="db-hint"><?= icon('grid') ?> <?= h(t('dash.hint')) ?></span>
    <span id="dash-hidden" class="db-hidden"></span>
    <span id="dash-saved" class="muted small"></span>
    <button type="button" id="dash-reset" class="ghost"><?= h(t('dash.reset')) ?></button>
    <button type="button" id="dash-done" class="primary"><?= icon('check') ?> <?= h(t('dash.done')) ?></button>
  </div>
  <div id="front">
  <section id="attention" class="att ok" data-f="att" aria-label="Status right now"<?= $vuln ? '' : ' hidden' ?>>
    <div id="att-main"><div class="att-h"><span class="muted">Checking …</span></div></div>
    <?php if ($vuln):
      $agt = $vuln['agents']; $some = array_sum($vuln['counts']) > 0;
      $chip = fn(string $href, int $n, string $txt, string $cls = '') => '<a class="as-c ' . $cls . '" href="security.php?' . h($href) . '"><b>' . $n . '</b> ' . h($txt) . '</a>'; ?>
    <div class="att-sec">
      <a class="as-go" href="security.php"<?php if ($sec): ?> title="Security score <?= (int)$sec['score']['score'] ?>/100"<?php endif; ?>><?= icon('shield') ?> Security<?php if ($sec): ?> <span class="w-grade grade-<?= h($sec['score']['grade']) ?>"><?= h($sec['score']['grade']) ?></span><?php endif; ?></a>
      <?php if (!$sec && !$agt && !$some): ?><span class="muted"><?= h(t('vuln.never')) ?></span><?php else:
        if ($sec && $sec['kev']) echo $chip('t=funn&kev=1', (int)$sec['kev'], 'actively exploited', 'bad');
        foreach (VULN_SEVERITIES as $sv) if ($vuln['counts'][$sv]) echo $chip("t=funn&sev=$sv", (int)$vuln['counts'][$sv], strtolower(VULN_SEV_EN[$sv]), "sev-$sv");
        if (!$some): ?><span class="muted"><?= h(t('vuln.none')) ?></span><?php endif;
        if ($sec && $sec['overdue']) echo $chip('t=funn&overdue=1', (int)$sec['overdue'], 'overdue');
        if ($naCounts['eol']) echo $chip('t=funn', (int)$naCounts['eol'], 'end of life');
        if ($naCounts['fortinet']) echo $chip('t=funn&src=fortinet', (int)$naCounts['fortinet'], 'FortiOS');
        if ($naCounts['unifi']) echo $chip('t=funn&src=unifi', (int)$naCounts['unifi'], 'UniFi');
        if ($naCounts['meraki']) echo $chip('t=funn&src=meraki', (int)$naCounts['meraki'], 'Meraki');
        if ($agt && $agt['offline']) echo $chip('t=agents', (int)$agt['offline'], 'agent' . ($agt['offline'] === 1 ? '' : 's') . ' offline', 'bad');
        if ($agt && $agt['security_updates']) echo $chip('t=agents', (int)$agt['security_updates'], 'security updates');
      endif; ?>
    </div>
    <?php endif; ?>
  </section>
  <div id="front-btn" class="fb-grid" data-f="btn" role="group" aria-label="Quick buttons" hidden></div>
  <div id="quick-launch" class="ql-dock" data-f="ql" hidden></div>
  <div data-f="cards">
  <div class="toolbar">
    <span class="tb-right">
      <span id="live-pill" class="live-pill" hidden><span class="lp-dot"></span><span id="live-pill-txt">LIVE</span></span>
      <button type="button" id="dash-edit" class="small" title="Choose what is on the front page, and in which order"><?= icon('grid') ?> <?= h(t('dash.edit')) ?></button>
    </span>
  </div>
  <div id="groups" class="dash">
    <?php if (!empty($jsCfg['fgt']['devices'])): ?>
    <div class="w w-vpn" data-w="vpn" id="w-vpn" hidden>
      <div class="w-head">
        <span class="w-title"><?= icon('vpn') ?> Locations &amp; Site-to-Site VPN Map</span>
        <span id="vpn-sum" class="muted small"></span>
      </div>
      <div id="vpn-body" class="vpn-body"></div>
    </div>
    <?php endif; ?>
    <?php foreach ($jsCfg['fgt']['devices'] ?? [] as $d): ?>
    <article class="w fw-card loading" data-w="fgt:<?= h($d['id']) ?>" data-fw="<?= h($d['id']) ?>" data-site="<?= h($d['site'] ?? '') ?>">
      <div class="fw-body"><header class="fw-top"><span class="dot"></span><div class="fw-id"><b><?= h($d['name']) ?></b><span class="muted small">…</span></div></header><div class="fw-skel"></div></div>
    </article>
    <?php endforeach; ?>
    <?php foreach ($jsCfg['unifi']['ctrls'] ?? [] as $uc): ?>
    <div class="w w-unifi loading" data-w="unifi:<?= h($uc['id']) ?>" data-uc="<?= h($uc['id']) ?>">
      <div class="w-head"><span class="w-title"><?= icon('wifi') ?> UniFi Fleet · <?= h($uc['name']) ?></span><span class="muted small uf-age">…</span></div>
      <div class="uf-body"><div class="fw-skel"></div></div>
    </div>
    <?php endforeach; ?>
    <?php foreach ($jsCfg['snmp']['hosts'] ?? [] as $sh): ?>
    <article class="w fw-card sh-card loading" data-w="snmp:<?= h($sh['id']) ?>" data-sh="<?= h($sh['id']) ?>" data-site="<?= h($sh['site']) ?>">
      <div class="sh-body"><header class="fw-top"><span class="dot"></span><div class="fw-id"><b><?= h($sh['name']) ?></b><span class="muted small"><?= h(SNMPH_TYPES[$sh['type']]) ?></span></div></header><div class="fw-skel"></div></div>
    </article>
    <?php endforeach; ?>
    <?php foreach ($jsCfg['meraki']['accts'] ?? [] as $mk): ?>
    <div class="w w-unifi w-meraki loading" data-w="meraki:<?= h($mk['id']) ?>" data-mk="<?= h($mk['id']) ?>">
      <div class="w-head"><span class="w-title"><?= icon('shield') ?> Meraki Fleet · <?= h($mk['name']) ?></span><span class="muted small mk-age">…</span></div>
      <div class="mk-body"><div class="fw-skel"></div></div>
    </div>
    <?php endforeach; ?>

    <div class="w w-status" data-w="status" id="w-status" hidden>
      <div class="w-head"><span class="w-title"><?= icon('pulse') ?> <?= h(t('status.title')) ?></span><span id="kpi-checked" class="muted small"></span></div>
      <div id="kpi-bar" class="kpi-grid">
        <button type="button" class="kpi kpi-up" data-kfilter="up">
          <span class="kpi-head"><span><?= h(t('kpi.up')) ?></span><span class="dot up"></span></span>
          <span class="kpi-val"><b id="kpi-up">0</b><span id="kpi-up-sub" class="kpi-sub"></span></span>
        </button>
        <button type="button" class="kpi kpi-warn" data-kfilter="warn">
          <span class="kpi-head"><span><?= h(t('kpi.warn')) ?></span><span class="dot warn"></span></span>
          <span class="kpi-val"><b id="kpi-warn">0</b><span class="kpi-sub"><?= h(t('kpi.warn_sub')) ?></span></span>
        </button>
        <button type="button" class="kpi kpi-down" data-kfilter="down">
          <span class="kpi-head"><span><?= h(t('kpi.down')) ?></span><span class="dot down"></span></span>
          <span class="kpi-val"><b id="kpi-down">0</b><span class="kpi-sub"><?= h(t('kpi.down_sub')) ?></span></span>
        </button>
        <div class="kpi kpi-lat">
          <span class="kpi-head"><span><?= h(t('kpi.lat')) ?></span></span>
          <span class="kpi-val"><b id="kpi-lat">–</b><span class="kpi-sub">avg</span></span>
        </div>
      </div>
    </div>
  </div>
  </div>
  </div>
</section>

<!-- ============ Links ============ -->
<section id="v-library" hidden>
  <p class="muted small fl-hint">All links grouped by customer/site. <b>★</b> puts a link in <b>Quick Launch</b> on the Overview – the rest stays here, so the Overview stays tidy.</p>
  <div class="toolbar">
    <div class="search"><?= icon('search') ?><input type="search" id="q" placeholder="Filter links by name, URL, category or group …" autocomplete="off"></div>
    <div class="seg" id="lib-show"><button type="button" data-s="all" class="on">All</button><button type="button" data-s="fav">★ On Overview</button></div>
    <button type="button" id="add-link" class="primary edit-only"><?= icon('plus') ?> <?= h(t('links.add')) ?></button>
    <button type="button" id="filter-clear" class="filter-chip" hidden></button>
    <span id="link-count" class="muted small"></span>
  </div>
  <div id="lib-groups" class="lib-grid"></div>
</section>

<!-- ============ Fleet ============ -->
<section id="v-fleet" hidden>
  <div class="fl-head">
    <div class="fl-kpis" id="fl-kpis"></div>
    <p class="muted small fl-hint">Everything from FortiGate (incl. Starlink, FortiSwitch and FortiAP), UniFi, Meraki, Synology and Proxmox in one list. <b>★</b> puts an item on the Overview – the rest is only here, so the Overview stays tidy however many sites you have.</p>
  </div>
  <div class="toolbar fl-tools">
    <div class="search"><?= icon('search') ?><input type="search" id="fl-q" placeholder="Filter by name, site, IP, model …" autocomplete="off"></div>
    <div class="seg" id="fl-kind">
      <button type="button" data-k="all" class="on">All</button><button type="button" data-k="fortigate">FortiGate</button><button type="button" data-k="starlink">✦ Starlink</button>
      <button type="button" data-k="unifi">UniFi</button><button type="button" data-k="meraki">Meraki</button><button type="button" data-k="synology">Synology</button><button type="button" data-k="proxmox">Proxmox</button>
    </div>
    <div class="seg" id="fl-st"><button type="button" data-s="all" class="on">All</button><button type="button" data-s="issues">Issues</button><button type="button" data-s="pinned">★ On Overview</button></div>
    <span id="fl-count" class="muted small"></span>
  </div>
  <div class="card fl-card"><table class="tbl fl-tbl"><thead><tr><th class="fl-star" aria-label="On Overview">★</th><th>Name</th><th>Platform</th><th>Site / group</th><th>Status</th><th>Key figures</th><th class="r">Updated</th></tr></thead>
    <tbody id="fl-body"><tr><td colspan="7"><div class="fw-skel"></div></td></tr></tbody></table></div>
</section>

<!-- ============ Monitor ============ -->
<section id="v-monitor" hidden>
  <nav class="seg mon-tabs" data-subnav="monitor" aria-label="Monitor">
    <button type="button" data-sub="checks" class="on"><?= icon('pulse') ?> Checks</button>
    <button type="button" data-sub="map"><?= icon('topo') ?> Topology Map</button>
    <button type="button" data-sub="incidents"><?= icon('warn') ?> Incidents</button>
    <button type="button" data-sub="starlink" id="mon-tab-sl" hidden>✦ Starlink</button>
    <?php if ($sat['on']): ?><button type="button" data-sub="satmap"><?= icon('globe') ?> Starlink map</button><?php endif; ?>
  </nav>
  <div data-pane="monitor-checks">
    <a class="inc-banner" id="inc-banner" href="#monitor/incidents" hidden></a>
    <p class="flash warn small" id="mon-stale" hidden>Monitoring has not run in the last 10 minutes. Check that <code>linkportal-mon.timer</code> is running (<code>sudo ./install.sh</code> sets it up).</p>
    <div class="mon-kpis" id="mon-kpis"></div>
    <div class="mon-active-bar" id="mon-active-bar" hidden></div>
    <div class="card mon-tbl-card">
      <div class="mon-card-head">
        <div class="mon-head-l">
          <h2>Checks</h2>
          <div class="mon-sum" id="mon-sum">…</div>
        </div>
        <div class="mon-head-r">
          <div class="seg" id="mon-filter"><button type="button" data-f="all" class="on">All</button><button type="button" data-f="bad">Issues</button><button type="button" data-f="up">Up</button></div>
          <input id="mon-q" type="search" placeholder="Search checks, host, group …" autocomplete="off">
          <button type="button" class="btn small ghost" id="mon-fold-ok" title="Collapse all healthy groups, keep groups with issues open" hidden>Collapse healthy</button>
          <button type="button" class="btn small ghost" id="mon-fold" title="Collapse or expand all groups">Collapse all</button>
          <a class="btn small" href="admin.php?p=mon" title="Manage custom checks and notifications"><?= icon('admin') ?> Manage</a>
        </div>
      </div>
      <div class="mon-plat-bar" id="mon-plat" hidden></div>
      <div class="mon-tbl-wrap">
        <table class="list mon-tbl" id="mon">
          <thead><tr><th><?= h(t('mon.status')) ?></th><th><?= h(t('mon.name')) ?></th><th><?= h(t('mon.target')) ?></th><th><?= h(t('mon.latency')) ?></th><th class="mon-up-h"><?= h(t('mon.uptime')) ?> <span class="seg mini" id="mon-bars-range"><button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="14d">14 d</button></span></th><th><?= h(t('mon.since')) ?></th></tr></thead>
          <tbody><tr><td colspan="6" class="empty">…</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
  <div data-pane="monitor-map" hidden>
    <div class="card mon-topo-card" id="mon-topo-card">
      <div class="topo-head">
        <div class="topo-title-grp">
          <span class="w-title"><?= icon('topo') ?> Live Dependency Topology</span>
          <span id="mon-topo-meta" class="muted small"></span>
        </div>
        <div class="topo-head-r">
          <select id="topo-grp" class="topo-select" aria-label="Filter topology by group"><option value="">All groups</option></select>
          <div class="seg mini" id="topo-mode"><button type="button" data-tm="all" class="on">All</button><button type="button" data-tm="issues">Only issues</button></div>
          <div class="seg mini topo-zoom" aria-label="Zoom">
            <button type="button" id="topo-z-out" title="Zoom out">−</button>
            <button type="button" id="topo-z-fit" title="Fit to view">Fit</button>
            <button type="button" id="topo-z-in" title="Zoom in">+</button>
          </div>
          <span id="topo-z-lbl" class="mono small muted">100%</span>
        </div>
      </div>
      <div class="mon-topo-stage" id="mon-topo-stage">
        <div id="mon-topo" class="mon-topo"></div>
      </div>
      <div class="topo-foot small muted">
        <span class="topo-leg"><i class="dot up"></i>Up</span>
        <span class="topo-leg"><i class="dot warn"></i>Warning</span>
        <span class="topo-leg"><i class="dot down"></i>Down</span>
        <span class="topo-leg"><i class="dot"></i>Unreachable (suppressed)</span>
        <span class="topo-hint">Click a node for details · Drag to pan · Scroll to zoom</span>
      </div>
    </div>
  </div>
  <div data-pane="monitor-incidents" hidden>
    <div class="sl-top-bar">
      <div class="mon-sum" id="inc-sum">…</div>
      <div class="inc-tools">
        <div class="seg" id="inc-filter"><button type="button" data-f="all" class="on">All</button><button type="button" data-f="major">Major</button><button type="button" data-f="maint">Incl. maintenance</button></div>
        <div class="seg" id="inc-range"><button type="button" data-r="24h">24 h</button><button type="button" data-r="7d">7 d</button><button type="button" data-r="30d" class="on">30 d</button><button type="button" data-r="90d">90 d</button></div>
      </div>
    </div>
    <div class="inc-grid">
      <div class="card inc-kpis" id="inc-kpis"></div>
      <div class="card inc-side" id="inc-side"></div>
    </div>
    <div class="card inc-strip-card"><div class="inc-strip-head"><b>Incidents per day</b><span class="muted small" id="inc-strip-meta"></span></div><div id="inc-strip" class="inc-strip"></div></div>
    <div id="inc-list"></div>
  </div>
  <div data-pane="monitor-starlink" hidden>
    <div class="sl-top-bar">
      <div class="mon-sum" id="sl-sum">…</div>
      <div class="seg" id="sl-range"><button type="button" data-r="1h">1 h</button><button type="button" data-r="6h">6 h</button><button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="7d">7 d</button></div>
    </div>
    <div id="sl-list"></div>
  </div>
  <?php if ($sat['on']): ?>
  <div data-pane="monitor-satmap" hidden>
    <div class="sm-bar">
      <label class="sm-pl">Place <select id="sm-place"></select></label>
      <button type="button" class="btn small" id="sm-follow" aria-pressed="false" title="Always shows the satellite that is highest in the sky, and switches by itself"><?= icon('dish') ?> Follow the best</button>
    </div>
    <div class="sm-top">
      <div class="card"><span class="muted small">Within reach now</span><div id="sm-count"><small>Loading satellites …</small></div></div>
      <div class="card"><span class="muted small">Best now</span><div id="sm-best"></div></div>
      <div class="card"><span class="muted small">Next best</span><div id="sm-next"></div></div>
    </div>
    <p id="sm-note" class="flash warn small" role="status" hidden></p>
    <div class="sm">
      <div class="card sm-map" id="sm-map">
        <canvas id="sm-cv" tabindex="0" role="application" aria-label="Map of Starlink satellites right now. Arrow keys move, plus and minus zoom. The satellites above you are listed next to the map."></canvas>
        <div class="sm-zoom"><button type="button" class="icon" id="sm-in" aria-label="Zoom in"><?= icon('plus') ?></button><button type="button" class="icon" id="sm-out" aria-label="Zoom out"><span aria-hidden="true">−</span></button><button type="button" class="icon" id="sm-home" aria-label="Back to the place"><?= icon('site') ?></button></div>
      </div>
      <div class="sm-side" id="sm-side" hidden>
        <div class="card" id="sm-card" hidden>
          <div class="keys-head"><h2 id="sm-name"></h2><button type="button" class="icon ghost" id="sm-close" aria-label="Close"><?= icon('x') ?></button></div>
          <p id="sm-state" class="sm-state"></p>
          <dl id="sm-facts" class="sm-facts"></dl>
        </div>
        <div class="card">
          <h2>Above now</h2>
          <div id="sm-types" class="sm-types"></div>
          <ol id="sm-list" class="sm-list"></ol>
          <p id="sm-none" class="muted small" hidden>None of the selected types right now.</p>
        </div>
      </div>
    </div>
    <p class="muted small"><span id="sm-age"></span> The circle shows where a satellite is at least <?= (int)$sat['min'] ?>° above the horizon. <em>Best</em> is the one highest in the sky. A dish may use another one: Starlink decides that, and trees or buildings can be in the way. Data: CelesTrak. Map: Natural Earth. Cities: GeoNames.</p>
  </div>
  <?php endif; ?>
</section>
<dialog id="mon-dlg" class="fw-dlg" aria-label="Monitoring">
  <div class="fd-head">
    <div class="fd-title"><span class="dot" id="md-dot"></span><div><h2 id="md-name">…</h2><span class="muted small" id="md-sub"></span></div></div>
    <button type="button" class="btn small ghost" id="md-ack" hidden title="Mark as a known issue until it is back up – no banner or new notifications">Acknowledge</button>
    <button type="button" class="btn small ghost" id="md-mute" hidden title="Create a 1-hour maintenance window for this check">Mute 1h</button>
    <div class="seg fd-range" id="md-range">
      <button type="button" data-r="1h">1 h</button><button type="button" data-r="6h">6 h</button><button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="7d">7 d</button>
    </div>
    <button type="button" class="ghost fd-close" id="md-close" aria-label="Close"><?= icon('x') ?></button>
  </div>
  <div class="fd-body" id="md-body"></div>
</dialog>

<!-- ============ Kalkulatorer ============ -->
<!-- ============ Verktøy: nettverk, kalkulatorer, e-post/SSL, passord og diff ============ -->
<section id="v-tools" hidden>
<div class="tools-layout">
  <aside class="tool-nav" data-subnav="tools">
    <input type="search" class="tool-find" id="tool-find" placeholder="<?= h(t('tools.find')) ?>" autocomplete="off">
    <div class="tn-group"><h4><?= h(t('tools.g.net')) ?></h4>
      <button type="button" data-sub="scan" class="on"><span><?= h(t('tools.scan')) ?></span><small><?= h(t('tools.d.scan')) ?></small></button>
      <button type="button" data-sub="ping"><span>Ping &amp; Traceroute</span><small>From portal or via an agent</small></button>
      <button type="button" data-sub="dns"><span><?= h(t('tools.dns')) ?></span><small><?= h(t('tools.d.dns')) ?></small></button>
    </div>
    <div class="tn-group"><h4><?= h(t('tools.g.calc')) ?></h4>
      <button type="button" data-sub="vlsm"><span><?= h(t('calc.vlsm')) ?></span><small><?= h(t('tools.d.vlsm')) ?></small></button>
      <button type="button" data-sub="agg"><span><?= h(t('calc.agg')) ?></span><small><?= h(t('tools.d.agg')) ?></small></button>
      <button type="button" data-sub="mask"><span><?= h(t('calc.mask')) ?></span><small><?= h(t('tools.d.mask')) ?></small></button>
      <button type="button" data-sub="mac"><span><?= h(t('calc.mac')) ?></span><small><?= h(t('tools.d.mac')) ?></small></button>
    </div>
    <div class="tn-group"><h4><?= h(t('tools.g.mail')) ?></h4>
      <button type="button" data-sub="mail"><span><?= h(t('tools.mail')) ?></span><small><?= h(t('tools.d.mail')) ?></small></button>
      <button type="button" data-sub="ssl"><span>SSL / TLS</span><small>Certificate check &amp; HTTPS overview</small></button>
    </div>
    <div class="tn-group"><h4><?= h(t('tools.g.other')) ?></h4>
      <button type="button" data-sub="pw"><span><?= h(t('calc.pw')) ?></span><small><?= h(t('tools.d.pw')) ?></small></button>
      <button type="button" data-sub="diff"><span><?= h(t('tools.diff')) ?></span><small><?= h(t('tools.d.diff')) ?></small></button>
    </div>
  </aside>
  <div class="tool-panes">
  <div class="card tool" data-pane="tools-scan" hidden>
    <div class="tool-head"><h2><?= h(t('tools.scan')) ?></h2><p class="muted small"><?= h(t('tools.d.scan')) ?></p></div>
    <form class="form" id="scan-form">
      <label class="grow">Target – IP, CIDR (10.0.0.0/24), range (10.0.0.1-50) or domain<input id="scan-target" class="mono" autocomplete="off"></label>
      <label>Ports<input id="scan-ports" class="w-md mono" placeholder="22,80,443,1-1024"></label>
      <button type="submit" class="primary"><?= h(t('btn.scan')) ?></button>
      <button type="button" data-preset="web">Web</button>
      <button type="button" data-preset="ad">AD</button>
      <button type="button" id="scan-stop" class="danger" hidden>Stop</button>
    </form>
    <div id="scan-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-ping" hidden>
    <div class="tool-head tool-head-row">
      <div><h2>Ping &amp; Traceroute</h2><p class="muted small"><?= h(t('tools.d.ping')) ?></p></div>
      <div class="seg" id="ping-mode"><button type="button" data-pm="portal" class="on">From portal</button><button type="button" data-pm="agent">Via agent</button></div>
    </div>
    <div id="ping-portal-wrap">
      <form class="form" id="ping-form">
        <label class="grow">IP or hostname<input id="ping-target" class="mono" autocomplete="off"></label>
        <label>Packets<select id="ping-count" class="w-sm"><option>5</option><option selected>10</option><option>20</option><option>50</option></select></label>
        <button type="submit" class="primary"><?= h(t('btn.ping')) ?></button>
      </form>
      <div id="ping-out" class="out"></div>
    </div>
    <div id="ping-agent-wrap" hidden>
      <?php if (!$isAdmin): ?>
      <p class="small">You must be logged in to test from the machines. <a href="admin.php">Log in</a> and come back here.</p>
      <?php else: ?>
      <form class="form" id="nt-form">
        <label class="grow">From<select id="nt-from" required><option value="">Loading …</option></select></label>
        <label class="grow">To – IP or hostname<input id="nt-target" class="mono" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" required></label>
        <label>Test<select id="nt-kind" class="w-md"><option value="ping">Ping</option><option value="trace">Traceroute</option></select></label>
        <label id="nt-count-l">Packets<select id="nt-count" class="w-sm"><option>5</option><option selected>10</option><option>20</option><option>50</option></select></label>
        <button type="submit" class="primary" id="nt-run">Run</button>
      </form>
      <p class="muted small" id="nt-note" aria-live="polite"></p>
      <div id="nt-out" class="out"></div>
      <div id="nt-old"></div>
      <?php endif; ?>
    </div>
  </div>

  <div class="card tool" data-pane="tools-dns" hidden>
    <div class="tool-head"><h2><?= h(t('tools.dns')) ?></h2><p class="muted small"><?= h(t('tools.d.dns')) ?></p></div>
    <form class="form" id="dns-form">
      <label class="grow">Domain<input id="dns-domain" class="mono" autocomplete="off"></label>
      <label>Type<select id="dns-type" class="w-sm">
        <option>A</option><option>AAAA</option><option>MX</option><option>TXT</option><option>CNAME</option><option>NS</option>
        <option>SOA</option><option>PTR</option><option>SRV</option><option>CAA</option><option>ANY</option></select></label>
      <label>DNS server <span class="muted">(optional)</span><input id="dns-server" class="w-md mono" placeholder="1.1.1.1"></label>
      <button type="submit" class="primary"><?= h(t('btn.dns')) ?></button>
    </form>
    <pre id="dns-out" class="out"></pre>
  </div>

  <div class="card tool" data-pane="tools-vlsm" hidden>
    <div class="tool-head"><h2><?= h(t('calc.vlsm')) ?></h2><p class="muted small"><?= h(t('tools.d.vlsm')) ?></p></div>
    <div class="form">
      <label>Network (CIDR)<input id="vlsm-net" class="w-lg mono" value="192.168.1.0/24" autocomplete="off"></label>
      <label>Split into /<input id="vlsm-split" class="w-xs" type="number" min="1" max="32" placeholder="27"></label>
    </div>
    <div id="vlsm-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-agg" hidden>
    <div class="tool-head"><h2><?= h(t('calc.agg')) ?></h2><p class="muted small"><?= h(t('tools.d.agg')) ?></p></div>
    <div class="cols">
      <label>Networks – one per line (10.0.0.0/24, 10.0.0.0 255.255.255.0 or IP). Other text is ignored.
        <textarea id="agg-in" class="mono" rows="6" placeholder="10.0.0.0/24&#10;10.0.1.0/24&#10;10.0.2.0 255.255.254.0"></textarea></label>
      <div>
        <label>Which networks contain this IP?<input id="agg-ip" class="mono" placeholder="10.0.1.37" autocomplete="off"></label>
        <div id="agg-lookup" class="mt small"></div>
      </div>
    </div>
    <div id="agg-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-mask" hidden>
    <div class="tool-head"><h2><?= h(t('calc.mask')) ?></h2><p class="muted small"><?= h(t('tools.d.mask')) ?></p></div>
    <label>One per line: 10.1.2.0/24 · 10.1.2.0 255.255.255.0 · 10.1.2.0 0.0.0.255 · 255.255.240.0 · /22
      <textarea id="mask-in" class="mono" rows="4">10.1.2.0/24
172.16.0.0 0.0.15.255
255.255.252.0</textarea></label>
    <div id="mask-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-mac" hidden>
    <div class="tool-head"><h2><?= h(t('calc.mac')) ?></h2><p class="muted small"><?= h(t('tools.d.mac')) ?></p></div>
    <div class="form">
      <label>Format<select id="mac-fmt" class="w-lg">
        <option value="colon">aa:bb:cc:dd:ee:ff</option>
        <option value="colon-up">AA:BB:CC:DD:EE:FF</option>
        <option value="hyphen">AA-BB-CC-DD-EE-FF (Windows)</option>
        <option value="cisco">aabb.ccdd.eeff (Cisco)</option>
        <option value="bare">aabbccddeeff</option>
      </select></label>
      <button type="button" id="mac-copy"><?= icon('copy') ?> Copy all</button>
    </div>
    <label class="mt">MAC addresses in any format – or paste a whole “show mac address-table” / ARP table
      <textarea id="mac-in" class="mono" rows="4"></textarea></label>
    <div id="mac-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-mail" hidden>
    <div class="tool-head"><h2><?= h(t('tools.mail')) ?></h2><p class="muted small"><?= h(t('tools.d.mail')) ?></p></div>
    <form class="form" id="mail-form">
      <label class="grow">Domain<input id="mail-domain" class="mono" autocomplete="off"></label>
      <label>Extra DKIM selector <span class="muted">(optional, comma-separated)</span><input id="mail-sel" class="w-lg mono"></label>
      <button type="submit" class="primary"><?= h(t('btn.mail')) ?></button>
    </form>
    <div id="mail-out" class="out"></div>
  </div>

  <div class="card tool" data-pane="tools-ssl" hidden>
    <div class="tool-head tool-head-row">
      <div><h2>SSL / TLS</h2><p class="muted small"><?= h(t('tools.d.ssl')) ?></p></div>
      <div class="seg" id="ssl-mode"><button type="button" data-sm="single" class="on">Single host</button><button type="button" data-sm="all">All HTTPS links</button></div>
    </div>
    <div id="ssl-single-wrap">
      <form class="form" id="ssl-form">
        <label class="grow">Domain, IP or host:port<input id="ssl-target" class="mono" placeholder="example.com or 10.0.0.1:8443" autocomplete="off"></label>
        <button type="submit" class="primary"><?= h(t('btn.ssl')) ?></button>
      </form>
      <div id="ssl-out" class="out"></div>
    </div>
    <div id="ssl-all-wrap" hidden>
      <div class="form">
        <button type="button" id="sslall-run" class="primary"><?= h(t('btn.sslall')) ?></button>
        <span id="sslall-sum" class="small muted"></span>
      </div>
      <div id="sslall-out" class="out"></div>
    </div>
  </div>

  <div class="card tool" data-pane="tools-pw" hidden>
    <div class="tool-head"><h2><?= h(t('calc.pw')) ?></h2><p class="muted small"><?= h(t('tools.d.pw')) ?></p></div>
    <div class="form">
      <label>Length <strong id="pw-len-v">24</strong><input type="range" id="pw-len" min="8" max="64" value="24"></label>
      <label class="check"><input type="checkbox" id="pw-lower" checked> a-z</label>
      <label class="check"><input type="checkbox" id="pw-upper" checked> A-Z</label>
      <label class="check"><input type="checkbox" id="pw-digits" checked> 0-9</label>
      <label class="check"><input type="checkbox" id="pw-symbols"> Symbols</label>
      <label class="check"><input type="checkbox" id="pw-noamb" checked> Without 0 O 1 l I</label>
      <button type="button" id="pw-gen" class="primary">Generate</button>
    </div>
    <div class="form mt">
      <button type="button" class="small" data-pw="psk">WPA2/3 PSK (24)</button>
      <button type="button" class="small" data-pw="admin">Admin (32 + symbols)</button>
      <button type="button" class="small" data-pw="hex">Hex 64 (raw PSK)</button>
      <button type="button" class="small" data-pw="pin">PIN (8 digits)</button>
    </div>
    <div id="pw-info" class="small muted mt"></div>
    <div id="pw-out"></div>
  </div>

  <div class="card tool" data-pane="tools-diff" hidden>
    <div class="tool-head"><h2><?= h(t('tools.diff')) ?></h2><p class="muted small"><?= h(t('tools.d.diff')) ?></p></div>
    <div class="form">
      <label class="check"><input type="checkbox" id="diff-ws"> <?= h(t('diff.ws')) ?></label>
      <label class="check"><input type="checkbox" id="diff-forti" checked> <?= h(t('diff.forti')) ?></label>
      <label class="check"><input type="checkbox" id="diff-fold" checked> <?= h(t('diff.fold')) ?></label>
    </div>
    <div class="form mt">
      <button type="button" id="diff-run" class="primary"><?= h(t('btn.compare')) ?></button>
      <button type="button" id="diff-swap"><?= h(t('btn.swap')) ?></button>
      <button type="button" id="diff-patch"><?= icon('copy') ?> <?= h(t('btn.patch')) ?></button>
      <button type="button" id="diff-clear"><?= h(t('btn.clear')) ?></button>
      <span id="diff-sum" class="small"></span>
    </div>
    <div class="cols mt">
      <label><?= h(t('diff.before')) ?><textarea id="diff-a" class="mono" rows="10"></textarea></label>
      <label><?= h(t('diff.after')) ?><textarea id="diff-b" class="mono" rows="10"></textarea></label>
    </div>
    <div id="diff-out" class="out tablewrap"></div>
  </div>

  </div>
</div>
</section>

<!-- ============ Ny / rediger lenke ============ -->
<dialog id="dlg">
  <form method="dialog" id="dlg-form">
    <h2 id="dlg-title"><?= h(t('modal.add')) ?></h2>
    <input type="hidden" id="f-id">
    <label><?= h(t('field.client')) ?><input id="f-client" list="dl-clients" autocomplete="off"></label>
    <label><?= h(t('field.title')) ?><input id="f-title" required autocomplete="off"></label>
    <label><?= h(t('field.url')) ?><input id="f-url" required class="mono" placeholder="https://10.0.0.1 or ssh://admin@10.0.0.1" autocomplete="off"></label>
    <label><?= h(t('field.category')) ?><input id="f-cat" list="dl-cats" autocomplete="off"></label>
    <div class="chk-row">
      <label>Monitoring<select id="f-check">
        <option value="">Auto (from URL)</option>
        <option value="ping">Ping (ICMP)</option>
        <option value="tcp">TCP port</option>
        <option value="http">HTTP</option>
        <option value="https">HTTPS</option>
        <option value="none">Off (no check)</option>
      </select></label>
      <label id="f-cport-wrap" hidden>Port<input id="f-cport" type="number" min="1" max="65535" class="mono" placeholder="22"></label>
    </div>
    <label class="check fav-check"><input type="checkbox" id="f-fav"> Pin to Quick Launch</label>
    <datalist id="dl-clients"></datalist><datalist id="dl-cats"></datalist>
    <div class="btns">
      <button type="button" id="dlg-cancel"><?= h(t('btn.cancel')) ?></button>
      <button type="submit" class="primary"><?= h(t('btn.save')) ?></button>
    </div>
  </form>
</dialog>

<dialog id="fw-dlg" class="fw-dlg" aria-label="Firewall">
  <div class="fd-head">
    <div class="fd-title"><span class="dot" id="fd-dot"></span><div><h2 id="fd-name">…</h2><span class="muted small" id="fd-sub"></span></div></div>
    <div class="seg fd-range" id="fd-range">
      <button type="button" data-r="1h">1 h</button><button type="button" data-r="6h">6 h</button><button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="7d">7 d</button>
    </div>
    <button type="button" class="ghost fd-close" id="fd-close" aria-label="Close"><?= icon('x') ?></button>
  </div>
  <div class="fd-body" id="fd-body"><div class="fw-skel"></div></div>
</dialog>

<dialog id="uf-dlg" class="fw-dlg" aria-label="UniFi site">
  <div class="fd-head">
    <div class="fd-title"><span class="dot" id="uf-dot"></span><div><h2 id="uf-name">…</h2><span class="muted small" id="uf-sub"></span></div></div>
    <div class="seg fd-range" id="uf-range">
      <button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="7d">7 d</button><button type="button" data-r="30d">30 d</button>
    </div>
    <button type="button" class="ghost fd-close" id="uf-close" aria-label="Close"><?= icon('x') ?></button>
  </div>
  <div class="fd-body" id="uf-body"><div class="fw-skel"></div></div>
</dialog>
<dialog id="sh-dlg" class="fw-dlg" aria-label="Synology / Proxmox">
  <div class="fd-head">
    <div class="fd-title"><span class="dot" id="sh-dot"></span><div><h2 id="sh-name">…</h2><span class="muted small" id="sh-sub"></span></div></div>
    <div class="seg fd-range" id="sh-range">
      <button type="button" data-r="1h">1 h</button><button type="button" data-r="6h">6 h</button><button type="button" data-r="24h" class="on">24 h</button><button type="button" data-r="7d">7 d</button>
    </div>
    <button type="button" class="ghost fd-close" id="sh-close" aria-label="Close"><?= icon('x') ?></button>
  </div>
  <div class="fd-body" id="sh-body"><div class="fw-skel"></div></div>
</dialog>
<dialog id="front-dlg" class="front-dlg" aria-labelledby="fr-h">
  <div class="keys-head"><h2 id="fr-h">Customize the front page</h2><button type="button" class="icon ghost" id="fr-close" aria-label="Close"><?= icon('x') ?></button></div>
  <p class="muted small">Applies to everyone who uses the portal. <span id="fr-saved" aria-live="polite"></span></p>
  <h3>Sections</h3>
  <ul class="fr-list" id="fr-sec"></ul>
  <h3>Quick buttons</h3>
  <ul class="fr-list" id="fr-btn"></ul>
  <button type="button" class="small" id="fr-add"><?= icon('plus') ?> Add button</button>
  <h3>Cards</h3>
  <ul class="fr-list" id="fr-cards"></ul>
  <div class="fr-foot"><button type="button" class="small fr-wide" id="fr-drag">Move and resize on the page</button><button type="button" class="small ghost" id="fr-reset">Reset everything</button><button type="button" class="primary" id="fr-done">Done</button></div>
</dialog>
<?php page_foot(['vendor/diff.min.js']);
