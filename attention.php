<?php
// Link Portal – «Needs a look» øverst på forsiden: alt som er galt akkurat nå, på tvers av overvåking, utstyr og portalen selv
//
// Leser bare det bakgrunnsjobbene har lagret. Er en plattform med i overvåkingen, kommer «nede» derfra – da vises
// det én gang, og kvitterte feil og vedlikehold er stille. Ventende oppdateringer er ikke med (de står i Security).
declare(strict_types=1);
require_once __DIR__ . '/monitor.php';
require_once __DIR__ . '/incidents.php';
require_once __DIR__ . '/fleet.php';
require_once __DIR__ . '/tlspin.php';
require_once __DIR__ . '/offsite.php';

const ATT_SKIP    = '/update|mismatch|SNMP only shows|certificate has changed/i';   // ikke noe som haster, eller vises for seg
const ATT_REACH   = '/offline|not answering|no answer|unreachable/i';               // «nede» – overvåkingens område

/** [['l' => dn|wn, 't' => hva, 's' => detalj, 'sites' => [...], 'since' => tid, 'key' => fast nøkkel, 'open' => utstyr | 'href' => side], …] */
function attention_list(): array {
    $out = [];
    $add = function (string $l, string $t, string $s, array $sites, int $since, string $key, array $go) use (&$out) {
        $out[] = ['l' => $l, 't' => $t, 's' => str_cut($s, 200), 'sites' => array_values(array_unique(array_filter(array_map('strval', $sites)))), 'since' => $since, 'key' => substr(sha1($key), 0, 12)] + $go;
    };

    // 1) Pågående hendelser som ikke er kvittert eller i vedlikehold
    foreach (inc_cached('24h')['incidents'] as $i) {
        if (!$i['ongoing'] || $i['ack'] || $i['maint']) continue;
        $n = count(array_filter($i['members'], fn($m) => $m['up'] === null)) - 1;
        $add('dn', $i['root']['name'] . ' is down', trim(implode(', ', $i['groups']) . ($n > 0 ? " · $n more down" : ''), ' ·'), $i['groups'], (int)$i['start'], 'inc|' . $i['id'], ['href' => '#monitor/incidents']);
    }

    // 2) Advarsler fra overvåkingen, og hvilket utstyr overvåkingen dekker
    $watched = [];
    foreach (mon_all(false) as $m) {
        if (isset($m['fgt'])) $watched['fgt:' . $m['fgt']] = true;
        if (isset($m['hid'])) $watched['snmp:' . $m['hid']] = true;
        if (isset($m['ctrl'])) $watched['uf:' . $m['ctrl'] . ':' . $m['site_id']] = true;
        if (isset($m['acct'])) $watched['mk:' . $m['acct'] . ':' . $m['site_id']] = true;
    }
    foreach (mon_public() as $m) {
        if ($m['st'] !== 'warn' || $m['ack'] || $m['maint'] !== '') continue;
        $add('wn', $m['name'], $m['err'] !== '' ? $m['err'] : 'Warning', [$m['group']], $m['since'], 'mon|' . $m['id'], ['mon' => $m['id']]);
    }

    // 3) Utstyret selv: disker, VPN, HA, lagring … Samme feil på hele kontrolleren vises én gang
    $changed = tls_pins_changed(); $ctrl = [];
    foreach (fleet_rows() as $r) {
        [$k, $id] = explode(':', $r['pin']) + ['', ''];
        foreach ($r['issues'] as $i) {
            if (!in_array($i['l'], ['dn', 'wn'], true) || preg_match(ATT_SKIP, $i['t'])) continue;
            if (($k === 'uf' || $k === 'mk') && preg_match('/not answering|Data is old/', $i['t'])) {
                if (isset($changed["$k:$id"])) continue;
                $ctrl["$k:$id"] ??= [$r['group'], $i['t'], $r['ts']];
                continue;
            }
            if (isset($watched[$r['pin']]) && preg_match(ATT_REACH, $i['t'])) continue;
            $add($i['l'], $r['name'], $i['t'], [$r['group'], $k === 'uf' || $k === 'mk' ? $r['name'] : ''], 0, "fl|{$r['pin']}|" . preg_replace('/\d+/', '#', $i['t']), ['open' => $r['open']]);
        }
    }
    foreach ($ctrl as $key => [$name, $txt, $ts]) $add('wn', $name, $txt . ($ts ? ' – last read ' . date('d.m H:i', $ts) : ''), [], 0, "ctrl|$key", ['href' => 'admin.php?p=' . (str_starts_with($key, 'uf') ? 'unifi' : 'meraki')]);

    // 3b) Drift på maskinene med agent (disk, tjenester, containere) – det som har vart i minst fem minutter
    require_once __DIR__ . '/agents.php';
    $ags = agents_conf()['agents'];
    $webSeen = [];   // flere tegn på det samme på én nettside blir én linje
    foreach (health_active() as [$id, $p, $since]) if (isset($ags[$id]) && !isset($ags[$id]['mute'][$p['k']]) && (($wp = wt_public($p['k'], $p['txt'])) === null || !isset($webSeen[$wp]) && ($webSeen[$wp] = true))) $add($p['l'], agent_display($ags[$id]), $wp ?? $p['txt'], [], $since, "ag|$id|{$p['k']}", ['href' => str_starts_with($p['k'], 'web:') ? 'security.php?t=traffic&site=' . explode(':', $p['k'])[1] : "security.php?t=agents&id=$id#health"]);

    // 4) Portalen selv: endret sertifikat, stoppede jobber og kopien av backupen
    foreach ($changed as $key => $p) {
        $uf = str_starts_with($key, 'uf:'); $id = substr($key, strpos($key, ':') + 1);
        $name = $uf ? (unifi_controllers()[$id]['name'] ?? '') : (snmph_hosts()[$id]['name'] ?? '');
        if ($name !== '') $add('dn', $name, 'The certificate has changed – the API key is not sent', [], (int)($p['new_t'] ?? 0), "pin|$key|" . $p['new'], ['href' => 'admin.php?p=' . ($uf ? 'unifi' : 'snmp')]);
    }
    foreach ((array)read_json('watch-state.json', []) as $k => $w) {
        if (empty($w['sent']) || $k === 'linkportal-offsite') continue;
        [$job, $why] = array_pad(explode(': ', (string)($w['txt'] ?? $k), 2), 2, '');
        $add('dn', $job, $why !== '' ? "Background job: $why" : 'Background job', [], (int)($w['t'] ?? 0), "job|$k", ['href' => 'admin.php?p=status']);
    }
    $oc = offsite_conf();
    if ($oc['enabled'] && ($os = offsite_state())) {
        $lastOk = (int)($os['last_ok'] ?? 0);
        if (empty($os['ok'])) $add('wn', 'Off-site backup failed', (string)$os['msg'], [], (int)$os['t'], 'offsite', ['href' => 'admin.php?p=data#offsite']);
        elseif ($lastOk && $lastOk < time() - 3 * 86400) $add('wn', 'Off-site backup', 'No copy since ' . date('d.m.Y', $lastOk), [], $lastOk, 'offsite', ['href' => 'admin.php?p=data#offsite']);
    }
    usort($out, fn($a, $b) => [$a['l'] === 'dn' ? 0 : 1, -$a['since']] <=> [$b['l'] === 'dn' ? 0 : 1, -$b['since']]);
    return $out;
}
