<?php
// Link Portal – sikkerhetsrammeverk
//
// Alle kilder (nettverksskann, agenter, og senere f.eks. UniFi) leverer
//   - observasjoner av enheter  → slås sammen til én enhet per maskin (IP, vertsnavn, MAC, agent)
//   - funn                      → én felles funndatabase med livsløp:
//                                 åpen → godkjent (med utløp) / løst → gjenåpnet, med historikk
// Oppå dette ligger frister (SLA), prioritering (CISA KEV + EPSS), risikoscore,
// kunder/lokasjoner, trend, varsler og rapporter.
//
// Ny kilde: legg en fil i sources/ som kaller sec_register_source() – se sources/README.md.
declare(strict_types=1);
require_once __DIR__ . '/vuln.php';
require_once __DIR__ . '/store.php';

const SEC_SLA_DEFAULT  = ['critical' => 7, 'high' => 30, 'medium' => 90, 'low' => 180];
const SEC_BASE_RISK    = ['critical' => 9.0, 'high' => 7.0, 'medium' => 4.5, 'low' => 2.0];
const SEC_PENALTY      = ['critical' => 8.0, 'high' => 3.0, 'medium' => 0.8, 'low' => 0.1];
const SEC_CRIT         = ['low' => 'Low', 'normal' => 'Normal', 'high' => 'High', 'critical' => 'Critical'];
const SEC_CRIT_FACTOR  = ['low' => 0.7, 'normal' => 1.0, 'high' => 1.2, 'critical' => 1.4];
const SEC_REASONS      = ['risk' => 'Accepted risk', 'mitigated' => 'Mitigating controls', 'fp' => 'False positive'];
const SEC_STATUS       = ['open' => 'Open', 'accepted' => 'Accepted', 'resolved' => 'Resolved'];
const SEC_KEEP_RESOLVED = 180 * 86400;

// =====================================================================
//  Kilder
// =====================================================================
/**
 * Registrer en kilde. Felter:
 *   id, label, icon       – navn og ikon (fra ikon-sprite)
 *   enabled: fn(): bool   – er kilden i bruk på denne serveren?
 *   version: fn(): int    – endres når kilden har nye data (f.eks. filtid) – styrer når vi synkroniserer
 *   collect: fn(?string $only): ?array – ['ran' => ts, 'assets' => [...], 'findings' => [...], 'covers' => fn(string $ref): bool]
 *   status:  fn(): array  – kort status til oversikten: ['text' => ..., 'level' => ok|wn|dn, 'link' => ...]
 */
function sec_register_source(array $src): void {
    $GLOBALS['SEC_SOURCES'][$src['id']] = $src + ['icon' => 'shield', 'enabled' => fn() => true, 'version' => fn() => 0, 'status' => fn() => []];
}
function sec_sources(bool $all = false): array {
    static $loaded = false;
    if (!$loaded) { $loaded = true; foreach (glob(__DIR__ . '/sources/*.php') ?: [] as $f) require_once $f; }
    $s = $GLOBALS['SEC_SOURCES'] ?? [];
    return $all ? $s : array_filter($s, fn($x) => ($x['enabled'])());
}

// =====================================================================
//  Innstillinger og kunder/lokasjoner
// =====================================================================
function sec_settings(): array {
    $s = (array)setting('sec', []);
    return [
        'sla'    => array_merge(SEC_SLA_DEFAULT, array_map('intval', (array)($s['sla'] ?? []))),
        'notify' => array_merge(['url' => '', 'type' => 'teams', 'min_sev' => 'high', 'kev' => true, 'digest_hour' => 8, 'offline_hours' => 24, 'offline_min' => 3, 'new_asset' => false],
                                (array)($s['notify'] ?? [])),
        'feeds'  => array_merge(['kev' => true, 'epss' => true, 'fortios' => true, 'unifi' => true, 'meraki' => true, 'snmp' => true, 'eol' => true], (array)($s['feeds'] ?? [])),
    ];
}
function sec_save_settings(array $patch): void {
    $cur = (array)setting('sec', []);
    save_settings(['sec' => array_replace_recursive($cur, $patch)]);
}

function sec_orgs(): array {
    $o = read_json('sec-orgs.json', []);
    return ['customers' => (array)($o['customers'] ?? []), 'sites' => (array)($o['sites'] ?? [])];
}
function sec_orgs_update(callable $fn): array {
    return update_json('sec-orgs.json', fn($d) => $fn(['customers' => (array)($d['customers'] ?? []), 'sites' => (array)($d['sites'] ?? [])]));
}
/** Lokasjon for en IP ut fra nettene som er lagt inn på lokasjonene (mest spesifikke nett vinner) */
function sec_site_for_ips(array $ips): ?string {
    static $sites = null;
    $sites ??= sec_orgs()['sites'];
    $best = null; $bestBits = -1;
    foreach ($ips as $ip) foreach ($sites as $sid => $s) foreach ((array)($s['cidrs'] ?? []) as $c) {
        if (ip_in_cidr((string)$ip, (string)$c)) {
            $bits = (int)(explode('/', (string)$c)[1] ?? 32);
            if ($bits > $bestBits) { $best = (string)$sid; $bestBits = $bits; }
        }
    }
    return $best;
}

// =====================================================================
//  Enheter (én per maskin, satt sammen fra alle kilder)
// =====================================================================
function sec_assets(bool $reload = false): array {
    static $c = null;
    if ($c === null || $reload) $c = kv_all('assets');
    return $c;
}
/** Oppdater enhetene. $fn får og returnerer ['assets' => [...]] (samme form som den gamle sec-assets.json) */
function sec_assets_update(callable $fn): void {
    kv_update('assets', function ($assets) use ($fn) {
        $d = $fn(['assets' => $assets]);
        return (array)($d['assets'] ?? []);
    });
}
function sec_asset_site(array $a): ?string { return ($a['site'] ?? '') !== '' ? $a['site'] : sec_site_for_ips(array_keys((array)($a['ips'] ?? []))); }
function sec_asset_customer(array $a): ?string {
    $sid = sec_asset_site($a);
    return $sid ? (sec_orgs()['sites'][$sid]['customer'] ?? null) : null;
}
function sec_asset_label(array $a): string {
    if (($a['name'] ?? '') !== '') return $a['name'];
    foreach (array_keys((array)($a['ips'] ?? [])) as $ip) if (($n = device_name((string)$ip)) !== '') return $n;
    return (string)($a['auto_name'] ?? array_key_first((array)($a['ips'] ?? [])) ?? '?');
}

/** Finn eller lag enheten for en observasjon fra en kilde. Endrer $assets direkte. */
function sec_match_asset(array &$assets, string $src, array $obs, int $now): string {
    $ref = (string)$obs['ref'];
    $ips = array_values(array_unique(array_filter(array_map(fn($ip) => preg_replace('#/\d+$#', '', trim((string)$ip)), (array)($obs['ips'] ?? [])),
        fn($ip) => filter_var($ip, FILTER_VALIDATE_IP) && !preg_match('/^(127\.|169\.254\.|::1$|fe80:)/i', $ip))));
    $hosts = array_values(array_unique(array_filter(array_map(fn($h) => strtolower(explode('.', trim((string)$h))[0]), (array)($obs['hostnames'] ?? [])))));
    $macs = array_values(array_unique(array_filter(array_map(fn($m) => strtolower(trim((string)$m)), (array)($obs['macs'] ?? [])), fn($m) => preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $m) && $m !== '00:00:00:00:00:00')));
    $aid = null;
    foreach ($assets as $id => $a) if (($a['links'][$src] ?? null) === $ref) { $aid = $id; break; }                       // 1. samme kilde og referanse
    if (!$aid && !empty($obs['agent_id'])) foreach ($assets as $id => $a) if (($a['agent_id'] ?? '') === $obs['agent_id']) { $aid = $id; break; }
    if (!$aid && $macs) foreach ($assets as $id => $a) if (array_intersect($macs, array_keys((array)($a['macs'] ?? [])))) { $aid = $id; break; }   // 2. MAC
    // 3. IP (helst en med agent). Kilder med enheter hos flere kunder (overlappende private nett) slår det av med 'ip_match' => false.
    $ipMatch = ($obs['ip_match'] ?? true) !== false;
    if (!$aid && $ips && $ipMatch) {
        $cands = [];
        foreach ($assets as $id => $a) if (empty($a['no_ip_merge']) && array_intersect($ips, array_keys((array)($a['ips'] ?? [])))) $cands[] = $id;
        // En enhet som allerede er knyttet til en annen referanse i samme kilde er en annen maskin (f.eks. to agenter)
        $cands = array_values(array_filter($cands, fn($id) => !isset($assets[$id]['links'][$src]) || $assets[$id]['links'][$src] === $ref));
        usort($cands, fn($x, $y) => (int)!empty($assets[$y]['agent_id']) <=> (int)!empty($assets[$x]['agent_id']));
        $aid = $cands[0] ?? null;
    }
    if (!$aid && $hosts && !empty($obs['agent_id'])) foreach ($assets as $id => $a)                                       // 4. vertsnavn (bare for agenter)
        if (!isset($a['links'][$src]) && array_intersect($hosts, array_keys((array)($a['hostnames'] ?? [])))) { $aid = $id; break; }
    if (!$aid) {
        $aid = bin2hex(random_bytes(6));
        $assets[$aid] = ['id' => $aid, 'name' => '', 'crit' => 'normal', 'site' => '', 'tags' => [], 'note' => '', 'first_seen' => $now,
                         'ips' => [], 'hostnames' => [], 'macs' => [], 'links' => [], 'seen' => [], 'data' => []];
    }
    $a = &$assets[$aid];
    // En agent vet sikkert hvilke IP-er maskinen har nå: gamle IP-er fra agenten fjernes (DHCP)
    if (!empty($obs['agent_id'])) $a['ips'] = array_filter((array)$a['ips'], fn($ts, $ip) => in_array($ip, $ips, true) || $ts > $now - 3 * 86400, ARRAY_FILTER_USE_BOTH);
    foreach ($ips as $ip) $a['ips'][$ip] = $now;
    foreach ($hosts as $hn) $a['hostnames'][$hn] = $now;
    foreach ($macs as $m) $a['macs'][$m] = $now;
    $a['ips'] = array_filter((array)$a['ips'], fn($ts) => $ts > $now - 30 * 86400);   // glem IP-er som ikke er sett på 30 dager
    $a['links'][$src] = $ref;
    if (!empty($obs['agent_id'])) $a['agent_id'] = $obs['agent_id'];
    if (!$ipMatch) $a['no_ip_merge'] = true;
    if (!empty($obs['name'])) $a['auto_name'] = $obs['name'];
    elseif (empty($a['auto_name'])) $a['auto_name'] = $hosts[0] ?? ($ips[0] ?? $ref);
    if (!empty($obs['os']) && (empty($a['os']) || !empty($obs['agent_id']))) $a['os'] = $obs['os'];
    $a['seen'][$src] = (int)($obs['seen'] ?? $now);
    $a['data'][$src] = (array)($obs['data'] ?? []);
    $a['last_seen'] = max((int)($a['last_seen'] ?? 0), (int)($obs['seen'] ?? $now));
    unset($a);
    return $aid;
}

/** Slå sammen to enheter (f.eks. når en agent dukker opp for en IP vi bare kjente fra skann) */
function sec_merge_assets(array &$assets, string $keep, string $drop): void {
    if ($keep === $drop || !isset($assets[$keep], $assets[$drop])) return;
    $k = &$assets[$keep]; $d = $assets[$drop];
    foreach (['ips', 'hostnames', 'macs', 'seen'] as $f) $k[$f] = (array)$k[$f] + (array)$d[$f];
    foreach ((array)$d['links'] as $s => $r) $k['links'][$s] ??= $r;
    foreach ((array)$d['data'] as $s => $r) $k['data'][$s] ??= $r;
    foreach (['name', 'site', 'note'] as $f) if (($k[$f] ?? '') === '' && ($d[$f] ?? '') !== '') $k[$f] = $d[$f];
    $k['tags'] = array_values(array_unique(array_merge((array)$k['tags'], (array)$d['tags'])));
    $k['first_seen'] = min((int)$k['first_seen'], (int)$d['first_seen']);
    unset($k, $assets[$drop]);
    $GLOBALS['SEC_MERGED'][$drop] = $keep;
}

// =====================================================================
//  Funndatabasen
// =====================================================================
function sec_fid(string $src, string $key): string { return substr(sha1($src . '|' . $key), 0, 16); }
function sec_store(bool $reload = false): array {
    static $c = null;
    if ($c === null || $reload) $c = kv_all('findings');
    return $c;
}

/**
 * Synkroniser én kilde (eller alle): oppdater enheter og funndatabasen, logg hendelser.
 * $only lar en kilde synke én referanse (f.eks. én agent etter rapport).
 */
function sec_sync(?string $srcId = null, ?string $only = null, bool $force = false): array {
    sec_retire_scan();
    $events = [];
    $state = read_json('sec-state.json', []);
    foreach (sec_sources() as $id => $src) {
        if ($srcId !== null && $id !== $srcId) continue;
        $ver = (int)($src['version'])();
        if (!$force && $only === null && $ver && $ver === (int)($state['versions'][$id] ?? -1)) continue;   // ingenting nytt
        $res = ($src['collect'])($only);
        if (!$res) continue;
        $evs = sec_apply($id, $res);
        $events = array_merge($events, $evs);
        $cnt = array_count_values(array_column($evs, 'type'));
        if ($cnt) lplog('sikkerhet', !empty($cnt['new']) || !empty($cnt['reopened']) ? 'warn' : 'info',
            $src['label'] . ($only ? " ($only)" : '') . ': ' . implode(', ', array_filter([
                !empty($cnt['new']) ? $cnt['new'] . ' new findings' : '', !empty($cnt['reopened']) ? $cnt['reopened'] . ' reopened' : '',
                !empty($cnt['resolved']) ? $cnt['resolved'] . ' resolved' : '', !empty($cnt['expired']) ? $cnt['expired'] . ' acceptances expired' : ''])));
        if ($only === null) $state['versions'][$id] = $ver;
    }
    $state['synced'] = time();
    write_json('sec-state.json', $state);
    if ($events) sec_events_append($events);
    sec_trend_update();
    return $events;
}

function sec_apply(string $src, array $res): array {
    $now = time();
    $refToAsset = [];
    $GLOBALS['SEC_MERGED'] = [];
    sec_assets_update(function ($d) use ($src, $res, $now, &$refToAsset) {
        $assets = (array)($d['assets'] ?? []);
        foreach ((array)$res['assets'] as $obs) $refToAsset[(string)$obs['ref']] = sec_match_asset($assets, $src, $obs, $now);
        // To enheter med samme IP der den ene har agent og den andre bare er sett i skann: slå sammen
        $byIp = [];
        foreach ($assets as $id => $a) if (empty($a['no_ip_merge'])) foreach (array_keys((array)$a['ips']) as $ip) $byIp[$ip][] = $id;
        foreach ($byIp as $ids) {
            if (count($ids) < 2) continue;
            $withAgent = array_values(array_filter($ids, fn($i) => isset($assets[$i]) && !empty($assets[$i]['agent_id'])));
            if (count($withAgent) !== 1) continue;
            foreach ($ids as $i) if ($i !== $withAgent[0] && isset($assets[$i]) && empty($assets[$i]['agent_id']) && count((array)$assets[$i]['links']) <= 2) sec_merge_assets($assets, $withAgent[0], $i);
        }
        foreach ($refToAsset as $r => $aid) $refToAsset[$r] = $GLOBALS['SEC_MERGED'][$aid] ?? $aid;
        $d['assets'] = $assets;
        return $d;
    });
    sec_assets(true);
    $merged = $GLOBALS['SEC_MERGED'];
    $covers = $res['covers'] ?? fn($ref) => false;
    $events = [];
    $assetsNow = sec_assets();
    kv_update('findings', function ($store) use ($src, $res, $now, $refToAsset, $covers, $merged, &$events, $assetsNow) {
        $cur = [];
        foreach ((array)$res['findings'] as $f) {
            $fid = sec_fid($src, (string)$f['key']);
            $cur[$fid] = true;
            $aid = $refToAsset[(string)$f['ref']] ?? null;
            $e = $store[$fid] ?? null;
            $fields = ['src' => $src, 'key' => (string)$f['key'], 'ref' => (string)$f['ref'], 'asset' => $aid, 'title' => str_cut((string)$f['title'], 200),
                       'severity' => in_array($f['severity'], VULN_SEVERITIES, true) ? $f['severity'] : 'low',
                       'cves' => array_values(array_slice((array)($f['cves'] ?? []), 0, 50)), 'detail' => str_cut((string)($f['detail'] ?? ''), 4000),
                       'fix' => str_cut((string)($f['fix'] ?? ''), 1000), 'kind' => (string)($f['kind'] ?? ''), 'where' => str_cut((string)($f['where'] ?? ''), 300),
                       'refs' => array_values(array_slice((array)($f['refs'] ?? []), 0, 8)), 'last_seen' => $now];
            if (!$e) {
                $e = $fields + ['status' => 'open', 'first_seen' => $now, 'reopened' => 0, 'hist' => [[$now, 'new', '']], 'note' => '', 'owner' => ''];
                // Godkjent i den gamle ordningen (accepted.json)? Ta det med
                $legacy = ($src === 'net' ? 'net:' : 'agt:') . (string)$f['key'];
                if (($la = accepted_all()[$legacy] ?? null)) {
                    $e['status'] = 'accepted'; $e['acc'] = ['note' => $la['note'], 'reason' => 'risk', 'until' => null, 'at' => $la['at']];
                    $e['hist'][] = [$now, 'accepted', $la['note']];
                } else {
                    $events[] = ['t' => $now, 'type' => 'new', 'fid' => $fid, 'sev' => $fields['severity'], 'title' => $fields['title'], 'asset' => $aid, 'src' => $src];
                }
            } else {
                $wasResolved = $e['status'] === 'resolved';
                $e = array_merge($e, $fields);
                if ($wasResolved) {
                    $e['status'] = 'open'; $e['reopened'] = (int)$e['reopened'] + 1; unset($e['resolved_at']);
                    $e['hist'][] = [$now, 'reopened', ''];
                    $events[] = ['t' => $now, 'type' => 'reopened', 'fid' => $fid, 'sev' => $e['severity'], 'title' => $e['title'], 'asset' => $aid, 'src' => $src];
                }
            }
            $store[$fid] = $e;
        }
        // Funn som ikke er der lenger – men bare der kilden faktisk har sett på enheten nå
        foreach ($store as $fid => &$e) {
            if ($e['src'] !== $src || isset($cur[$fid]) || $e['status'] === 'resolved') {
                if (isset($e['asset'], $merged[$e['asset']])) $e['asset'] = $merged[$e['asset']];
                continue;
            }
            if (!$covers((string)$e['ref'])) continue;
            $e['status'] = 'resolved'; $e['resolved_at'] = $now;
            $e['hist'][] = [$now, 'resolved', ''];
            $events[] = ['t' => $now, 'type' => 'resolved', 'fid' => $fid, 'sev' => $e['severity'], 'title' => $e['title'], 'asset' => $e['asset'] ?? null, 'src' => $src];
        }
        unset($e);
        // Utløpte godkjenninger og gamle løste funn
        foreach ($store as $fid => &$e) {
            if ($e['status'] === 'accepted' && !empty($e['acc']['until']) && $e['acc']['until'] < $now) {
                $e['status'] = 'open'; $e['hist'][] = [$now, 'expired', ''];
                $events[] = ['t' => $now, 'type' => 'expired', 'fid' => $fid, 'sev' => $e['severity'], 'title' => $e['title'], 'asset' => $e['asset'] ?? null, 'src' => $e['src']];
            }
            if (count($e['hist']) > 60) $e['hist'] = array_slice($e['hist'], -60);
        }
        unset($e);
        return array_filter($store, fn($e) => !($e['status'] === 'resolved' && ($e['resolved_at'] ?? $now) < $now - SEC_KEEP_RESOLVED)
                                            && !(($e['asset'] ?? null) === null && $e['status'] !== 'open'));
    });
    sec_store(true);
    return $events;
}

/** Glem alt fra én referanse i en kilde (f.eks. en agent som slettes) */
function sec_forget(string $src, string $ref): void {
    kv_update('findings', fn($st) => array_filter($st, fn($e) => !($e['src'] === $src && (string)$e['ref'] === $ref)));
    sec_assets_update(function ($d) use ($src, $ref) {
        foreach ((array)($d['assets'] ?? []) as $id => $a) {
            if (($a['links'][$src] ?? null) !== $ref) continue;
            unset($a['links'][$src], $a['data'][$src], $a['seen'][$src]);
            if ($src === 'agent') unset($a['agent_id']);
            if (!$a['links'] && ($a['name'] ?? '') === '' && ($a['note'] ?? '') === '') unset($d['assets'][$id]);
            else $d['assets'][$id] = $a;
        }
        return $d;
    });
    sec_store(true); sec_assets(true);
}
/** Slett en enhet manuelt (funnene den har, forsvinner også) */
function sec_asset_delete(string $aid): void {
    sec_assets_update(function ($d) use ($aid) { unset($d['assets'][$aid]); return $d; });
    kv_update('findings', fn($st) => array_filter($st, fn($e) => ($e['asset'] ?? '') !== $aid));
    sec_store(true); sec_assets(true);
}
function sec_asset_save(string $aid, array $in): void {
    sec_assets_update(function ($d) use ($aid, $in) {
        if (!isset($d['assets'][$aid])) throw new RuntimeException('Unknown device.');
        $a = &$d['assets'][$aid];
        $a['name'] = str_cut(trim(preg_replace('/[\x00-\x1f]/', '', (string)($in['name'] ?? '')) ?? ''), 80);
        $a['crit'] = isset(SEC_CRIT[$in['crit'] ?? '']) ? $in['crit'] : 'normal';
        $a['site'] = isset(sec_orgs()['sites'][$in['site'] ?? '']) ? (string)$in['site'] : '';
        $a['note'] = str_cut(trim((string)($in['note'] ?? '')), 1000);
        $a['tags'] = array_values(array_unique(array_filter(array_map(fn($t) => str_cut(trim($t), 30), preg_split('/[,\n]/', (string)($in['tags'] ?? '')) ?: []))));
        unset($a);
        return $d;
    });
    sec_assets(true);
}

// ---------- Handlinger på funn ----------
function sec_update_findings(array $fids, callable $fn): void {
    kv_update('findings', function ($store) use ($fids, $fn) {
        foreach ($fids as $fid) if (isset($store[$fid])) $store[$fid] = $fn($store[$fid]);
        return $store;
    });
    sec_store(true);
}
/** Hvem gjorde endringen: brukernavn fra basic auth, ellers IP-adressen */
function sec_who(): string { return web_user() !== '' ? web_user() : (PHP_SAPI === 'cli' ? '' : client_ip()); }
function sec_accept(array $fids, string $note, string $reason, ?int $until): void {
    $now = time();
    $note = str_cut(trim($note), 500);
    $reason = isset(SEC_REASONS[$reason]) ? $reason : 'risk';
    sec_update_findings($fids, function ($e) use ($now, $note, $reason, $until) {
        if ($e['status'] === 'resolved') return $e;
        $e['status'] = 'accepted';
        $e['acc'] = ['note' => $note, 'reason' => $reason, 'until' => $until, 'at' => $now, 'by' => web_user(), 'ip' => client_ip()];
        $e['hist'][] = [$now, 'accepted', SEC_REASONS[$reason] . ($note !== '' ? ": $note" : '') . ($until ? ' (until ' . date('d.m.Y', $until) . ')' : ''), sec_who()];
        return $e;
    });
    sec_events_append(array_map(fn($fid) => ['t' => $now, 'type' => 'accepted', 'fid' => $fid], $fids));
    sec_trend_update();
}
function sec_reopen(array $fids): void {
    $now = time();
    sec_update_findings($fids, function ($e) use ($now) {
        if ($e['status'] !== 'accepted') return $e;
        $e['status'] = 'open'; unset($e['acc']);
        $e['hist'][] = [$now, 'unaccepted', '', sec_who()];
        return $e;
    });
    sec_trend_update();
}
function sec_set_note(string $fid, string $note, string $owner): void {
    $now = time();
    sec_update_findings([$fid], function ($e) use ($now, $note, $owner) {
        $note = str_cut(trim($note), 2000); $owner = str_cut(trim($owner), 80);
        if ($note !== $e['note']) $e['hist'][] = [$now, 'note', str_cut($note, 120), sec_who()];
        if ($owner !== $e['owner']) $e['hist'][] = [$now, 'owner', $owner, sec_who()];
        $e['note'] = $note; $e['owner'] = $owner;
        return $e;
    });
}

// =====================================================================
//  Berikelse: frist, KEV, EPSS og risiko
// =====================================================================
function sec_kev(): array { static $c = null; return $c ??= (array)(read_json('sec-kev.json', [])['cves'] ?? []); }
function sec_epss(): array { static $c = null; return $c ??= (array)(read_json('sec-epss.json', [])['cves'] ?? []); }

function sec_enrich(array $e, string $fid): array {
    $sla = sec_settings()['sla'];
    $assets = sec_assets();
    $a = $assets[$e['asset'] ?? ''] ?? null;
    $kev = null; $epss = null;
    foreach ((array)$e['cves'] as $c) {
        if (isset(sec_kev()[$c])) $kev = $kev ?? sec_kev()[$c] + ['cve' => $c];
        if (isset(sec_epss()[$c])) $epss = max($epss ?? 0, (float)sec_epss()[$c][0]);
    }
    $due = (int)$e['first_seen'] + 86400 * (int)($sla[$e['severity']] ?? 90);
    if ($kev && !empty($kev['due'])) $due = min($due, max((int)$e['first_seen'], strtotime($kev['due'] . ' 23:59') ?: $due));
    $overdue = $e['status'] === 'open' && time() > $due;
    $crit = $a['crit'] ?? 'normal';
    $risk = SEC_BASE_RISK[$e['severity']] + ($kev ? 3 : 0) + ($epss !== null ? 3 * $epss : 0) + ($overdue ? 1 : 0);
    $risk = round(min(10, $risk * (SEC_CRIT_FACTOR[$crit] ?? 1) / 1.6), 1);   // skalert til 0–10
    return $e + ['id' => $fid, 'kev' => $kev, 'epss' => $epss, 'due' => $due, 'overdue' => $overdue, 'risk' => $risk,
                 'asset_name' => $a ? sec_asset_label($a) : (string)$e['ref'], 'site' => $a ? sec_asset_site($a) : null, 'customer' => $a ? sec_asset_customer($a) : null];
}

/** Funn med filter: status, sev, src, asset, customer, site, q (fritekst/CVE), kev, overdue */
function sec_findings(array $f = []): array {
    $out = [];
    foreach (sec_store() as $fid => $e) {
        if (($f['status'] ?? 'open') !== 'all' && $e['status'] !== ($f['status'] ?? 'open')) continue;
        if (!empty($f['sev']) && $e['severity'] !== $f['sev']) continue;
        if (!empty($f['src']) && $e['src'] !== $f['src']) continue;
        if (!empty($f['asset']) && ($e['asset'] ?? '') !== $f['asset']) continue;
        $x = sec_enrich($e, (string)$fid);
        if (!empty($f['customer']) && $x['customer'] !== $f['customer']) continue;
        if (!empty($f['site']) && $x['site'] !== $f['site']) continue;
        if (!empty($f['kev']) && !$x['kev']) continue;
        if (!empty($f['overdue']) && !$x['overdue']) continue;
        if (!empty($f['q'])) {
            $hay = strtolower($x['title'] . ' ' . implode(' ', $x['cves']) . ' ' . $x['asset_name'] . ' ' . $x['where'] . ' ' . $x['owner'] . ' ' . $x['note']);
            if (!str_contains($hay, strtolower((string)$f['q']))) continue;
        }
        $out[] = $x;
    }
    // Åpne først, så høyest risiko; ved lik risiko kommer enkeltfunn foran ventende oppdateringer
    $st = ['open' => 0, 'accepted' => 1, 'resolved' => 2];
    usort($out, fn($a, $b) => [$st[$a['status']] ?? 3, $b['risk'], (int)($a['kind'] === 'update'), -sev_rank($a['severity']), $a['title']]
                          <=> [$st[$b['status']] ?? 3, $a['risk'], (int)($b['kind'] === 'update'), -sev_rank($b['severity']), $b['title']]);
    return $out;
}

/** Sikkerhetsscore 0–100 (høyere er bedre) og karakter, ut fra åpne funn per enhet */
function sec_score(array $open, int $nAssets): array {
    $pen = 0.0;
    // Ventende oppdateringer teller mindre hver for seg – de løses gjerne samlet med én oppdatering
    foreach ($open as $x) $pen += SEC_PENALTY[$x['severity']] * ($x['kev'] ? 2 : 1) * ($x['overdue'] ? 1.5 : 1) * ($x['kind'] === 'update' ? 0.25 : 1);
    $score = (int)round(100 * exp(-$pen / max(6, $nAssets * 4)));
    $grade = $score >= 90 ? 'A' : ($score >= 75 ? 'B' : ($score >= 60 ? 'C' : ($score >= 40 ? 'D' : 'E')));
    return ['score' => $score, 'grade' => $grade];
}

// =====================================================================
//  Hendelser og trend
// =====================================================================
const SEC_EVENTS_KEEP = 50000;
function sec_events_append(array $events): void {
    ev_add('sec', $events);
    if (random_int(1, 50) === 1) ev_prune('sec', SEC_EVENTS_KEEP);
}
/** Nyeste først */
function sec_events(int $since = 0, int $max = 200, ?callable $filter = null): array {
    return ev_get('sec', $since, $max, $filter);
}

/** Dagens tall (åpne per alvorlighet, godkjente, forfalte, KEV) – ett punkt per dag i et år */
function sec_trend_update(): void {
    $c = array_fill_keys(VULN_SEVERITIES, 0) + ['accepted' => 0, 'overdue' => 0, 'kev' => 0];
    foreach (sec_store() as $fid => $e) {
        if ($e['status'] === 'accepted') { $c['accepted']++; continue; }
        if ($e['status'] !== 'open') continue;
        $x = sec_enrich($e, (string)$fid);
        $c[$e['severity']]++;
        if ($x['overdue']) $c['overdue']++;
        if ($x['kev']) $c['kev']++;
    }
    update_json('sec-trend.json', function ($d) use ($c) {
        $d[date('Y-m-d')] = $c;
        ksort($d);
        return array_slice($d, -400, null, true);
    });
}

// =====================================================================
//  Oppsummering (forsiden og oversikten)
// =====================================================================
function sec_summary(): ?array {
    $srcs = sec_sources();
    if (!$srcs) return null;
    $open = sec_findings(['status' => 'open']);
    $counts = array_fill_keys(VULN_SEVERITIES, 0);
    $kev = 0; $over = 0;
    foreach ($open as $x) { $counts[$x['severity']]++; if ($x['kev']) $kev++; if ($x['overdue']) $over++; }
    $nAssets = count(sec_assets());
    $acc = count(array_filter(sec_store(), fn($e) => $e['status'] === 'accepted'));
    $new24 = count(sec_events(time() - 86400, 1000, fn($e) => $e['type'] === 'new' || $e['type'] === 'reopened'));
    return ['counts' => $counts, 'kev' => $kev, 'overdue' => $over, 'assets' => $nAssets, 'accepted' => $acc, 'new24' => $new24,
            'score' => sec_score($open, $nAssets), 'sources' => array_map(fn($s) => ($s['status'])() + ['label' => $s['label']], $srcs)];
}

// =====================================================================
//  Vedlikehold (bin/sec-maint.php, hver time): feeds, utløp, varsler
// =====================================================================
function sec_http_get(string $url, int $timeout = 60): string {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3, CURLOPT_TIMEOUT => $timeout,
        CURLOPT_CONNECTTIMEOUT => 10, CURLOPT_HTTPHEADER => ['User-Agent: linkportal-security/1']]);
    $r = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($r === false || $code !== 200) throw new RuntimeException("$url: " . ($r === false ? curl_error($ch) : "HTTP $code"));
    return (string)$r;
}

/** CISA Known Exploited Vulnerabilities – sårbarheter som utnyttes aktivt (oppdateres daglig) */
function sec_kev_refresh(bool $force = false): string {
    $cur = read_json('sec-kev.json', []);
    if (!$force && ($cur['fetched'] ?? 0) > time() - 86400) return 'fresh';
    $j = json_decode(sec_http_get(getenv('LINKPORTAL_KEV_URL') ?: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'), true);
    if (!is_array($j['vulnerabilities'] ?? null)) throw new RuntimeException('Uventet KEV-format');
    $cves = [];
    foreach ($j['vulnerabilities'] as $v) {
        if (!preg_match('/^CVE-\d{4}-\d+$/', (string)($v['cveID'] ?? ''))) continue;
        $cves[$v['cveID']] = ['name' => str_cut((string)($v['vulnerabilityName'] ?? ''), 160), 'added' => (string)($v['dateAdded'] ?? ''),
                              'due' => (string)($v['dueDate'] ?? ''), 'ransomware' => strtolower((string)($v['knownRansomwareCampaignUse'] ?? '')) === 'known'];
    }
    write_json('sec-kev.json', ['fetched' => time(), 'version' => (string)($j['catalogVersion'] ?? ''), 'cves' => $cves]);
    return count($cves) . ' vulnerabilities';
}

/** EPSS (FIRST) – sannsynlighet for utnyttelse de neste 30 dagene, for CVE-ene vi faktisk har */
function sec_epss_refresh(): string {
    $cur = (array)(read_json('sec-epss.json', [])['cves'] ?? []);
    $need = [];
    foreach (sec_store() as $e) if ($e['status'] !== 'resolved') foreach ((array)$e['cves'] as $c)
        if (preg_match('/^CVE-\d{4}-\d+$/', $c) && (($cur[$c][2] ?? 0) < time() - 86400)) $need[$c] = true;
    $need = array_slice(array_keys($need), 0, 2000);
    $base = getenv('LINKPORTAL_EPSS_URL') ?: 'https://api.first.org/data/v1/epss';
    foreach (array_chunk($need, 50) as $chunk) {
        $j = json_decode(sec_http_get($base . '?cve=' . implode(',', $chunk), 30), true);
        foreach ((array)($j['data'] ?? []) as $r) $cur[$r['cve']] = [(float)$r['epss'], (float)$r['percentile'], time()];
        foreach ($chunk as $c) $cur[$c] ??= [0.0, 0.0, time()];   // ukjent i EPSS: ikke spør igjen før i morgen
    }
    $cur = array_filter($cur, fn($x) => $x[2] > time() - 30 * 86400);
    write_json('sec-epss.json', ['fetched' => time(), 'cves' => $cur]);
    return count($need) . ' CVEs updated';
}

/** Utløpte godkjenninger (kjøres også uten ny synk) */
function sec_expire(): array {
    $now = time(); $events = [];
    $exp = array_keys(array_filter(sec_store(), fn($e) => $e['status'] === 'accepted' && !empty($e['acc']['until']) && $e['acc']['until'] < $now));
    if (!$exp) return [];
    sec_update_findings($exp, function ($e) use ($now, &$events) {
        $e['status'] = 'open'; $e['hist'][] = [$now, 'expired', ''];
        $events[] = ['t' => $now, 'type' => 'expired', 'fid' => sec_fid($e['src'], $e['key']), 'sev' => $e['severity'], 'title' => $e['title'], 'asset' => $e['asset'] ?? null, 'src' => $e['src']];
        return $e;
    });
    sec_events_append($events);
    return $events;
}

/** Varsle om agenter som har vært borte lenger enn innstillingen (én gang per fravær) */
function sec_offline_events(): array {
    if (!function_exists('agents_conf')) return [];
    $hours = (int)sec_settings()['notify']['offline_hours'];
    if ($hours <= 0) return [];
    $st = read_json('sec-state.json', []);
    $notified = (array)($st['offline'] ?? []);
    $events = []; $now = time();
    foreach (agents_conf()['agents'] as $id => $a) {
        $lc = agent_last_contact($a + ['id' => (string)$id]);
        $gone = $lc && $lc < $now - $hours * 3600;
        if ($gone && empty($notified[$id])) { $events[] = ['t' => $now, 'type' => 'offline', 'title' => agent_display($a), 'agent' => (string)$id, 'since' => $lc]; $notified[$id] = $now; }
        if (!$gone) unset($notified[$id]);
    }
    $st = read_json('sec-state.json', []); $st['offline'] = $notified; write_json('sec-state.json', $st);
    if ($events) sec_events_append($events);
    return $events;
}

// ---------- Varsler (webhook: Teams Workflows, Slack eller generisk JSON) ----------
function sec_portal_url(): string { return rtrim((string)setting('base_url', ''), '/'); }
/** Er minst én varslingskanal satt opp (webhook, e-post eller push)? */
function sec_notify_configured(): bool {
    require_once __DIR__ . '/mail.php';
    require_once __DIR__ . '/push.php';
    return (sec_settings()['notify']['url'] ?? '') !== '' || mail_ready() || push_ready();
}

/** Send til alle kanaler som er satt opp. Feiler bare hvis ingen kanal fikk sendt. $prio (high|normal|low) styrer push og stille timer. */
function sec_notify_send(string $title, array $lines, array $raw = [], ?string $only = null, string $prio = 'normal'): void {
    require_once __DIR__ . '/mail.php';
    require_once __DIR__ . '/push.php';
    $n = sec_settings()['notify'];
    $errors = []; $sent = 0;
    if (in_array($only, [null, 'webhook'], true) && ($n['url'] ?? '') !== '') {
        try { sec_webhook_send($title, $lines, $raw); $sent++; } catch (Throwable $e) { $errors[] = 'Webhook: ' . $e->getMessage(); }
    }
    if (in_array($only, [null, 'mail'], true) && mail_ready()) {
        try {
            $link = sec_portal_url() !== '' ? sec_portal_url() . '/security.php' : '';
            mail_send($title, implode("\n", $lines) . ($link ? "\n\n$link\n" : "\n") . "\n– Link Portal");
            $sent++;
        } catch (Throwable $e) { $errors[] = 'E-mail: ' . $e->getMessage(); }
    }
    if ($only === null && push_ready()) {
        try { push_send($title, $lines, $prio); $sent++; } catch (Throwable $e) { $errors[] = 'Push: ' . $e->getMessage(); }
    }
    if (!$sent) throw new RuntimeException($errors ? implode(' · ', $errors) : 'No notification channel is set up (webhook, e-mail or push).');
    if ($errors) lplog('sikkerhet', 'warn', 'Notification partly failed: ' . implode(' · ', $errors));
}

function sec_webhook_send(string $title, array $lines, array $raw = []): void {
    $n = sec_settings()['notify'];
    if (($n['url'] ?? '') === '' || !preg_match('#^https://#', $n['url'])) throw new RuntimeException('Missing webhook address (https://…)');
    $link = sec_portal_url() !== '' ? sec_portal_url() . '/security.php' : '';
    $text = implode("\n", $lines);
    $payload = match ($n['type']) {
        'slack' => ['text' => "*$title*\n$text" . ($link ? "\n<$link|Open Security>" : '')],
        'json'  => ['title' => $title, 'lines' => $lines, 'link' => $link, 'events' => $raw],
        default => ['type' => 'message', 'attachments' => [['contentType' => 'application/vnd.microsoft.card.adaptive', 'content' => [
            '$schema' => 'http://adaptivecards.io/schemas/adaptive-card.json', 'type' => 'AdaptiveCard', 'version' => '1.4',
            'body' => array_merge([['type' => 'TextBlock', 'text' => $title, 'weight' => 'Bolder', 'size' => 'Medium', 'wrap' => true]],
                array_map(fn($l) => ['type' => 'TextBlock', 'text' => $l, 'wrap' => true, 'spacing' => 'Small'], array_slice($lines, 0, 25))),
            'actions' => $link ? [['type' => 'Action.OpenUrl', 'title' => 'Open Security', 'url' => $link]] : [],
        ]]]],
    };
    $ch = curl_init($n['url']);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 20]);
    $r = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($r === false || $code < 200 || $code >= 300) throw new RuntimeException('Webhook responded ' . ($r === false ? curl_error($ch) : "HTTP $code: " . str_cut((string)$r, 200)));
}

/** Send varsel for nye hendelser siden sist, og daglig oppsummering */
function sec_notify_run(): string {
    $n = sec_settings()['notify'];
    if (!sec_notify_configured()) return 'not set up';
    $st = read_json('sec-state.json', []);
    if (empty($st['notified'])) {   // første gang: ikke send alt som ble funnet ved oppstart
        $st['notified'] = time(); write_json('sec-state.json', $st);
        return 'started – notifying from now on';
    }
    $since = max((int)$st['notified'], time() - 86400);
    $minRank = sev_rank((string)$n['min_sev']);
    $lines = []; $raw = []; $prio = 'normal';
    foreach (array_reverse(sec_events($since + 1, 500)) as $e) {
        $x = isset($e['fid']) ? (sec_store()[$e['fid']] ?? null) : null;
        $kev = $x ? (bool)array_intersect((array)$x['cves'], array_keys(sec_kev())) : false;
        $asset = $x && isset(sec_assets()[$x['asset'] ?? '']) ? sec_asset_label(sec_assets()[$x['asset']]) : '';
        $want = match ($e['type']) {
            'new', 'reopened' => sev_rank((string)$e['sev']) >= $minRank || ($kev && !empty($n['kev'])),
            'expired'  => sev_rank((string)$e['sev']) >= $minRank,
            'offline'  => true,
            default    => false,
        };
        if (!$want) continue;
        if ($kev || ($e['sev'] ?? '') === 'critical') $prio = 'high';
        $raw[] = $e;
        $lines[] = match ($e['type']) {
            'new'      => '🆕 ' . (VULN_SEV_NO[$e['sev']] ?? '') . ($kev ? ' · KEV' : '') . ": {$e['title']}" . ($asset ? " – $asset" : ''),
            'reopened' => '↩️ Reopened (' . (VULN_SEV_NO[$e['sev']] ?? '') . "): {$e['title']}" . ($asset ? " – $asset" : ''),
            'expired'  => "⏰ Acceptance expired: {$e['title']}" . ($asset ? " – $asset" : ''),
            'offline'  => "📴 Agent {$e['title']} has not reported since " . date('d.m H:i', (int)$e['since']),
        };
    }
    $sent = '';
    if ($lines) {
        sec_notify_send(count($lines) === 1 ? 'Link Portal: new security event' : 'Link Portal: ' . count($lines) . ' new security events', array_slice($lines, 0, 40), $raw, null, $prio);
        $sent = count($lines) . ' hendelser sendt';
    }
    // Daglig oppsummering
    $hour = $n['digest_hour'];
    if ($hour !== null && $hour !== '' && (int)date('G') === (int)$hour && ($st['digest'] ?? '') !== date('Y-m-d')) {
        $s = sec_summary();
        if ($s) {
            $c = $s['counts'];
            sec_notify_send('Link Portal: daily security status', [
                "Score {$s['score']['score']}/100 ({$s['score']['grade']}) · {$s['assets']} devices",
                "Open findings: {$c['critical']} critical, {$c['high']} high, {$c['medium']} medium, {$c['low']} low",
                "Actively exploited (KEV): {$s['kev']} · Overdue: {$s['overdue']} · New last 24 h: {$s['new24']}",
            ], [], null, 'low');
            $sent .= ($sent ? ', ' : '') . 'daglig oppsummering';
        }
        $st = read_json('sec-state.json', []); $st['digest'] = date('Y-m-d');
    }
    $st = array_merge(read_json('sec-state.json', []), ['notified' => time()], isset($st['digest']) ? ['digest' => $st['digest']] : []);
    write_json('sec-state.json', $st);
    return $sent ?: 'nothing to send';
}

// =====================================================================
//  Visning (felles for Sikkerhet-sidene)
// =====================================================================
const SEC_EVENT_EN = ['new' => 'New', 'resolved' => 'Resolved', 'reopened' => 'Reopened', 'expired' => 'Acceptance expired', 'offline' => 'Agent missing',
                      'accepted' => 'Accepted', 'unaccepted' => 'Acceptance removed', 'note' => 'Note', 'owner' => 'Owner'];
const SEC_EVENT_NO = SEC_EVENT_EN;   // gammelt navn

/** Små merker som viser hvor en enhet er sett fra: agent (på/av nett) og skann */
function sec_asset_badges(array $a): string {
    $o = '';
    if (!empty($a['agent_id'])) {
        $ag = function_exists('agents_conf') ? (agents_conf()['agents'][$a['agent_id']] ?? null) : null;
        $on = $ag ? agent_online($ag + ['id' => (string)$a['agent_id']]) : ($a['seen']['agent'] ?? 0) > time() - AGENT_ONLINE_SEC_FALLBACK;
        $o .= '<span class="src-b b-agent' . ($on ? '' : ' off') . '" title="' . ($on ? 'Agent – reporting' : 'Agent – has not reported for a while') . '">agent</span>';
    }
    if (!empty($a['links']['net'])) $o .= '<span class="src-b b-net" title="Historical network scan (retired)">historical</span>';
    foreach (array_keys((array)($a['links'] ?? [])) as $s) if (!in_array($s, ['agent', 'net'], true))
        $o .= '<span class="src-b" title="' . h(sec_sources(true)[$s]['label'] ?? $s) . '">' . h($s) . '</span>';
    return $o;
}
const AGENT_ONLINE_SEC_FALLBACK = 3 * 3600;   // = AGENT_ONLINE_SEC (agents.php er ikke alltid lastet)

/** Linjediagram (SVG) over åpne funn per alvorlighet. Ingen inline-stil – farger via CSS-klasser. */
/** Karakter-ring (A–E) med poengsum i midten – samme stil som CPU-/minneringene på FortiGate-kortet. Ren SVG, ingen style="". */
function sec_grade_ring(string $grade, int $score, int $size = 132): string {
    $p = max(0, min(100, $score));
    return '<div class="gring grade-' . h($grade) . '" role="img" aria-label="Grade ' . h($grade) . ', score ' . $p . ' of 100">'
         . '<svg viewBox="0 0 120 120" width="' . $size . '" height="' . $size . '" aria-hidden="true">'
         . '<circle class="gr-bg" cx="60" cy="60" r="52" pathLength="100"/>'
         . '<circle class="gr-fg" cx="60" cy="60" r="52" pathLength="100" stroke-dasharray="' . $p . ' 100" transform="rotate(-90 60 60)"/></svg>'
         . '<span class="gr-c"><b>' . h($grade) . '</b><small>' . $p . '<i>/100</i></small></span></div>';
}

/** Monoton kubisk kurve (Fritsch–Carlson) gjennom punktene, aldri under $yMax (0-linjen). Samme som smoothPath() i app.js. */
function sec_smooth_path(array $pts, float $yMax, bool $move = true): string {
    $n = count($pts);
    if (!$n) return '';
    $f = fn($v) => number_format($v, 1, '.', '');
    $c = fn($y) => min($yMax, $y);
    $d = ($move ? 'M' : 'L') . $f($pts[0][0]) . ',' . $f($c($pts[0][1]));
    if ($n < 2) return $d;
    $sl = [];
    for ($i = 0; $i < $n - 1; $i++) { $dx = $pts[$i + 1][0] - $pts[$i][0]; $sl[] = $dx ? ($pts[$i + 1][1] - $pts[$i][1]) / $dx : 0; }
    $m = array_fill(0, $n, 0.0);
    $m[0] = $sl[0]; $m[$n - 1] = $sl[$n - 2];
    for ($i = 1; $i < $n - 1; $i++) $m[$i] = $sl[$i - 1] * $sl[$i] <= 0 ? 0 : ($sl[$i - 1] + $sl[$i]) / 2;
    for ($i = 0; $i < $n - 1; $i++) {
        if (!$sl[$i]) { $m[$i] = $m[$i + 1] = 0; continue; }
        $a = $m[$i] / $sl[$i]; $b = $m[$i + 1] / $sl[$i]; $s = $a * $a + $b * $b;
        if ($s > 9) { $t = 3 / sqrt($s); $m[$i] = $t * $a * $sl[$i]; $m[$i + 1] = $t * $b * $sl[$i]; }
    }
    for ($i = 0; $i < $n - 1; $i++) {
        [$x0, $y0] = $pts[$i]; [$x1, $y1] = $pts[$i + 1]; $h = ($x1 - $x0) / 3;
        $d .= 'C' . $f($x0 + $h) . ',' . $f($c($y0 + $m[$i] * $h)) . ' ' . $f($x1 - $h) . ',' . $f($c($y1 - $m[$i + 1] * $h)) . ' ' . $f($x1) . ',' . $f($c($y1));
    }
    return $d;
}

/**
 * Trend som lagdelte flater med myke kurver (Low nederst, Critical øverst) – høyden er totalt antall åpne funn.
 * Hvert lag tegnes som summen opp til og med laget, fra toppen og ned, med ugjennomsiktige farger (blandet
 * med kortfargen i CSS), så lagene ikke blandes der de overlapper.
 */
function sec_trend_svg(array $trend, int $days): string {
    $from = date('Y-m-d', time() - $days * 86400);
    $pts = array_filter($trend, fn($k) => $k >= $from, ARRAY_FILTER_USE_KEY);
    if (count($pts) < 2) return '<p class="muted small">The trend builds up – one point per day. Come back tomorrow.</p>';
    $W = 600; $H = 170; $pl = 34; $pb = 20; $pt = 8;
    $layers = array_reverse(VULN_SEVERITIES);   // low, medium, high, critical
    $max = 1;
    foreach ($pts as $p) $max = max($max, array_sum(array_map(fn($s) => (int)($p[$s] ?? 0), VULN_SEVERITIES)));
    $raw = $max / 4; $pow = 10 ** floor(log10(max(1, $raw))); $f = $raw / $pow;
    $step = max(1, (int)(($f <= 1 ? 1 : ($f <= 2 ? 2 : ($f <= 2.5 ? 2.5 : ($f <= 5 ? 5 : 10)))) * $pow));
    $max = (int)(ceil($max / $step) * $step);
    $keys = array_keys($pts); $n = count($keys);
    $x = fn($i) => round($pl + ($W - $pl - 4) * $i / max(1, $n - 1), 1);
    $y = fn($v) => round($pt + ($H - $pt - $pb) * (1 - $v / $max), 1);
    $y0 = $y(0);
    $o = '<svg class="trend" viewBox="0 0 ' . $W . ' ' . $H . '" role="img" aria-label="Open findings over time, by severity">';
    for ($v = 0; $v <= $max; $v += $step) $o .= '<line class="tg" x1="' . $pl . '" x2="' . $W . '" y1="' . $y($v) . '" y2="' . $y($v) . '"/><text class="tl" x="' . ($pl - 5) . '" y="' . ($y($v) + 3) . '" text-anchor="end">' . $v . '</text>';
    foreach (array_unique([0, intdiv($n - 1, 2), $n - 1]) as $i) $o .= '<text class="tl" x="' . $x($i) . '" y="' . ($H - 5) . '" text-anchor="' . ($i === 0 ? 'start' : ($i === $n - 1 ? 'end' : 'middle')) . '">' . h(date('d.m', strtotime($keys[$i]))) . '</text>';
    // Kumulative summer per lag
    $cum = []; $acc = array_fill(0, $n, 0);
    foreach ($layers as $s) { foreach ($keys as $i => $k) $acc[$i] += (int)($pts[$k][$s] ?? 0); $cum[$s] = $acc; }
    foreach (array_reverse($layers) as $s) {   // øverste lag først, de under tegnes over
        $line = array_map(fn($i) => [$x($i), $y($cum[$s][$i])], range(0, $n - 1));
        $curve = sec_smooth_path($line, $y0);
        $o .= '<path class="ta-' . $s . '" d="' . $curve . 'L' . $x($n - 1) . ',' . $y0 . 'L' . $x(0) . ',' . $y0 . 'Z"><title>' . VULN_SEV_NO[$s] . '</title></path>';
        $o .= '<path class="tr-' . $s . '" d="' . $curve . '"/>';
    }
    // Usynlige søyler per dag med verdiene som verktøytips
    $bw = ($W - $pl - 4) / max(1, $n - 1);
    foreach ($keys as $i => $k) {
        $tip = date('d.m.Y', strtotime($k)) . ' – ' . implode(', ', array_map(fn($s) => VULN_SEV_NO[$s] . ' ' . (int)($pts[$k][$s] ?? 0), VULN_SEVERITIES));
        $o .= '<rect class="thov" x="' . round($x($i) - $bw / 2, 1) . '" y="' . $pt . '" width="' . round($bw, 1) . '" height="' . ($H - $pt - $pb) . '"><title>' . h($tip) . '</title></rect>';
    }
    $o .= '</svg><div class="trend-legend small">';
    foreach (VULN_SEVERITIES as $s) $o .= '<span class="tr-k tr-' . $s . '">' . VULN_SEV_NO[$s] . ' ' . (int)end($pts)[$s] . '</span>';
    return $o . '</div>';
}

/**
 * Nettverksskanneren er fjernet, så ingenting kan lenger lukke funnene fra den. De lukkes her, og ligger i historikken som andre lukkede funn.
 * Ingen hendelser eller varsler: de er ikke rettet, bare ikke fulgt opp lenger (derfor heller ikke med i «tid til løst»).
 */
function sec_retire_scan(): int {
    $old = fn($e) => ($e['src'] ?? '') === 'net' && $e['status'] !== 'resolved';
    if (!array_filter(sec_store(), $old)) return 0;
    $n = 0; $now = time();
    kv_update('findings', function ($st) use ($old, $now, &$n) {
        $n = 0;
        foreach ($st as &$e) {
            if (!$old($e)) continue;
            $e['status'] = 'resolved'; $e['resolved_at'] = $now; $e['retired'] = true; $e['hist'][] = [$now, 'resolved', 'Scanner retired']; $n++;
        }
        unset($e);
        return $st;
    });
    sec_store(true);
    lplog('sikkerhet', 'info', "Closed $n findings from the retired network scan");
    return $n;
}

/**
 * Tid til løst (MTTR) for funn løst de siste $days dagene, per alvorlighet, og åpne funn per kilde.
 * Tiden regnes fra siste gang funnet ble åpnet (ny eller gjenåpnet) til det ble løst.
 */
function sec_resolution_stats(int $days = 90): array {
    $since = time() - $days * 86400;
    $dur = array_fill_keys(VULN_SEVERITIES, []); $all = [];
    $src = []; $srcDur = [];
    foreach (sec_store() as $e) {
        if ($e['status'] === 'open') {
            $sid = (string)($e['src'] ?? '?');
            $src[$sid] ??= array_fill_keys(VULN_SEVERITIES, 0);
            $src[$sid][$e['severity']] = ($src[$sid][$e['severity']] ?? 0) + 1;
        }
        if ($e['status'] !== 'resolved' || !empty($e['retired']) || (int)($e['resolved_at'] ?? 0) < $since) continue;
        $opened = (int)($e['first_seen'] ?? 0);
        foreach ((array)($e['hist'] ?? []) as $h) if (in_array($h[1] ?? '', ['new', 'reopened'], true) && (int)$h[0] <= (int)$e['resolved_at']) $opened = (int)$h[0];
        if (!$opened) continue;
        $d = max(0, (int)$e['resolved_at'] - $opened);
        $dur[$e['severity']][] = $d; $all[] = $d;
        $srcDur[(string)($e['src'] ?? '?')][] = $d;
    }
    $stat = function (array $v): ?array {
        if (!$v) return null;
        sort($v);
        $n = count($v);
        return ['n' => $n, 'mean' => (int)round(array_sum($v) / $n), 'median' => (int)($n % 2 ? $v[intdiv($n, 2)] : ($v[$n / 2 - 1] + $v[$n / 2]) / 2)];
    };
    $labels = ['net' => 'Historical scan']; $icons = [];
    foreach (sec_sources(true) as $sid => $s) { $labels[$sid] = $s['label']; $icons[$sid] = $s['icon'] ?? 'shield'; }
    uksort($src, fn($a, $b) => array_sum($src[$b]) <=> array_sum($src[$a]));
    return ['days' => $days, 'all' => $stat($all), 'sev' => array_map($stat, $dur), 'src' => $src, 'labels' => $labels, 'icons' => $icons, 'src_mttr' => array_map($stat, $srcDur)];
}

/** «3 d 4 h», «5 h», «12 min» */
function sec_fmt_dur(int $s): string {
    if ($s >= 86400) { $d = intdiv($s, 86400); $h = intdiv($s % 86400, 3600); return $d . ' d' . ($h && $d < 10 ? " $h h" : ''); }
    if ($s >= 3600) return intdiv($s, 3600) . ' h';
    return max(1, intdiv($s, 60)) . ' min';
}
