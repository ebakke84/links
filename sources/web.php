<?php
// Kilde: nettjenester fra Links – sertifikat, TLS, http og sikkerhetsheadere (webcheck.php)
declare(strict_types=1);
require_once __DIR__ . '/../webcheck.php';

sec_register_source([
    'id' => 'web', 'label' => 'Web services', 'icon' => 'lock',
    'enabled' => fn() => webc_selected() !== [],
    'version' => fn() => (int)@filemtime(data_file(WEBC_FILE)),
    'status' => function () {
        $st = (array)(webc_state()['targets'] ?? []); $n = count(webc_targets());
        $err = count(array_filter($st, fn($r) => empty($r['ok'])));
        return ['text' => "$n service" . ($n === 1 ? '' : 's') . ' from Links' . ($err ? " · $err not reached" : ''), 'level' => $err ? 'wn' : 'ok', 'link' => 'security.php?t=web'];
    },
    'collect' => function (?string $only) {
        $assets = []; $findings = []; $seen = [];
        $st = (array)(webc_state()['targets'] ?? []);
        foreach (webc_targets() as $ref => $t) {
            $r = $st[$ref] ?? null;
            if (!$r || empty($r['ts']) || ($only !== null && $ref !== $only)) continue;   // aldri nådd: ingenting å si
            $seen[$ref] = true;
            $where = $t['host'] . ':' . $t['port'];
            // IP-en er ikke med: flere tjenester deler ofte adresse, og skal ikke slås sammen til én enhet
            $assets[] = ['ref' => $ref, 'name' => $t['name'], 'ips' => [], 'os' => 'Web service', 'seen' => (int)$r['ts'], 'ip_match' => false,
                'data' => ['address' => $where, 'server' => webs_label(webs_effective($r['srv'] ?? null, $ref)), 'group' => $t['client'], 'tls' => (string)($r['tls']['best'] ?? ''), 'certificate' => !empty($r['cert']['end']) ? $r['cert']['issuer'] . ', expires ' . date('d.m.Y', $r['cert']['end']) : '']];
            foreach ((array)$r['f'] as $k => $f) {
                if (!is_array($f)) continue;
                if ($k === 'pqc' && !empty($r['pqc'])) $f[3] = webs_guide_text(webs_effective($r['srv'] ?? null, $ref), $r['pqc']);
                $findings[] = ['key' => "$ref|$k", 'ref' => $ref, 'kind' => 'web', 'severity' => $f[0], 'cves' => [], 'title' => "$f[1]: {$t['name']}", 'detail' => $f[2], 'fix' => $f[3], 'where' => $where];
            }
        }
        return ['ran' => time(), 'assets' => $assets, 'findings' => $findings, 'covers' => fn(string $ref) => isset($seen[$ref])];
    },
]);
