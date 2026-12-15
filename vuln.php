<?php
// Link Portal – felles for sårbarheter: godkjente funn (akseptert risiko) og navn på enheter.
// Brukes av nettverksskanneren (nøkkel «net:…») og agentene (nøkkel «agt:<agent-id>:…»).
declare(strict_types=1);

const VULN_SEVERITIES = ['critical', 'high', 'medium', 'low'];
const VULN_SEV_NO = ['critical' => 'Kritisk', 'high' => 'Høy', 'medium' => 'Middels', 'low' => 'Lav'];
const VULN_SEV_EN = ['critical' => 'Critical', 'high' => 'High', 'medium' => 'Medium', 'low' => 'Low'];   // forsiden
function sev_rank(string $s): int { return ['critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1][$s] ?? 0; }
function sev_max(string $a, string $b): string { return sev_rank($a) >= sev_rank($b) ? $a : $b; }

// ---------- Godkjente funn ----------
/**
 * Godkjente funn. Fra og med Sikkerhet-siden ligger godkjenningene i funndatabasen (sec-findings.json);
 * accepted.json er den gamle ordningen og leses bare til funnene er synket inn.
 * Nøkler: «net:<nøkkel>» og «agt:<agent-id>:<nøkkel>».
 */
function accepted_all(bool $reload = false): array {
    static $cache = null;
    if ($cache !== null && !$reload) return $cache;
    $cache = (array)read_json('accepted.json', []);
    foreach ((array)read_json('sec-findings.json', []) as $e) {
        $k = vuln_legacy_key($e);
        unset($cache[$k]);
        if (($e['status'] ?? '') === 'accepted' && $k !== '')
            $cache[$k] = ['note' => (string)($e['acc']['note'] ?? ''), 'at' => (int)($e['acc']['at'] ?? 0), 'title' => (string)$e['title'],
                          'sev' => (string)$e['severity'], 'where' => (string)($e['where'] ?? ''), 'until' => $e['acc']['until'] ?? null,
                          'reason' => (string)($e['acc']['reason'] ?? 'risk'), 'fid' => substr(sha1($e['src'] . '|' . $e['key']), 0, 16)];
    }
    return $cache;
}
function vuln_legacy_key(array $e): string {
    return match ($e['src'] ?? '') { 'net' => 'net:' . $e['key'], 'agent' => 'agt:' . $e['key'], default => (string)($e['src'] ?? '') . ':' . ($e['key'] ?? '') };
}
/** Gammel nøkkel → id i funndatabasen */
function vuln_fid(string $key): string {
    if (str_starts_with($key, 'net:')) return substr(sha1('net|' . substr($key, 4)), 0, 16);
    if (str_starts_with($key, 'agt:')) return substr(sha1('agent|' . substr($key, 4)), 0, 16);
    [$src, $k] = array_pad(explode(':', $key, 2), 2, '');
    return substr(sha1($src . '|' . $k), 0, 16);
}
function is_accepted(string $key): bool { return isset(accepted_all()[$key]); }

function accept_finding(string $key, string $note, string $title, string $sev, string $where, string $reason = 'risk', ?int $until = null): void {
    if (strlen($key) > 400 || !preg_match('/^[a-z]+:/', $key)) throw new RuntimeException('Ugyldig funn.');
    require_once __DIR__ . '/sec_core.php';
    $fid = vuln_fid($key);
    if (!isset(sec_store()[$fid])) sec_sync(null, null, true);
    if (!isset(sec_store(true)[$fid])) throw new RuntimeException('Fant ikke funnet – last siden på nytt.');
    sec_accept([$fid], $note, $reason, $until);
    accepted_all(true);
}
function unaccept_finding(string $key): void {
    require_once __DIR__ . '/sec_core.php';
    sec_reopen([vuln_fid($key)]);
    update_json('accepted.json', function ($d) use ($key) { unset($d[$key]); return $d; });
    accepted_all(true);
}
/** Fjern godkjenninger for en agent som slettes */
function unaccept_prefix(string $prefix): void {
    update_json('accepted.json', fn($d) => array_filter($d, fn($k) => !str_starts_with((string)$k, $prefix), ARRAY_FILTER_USE_KEY));
}

/** Utløp for en godkjenning fra skjema: «», «30», «90», «180», «365» dager */
function accept_until_from(string $v): ?int {
    $d = (int)$v;
    return in_array($d, [30, 90, 180, 365], true) ? strtotime('+' . $d . ' days 23:59') : null;
}

/** Felt for godkjenning (årsak, kommentar, varighet) – brukes både per funn og for flere på en gang */
function accept_fields(): string {
    $o = '<select name="reason" title="Hvorfor">';
    foreach (['risk' => 'Akseptert risiko', 'mitigated' => 'Kompenserende tiltak', 'fp' => 'Falsk positiv'] as $k => $v) $o .= '<option value="' . $k . '">' . $v . '</option>';
    $o .= '</select><input name="note" maxlength="500" placeholder="Hvorfor er dette greit? (f.eks. «internt testmiljø», «kompenseres av brannmur»)">'
        . '<select name="until" title="Hvor lenge godkjenningen gjelder"><option value="">For alltid</option><option value="30">30 dager</option>'
        . '<option value="90" selected>90 dager</option><option value="180">180 dager</option><option value="365">1 år</option></select>';
    return $o;
}

/** Skjema: «Godkjenn» med kommentar */
function accept_form(string $key, string $t, array $f, string $where, string $extra = ''): string {
    return '<form method="post" class="accept-form">' . csrf_field()
        . '<input type="hidden" name="a" value="accept"><input type="hidden" name="t" value="' . h($t) . '">' . $extra
        . '<input type="hidden" name="key" value="' . h($key) . '">'
        . '<input type="hidden" name="title" value="' . h($f['title']) . '"><input type="hidden" name="sev" value="' . h($f['severity']) . '">'
        . '<input type="hidden" name="where" value="' . h($where) . '">' . accept_fields()
        . '<button class="btn small"><svg class="i"><use href="#i-check"/></svg> Godkjenn</button></form>';
}

/** Liste over godkjente funn med «Angre» */
function accepted_section(array $items, string $t, string $extra = ''): string {
    if (!$items) return '';
    $o = '<details class="card accepted"><summary><h2>Godkjent <span class="muted">– ' . count($items) . ' funn du har gått god for</span></h2></summary><div class="findings">';
    foreach ($items as $key => $a) {
        $o .= '<div class="finding acc sev-' . h($a['sev']) . '"><div class="acc-row">'
            . '<span class="sev-pill sev-' . h($a['sev']) . '">' . h(VULN_SEV_NO[$a['sev']] ?? $a['sev']) . '</span>'
            . '<span class="f-name">' . h($a['title']) . '<span class="muted small"> · ' . h($a['where']) . '</span>'
            . ($a['note'] !== '' ? '<span class="acc-note">«' . h($a['note']) . '»</span>' : '') . '</span>'
            . '<span class="muted small nowrap">' . h(date('d.m.Y', (int)$a['at'])) . (!empty($a['until']) ? ' → ' . h(date('d.m.Y', (int)$a['until'])) : '') . '</span>'
            . '<form method="post" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="unaccept"><input type="hidden" name="t" value="' . h($t) . '">' . $extra
            . '<input type="hidden" name="key" value="' . h((string)$key) . '"><button class="btn small">Angre</button></form>'
            . '</div></div>';
    }
    return $o . '</div></details>';
}

// ---------- Navn på enheter (IP → navn) ----------
function device_names(): array { static $c = null; return $c ??= read_json('device-names.json', []); }
function device_name(string $ip): string { return (string)(device_names()[$ip] ?? ''); }
function set_device_name(string $ip, string $name): void {
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) throw new RuntimeException('Ugyldig IP.');
    $name = str_cut(trim(preg_replace('/[\x00-\x1f]/', '', $name) ?? ''), 80);
    update_json('device-names.json', function ($d) use ($ip, $name) {
        if ($name === '') unset($d[$ip]); else $d[$ip] = $name;
        return $d;
    });
}

/** Er IP-en innenfor nettet? Støtter IPv4 og IPv6, med og uten prefiks. */
function ip_in_cidr(string $ip, string $cidr): bool {
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $a = @inet_pton($ip); $b = @inet_pton((string)$net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) return false;
    $max = strlen($a) * 8;
    $bits = $bits === null ? $max : (int)$bits;
    if ($bits < 0 || $bits > $max) return false;
    $bytes = intdiv($bits, 8); $rest = $bits % 8;
    if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) return false;
    if ($rest === 0) return true;
    $mask = chr((0xFF << (8 - $rest)) & 0xFF);
    return (($a[$bytes] & $mask) === ($b[$bytes] & $mask));
}

// ---------- Samlet oversikt til forsiden ----------
function vuln_summary(): ?array {
    $net = function_exists('scan_summary') ? scan_summary() : null;
    $agt = function_exists('agents_summary') ? agents_summary() : null;
    if (!$net && !$agt) return null;
    $counts = array_fill_keys(VULN_SEVERITIES, 0);
    foreach ([$net, $agt] as $x) if ($x) foreach (VULN_SEVERITIES as $s) $counts[$s] += (int)($x['counts'][$s] ?? 0);
    return ['net' => $net, 'agents' => $agt, 'counts' => $counts, 'accepted' => count(accepted_all())];
}
