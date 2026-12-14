<?php
// Link Portal – felles for sårbarheter: godkjente funn (akseptert risiko) og navn på enheter.
// Brukes av nettverksskanneren (nøkkel «net:…») og agentene (nøkkel «agt:<agent-id>:…»).
declare(strict_types=1);

const VULN_SEVERITIES = ['critical', 'high', 'medium', 'low'];
const VULN_SEV_NO = ['critical' => 'Kritisk', 'high' => 'Høy', 'medium' => 'Middels', 'low' => 'Lav'];

// ---------- Godkjente funn ----------
/** @return array<string, array{note:string, at:int, title:string, sev:string, where:string}> */
function accepted_all(): array {
    static $cache = null;
    if ($cache === null) $cache = read_json('accepted.json', []);
    return $cache;
}
function is_accepted(string $key): bool { return isset(accepted_all()[$key]); }

function accept_finding(string $key, string $note, string $title, string $sev, string $where): void {
    if (strlen($key) > 400 || !preg_match('/^(net|agt):/', $key)) throw new RuntimeException('Ugyldig funn.');
    update_json('accepted.json', function ($d) use ($key, $note, $title, $sev, $where) {
        $d[$key] = ['note' => str_cut(trim($note), 500), 'at' => time(), 'title' => str_cut($title, 200),
                    'sev' => in_array($sev, VULN_SEVERITIES, true) ? $sev : 'low', 'where' => str_cut($where, 200)];
        return $d;
    });
}
function unaccept_finding(string $key): void {
    update_json('accepted.json', function ($d) use ($key) { unset($d[$key]); return $d; });
}
/** Fjern godkjenninger for en agent som slettes */
function unaccept_prefix(string $prefix): void {
    update_json('accepted.json', fn($d) => array_filter($d, fn($k) => !str_starts_with((string)$k, $prefix), ARRAY_FILTER_USE_KEY));
}

/** Skjema: «Godkjenn» med kommentar (brukes i admin) */
function accept_form(string $key, string $p, array $f, string $where, string $extra = ''): string {
    return '<form method="post" class="accept-form">' . csrf_field()
        . '<input type="hidden" name="a" value="accept"><input type="hidden" name="p" value="' . h($p) . '">' . $extra
        . '<input type="hidden" name="key" value="' . h($key) . '">'
        . '<input type="hidden" name="title" value="' . h($f['title']) . '"><input type="hidden" name="sev" value="' . h($f['severity']) . '">'
        . '<input type="hidden" name="where" value="' . h($where) . '">'
        . '<input name="note" maxlength="500" placeholder="Hvorfor er dette greit? (f.eks. «internt testmiljø», «kompenseres av brannmur»)">'
        . '<button class="btn small"><svg class="i"><use href="#i-check"/></svg> Godkjenn</button></form>';
}

/** Liste over godkjente funn med «Angre» */
function accepted_section(array $items, string $p, string $extra = ''): string {
    if (!$items) return '';
    $o = '<details class="card accepted"><summary><h2>Godkjent <span class="muted">– ' . count($items) . ' funn du har gått god for</span></h2></summary><div class="findings">';
    foreach ($items as $key => $a) {
        $o .= '<div class="finding acc sev-' . h($a['sev']) . '"><div class="acc-row">'
            . '<span class="sev-pill sev-' . h($a['sev']) . '">' . h(VULN_SEV_NO[$a['sev']] ?? $a['sev']) . '</span>'
            . '<span class="f-name">' . h($a['title']) . '<span class="muted small"> · ' . h($a['where']) . '</span>'
            . ($a['note'] !== '' ? '<span class="acc-note">«' . h($a['note']) . '»</span>' : '') . '</span>'
            . '<span class="muted small nowrap">' . h(date('d.m.Y', (int)$a['at'])) . '</span>'
            . '<form method="post" class="inline">' . csrf_field() . '<input type="hidden" name="a" value="unaccept"><input type="hidden" name="p" value="' . h($p) . '">' . $extra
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

// ---------- Samlet oversikt til forsiden ----------
function vuln_summary(): ?array {
    $net = function_exists('scan_summary') ? scan_summary() : null;
    $agt = function_exists('agents_summary') ? agents_summary() : null;
    if (!$net && !$agt) return null;
    $counts = array_fill_keys(VULN_SEVERITIES, 0);
    foreach ([$net, $agt] as $x) if ($x) foreach (VULN_SEVERITIES as $s) $counts[$s] += (int)($x['counts'][$s] ?? 0);
    return ['net' => $net, 'agents' => $agt, 'counts' => $counts, 'accepted' => count(accepted_all())];
}
