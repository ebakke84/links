<?php
// Link Portal – handlinger på maskinene med agent (v16+): installer sikkerhetsoppdateringer, start på nytt, avbryt omstart.
//
// Av som standard. Det slås på lokalt på maskinen («linkportal-agent --actions on»), og portalen kan ikke gjøre det selv.
// Agenten godtar bare de faste handlingene under, over HTTPS med sjekket sertifikat eller signert når portalen kobler til.
// Hver bestilling har en tilfeldig ID agenten husker, og varer i 15 minutter.
declare(strict_types=1);

const ACT_TTL   = 900;
const ACT_MAX   = 3 * 3600 + 900;     // uten svar så lenge etter start: gi opp å vente
const ACT_KINDS = ['security' => 'Install security updates', 'reboot' => 'Restart', 'cancel' => 'Cancel the restart'];

function act_file(string $id): string {
    if (!preg_match('/^[a-f0-9]{12}$/', $id)) throw new RuntimeException('Invalid agent id');
    return "agents/$id.action.json";
}
function act_label(array $x): string { return ACT_KINDS[$x['kind']] . ($x['kind'] === 'reboot' ? ($x['arg'] === 'now' ? ' now' : " at {$x['arg']}") : ''); }
/** Siste bestilling, med tilstanden slik den er nå: queued | sent | running | ok | failed | expired */
function act_get(string $id, ?int $now = null): ?array {
    $x = read_json(act_file($id), null); $now ??= time();
    if (!is_array($x) || !isset($x['id'])) return null;
    if (in_array($x['state'], ['queued', 'sent'], true) && $x['exp'] < $now) { $x['state'] = 'expired'; $x['msg'] = 'The machine did not answer in time, so nothing was done.'; }
    if ($x['state'] === 'running' && $x['t'] < $now - ACT_MAX) { $x['state'] = 'failed'; $x['msg'] = 'No answer after the action started. Check the machine.'; }
    return $x;
}
function act_busy(?array $x): bool { return $x !== null && in_array($x['state'], ['queued', 'sent', 'running'], true); }

function act_order(string $id, string $kind, string $arg, string $by): array {
    $a = agents_conf()['agents'][$id] ?? null;
    if (!$a) throw new RuntimeException('Unknown agent');
    if (!isset(ACT_KINDS[$kind])) throw new RuntimeException('Unknown action');
    $arg = $kind === 'reboot' ? trim($arg) : '-';
    if ($kind === 'reboot' && !preg_match('/^(now|([01]\d|2[0-3]):[0-5]\d)$/', $arg)) throw new RuntimeException('Enter the time as HH:MM.');
    $c = agent_contact($id);
    if (empty($c['actions'])) throw new RuntimeException('Actions are not turned on on this machine.');
    if (!agent_online($a + ['id' => $id])) throw new RuntimeException('The machine has no contact with the portal now.');
    $x = ['id' => bin2hex(random_bytes(8)), 'kind' => $kind, 'arg' => $arg, 't' => time(), 'exp' => time() + ACT_TTL, 'by' => str_cut($by, 60), 'state' => 'queued', 'msg' => ''];
    with_lock(function () use ($id, $x) {
        if (act_busy(act_get($id))) throw new RuntimeException('Another action is already under way on this machine.');
        write_json(act_file($id), $x);
    });
    chg_add($id, [['act', act_label($x) . ' – ordered' . ($x['by'] !== '' ? " by {$x['by']}" : ''), '', true]]);
    return $x;
}
/** Linjen agenten får når den spør: «id handling verdi utløper», eller tomt */
function act_line(string $id): string {
    $x = act_get($id);
    if (!$x || !in_array($x['state'], ['queued', 'sent'], true)) return '';
    if ($x['state'] === 'queued') { $x['state'] = 'sent'; write_json(act_file($id), $x); }
    return "{$x['id']} {$x['kind']} {$x['arg']} {$x['exp']}";
}
/** Samme linje signert, til agenter portalen kobler til (agent_pull.php) */
function act_pull_body(string $id, string $secret): string {
    $l = act_line($id);
    return $l === '' ? '' : "LPC1 $l " . hash_hmac('sha256', "LPC1 $l", pull_key($secret, 'act')) . "\n";
}
/** Livstegnet forteller hvordan det gikk: «id tilstand tidspunkt melding» */
function act_ack(array $a, string $line): void {
    if (!preg_match('/^([a-f0-9]{16}) (running|ok|failed) (\d{10}) ?(.*)$/u', $line, $m)) return;
    $id = (string)$a['id']; $x = act_get($id);
    if (!$x || $x['id'] !== $m[1] || $x['state'] === $m[2] || in_array($x['state'], ['ok', 'failed'], true)) return;
    $x['state'] = $m[2]; $x['msg'] = str_cut($m[4], 300); $x['t2'] = time();
    write_json(act_file($id), $x);
    if ($m[2] === 'running') return;
    $txt = act_label($x) . ($m[2] === 'ok' ? ': ' : ' failed: ') . $x['msg'];
    chg_add($id, [['act', $txt, '', true]]);
    lplog('agent', $m[2] === 'ok' ? 'ok' : 'err', agent_display($a) . ": $txt", ['id' => $id]);
}
