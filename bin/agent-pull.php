<?php
// Link Portal – koble til agentene som ikke kan kontakte portalen selv (agent_pull.php), hvert minutt
// (systemd: linkportal-agent-pull.timer, og .path når noe trykkes i portalen). Kjører som portalens egen bruker.
// Agentene hentes parallelt, hver i sin prosess. Funnene regnes ut etterpå, så et tregt CVE-oppslag ikke holder igjen de andre.
//   php bin/agent-pull.php               alle (fra timeren)
//   php bin/agent-pull.php --one ID      hent fra én agent       (brukes av hovedprosessen)
//   php bin/agent-pull.php --process ID  regn ut funn for én     (brukes av hovedprosessen)
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../agent_pull.php';

if (($argv[1] ?? '') === '--one') {
    // Feil hos én agent står på siden dens og i systemloggen; jobben selv har ikke feilet
    try {
        $id = (string)($argv[2] ?? ''); $e = pull_collect($id); if ($e !== '') fwrite(STDOUT, $e . "\n");
        // Noe er nettopp levert: agenten (v19+) tar det med en gang, så hent svaret nå og ikke om et minutt
        foreach ((int)(agent_contact($id)['version'] ?? 0) >= LIVE_AGENT ? [3, 4, 8] : [] as $s) {
            $x = act_get($id); $a = agents_conf()['agents'][$id] ?? null;
            if ($e !== '' || !$a || !(($x && $x['state'] === 'sent') || (agent_check_pending($a) && (int)$a['check_req'] > time() - 90))) break;
            sleep($s); $e = pull_collect($id);
        }
    } catch (Throwable $x) { fwrite(STDERR, $x->getMessage() . "\n"); exit(1); }
    exit(0);
}
if (($argv[1] ?? '') === '--process') { agent_process((string)($argv[2] ?? '')); exit(0); }

$pull = array_filter(agents_conf()['agents'], 'agent_is_pull');
if (!$pull) exit(0);
$lock = fopen(data_file('agent-pull.lock'), 'c');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) exit(0);

$bad = 0;
$go = function (string $what, array $ids, int $max, int $sec) use ($pull, &$bad): void {
    $jobs = [];
    foreach ($ids as $id) $jobs[(string)$id] = [PHP_BINARY, __FILE__, $what, (string)$id];
    foreach (run_parallel($jobs, $max, $sec) as $id => $r) {
        $n = agent_display($pull[$id] ?? []);
        if (trim($r['out']) !== '') fwrite(STDOUT, "$n: " . trim($r['out']) . "\n");
        if (trim($r['err']) !== '') fwrite(STDERR, "$n: " . trim($r['err']) . "\n");
        if ($r['killed']) fwrite(STDERR, "$n: took too long and was stopped\n");
        elseif ($r['code']) $bad++;
    }
};
$go('--one', array_keys($pull), 16, 55);
if ($ids = pull_unprocessed()) $go('--process', $ids, 3, 110);
exit($bad ? 1 : 0);
