<?php
// Link Portal – mottak fra agentene (Linux/Windows).
//   POST agent.php?a=enroll   header X-Enroll-Key: <nøkkel>   → id + egen token
//   POST agent.php?a=report   header Authorization: Bearer <token>
//   POST agent.php?a=diag     samme token: resultat av en nettverkstest inn, neste test ut (agent_diag.php)
// Ligger utenfor basic auth i nginx; tilgang styres av token (og ev. --agent-allow).
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/agents.php';

header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function agent_out(int $code, string $body): never {
    http_response_code($code);
    echo $body, "\n";
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') agent_out(405, 'error=POST only');
$a = (string)($_GET['a'] ?? '');
$raw = (string)file_get_contents('php://input', false, null, 0, AGENT_MAX_REPORT + 1);
if (strlen($raw) > AGENT_MAX_REPORT) agent_out(413, 'error=the report is too large');
$ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');   // klientens ekte IP også bak proxy (nginx real_ip)
if (!agent_ip_allowed($ip)) { lplog_throttled("agent403:$ip", 3600, 'agent', 'warn', "Rejected: $ip is not in the allowed networks for agents"); }
if (!agent_ip_allowed($ip)) agent_out(403, "error=$ip is not in the allowed networks for agents (Security → Agents → Allowed networks)");

try {
    if ($a === 'enroll') {
        $rep = agent_parse_report($raw);
        try { [$id, $token] = agent_enroll((string)($_SERVER['HTTP_X_ENROLL_KEY'] ?? ''), $rep['meta'], $ip); }
        catch (Throwable $e) { lplog_throttled("enroll:$ip", 600, 'agent', 'warn', 'Enrolment rejected from ' . $ip . ': ' . $e->getMessage(), ['host' => $rep['meta']['hostname'] ?? '']); throw $e; }
        lplog('agent', 'ok', 'Agent enrolled: ' . ($rep['meta']['hostname'] ?? $id), ['id' => $id, 'os' => $rep['meta']['os_name'] ?? '', 'ip' => $ip]);
        agent_out(200, "id=$id\ntoken=$token");
    }

    // Lett spørring hvert minutt (agent v2+): skal vi sende rapport nå? Fra v4 også livstegn med status.
    if ($a === 'poll') {
        $auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        $agent = preg_match('/^Bearer\s+([a-f0-9]{64})$/i', trim($auth), $m) ? agent_by_token(strtolower($m[1])) : null;
        if (!$agent) { lplog_throttled("agent401:$ip", 3600, 'agent', 'warn', "Unknown or revoked agent from $ip"); agent_out(401, 'error=unknown or revoked agent – enrol again'); }
        $web = agent_contact_save($agent, $raw, $ip);
        agent_out(200, 'run=' . (agent_check_pending($agent) ? 1 : 0) . "\nlatest=" . agent_latest_offered() . (($al = act_line((string)$agent['id'])) !== '' ? "\naction=$al" : '')
            . ((int)(agent_contact((string)$agent['id'])['version'] ?? 0) >= WT_AGENT ? "\nweb=" . (wt_want($agent) ? 1 : 0) : '') . implode('', array_map(fn($w) => "\nweb_ok=$w", $web))
            . (($dl = (agent_contact((string)$agent['id'])['diag'] ?? '') === 'on' ? diag_line((string)$agent['id']) : '') !== '' ? "\ndiag=$dl" : ''));
    }
    // Mens en økt med nettverkstester er åpen: hvert tredje sekund i noen minutter
    if ($a === 'diag') {
        $auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        $agent = preg_match('/^Bearer\s+([a-f0-9]{64})$/i', trim($auth), $m) ? agent_by_token(strtolower($m[1])) : null;
        if (!$agent) agent_out(401, 'error=unknown or revoked agent – enrol again');
        agent_out(200, diag_talk($agent, substr($raw, 0, 20000)));
    }

    if ($a === 'report') {
        $auth = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '');
        $agent = preg_match('/^Bearer\s+([a-f0-9]{64})$/i', trim($auth), $m) ? agent_by_token(strtolower($m[1])) : null;
        if (!$agent) agent_out(401, 'error=unknown or revoked agent – enrol again');
        if (($agent['last_seen'] ?? 0) > time() - AGENT_MIN_INTERVAL) agent_out(429, 'error=too frequent');
        $rep = agent_parse_report($raw);
        if (($rep['format'] ?? 0) < AGENT_VERSION_MIN) agent_out(400, 'error=agent too old');
        agent_store_report($agent, $rep, $ip);

        // Svar agenten med en gang, regn ut funn (OSV-oppslag kan ta litt tid) etterpå
        ignore_user_abort(true);
        echo "ok\nlatest=" . agent_latest_offered() . "\n";
        if (function_exists('fastcgi_finish_request')) fastcgi_finish_request();
        @set_time_limit(110);   // under request_terminate_timeout (120 s) i PHP-FPM-poolen
        agent_process($agent['id']);
        exit;
    }
    agent_out(404, 'error=unknown action');
} catch (Throwable $e) {
    $code = in_array($e->getCode(), [400, 403, 409], true) ? (int)$e->getCode() : 500;
    if ($code === 500) { error_log('linkportal agent: ' . $e->getMessage()); lplog('agent', 'err', 'Internal error in the agent endpoint: ' . $e->getMessage(), ['ip' => $ip, 'action' => $a]); }
    agent_out($code, 'error=' . ($code === 500 ? 'internal error' : $e->getMessage()));
}
