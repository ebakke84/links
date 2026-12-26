<?php
// Link Portal – holder linjen til agentene åpen (agent_live.php), så de svarer med en gang når noe trykkes i portalen.
// Går hele tiden som linkportal-wait.service, som portalens egen bruker. nginx sender /agent-wait hit over en unix-socket.
//   php bin/agent-wait.php [/run/linkportal-wait/wait.sock]
declare(strict_types=1);

if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/../lib.php';
require __DIR__ . '/../agents.php';

$sock = (string)($argv[1] ?? '/run/linkportal-wait/wait.sock');
@unlink($sock);
$old = umask(0117);   // bare eieren og gruppen på mappa (www-data) kan koble til
$srv = @stream_socket_server("unix://$sock", $no, $err);
umask($old);
if (!$srv) { fwrite(STDERR, "Cannot listen on $sock: $err\n"); exit(1); }
if (!is_dir(data_file('wake'))) @mkdir(data_file('wake'), 0750);
$w = new AgentWait($srv); $w->save();
fwrite(STDOUT, "Listening on $sock\n");
while (true) $w->tick();
