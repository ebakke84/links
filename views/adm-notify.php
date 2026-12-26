<?php
// Admin → Notifications: samler Webhook (Teams/Slack/JSON), Push til telefon (ntfy/Pushover) og E-post (SMTP) på ett sted.
// Brukes av både Overvåking/Incidents, Watchdog, Serverhelse, Off-site backup, Webtrafikk og Sikkerhet.
declare(strict_types=1);
require_once __DIR__ . '/../sec_core.php';
require_once __DIR__ . '/../push.php';
require_once __DIR__ . '/../mail.php';
require_once __DIR__ . '/../agent_live.php';

$ss = sec_settings();
$nt = (array)($ss['notify'] ?? []);
$pc = push_conf();
$pq = count((array)read_json(PUSH_QUEUE, []));
$ml = mail_conf();
$whOn = ($nt['url'] ?? '') !== '';
$puOn = push_ready($pc);
$emOn = !empty($ml['enabled']) && $ml['host'] !== '' && !empty($ml['to']);
?>
<div class="card">
  <h2>Notifications <span class="muted">– shared across Monitoring, Incidents, Servers, Watchdog, Backups and Security</span></h2>
  <div class="notify-sum">
    <span class="ns-pill"><span class="dot <?= $whOn ? 'up' : '' ?>"></span><strong>Webhook:</strong> <?= $whOn ? h(['teams' => 'Microsoft Teams', 'slack' => 'Slack', 'json' => 'Generic JSON'][$nt['type'] ?? 'teams'] ?? 'Active') : 'Off' ?></span>
    <span class="ns-pill"><span class="dot <?= $puOn ? 'up' : '' ?>"></span><strong>Push:</strong> <?= $puOn ? h(PUSH_TYPES[$pc['type']] ?? $pc['type']) . (!empty($pc['quiet']) ? ' · quiet ' . h($pc['from']) . '–' . h($pc['to']) : '') : 'Off' ?></span>
    <span class="ns-pill"><span class="dot <?= $emOn ? 'up' : '' ?>"></span><strong>E-mail:</strong> <?= $emOn ? h($ml['host']) . ' (' . count((array)$ml['to']) . ' recipient' . (count((array)$ml['to']) === 1 ? '' : 's') . ')' : 'Off' ?></span>
  </div>
</div>

<form method="post" id="f-notify-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="notify_test"><input type="hidden" name="p" value="notify"></form>
<form method="post" id="f-push-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="push_test"><input type="hidden" name="p" value="notify"></form>
<form method="post" id="f-mail-test" hidden><?= csrf_field() ?><input type="hidden" name="a" value="mail_test"><input type="hidden" name="p" value="notify"></form>

<div class="sec-cols">
<div class="sec-col">
  <div class="card" id="webhook">
    <h2>Webhook &amp; alert rules <?= help('Teams: create a Workflow “Post to a channel when a webhook request is received” and paste the address. Slack: Incoming Webhook. Outages and server alerts are sent immediately; Security findings are batched hourly from linkportal-sec.timer. The webhook address is stored only on the server.') ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="notify_save"><input type="hidden" name="p" value="notify">
      <label class="wide">Webhook address<input name="url" class="mono" value="<?= h((string)($nt['url'] ?? '')) ?>" placeholder="https://… (Teams Workflows, Slack or custom)"></label>
      <label>Type<select name="type"><?php foreach (['teams' => 'Microsoft Teams (Workflows)', 'slack' => 'Slack', 'json' => 'Generic JSON'] as $k => $v): ?><option value="<?= $k ?>" <?= ($nt['type'] ?? 'teams') === $k ? 'selected' : '' ?>><?= $v ?></option><?php endforeach; ?></select></label>
      <label>Security findings from<select name="min_sev"><?php foreach (VULN_SEVERITIES as $s): ?><option value="<?= $s ?>" <?= ($nt['min_sev'] ?? 'high') === $s ? 'selected' : '' ?>><?= VULN_SEV_EN[$s] ?> and above</option><?php endforeach; ?></select></label>
      <label>Daily summary at<select name="digest_hour"><option value="">Off</option><?php for ($hr = 0; $hr < 24; $hr++): ?><option value="<?= $hr ?>" <?= (string)($nt['digest_hour'] ?? '') === (string)$hr ? 'selected' : '' ?>><?= sprintf('%02d:00', $hr) ?></option><?php endfor; ?></select></label>
      <label>Server offline (live connection)<select name="offline_min"><?php foreach (LIVE_ALERT as $m): ?><option value="<?= $m ?>" <?= $m === (int)($nt['offline_min'] ?? 3) ? 'selected' : '' ?>><?= $m ? "after $m min" : 'off' ?></option><?php endforeach; ?></select></label>
      <label>Agent missing for (hours, 0 = off)<input type="number" name="offline_hours" min="0" max="720" value="<?= (int)($nt['offline_hours'] ?? 24) ?>"></label>
      <label class="check wide"><input type="checkbox" name="kev" <?= !empty($nt['kev']) ? 'checked' : '' ?>> Always notify about actively exploited vulnerabilities (KEV), regardless of severity</label>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if ($whOn): ?> <button class="btn small" form="f-notify-test">Send test notification</button><?php endif; ?></div>
    </form>
  </div>

  <div class="card" id="push">
    <h2>Push to your phone <?= help("Sends the same notifications as webhook and e-mail to an app on your phone.\nntfy: install the ntfy app, choose Subscribe to topic and enter the topic below. On ntfy.sh anyone who knows the topic can read it, so use a long random name – or your own server with an access token.\nPushover: create an application on pushover.net and paste its token and your user key.\nQuiet hours: messages wait and arrive together when they are over. Outages, stopped jobs and critical findings can still come through.") ?></h2>
    <form method="post" class="grid" id="push-form"><?= csrf_field() ?><input type="hidden" name="a" value="push_save"><input type="hidden" name="p" value="notify">
      <label class="check wide"><input type="checkbox" name="enabled" <?= !empty($pc['enabled']) ? 'checked' : '' ?>> Send push notifications</label>
      <label class="wide">Service<select name="type" id="push-type"><?php foreach (PUSH_TYPES as $k => $v): ?><option value="<?= $k ?>" <?= $pc['type'] === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
      <label data-push="ntfy">Server<input name="server" class="mono" value="<?= h($pc['server']) ?>" placeholder="https://ntfy.sh"></label>
      <label data-push="ntfy">Topic<input name="topic" class="mono" maxlength="64" autocomplete="off" value="<?= h($pc['topic'] !== '' ? $pc['topic'] : 'linkportal-' . bin2hex(random_bytes(9))) ?>"></label>
      <label class="wide" data-push="ntfy">Access token <span class="muted">(only for protected topics)</span><input type="password" name="token" autocomplete="new-password" placeholder="<?= $pc['token'] !== '' ? 'unchanged' : 'tk_…' ?>"></label>
      <?php if ($pc['token'] !== ''): ?><label class="check wide" data-push="ntfy"><input type="checkbox" name="clear_token"> Remove the stored token</label><?php endif; ?>
      <label data-push="pushover">Application token<input type="password" name="app" autocomplete="new-password" placeholder="<?= $pc['app'] !== '' ? 'unchanged' : '30 characters' ?>"></label>
      <label data-push="pushover">User key<input type="password" name="user" autocomplete="new-password" placeholder="<?= $pc['user'] !== '' ? 'unchanged' : '30 characters' ?>"></label>
      <label class="check wide"><input type="checkbox" name="quiet" <?= !empty($pc['quiet']) ? 'checked' : '' ?>> Quiet hours</label>
      <label>From<input type="time" name="from" value="<?= h($pc['from']) ?>" required></label>
      <label>To<input type="time" name="to" value="<?= h($pc['to']) ?>" required></label>
      <label class="check wide"><input type="checkbox" name="urgent" <?= !empty($pc['urgent']) ? 'checked' : '' ?>> Let outages and critical findings through in quiet hours</label>
      <?php if ($pq): ?><p class="wide muted small"><?= $pq ?> message<?= $pq === 1 ? '' : 's' ?> waiting for the quiet hours to end.</p><?php endif; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if ($puOn): ?> <button class="btn small" form="f-push-test">Send test</button><?php endif; ?></div>
    </form>
  </div>
</div>

<div class="sec-col">
  <div class="card" id="mail">
    <h2>E-mail (SMTP) <?= help("Notifications are also sent by e-mail when this is on: outages and recoveries from Monitoring, watchdog alerts, server health, and Security findings/daily summaries.\nMicrosoft 365: smtp.office365.com, STARTTLS 587, a mailbox with SMTP AUTH allowed. Google: smtp.gmail.com with an app password. Internal relay: port 25 without sign-in.\nThe password is stored only on the server (mail.json, 0600) and is never shown again.") ?></h2>
    <form method="post" class="grid"><?= csrf_field() ?><input type="hidden" name="a" value="mail_save"><input type="hidden" name="p" value="notify">
      <label class="check wide"><input type="checkbox" name="enabled" <?= !empty($ml['enabled']) ? 'checked' : '' ?>> Send notifications by e-mail</label>
      <label>SMTP server<input name="host" class="mono" value="<?= h($ml['host']) ?>" placeholder="smtp.office365.com"></label>
      <label>Encryption<select name="security"><?php foreach (MAIL_SECURITY as $k => $v): ?><option value="<?= $k ?>" <?= $ml['security'] === $k ? 'selected' : '' ?>><?= h($v) ?></option><?php endforeach; ?></select></label>
      <label>Port<input type="number" name="port" min="1" max="65535" value="<?= (int)$ml['port'] ?>"></label>
      <label class="check"><input type="checkbox" name="verify" <?= !empty($ml['verify']) ? 'checked' : '' ?>> Verify the server certificate</label>
      <label>User name <span class="muted">(empty = no sign-in)</span><input name="user" autocomplete="off" value="<?= h($ml['user']) ?>"></label>
      <label>Password<input type="password" name="pass" autocomplete="new-password" placeholder="<?= $ml['pass'] !== '' ? 'unchanged' : '' ?>"></label>
      <label>From<input name="from" value="<?= h($ml['from']) ?>" placeholder="portal@example.com"></label>
      <label>To <span class="muted">(comma-separated)</span><input name="to" value="<?= h(implode(', ', (array)$ml['to'])) ?>" placeholder="noc@example.com"></label>
      <?php if ($ml['pass'] !== ''): ?><label class="check wide"><input type="checkbox" name="clear_pass"> Remove the stored password</label><?php endif; ?>
      <div class="wide form-actions"><button class="btn primary">Save</button><?php if ($ml['host'] !== '' && $ml['to']): ?> <button class="btn small" form="f-mail-test">Send test e-mail</button><?php endif; ?></div>
    </form>
  </div>

  <div class="card">
    <h2>What sends notifications</h2>
    <ul class="small steps">
      <li><strong>Monitoring &amp; Incidents:</strong> checks going down or recovering (respects parent dependencies, maintenance windows and acknowledged known issues).</li>
      <li><strong>Servers &amp; Agents:</strong> server offline (live connection), disk/memory/CPU/service health alerts, and web traffic anomalies.</li>
      <li><strong>System Watchdog &amp; Backups:</strong> stopped background jobs, changed pinned certificates, and failed off-site backup copies.</li>
      <li><strong>Security &amp; EOL:</strong> new/reopened findings at or above the chosen severity, CISA KEV vulnerabilities, overdue deadlines, and optional daily digest.</li>
    </ul>
  </div>
</div>
</div>
