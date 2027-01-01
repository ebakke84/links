# What's new

Changes in broad strokes, newest first. Updated for every version.

## 1.45.0 – 2026-12-29

- **Starlink map:** a new tab under *Monitor* shows all Starlink satellites on a world map, moving in real time, and which ones are above you right now. Select one to see its height, speed, direction, path, and when it comes above you or disappears. The generation, such as *v1.5* or *v2 mini*, is shown under each satellite within reach, and can be turned on and off.
- **The best satellite, all the time:** the map follows the one that is highest in the sky from your place, draws a line to it, and shows which one takes over and when. *Within reach now* counts the satellites your dish can see. Everything is updated every second.
- **TV mode:** the map fills the whole screen, with larger names and the key figures in a corner. It is also part of *Auto-rotate*.
- **Your places:** add places such as *Home* and *Cabin* under `Admin → Settings → Starlink map`, or use the position of your phone, which is followed as you move. Places are rounded to about 1 km, and your phone’s position never leaves the browser.
- **Updated automatically:** the portal fetches orbital data from CelesTrak about every three hours in the background (new job `linkportal-satmap.timer`, shown under `Admin → Status`). If it fails, the last data are used and their age is shown.
- The map shows countries and cities, and is drawn by the portal itself, in dark and light mode. The browser contacts no other websites.
- Tabs on phones: the selected tab is scrolled into view.

## 1.44.1 – 2026-12-28

- **Network scan removed** from Security and Monitoring. The next `install.sh` run stops and removes its services. The manual **Port scanner** under NetOps & Tools is unchanged.
- **Old scan findings are closed** and marked *Scanner retired*, because nothing could close them any more. They no longer lower the security score or show as overdue, and send no notifications. They are kept in the history like other closed findings (180 days).
- **Clean up checks from the network scan:** `Admin → Monitoring → From the old network scan` lists them, and you can delete several or all at once. They keep running until you do.
- **Checks on phones:** *Turn off*, *Edit* and *Delete* under `Admin → Monitoring` are now visible without scrolling sideways.

## 1.44.0 – 2026-12-27

- **Menu at the bottom on phones:** *Overview*, *Monitor*, *Search*, *Servers* and *More*, within reach of your thumb on every page. *More* opens the full menu.
- **Quick buttons on the front page:** none to begin with. Add up to 12 under `Customize`, chosen from the quick search, such as *Ping from* a machine, *Check now: all machines*, a tool, a link or a device. Buttons for machines and websites need you to be logged in to Admin.
- **One status box:** what needs a look, the security score, open findings and offline agents are now in one box at the top, instead of two.
- **Customize the front page from your phone:** `Customize` opens a list where you order and hide the sections and cards, and choose the buttons. On a computer you can still move and resize the cards on the page. The lock no longer has to be open.
- **Admin on phones:** the three rows of tabs are now one menu.

## 1.43.0 – 2026-12-27

- **Quick search finds everything** (`Ctrl+K`, `⌘K`, `/` or the magnifying glass): machines with an agent, devices and sites from Fleet, your own checks, websites, links, every page in Security and Admin, and all tools. It searches names, IP addresses, customers and models.
- **On every page,** also in Security and Admin, and in full screen on phones.
- **Actions from the search:** *Check now* and *Ping from* a machine. *Updates and restart* opens the machine’s page, where you still choose and confirm. Type an IP address or a domain to ping it, look it up, scan its ports or check its certificate; the field is filled in, and you start the test.
- **Recent:** what you opened last is at the top. Remembered in your browser only.
- **Keyboard shortcuts:** `G` and then a letter goes to a page (`G M` for Monitor, `G A` for Servers & Agents), and `?` shows them all. Single-key shortcuts, including `T` for TV mode, can be turned off there.
- Machines and websites show in the search only when you are logged in to Admin.

## 1.42.0 – 2026-12-26

- **Cleaner side menu:** removed duplicate **Incidents** (now inside **Monitor & Map**, which carries the live incident dot) and duplicate **System Status** (already in the footer and `Admin → Status`), while keeping **Starlink** in the side menu. Clicking the version number in the sidebar footer now opens **What's new** directly (with the blue dot on new releases).
- **Focused `Servers & Agents` and leaner `Security & EOL`:** **Servers & Agents** no longer shows the 9 Security tabs at the top. **Security & EOL** now has 6 clean tabs (*Overview, Findings, Devices, Network scan, Web, Report*), merging *Web services* and *Web traffic* into one **Web** tab (*Services & TLS · Traffic & Map*) and moving *Settings* to a compact button on the right.
- **Consolidated `NetOps & Tools`:** merged *Ping* and *Ping & traceroute via agent* into **Ping & Traceroute** (*From portal · Via agent*), and merged *SSL check* and *SSL overview* into **SSL / TLS** (*Single host · All HTTPS links*). Legacy hashes (`#tools/agent`, `#tools/sslall`) continue to work.
- **Leaner `Admin`:** **Settings** is now the default Admin tab; *Texts* moved inside *Admin → Settings* (*UI texts & labels*), and *What's new* moved to the version link in the sidebar footer.

## 1.41.0 – 2026-12-26

- **Redesigned Monitor & dedicated Topology Map:**
  - **Topology Map** now has its own full-width tab under Monitor (`Checks · Topology Map · Incidents · Starlink`) with a proper tree layout (no 24-node cutoff), group/site selector, *Only issues* filter, drag-to-pan, mouse-wheel zoom and **Fit** button. Standalone unparented checks are hidden when dependency chains exist.
  - **Clickable KPI bar** at the top of Checks: *Availability (24h)*, *Down / Unreachable*, *Warnings*, *Maint / Known* and *Expiring certs (< 30 d)* – click any tile to filter immediately.
  - **Active Maintenance & Known issues bar** with 1-click **End** / **Clear** buttons for admins.
  - **Platform filter chips** (*Servers*, *FortiGate*, *UniFi*, *Meraki*, *Synology & Proxmox*, *Links & Services*) with live counts and issue indicators, **problems-first group sorting**, and a **Collapse healthy** button to hide healthy groups in one click.
- **Richer monitoring coverage:**
  - **Servers (Agents)** now appear in Monitor automatically (Linux & Windows Server): offline agents report *Down*, and unmuted health issues (full disk, failed services, unhealthy/exited containers, sustained high CPU/memory) report *Warning* with the exact reason.
  - **FortiGate IPsec VPN tunnels & SD-WAN SLA members** are now monitored automatically under their parent FortiGate (with latency sparklines and packet-loss warnings for SD-WAN).
  - **Meraki `alerting`** devices and **Synology / Proxmox hardware, RAID, ZFS, disk & API warnings** now surface as *Warning* checks in Monitor with their exact reason.

## 1.40.0 – 2026-12-26

- **Centralized `Admin → Notifications`:** Webhook (Teams / Slack / JSON), Push to your phone (ntfy / Pushover with quiet hours) and E-mail (SMTP) now live together under **Admin → Notifications** with a live channel summary bar, since they serve Monitoring, Incidents, Servers, Watchdog, Off-site backups and Security alike. **Security → Settings** keeps a compact status summary with a direct link there.
- **Grouped Admin navigation:** the 13 Admin tabs are now organized into three clear groups – **General** (*Texts, Settings, Notifications, Data*), **Integrations** (*FortiGate, UniFi, Meraki, Synology & Proxmox, DNS*) and **Operations** (*Monitoring, Status, System log, What's new*).
- **Servers & Agents in the side menu:** **Servers & Agents** (server health, Docker containers, automatic updates, what changed and opt-in actions) now has its own top-level entry in the side menu right under **Fleet**, separating day-to-day server operations from **Security & EOL**.

## 1.39.0 – 2026-12-26

- **Agents answer at once.** Every agent now holds a connection open to the portal. Ping and traceroute, **Check now**, installing updates, restart and turning web traffic on or off start within seconds instead of at the next check-in. No ports are opened on the machines, and only “call me now” is sent over the connection.
- **Server offline:** you are notified when a server has been gone for 3 minutes (before: hours), and at once when it is back. A restart ordered in the portal and ordinary Windows PCs do not count. Change it under `Security & EOL → Settings`, or press **Ignore** on a machine.
- Machines with a live connection are marked **Live**, and are shown as offline after a minute and a half instead of ten.
- Agents the portal connects to keep their port, and also act within seconds.
- The full report runs by itself in the background, so a slow Windows Update search no longer delays other requests.
- If the connection cannot be held, for example through a strict proxy, the agent asks every minute as before (Windows: every two).
- New service on the portal: `linkportal-wait.service`, shown under `Admin → Status`. All agents get version 19.

## 1.38.0 – 2026-12-26

- **Ping and traceroute via an agent** (`NetOps & Tools → Ping & traceroute via agent`): choose a machine, enter an IP address or hostname and run the test from there. Shows packet loss, response time and jitter, or every hop with response time and network owner. Requires login.
- The first test waits for the agent’s next check-in: up to a minute on Linux and two on Windows. After that the machine stays connected for five minutes, so the next tests start within seconds.
- The last 15 tests from each machine are kept, and who ran them is in the system log.
- The tests change nothing on the machine, so they do not need `--actions on`. The agent accepts only these two tests, to one address, over HTTPS with a verified certificate or when the portal connects to it. `sudo linkportal-agent --tests block` turns them off on a machine for good.
- All agents get version 18.

## 1.37.0 – 2026-12-26

- **Web traffic** (`Security & EOL → Web traffic`): shows whether the websites on your machines are in use, failing, stopped or possibly under attack. The agent finds and reads the logs of nginx, Apache and IIS every minute. Off by default, turned on per machine at the bottom of the page.
- For each website: requests, addresses, errors, response time and data for the last hour, day, week and month. Click a bar to zoom in on a day or an hour, and then an address, page, country, answer or attack type to see what happened.
- **Where from:** country and network owner for every address, with a world map. Looked up in a database on the portal (DB-IP Lite, updated monthly), so no addresses are sent out.
- **Attack signs:** password guessing, SQL and command injection, attempts to read files, floods from one address, scanners, and sensitive files such as `.env` or `.git` that the server actually answered on.
- You are notified about server errors, possible attacks, traffic that stops at a time when there always is some, unusually much traffic, and a country that suddenly dominates. Each warning can be ignored per website.
- **Privacy:** only summaries leave the machine. Everything after `?` in addresses, user names and browsers are never sent. Visitors’ addresses are deleted after 14 days (can be changed) and are not in the backup. `linkportal-agent --web block` on a machine makes sure the portal can never turn it on.
- All agents get version 17.

## 1.36.0 – 2026-12-25

- **Server health** (`Security & EOL → Agents → a machine → Health`): disks, inodes, memory, load or CPU, failed services and containers with problems, measured every minute, with curves for the last 7 days. The portal works out when a disk will be full at the current pace. You are notified when a problem has lasted 5 minutes and when it is solved, and it shows under *Needs a look* on the Overview. Warnings you already know about can be ignored per machine.
- **Containers** (`Agents → Containers`): every Docker container on all machines, with state, restarts, ports and image. Once a day the portal asks the public registries whether the same tag has a newer version. Environment variables and labels are never collected.
- **What changed** (`Agents → What changed`, and on each machine): a timeline of packages, open ports, users, containers, services, restarts, hardening and system, made by comparing every report with the one before.
- **Actions:** install security updates, restart now or at a chosen time, and cancel a booked restart. Off by default, and can only be turned on locally on each machine (`sudo linkportal-agent --actions on`). The agent accepts only these fixed actions, and only over HTTPS with a verified certificate or when the portal connects to the agent. Everything is logged.
- **Fix:** the *Hardening* and *Users* cards were wider than the screen on phones.
- All agents get version 16.

## 1.35.0 – 2026-12-25

- **Automatic updates on each agent** (`Security & EOL → Agents → a machine → Automatic updates`): whether the machine patches itself, what it installs (security only, everything, other sources), when, what is left out, and whether it reboots by itself and at what time. The machine list has a new column with the same in short.
- Shows whether it really happens: the last completed run, the last error, a restart that is already scheduled, and what was installed the last ten days with updates. All the settings the agent read are listed at the bottom.
- Covers unattended-upgrades (Debian/Ubuntu), dnf-automatic and yum-cron (RHEL family), and Windows Update with settings from group policy, Intune (MDM), WSUS and the machine itself. The portal only reads the settings and changes nothing.
- The hardening check *Automatic security updates* is stricter. It used to say OK when `APT::Periodic::Enable` was 0, when the timer was stopped, or when dnf-automatic only downloaded. Some machines may therefore get a new finding (low).
- All agents get version 15.

## 1.34.0 – 2026-12-25

- **The portal can connect to the agent** (`Security & EOL → Agents → Add agent → The portal connects to the agent`): for servers that cannot reach the portal. The agent listens on one TCP port, the firewall where the server is forwards the port to it (NAT), and the portal connects every minute. Everything works as for other agents: reports, *Check now*, the agent log, online status and signed updates. You download one install file per server, so the server needs no contact with the portal.
- The content is encrypted, both sides prove who they are with a key that only that agent and the portal have, and anyone else who connects gets no answer. The part that listens runs as its own user without access to the report or to updates.
- Agents that contact the portal themselves work as before. All agents get version 14.

## 1.33.0 – 2026-12-25

- **Web services** (`Security & EOL → Web services`): choose services from your links and have them checked once a day, seen from the portal server. Finds certificates that have expired, expire soon, are for another name, are not trusted or are weak, outdated TLS versions, access without encryption, missing HSTS and security headers, cookies without protection and servers that show their software version. Findings get deadlines, acceptance, notifications and a place in the report like everything else in Security. It only makes ordinary connections and page views, and does not look for holes or try passwords.
- **Quantum-safe encryption (PQC):** shows for each web service whether browsers get quantum-safe key exchange (TLS 1.3 with X25519MLKEM768) or not, with a checklist of what is missing and how to fix it. Services that are not ready get a low finding. Measured against the recommendations from NSM.
- **Steps for your server:** the portal finds out what each web service runs (nginx, Apache, IIS, Caddy, Traefik, HAProxy, Java, Node.js, FortiGate, Proxmox, Synology or a CDN) from the agent on the machine, the response or the equipment set up in the portal, and shows what to do there to get quantum-safe key exchange, with commands. You can also choose the type yourself.

## 1.32.0 – 2026-12-23

- **Needs a look:** the Overview starts with a short list of what is wrong right now – ongoing incidents, warnings, failed disks, VPN and SD-WAN down, stopped background jobs, changed certificates and a failed off-site backup. It disappears when everything is fine. Click a line to go there, or dismiss it in this browser until it is fixed. Acknowledged issues and maintenance stay silent, and pending updates are not listed.
- **Push to your phone** (`Security → Settings → Push to your phone`): ntfy (ntfy.sh or your own server) or Pushover, with quiet hours. Messages wait and arrive together when the quiet hours are over; outages, stopped jobs and critical or exploited findings can still come through.
- **Off-site backup** (`Admin → Data → Off-site copy`): sends the nightly backup to another machine, for example a Synology, over SFTP. The copy is always encrypted. After the upload it is fetched back, compared, decrypted and unpacked, so you know that it can be used. The host key is remembered, and nothing is sent if it changes.
- **Certificates are remembered** for Proxmox and local UniFi controllers where verification is off. If the certificate changes, the API key is not sent, you get a notification, and the new certificate must be approved in admin.
- **App icon:** add the portal to the Home Screen on the phone and it opens in full screen with its own icon.
- **Monitor on the phone:** each check is a card instead of a wide table, and the topology map is hidden until you ask for it.
- **Larger text and buttons on the phone:** no text under 12 px, buttons are easier to hit, and fields no longer make the iPhone zoom in.
- **Fixes:** the status label on Synology and Proxmox cards had no colour for *Attention* and *Problem*, the side menu cast a shadow over the left edge on phones, and the outage marking in a chart could go outside the chart.

## 1.31.0 – 2026-12-22

- **Safer storage:** a value with invalid characters could empty a data file, and a damaged file was silently overwritten at the next save. Now the old file stays untouched if saving fails, a damaged file is kept as `<file>.broken-<time>` and the last valid backup is restored, and it is logged. Files with passwords, keys and tokens are always mode 0600 (the Synology/Proxmox file became group-readable when a host was removed).
- **Monitoring – dependent devices:** when a FortiGate or Proxmox host is down, its FortiSwitches, FortiAPs and VMs now show as *Unreachable*. Before, switches and APs stayed *Up* and VMs disappeared from the list.
- **Watchdog:** one notification when a background job (monitoring, a collector, security, backup) has been stopped, failing or overdue for 5 minutes, and one when it runs again.
- **Fleet:** FortiGate data older than 5 minutes is flagged instead of shown as OK.
- **Overview:** many or dead FortiGates no longer slow it down – live polling has a time budget of about 3 seconds, the rest comes from the one-minute readings. With more than 12 FortiGates none are starred by default.
- **Synology:** a reading that times out no longer makes a degraded RAID or failed disk look resolved.
- **Proxmox clusters:** adding several nodes of the same cluster no longer counts VMs, nodes and updates twice.
- **Charts** without data say so instead of drawing a flat line.
- **Automatic tests:** `php tests/run.php`, also run by GitHub on every pull request.

## 1.30.0 – 2026-12-21

- **Acknowledge known issues:** an ongoing incident can be marked as a known issue (admin) from its card – with an optional note and a duration (until it is back up, 1 day, 1 week, 30 or 90 days) – or a single check from its detail modal. Acknowledged incidents show as **Known issue**, are not counted as ongoing, give no banner or red dot, and the checks send no new notifications (tagged KNOWN in Monitor). The acknowledgement is removed automatically when the check is up again or the time runs out (whichever comes first), and can be removed by hand; every change is logged.
- **Fix:** ongoing incidents that started before the selected period disappeared from Incidents, and from the banner and red dot after about two days. They now always show, however long they last.

## 1.29.0 – 2026-12-21

- **Links on their own page:** the link groups moved from the Overview to a new **Links** page (side menu, `#library`, Ctrl+K) with search, live status, editing and a **★ On Overview** filter. **★** on a link puts it in **Quick Launch** on the Overview – it works like ★ in Fleet, also while the page is locked. The Overview keeps Quick Launch and the infrastructure widgets; clicking Up/Warning/Down in the link status widget opens Links filtered by that status.
- **Fleet:** a new view (side menu, `#fleet`, Ctrl+K) that lists everything across platforms – each FortiGate (with Starlink status, FortiSwitch and FortiAP), UniFi site, Meraki network, Synology NAS and Proxmox host – with status, the first problem in plain text, key figures, open security findings (count and worst severity only) and age of the data. Search by name, site, IP, model or problem; filter by platform, **✦ Starlink**, **Issues** or **On Overview**; click a row for the usual detail modal. Built only from the collectors' caches, so it scales to hundreds of sites.
- **★ choose what is on the Overview:** star items in Fleet to put them on the front page. UniFi and Meraki are chosen per site/network (the fleet cards show only starred sites, with “+ N more in Fleet”), FortiGate and Synology/Proxmox per device. Only starred FortiGates are polled live every 10 s. First run: all FortiGates and Synology/Proxmox, and UniFi/Meraki only when there are 12 or fewer sites in total.
- **Synology NAS and Proxmox VE over SNMP** (`Admin → Synology & Proxmox`, SNMPv3 or v2c, `linkportal-snmp.timer` every minute): CPU, memory, volumes, network, uptime; Synology model, DSM version and pending update, system/power/fan status, temperature, disks and storage pools; Proxmox host over SNMP plus an optional read-only API token (PVEAuditor) for Proxmox VE version, nodes, VMs/containers, pending package updates and ZFS health. Front-page cards, a detail modal with history and events, Monitoring checks (hosts, optionally VMs that depend on their host) and a Security source with assets and findings (DSM update, degraded/crashed storage, failed disks, hardware faults, Proxmox updates, ZFS health, Proxmox VE end of life from endoflife.date).
- **Fix (Synology/Proxmox):** an agent that lacks one of the requested OIDs (for example a Proxmox host checked as Synology, or an older DSM without the update flag) no longer fails the whole reading – each OID is then asked for separately and missing ones are left empty. The admin test also says when the type looks wrong (a Proxmox kernel on a host set to Synology, or the other way round).
- **Synology/Proxmox:** a host whose SNMP agent only exposes the system group (Debian's default `view systemonly`) is now reported as such – on the card, in Fleet and in the admin test – with the snmpd.conf lines to fix it, instead of empty charts.

## 1.28.0 – 2026-12-21

- **FortiSwitch and FortiAP via FortiGate:** switches and access points managed by a FortiGate (FortiLink / wireless controller) are now read over the existing SNMPv3 user once a minute (`fgSwDeviceTable`, `fgSwPortTable`, `fgWcWtpConfigWtpTable`, `fgWcWtpSessionTable`) – no extra key or FortiGate configuration. The FortiGate card shows `FortiSwitch n/n · FortiAP n/n · clients`, and the detail modal lists switches (platform, IP, firmware, port map with PoE, CPU/memory) and APs (model, IP, firmware, Wi-Fi clients, uptime). Offline/online, new, removed and firmware changes are logged as FortiGate events (and show as network context in Incidents).
- **Monitoring with the FortiGate as parent:** the FortiGate itself becomes a check (answering SNMP), and every authorized FortiSwitch and every FortiAP that has been connected becomes a check depending on it, so a FortiGate outage shows switches and APs as *Unreachable* instead of an alarm storm. Choose under **Admin → FortiGate → Add to Monitoring** (all / FortiGate and FortiSwitch only / nothing); maintenance windows match `fortinet` or the FortiGate's name.
- **Security:** FortiSwitches and FortiAPs are registered as assets with model, serial and firmware.
- **Fix:** turning single Meraki devices off in Monitoring was not remembered (the setting was dropped when monitors.json was saved).

## 1.27.0 – 2026-12-20

- **Cisco Meraki monitoring (`Admin → Meraki`):** monitor all Meraki organizations your Dashboard API key has access to (or an optional list of organization IDs) via the official **Meraki Dashboard API v1** (`https://api.meraki.com/api/v1`, with automatic regional `n*.meraki.com` shard redirects, `Link`-header pagination and `429 Retry-After` handling). Adds **Meraki Fleet** cards on Overview (with per-network health bars, WAN uplink pills and click-through device/uplink detail modals), automatic **Monitoring** checks with MX/Z/MG gateway dependencies and maintenance windows, a **Security & EOL** source (`sources/meraki.php`) for alerting devices and out-of-sync firmware, and `linkportal-meraki.timer` in `install.sh`.

## 1.26.0 – 2026-12-20

- **UniFi Site Manager Cloud API (`unifi.ui.com`):** under **Admin → UniFi** you can now add a **UniFi Site Manager (`api.ui.com`)** API key in addition to direct local controllers. One read-only key from `unifi.ui.com` automatically discovers all UniFi OS consoles, sites and devices attached to your Ubiquiti account (even remote sites behind Starlink/CGNAT without VPN or port forwarding) and feeds Overview **UniFi Fleet**, **VPN Map** site linking, **Monitoring** (with gateway dependencies), **UniFi history** and **Security** firmware findings. Sites named `Default` automatically use their console name so multiple locations stay distinct.

## 1.25.0 – 2026-12-20

- **Incidents with root cause:** new **Monitor → Incidents** view (also in the side menu, with a red dot while something is down). Outages that start together, depend on each other or hit the same group are grouped into one incident, with the root cause (the check with no parent in the incident), a per-check Gantt chart, related FortiGate events (SD-WAN, Starlink, VPN, interfaces, HA) and the full timeline. Flapping within 5 minutes reopens the incident instead of creating a new one. The header shows count, ongoing, total downtime, MTTR (median), longest incident, the most unstable groups and most common root causes, plus a per-day strip (24 h / 7 d / 30 d / 90 d). Ongoing incidents also show as a banner at the top of Monitor.
- **Starlink calendar:** each dish panel now has an hour × day heatmap for the last 30 or 90 days – **Outages**, **Obstruction** or **Ping** – with minutes out per day and an hour-of-day profile that calls out repeating patterns (for example an obstruction every evening at the same time). Backed by a compact hourly summary kept for 90 days, filled from existing history the first time.
- **WAN failover timeline:** Starlink panels and FortiGate details show the share of WAN traffic per interface, link health per SD-WAN member (up / degraded / down) and dashed markers where traffic moved to another link, with a failover count and traffic share per link.

## 1.24.1 – 2026-12-20

- **No silent data loss in JSON:** when a value cannot be sent as JSON (for example NaN from a Starlink dish), the portal still answers, but now writes a warning to the System log (at most once an hour per place), so the problem does not go unnoticed.
- **README:** updated for the new side menu (Overview, Monitor & Map, Starlink, NetOps & Tools, Security & EOL).

## 1.24.0 – 2026-12-19

- **Monitor modal quick actions & interactive parent:** the `Parent:` pill in Monitor detail modals is now colour-coded by the parent check's live status (`UP` / `WARNING` / `DOWN`) and clickable to jump straight to the parent check. Signed-in admins also get a one-click **Mute 1h** / **Muted · unmute** button right in the modal header to create or end a 1-hour maintenance window without leaving Monitor.
- **Only issues / All toggle on Live Dependency Topology:** switch between **All** and **Only issues** in the topology header to keep large trees compact and focus only on impacted nodes and their dependency chains (with a clean green summary and **Show all** button when everything is healthy).
- **Unified Site linking across Overview & Monitor:** FortiGate devices can now be tagged with an optional **Site** under Admin → FortiGate (suggested from existing link groups and UniFi sites). Hub cards in **Locations & Site-to-Site VPN Map** automatically pull live UniFi client counts and device health for the matching site, and selecting a site in the top bar now filters **Quick Launch**, **VPN Map**, **FortiGate cards**, and **Live Dependency Topology** (while keeping parent chains connected).
- **Starlink Recent Outages & Events log:** each dish panel under **Starlink** now ends with a chronological outage and alert log (combining active outages, logged Starlink events, and outage windows from history).
- **TV Mode Auto-rotate (30 s):** an **Auto-rotate 30s** toggle in the bottom wallboard bar cycles automatically between **Overview → Monitor & Map → Starlink** with a live countdown (remembered in the browser).
- **Per-link monitoring override:** unlock Overview and edit any link to choose how it is monitored — **Auto (from URL)**, **Ping (ICMP)**, **TCP port**, **HTTP**, **HTTPS**, or **Off (no check)**. Applies to both front-page live status dots and server-side Monitoring (e.g. ping a firewall whose HTTPS management port isn't reachable from the portal, while keeping the `https://` link intact).
- **Upcoming EOL countdown in Security & EOL:** Security → Overview now includes an **Upcoming EOL** card listing tracked agent operating systems and FortiOS branches sorted by days remaining, colour-coded by urgency.

## 1.23.0 – 2026-12-18

- **Unified App-Rail navigation and slim top bar:** Overview, Monitor & Map, Starlink, NetOps & Tools, Security & EOL, DNS (when enabled), Admin, and System Status share a calm left App-Rail with an inline version pill, Security grade badge, Admin news dot, and a 3-line telemetry footer (live status and VPN count on Overview; Agents, AES-256 backup, and PowerDNS/Jobs status when signed in to Security or Admin). Collapse it to a slim icon rail on desktop (remembered in the browser) or open it as a slide-out drawer on mobile.
- **Overview cockpit layout:** pinned favourite links now appear in a 6-column **Quick Launch** bento tile grid above the compact toolbar. **Locations & Site-to-Site VPN Map** is promoted to a full-width hero card with horizontal glass hub/peer cards, dashed IPsec wires, and live tunnel pills (also mirrored in the top bar and rail footer). UniFi controllers render stacked **UniFi Fleet** gradient health bars, and the vulnerability widget becomes a consolidated **Needs Attention** summary (FortiOS NVD advisories, UniFi firmware updates, EOL notices, CISA KEV status, and offline agents).
- **Compact top-down Monitor & Map:** **Live Dependency Topology** uses a compact top-down tree so the integrated **Monitor Table** (with header search, filter, and Manage controls) stays visible underneath, with wider unclipped latency sparklines. Clicking any FortiGate card, UniFi site, or Monitor check opens a centered detail modal (full-screen on mobile); Monitor modals now include a `Min / Avg / Max` ms strip, parent dependency pill, and `Activity & Events` feed.
- **Frameless Starlink & Security mastery:** the Starlink view adopts a frameless top bar with range tabs and unclipped KPI subtext alongside the sky map globe and Rotation/Tilt dials. **Security & EOL → Overview** places **Security Posture** (grade ring + 4 severity tiles) side-by-side with the **Open Findings Trend (90 days)** chart, merges **Sources, MTTR & Agents**, and closes with a single 2-row **Under the hood · System status** banner linking directly to Admin → Status.
- **TV / Wallboard mode & multi-site switcher:** click **TV Mode** in the top bar, press `T`, or open `?tv=1` / `#kiosk` to hide navigation chrome and Monitor card headers for a full-width wallboard with a subtle clock and `Exit TV mode` pill (`Esc`). Switch between `All sites` and individual homelab sites/groups across Overview and Monitor (also from `Search everything … ⌘K`).
- **Housekeeping & mobile polish:** excluded `sys-status.json` and Starlink sky map caches from full backups, hid redundant Monitor sub-tabs, deduplicated Monitor group chevron CSS, clipped horizontal overflow on mobile Overview, and translated the remaining move tooltips in Customize mode to English.

## 1.22.0 – 2026-12-18

- **Starlink sky map like the dish's own page:** the globe now draws the obstruction map the same way the Starlink app does: points spread evenly over the sky, seen from above as a sphere. Grey = no data, white = where the dish has tracked satellites (the real tracks), red = blocked. The map now covers the right part of the sky (out to the dish's max angle, 80° from straight up by default) and is turned correctly when the dish reports it in its own frame. The label points to the largest obstruction. The small globe on the FortiGate card is sharper.
- **Rotation and Tilt:** two dials under the globe show where the dish points (orange) and its target (grey wedge), and whether it is aligned by the Starlink app's own rules (within 5° of the target).
- **Monitor is tidier:** checks are grouped by link group (UniFi devices by site) instead of one group per host, with problems at the top of each group. Click a group to collapse it – the header then shows only how many are up or down and the hosts – or use Collapse all / Expand all. Your choice is remembered.
- **Monitor → Starlink:** a new tab under Monitor with a full panel per dish: availability, ping, obstruction, speeds, GPS, charts and the sky map with Rotation and Tilt. It shows only when a FortiGate has Starlink. Link: `#monitor/starlink`, or search «Starlink» with Ctrl+K.
- **Starlink alerts:** six newer alerts are recognised, including water detected in the dish or router, no ethernet link and obstruction map reset.

## 1.21.0 – 2026-12-17

- **Admin → Status:** one page for everything that runs by itself. Scheduled jobs (monitoring, FortiGate, UniFi, Security, scan, backup, DNS sync, certificate) with schedule, last run and how long it took, next run, the result, and the newest warning from the System log. Services that run all the time (nginx, PHP-FPM, PowerDNS) with state, uptime, memory and restarts. Plus version, free disk, database size, last backup, certificate expiry and agents online. A red or yellow dot on Status in the menu shows that something has failed or needs a look. The data is collected every minute by a new `linkportal-status.timer` (read-only, as the portal user).
- **Agent log in the portal:** from agent v11, each report includes the last 80 lines of the agent's own log (journalctl on Linux, agent.log on Windows). See it under Security → Agents → the machine → Agent log. It opens by itself when the latest lines contain an error. Anything that looks like a token or password is hidden.
- **Report right after an update:** from v11, an agent that has updated itself sends a full report at its next run (within a couple of minutes), not up to an hour later.
- **Check now refreshes the package lists (agent v13):** on Linux, Check now and `--run` first run `apt-get update` (or `dnf --refresh`) unless that was done in the last 10 minutes, so newly released updates show up at once. The hourly report still only refreshes lists that are over a day old.
- **Agent log:** newest lines at the top.
- **Agent v12 (Linux): hourly runs no longer end in an error.** After each full report the agent exited with “f: unbound variable” (status 1), so systemd marked every hourly run as failed even though the report was sent. A cleanup trap stayed active after it was done. It also no longer writes “curl: (22) … 404” to the log each hour when the portal does not sign agent updates. Both were found with the new agent log.
- **Agent v11 (Linux):** the hardening checks for automatic security updates, firewall and disk encryption could fail at random even when the setting was on, so findings like “Automatic security updates are off” were resolved and reopened again and again. The agent now reads the whole command output before it checks it. Agents update themselves; re-sign the agents first if signing is on.
- **Starlink panel:** the text in the panel on the FortiGate card is no longer green when everything is OK – only the status pill is.
- **Tidy-up:** removed code and styles left over from the old FortiGate card, Starlink panel and Security overview, and merged the 1.20 style changes into the rest of the stylesheet (about 8 % smaller, same look). The README is updated (English page names, current agent version, new files, test data, shorter upgrade notes).

## 1.20.0 – 2026-12-16

- **New look – “Obsidian Slate”:** a calmer dark and light theme with frosted cards, hairline borders, a soft indigo/cyan glow at the top, gently tinted KPI tiles (green, red, amber, cyan), thinner glowing CPU/memory rings and more room in cards and link rows.
- **Smoother charts:** all curves (FortiGate details, front-page traffic, sparklines, Security trend) are drawn as smooth curves that never dip below zero, with dashed guide lines and soft gradient fills. Long periods are averaged so the lines are calm. The front-page traffic graph shows the current in/out values as small pills at the end of the curves.
- **Time cursor:** a clear cyan line with a dot on each series and a clean value box, synchronised across all charts in a dialog.
- **FortiGate card:** large CPU/RAM rings with the label inside, a row with IPsec, best SD-WAN latency and sessions, a larger WAN traffic graph with a time axis and in/out pills, and one chip per WAN link with speed and latency.
- **Starlink telemetry on the card:** status, ping, obstruction, down/up, GPS satellites, failover status of the other WAN links and a small globe sky map.
- **Starlink sky map as a globe:** the details show the sky as a glowing globe with elevation rings (15°–75°), a compass, glowing red obstruction areas with a label (direction, share and elevation), and a green dot for where the dish points. Below it: GPS satellites, azimuth, elevation and the share of clear sky. The Starlink API does not report where the satellites are, so no satellites are drawn – everything shown is real data from the dish.
- **FortiGate details:** status pill in the title, small curves in the key-figure cards, Starlink charts on the left with the globe on the right, and a status line at the bottom.
- **Front page:** sentence-case widget titles, UniFi sites as boxed rows with a status (“Healthy” / “1 offline”), and link groups as a table with an outlined category tag, host/IP, a latency pill and the protocol.
- **Security overview:** a “Security posture” card with the grade ring, CISA KEV pill, asset coverage and when the findings were last evaluated; subtitles on the cards; “Fix first” rows with an icon and a short action; open findings per source with an icon, bar, share and median time to resolve per source; severity tiles with no findings stay neutral.
- **Monitor:** rounded uptime bars with clearer hatching for maintenance.

## 1.19.0 – 2026-12-16

- **End of life from endoflife.date:** support dates are fetched weekly for the operating systems the agents report (Ubuntu, Debian, RHEL, Rocky, Alma, Windows, Windows Server) and for the FortiOS branch on each FortiGate. Support ended = high, ends within 90 days = medium, within 180 days = low. Ubuntu findings also say when Ubuntu Pro (ESM) ends. Without data the built-in table is used as before. Under Security → Settings → Vendor vulnerabilities.
- **Who made the change:** with nginx basic auth, the user name is logged next to the IP in the System log, on accepted findings and in each finding's history (accepted, reopened, note, owner).

## 1.18.0 – 2026-12-16

- **Uptime bars in Monitor:** one bar per half hour for the last 24 hours, or per 6 hours for the last 14 days, per service – green up, yellow failed checks, red down, grey unreachable, striped maintenance. Patterns like “drops out every night at 03:00” are visible at a glance. Hover a bar for the time and uptime. The percentage leaves out failures during maintenance. Switch with **24 h / 14 d** in the column header.
- **UniFi history per site:** click a site on the front page for clients (average and peak) and devices online/offline over 24 hours, 7 days or 30 days, plus all devices with status and firmware. A point is saved every 5 minutes and kept for 30 days.
- **Synchronised time cursor:** in the FortiGate, UniFi and Monitor details, hovering one chart shows the same moment and its values in all the charts – see at once whether a traffic peak matched CPU, a VPN drop or Starlink.
- **Security overview:** the 90-day trend is stacked by severity, and a new card shows the median time to resolve findings (per severity, red when it is over the deadline) and open findings per source.

## 1.17.2 – 2026-12-16

- **FortiGate and UniFi are collected in parallel.** Each firewall and each UniFi controller is read in its own process (up to 8 firewalls and 6 controllers at a time), so a few devices that do not answer no longer use up the minute for the others. A firewall that takes more than 48 seconds is stopped and logged.
- **Faster clean-up of monitoring history:** a new database index makes the hourly clean-up instant instead of reading the whole table. Added automatically.
- **Choose how often FortiOS is checked against NVD:** every 6, 12, 24 or 48 hours under Security → Settings → Vendor vulnerabilities. After a failed lookup it tries again after an hour.

## 1.17.1 – 2026-12-16

- **Full backup from Admin → Data works under PHP-FPM.** It was built in `/tmp`, which PHP-FPM is not allowed to use, so the download failed. It is now built in `tmp/` inside the data folder.
- **Encrypted backups no longer run out of memory.** Encryption is streamed in 1 MiB pieces instead of reading the whole file into memory, so large backups work within PHP-FPM's 64 MB limit. The file format is unchanged and still opens with `openssl`.
- **Smaller backups:** the MAC vendor list (`oui.csv`, ~4 MB) is left out – it is downloaded again by `install.sh`, and `--restore` keeps the one already on the server.
- Removed a call that is deprecated in PHP 8.5.

## 1.17.0 – 2026-12-16

- **Full backup.** Admin → Data → Full backup downloads the whole data folder – links, settings, DNS/FortiGate/monitoring/agent setup, the database and history – as one file, optionally encrypted with a passphrase (AES-256, can also be opened with `openssl`).
  - A daily backup timer keeps the last 14 copies in `/var/backups/linkportal` (encrypted with `--backup-pass-file`). List, download and **Back up now** in Admin → Data.
  - `sudo ./install.sh --restore FILE` restores a backup and keeps the old data folder next to it.
- **SQLite database.** Findings, devices, security events and monitoring history moved from JSON files to `linkportal.db`. Faster with many findings, and safe when timers and the web server write at the same time. The JSON files are imported once and left untouched, so going back to 1.16 still works.
- **FortiOS vulnerabilities.** Once a day all FortiOS CVEs are fetched from NVD with their affected version ranges, and the portal checks them against the FortiOS version on each FortiGate (from SNMP) – only CVEs whose range includes the running version count. Each CVE becomes a finding on the firewall with Fortinet's severity, the FG-IR advisory link, KEV/EPSS and deadlines. Optional NVD API key under Security → Settings → Vendor vulnerabilities.
- **UniFi.** Add UniFi controllers (UniFi OS consoles or self-hosted/HostiFi) with an API key under the new **Admin → UniFi** tab. Read-only, the key is stored only on the server.
  - **Front page:** a card per controller with devices online, offline devices, clients and firmware updates, and a row per site. Click a site to open it in Monitor.
  - **Monitoring:** every device (or only gateways and switches) becomes a check, grouped by site, with notifications when something goes offline. Devices behind a gateway that is down are shown as Unreachable. Maintenance windows cover them with `unifi` or the site name. Status comes from the controller, so it works behind NAT too.
  - **Security:** devices show up under Devices, and an available firmware update becomes a finding.
  - Read every 2 minutes by the new `linkportal-unifi.timer`.
- **Monitoring: dependencies.** A check can depend on another one (by default the ping check for the same host). When the parent is down, the check is shown as **Unreachable** and does not notify – one alert for the firewall instead of one for everything behind it.
- **Monitoring: maintenance windows.** One-off or weekly windows (also across midnight) for everything or for chosen hosts, IPs, networks or devices. Checks keep running, but no notifications are sent; a single “Still down” arrives if something is still down when the window ends. **MAINT** is shown on the front page.
- **Tidier forms in Admin and Security:** fields line up in fixed columns instead of leaving gaps and wrapping, checkboxes with long text align properly, buttons in tables are in the same order and line up, and tables no longer run into the content below them.
- **E-mail notifications (SMTP)** for both Security and monitoring, alongside or instead of the webhook. STARTTLS or TLS, with a test button. The password is stored only on the server.

## 1.16.0 – 2026-12-16

- **Signed agent updates (agent v9).** Sign the agent scripts with `./bin/sign-agent.sh` on a trusted machine – the private key never touches the portal. Agents then only install updates signed with your key, so a compromised portal or repository cannot push code to the machines.
  - The install commands under Add agent check the key fingerprint and the signature before anything runs, and pin the key.
  - Agents installed earlier pin the key themselves at the next hourly report.
  - If the signatures do not match the scripts, the portal stops offering updates and says so in Security → Agents and in install.sh.
  - A refused update is reported by the agent and shown on its detail page and in the system log.
- **Fix:** if the CVE lookup (OSV) fails, the CVE findings from the last successful lookup are kept for packages with the same version. Before, they were marked resolved and then reopened at the next report, with false events and notifications.

## 1.15.0 – 2026-12-16

- **Security is now in English – the whole portal is English only.** All tabs (Overview, Findings, Devices, Network scan, Agents, Report, Settings), help texts, filters, the report, CSV export, notifications to Teams/Slack and the messages from the scanner and the hourly job.
  - Finding titles and fixes are generated in English. After the upgrade, the agent findings are recomputed once from the stored reports, so they switch to English right away; network scan findings follow at the next sync.
  - History that is already stored (events, old resolved findings, notes) keeps the text it was written with.
- **Agent v8** (Linux and Windows): all output, `--status`, errors and the hardening details are in English. Agents update themselves within a couple of minutes.
- `--status` now shows `Next`, `Last run`, `Last report`, `Last step`, `Last error` and `Contact now` – see Troubleshooting in the README.

## 1.14.0 – 2026-12-15

- **Admin is now in English – and only English.** All tabs: Texts, Settings, Data, DNS, FortiGate, Monitoring, System log and What's new, including the login page, help texts, confirmations and all messages after saving.
  - Error messages from DNS, FortiGate/Starlink and monitoring setup are in English too.
  - The system log shows sources, levels and admin actions in English. Lines already logged keep the text they were written with.
- Shared table tools (sorting, the filter field and the Copy buttons) are now in English everywhere, also on the Security page.
- This page (What's new) is now in English.

## 1.13.0 – 2026-12-15

- **The front page is now in English – and only English.** Links, Monitor and Tools with all widgets, tools, dialogs, quick search (⌘K), FortiGate cards and details, Starlink and the monitoring dialog.
  - Numbers and dates are shown in English (dot as decimal separator, “h” for hours).
  - Error messages from the tools (port scanner, ping, DNS, e-mail and SSL check) are in English too.
  - New events from monitoring and FortiGate/Starlink are written in English. Older events keep the text they were stored with.
- The default texts under Admin → Texts are now English. Custom texts you saved earlier still win – clear the field to get English.

## 1.12.0 – 2026-12-15

- **Tools combined:** Calculators and Diff now live under **Tools**, so the top menu is Links · Monitor · Tools.
  - The tools are in a menu on the left, grouped as Network, Calculators, E-mail and certificates, and Other. Each tool has a short description.
  - **“Find tool …”** filters the menu as you type, and Enter opens the first match.
  - On mobile the menu becomes a row you can scroll sideways.
- Old links and bookmarks (`#calc/vlsm`, `#diff`) still work and open the right tool. Quick search (⌘K) goes there too.
- Group names and descriptions can be changed under Admin → Texts.

## 1.11.0 – 2026-12-15

- **Sorting and filtering in Security:** click a column heading to sort. Findings, devices, network scan hosts, agents, users, updates, packages and the checks under Admin → Monitoring can be sorted. IP addresses sort as numbers and dates by time. Longer lists also have a search field right above the table that filters as you type.
- **Devices can be filtered** by with or without agent, seen in scans only, with or without open findings, lowest severity, site and customer.
- **Tidier layout:** the severity column is narrow everywhere, so the text sits right next to it. The report figures are on one row, and there is more space below tables.
- **Fix:** the agent page said a v4 agent “cannot Check now or update itself”. That message only applies to v1. Newer agents are told they update themselves instead.
- Small fixes: singular “1 security update”, and “0” instead of “−0” in the report.

## 1.10.4 – 2026-12-15

- **Documentation reviewed:** the file overview, Monitor, the timers the script sets up, and a new, extended section on troubleshooting agents. It has a table of what `--status` shows and what to do, how to clean up a hung agent, and how to install the newest agent by hand.
- **Fix:** “Run all now” under Admin → Monitoring wrongly reported “no ping reply”. Ping did not work from the web server, only from the timer. It now pings from there too.

## 1.10.3 – 2026-12-15

- **Fix (agent v7, Linux):** commands the agent starts no longer inherit its lock. Before, a hung command (e.g. apt-get) could hold the lock after the agent itself had stopped, and every new run answered “already running”. If the lock is stuck for more than 30 minutes, the agent takes it over itself.

## 1.10.2 – 2026-12-15

- **Fix (agent v6, Linux):** all commands the agent uses to collect data now run with a timeout: apt, dpkg, rpm, ss, getent, ufw/nft/iptables, sshd, df, hostname and lsblk. One hung command (apt lock after a reboot, network disk, LDAP or DNS) can no longer stop the whole agent.
- `--run` in a terminal shows each step, and `--status` shows where the agent last was.
- If another run is already active, the agent says which step it is on and how to stop it.

## 1.10.1 – 2026-12-15

- **Fix (agent v5, Linux):** when the agent updated itself, it could hang for good. It ran `systemctl enable --now` on its own timer from inside the service, and so waited for itself. The timer then showed `Trigger: n/a`, and `--run` answered “already running”. The timer is now set up in the background, and systemctl calls have timeouts.

## 1.10.0 – 2026-12-15

- **Fix for agents that went “missing” after a reboot (Linux, agent v4):**
  - The timer now fires on the clock every minute (`OnCalendar`) and 45 seconds after boot, instead of counting from the previous run. So it always starts again after a reboot.
  - The agent checks that its timer is enabled, and re-enables it when needed.
  - The installation tells you if the timer cannot be enabled.
- **Heartbeat every minute:** the agent reports its version, when the machine booted, the last report and the last error.
  - An agent counts as “online” when the portal has heard from it in the last 10 minutes. Before, it was the last report within 3 hours.
  - The system log shows reboots, errors the agent reports and when contact comes back.
- **Troubleshooting:** `sudo linkportal-agent --status` shows the timer, last report, last error and tests contact with the portal. The agent detail page shows errors and when the portal last heard from it.
- Agents update themselves to v4. The Windows agent sends heartbeats too.

## 1.9.1 – 2026-12-15

- **Fix:** all links are now monitored, including those with hostnames (e.g. `https://www.google.com` or `https://nas.bakke.lan`). Before, only links with an IP address were included, so new links and external services did not show up in Monitor.
- A new link shows up in Monitor right away (“Pending”) and gets its first result within a minute.
- Admin → Monitoring shows the error message right below checks that are down.

## 1.9.0 – 2026-12-15

- **Monitor is now real monitoring from the server**: the checks run every minute from `linkportal-mon.timer`, even when nobody has the page open. They are kept for 14 days.
- **Pick services from the network scan** (Admin → Monitoring): the portal suggests ping for the host, HTTP/HTTPS for web ports and TCP for the rest. Tick and press “Monitor selected”. “Monitor →” in the network scan and on devices goes straight there.
- Types: ping, TCP port, HTTP and HTTPS. For HTTPS, certificate expiry is checked too (warning 14 days before). Interval 30 s–5 min, and custom checks can be added by hand.
- The Monitor tab groups by device, with status, response time, sparkline, uptime 24 h and 7 d, and how long the status has lasted. Click a row for a chart of response time and availability (1 h–7 d) and events.
- Links are monitored automatically as before, and can be turned off one by one.
- Instant notification when something goes down or comes back up, to the same webhook as Security. The changes also go to the system log (source “Monitoring”).

## 1.8.0 – 2026-12-15

- **Self-signed certificate**: `install.sh --tls selfsigned` creates a CA for the portal (name-constrained to the portal's names and IPs) and a server certificate that renews automatically. Extra names and IPs with `--tls-san`.
- **Agents require HTTPS**: they refuse `http://` without `--allow-http`. With a self-signed portal, the install commands check the CA fingerprint and use the CA to verify the certificate, so `--insecure` is not needed.
- “Add agent” shows a red warning when the portal has no HTTPS, and the commands have a Copy button.
- The agent list and overview show agents that report unencrypted or without certificate checks. Agents update themselves to v3, which reports this.

## 1.7.0 – 2026-12-14

- **System log** (Admin → System log): changes made in admin and Security, and messages from the jobs that run by themselves: network scans, agent reports and rejected agents, FortiGate events (SD-WAN, VPN, HA, Starlink), Security sync and notifications, and installs and upgrades. Filter by source, level and text. New lines appear by themselves (Live). Lines are kept for 30 days.
- **Help**: small **?** buttons with an explanation next to buttons and options that are not self-explanatory.
- **Tidier Security**: Overview and Settings have fixed columns without gaps, and customers and sites are shown as lists and a table with inline editing.
- **What's new**: this page. A dot in the menu shows that something new has arrived since your last visit.

## 1.6.0 – 2026-12-14

- **Security** is now a separate page with the tabs Overview, Findings, Devices, Network scan, Agents, Report and Settings.
- One shared list of findings from all sources. Each finding has a status (open, accepted or resolved), history, owner and note.
- Acceptance with reason and duration. When the acceptance expires, the finding opens again.
- Deadlines per severity, CISA KEV (actively exploited vulnerabilities), EPSS, risk score and a security score A–E with trend.
- Devices are merged across scans and agents. The network scan shows whether an IP has an agent, and machines without an agent are flagged.
- Notifications to Teams, Slack or as JSON, customers and sites, a print-friendly report, CSV export and scan comparison.
- Ready for more sources (e.g. UniFi) in `sources/`.

## 1.5.0 – 2026-12-13

- **Agents** for Linux and Windows: packages and known CVEs, updates, hardening, users and ports. “Check now” and automatic agent updates.
- Allowed networks for agents can be changed in the GUI.
- **FortiGate**: click a firewall for details and 7 days of history, SD-WAN health checks and Starlink telemetry.
- Network scan: live status, stop button, choice of scope and estimated time.
- Front page widgets can be resized in width and height.

## 1.4.0 – 2026-12-13

- The front page is built from widgets: move, change width, compact view and hide.

## 1.3.0 – 2026-12-13

- **Vulnerability scanner** (nmap + Nuclei) with schedule, findings and acceptance.
- Live FortiGate data via SNMPv3 on the front page.

## 1.2.0 – 2026-12-09

- New design (NOC Obsidian Glass), quick search (⌘K) and a number of improvements after review.

## 1.1.0 – 2026-12-04

- **Internal DNS** (optional): PowerDNS for VPN clients, with zones and A/CNAME records from admin.

## 1.0.0 – 2026-12-04

- Link Portal with links, monitor, calculators, network tools and config diff, lock, admin panel and `install.sh`.
