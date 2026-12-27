#!/usr/bin/env bash
# Link Portal – installasjon og oppdatering
# For Ubuntu (laget for 26.04) / Debian med nginx installert fra apt.
# Ingen cron-jobber: backup tas av appen ved hver endring, certbot fornyer selv,
# og MAC-produsentlisten oppdateres når skriptet kjøres (eller fra Admin → Data).
# Laget for å kunne kjøres på en server med andre nettsteder og PHP-apper:
# skriptet sjekker konflikter først, viser en plan og endrer ingenting før du bekrefter.
#
#   sudo ./install.sh --check        # kun kontroller + plan, endrer ingenting
#   sudo ./install.sh                # installer (spør om det som trengs)
#   sudo ./install.sh                # senere: oppdater med lagrede valg
#   sudo ./install.sh --help
set -Eeuo pipefail
umask 022

# ---------- Faste navn og stier ----------
readonly MARKER="Administreres av Link Portal install.sh"
readonly APP_USER=linkportal
readonly APP_DIR=/var/www/linkportal
readonly DATA_DIR=/var/lib/linkportal
readonly LOG_DIR=/var/log/linkportal
readonly ACME_DIR=/var/www/letsencrypt
readonly CONF_DIR=/etc/linkportal
readonly CONF_FILE=$CONF_DIR/install.conf
readonly HTPASSWD=/etc/nginx/linkportal.htpasswd
readonly NGINX_SITE=/etc/nginx/sites-available/linkportal
readonly NGINX_LINK=/etc/nginx/sites-enabled/linkportal
readonly LOGROTATE=/etc/logrotate.d/linkportal
readonly FPM_SOCK=/run/php/linkportal.sock
readonly WAIT_SOCK=/run/linkportal-wait/wait.sock
readonly SETTINGS=$DATA_DIR/settings.json
readonly LINKS=$DATA_DIR/links.json
readonly OUI=$DATA_DIR/oui.csv
readonly OUI_URL=https://standards-oui.ieee.org/oui/oui.csv
SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly SRC_DIR
# Valgfrie filer: signerte agentoppdateringer (lages med bin/sign-agent.sh på en maskin du stoler på)
readonly OPT_FILES=(agent/signing-pub.pem agent/signing-pub.xml agent/linkportal-agent.sh.sig agent/linkportal-agent.ps1.sig)
readonly APP_FILES=(index.php api.php admin.php lib.php dns.php fortigate.php scanner.php config.php app.js theme.js style.css vendor/diff.min.js vendor/diff.LICENSE vendor/world.json bin/set-password.php bin/scan.php bin/fgt-collect.php agent.php agents.php vuln.php starlink.php agent/linkportal-agent.sh agent/linkportal-agent.ps1 security.php sec_core.php sources/net.php sources/agents.php views/sec-net.php views/sec-agents.php bin/sec-maint.php CHANGELOG.md monitor.php bin/mon-check.php backup.php bin/backup.php store.php mail.php fgt_vulns.php sources/fortinet.php unifi.php sources/unifi.php bin/unifi-collect.php meraki.php sources/meraki.php bin/meraki-collect.php snmphost.php sources/snmphost.php bin/snmp-collect.php fleet.php search.php eol.php status.php bin/status-collect.php views/adm-status.php views/adm-notify.php incidents.php attention.php tlspin.php push.php offsite.php bin/offsite.php webcheck.php webserver.php sources/web.php views/sec-web.php agent_pull.php bin/agent-pull.php agent_live.php bin/agent-wait.php agent_auto.php agent_health.php agent_docker.php agent_changes.php agent_actions.php agent_diag.php webtraffic.php geoip.php views/agent-ops.php views/sec-traffic.php manifest.webmanifest icons/icon-180.png icons/icon-192.png icons/icon-512.png)
# Navn vi bruker i nginx sin felles http-kontekst – må ikke finnes fra før
readonly NGINX_NAMES='linkportal_(post_key|post|admin|api|ssl|noquery|from_proxy|https)'

# Reserveliste hvis Cloudflare sine IP-lister ikke kan hentes (https://www.cloudflare.com/ips/)
readonly CF_FALLBACK="173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32"

# ---------- Valg (flagg, spørsmål eller lagret i $CONF_FILE) ----------
DOMAIN=""
TLS=""                 # letsencrypt | custom | selfsigned | none
TLS_SAN=""             # ekstra navn/IP-er i det selvsignerte sertifikatet
EMAIL=""
CERT="" KEY=""
PROXY=""               # none | cloudflare | other
TRUSTED_PROXIES=""     # for PROXY=other
ORIGIN_LOCK=yes        # bak proxy: avvis trafikk som ikke kommer fra proxyen
SITE_ALLOW=""
ADMIN_ALLOW=""
AGENT_ALLOW=""          # nett agentene kan rapportere fra (tom = som resten av nettstedet)
BASIC_AUTH=yes         # basic auth foran HELE siden (portalen har ingen egen innlogging)
BASIC_USER=admin
SITE_OPEN=no           # tillat siden uten basic auth og uten IP-begrensning (frarådes)
INSECURE_HTTP=no
PHPV=""
IMPORT_LINKS=""        # importer links.json fra gammel portal ved første installasjon
OUI_DOWNLOAD=yes
DNS=no                 # intern DNS-server (PowerDNS) for VPN-klienter
DNS_LISTEN=""          # IP-adresse(r) resolveren lytter på
DNS_ALLOW=""           # nett som får bruke DNS (VPN-pool, LAN)
DNS_FORWARD=""         # videresend øvrige oppslag hit (tom = slå opp selv)
DNS_ZONE=""            # første interne sone
SCANNER=no             # sårbarhetsskanner (nmap + Nuclei), nett velges i admin
BACKUP=yes             # daglig full backup av datamappa (linkportal-backup.timer)
BACKUP_DIR=/var/backups/linkportal
BACKUP_KEEP=14
BACKUP_PASS_FILE=""     # passfrase for krypterte automatiske backuper (kopieres til /etc/linkportal-backup.pass)
RESTORE=""             # --restore FIL: gjenopprett datamappa fra en full backup

CHECK_ONLY=no RECONFIGURE=no RESET_PASSWORDS=no ASSUME_YES=no UNINSTALL=no PURGE=no
INSTALLED=no
declare -A SET=()      # hvilke valg som er gitt som flagg (vinner over lagrede)
PLAN=() PKGS=() GENERATED=() WARNINGS=()
PROXY_CIDRS=""
HAVE_IPV6=yes
SSL_CERT="" SSL_KEY=""

# ---------- Utskrift ----------
if [[ -t 1 ]]; then B=$'\e[1m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' N=$'\e[0m'; else B= G= Y= R= N=; fi
step() { echo; echo "${B}==> $*${N}"; }
ok()   { echo "  ${G}✓${N} $*"; }
warn() { echo "  ${Y}!${N} $*"; WARNINGS+=("$*"); }
info() { echo "    $*"; }
die()  { echo; echo "${R}STOPP:${N} $*" >&2; exit 1; }
trap 'echo "${R}Uventet feil på linje $LINENO:${N} $BASH_COMMAND" >&2; exit 1' ERR
interactive() { [[ -t 0 ]]; }

usage() {
cat <<EOF
Bruk: sudo $0 [valg]

Generelt
  --check                  Kjør alle kontroller og vis plan – endrer ingenting
  -y, --yes                Ikke spør om bekreftelse (for automatisering)
  --reconfigure            Spør om innstillinger på nytt (ellers brukes lagrede)
  --reset-passwords        Sett nytt basic auth- og admin-passord
  --uninstall [--purge]    Fjern appen (--purge: også lenker/data, logger, systembruker)

Domene og SSL
  --domain NAVN            Domenet siden skal ligge på
  --tls letsencrypt        Sertifikat fra Let's Encrypt (standard)
  --tls selfsigned         Eget sertifikat laget av portalens egen CA (internt nett uten offentlig DNS).
                           Agentene sjekker sertifikatet mot CA-en; importer CA-en i nettleseren for grønn hengelås.
  --tls-san LISTE          Ekstra navn/IP-er i det selvsignerte sertifikatet (kommaseparert)
  --tls custom --cert F --key F
                           Eget sertifikat, f.eks. Cloudflare Origin Certificate eller wildcard
  --tls none               Ingen SSL på serveren (kun port 80) – for bruk bak Cloudflare/proxy
  --email ADRESSE          E-post til Let's Encrypt

Proxy foran serveren
  --proxy none             Ingen proxy (standard)
  --proxy cloudflare       Cloudflare-proxy: henter ekte klient-IP fra CF-Connecting-IP
  --proxy other --trusted-proxies LISTE
                           Annen reverse proxy / load balancer (X-Forwarded-For)
  --no-origin-lock         Tillat også trafikk direkte til serveren utenom proxyen (frarådes)

Tilgang (portalen har portskanner og ping fra serveren – den skal ikke stå åpen)
  --site-allow LISTE       Begrens HELE nettstedet til IP-nett, kommaseparert
  --no-basic-auth          Ingen basic auth foran siden (krever --site-allow)
  --basic-auth-user NAVN   Brukernavn for basic auth (standard: admin)
  --admin-allow LISTE      Begrens admin.php og security.php i tillegg til IP-nett
  --agent-allow LISTE      Slipp agentnett gjennom nginx til agent.php (trengs bare med --site-allow).
                           Hvilke nett som godtas, styres ellers i Security → Agents → Allowed networks.
                           Tom = samme regel som resten av nettstedet
  --site-open              Tillat siden uten basic auth og IP-begrensning (frarådes)
  --insecure-http          Tillat HTTP uten SSL og uten proxy (kun for test)

Data
  --import-links FIL       Importer links.json fra den gamle portalen (bare ved første installasjon,
                           eller når det ikke finnes lenker fra før)
  --no-oui                 Ikke last ned MAC-produsentlisten (IEEE OUI)

Backup (full backup av datamappa: lenker, innstillinger, Security, overvåking, FortiGate, DNS …)
  --backup-dir MAPPE       Mappe for daglige backuper (standard /var/backups/linkportal) – f.eks. en montert NAS
  --backup-keep N          Antall backuper som beholdes (standard 14)
  --backup-pass-file FIL   Krypter de automatiske backupene med passfrasen i FIL (kopieres til /etc/linkportal-backup.pass)
  --no-backup              Slå av de automatiske backupene
  --restore FIL            Gjenopprett datamappa fra en full backup (.tar.gz eller kryptert .tar.gz.enc).
                           Kryptert: spør om passfrasen, eller bruk --backup-pass-file FIL.
                           Datamappa du har, flyttes til $DATA_DIR.pre-restore-<tid> først.

Intern DNS (valgfritt – PowerDNS, soner og A/CNAME styres fra admin)
  --dns / --no-dns         Installer / fjern intern DNS-server
  --dns-listen LISTE       IP-adresse(r) DNS lytter på (må finnes på serveren)
  --dns-allow LISTE        Nett som får bruke DNS, f.eks. VPN-pool og LAN (påkrevd)
  --dns-forward LISTE      Videresend øvrige oppslag til disse (standard: slå opp selv)
  --dns-zone NAVN          Første interne sone, f.eks. intern.firma.no

Sårbarhetsskanner (valgfritt):
  --scanner / --no-scanner Installer / fjern skanner (nmap + Nuclei). Nett og tidsplan velges i admin.

Lagrede valg: $CONF_FILE
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --check)            CHECK_ONLY=yes ;;
            -y|--yes)           ASSUME_YES=yes ;;
            --reconfigure)      RECONFIGURE=yes ;;
            --reset-passwords)  RESET_PASSWORDS=yes ;;
            --uninstall)        UNINSTALL=yes ;;
            --purge)            PURGE=yes ;;
            --domain)           DOMAIN=${2:?}; SET[DOMAIN]=1; shift ;;
            --tls)              TLS=${2:?}; SET[TLS]=1; shift ;;
            --email)            EMAIL=${2:?}; SET[EMAIL]=1; shift ;;
            --tls-san)          TLS_SAN=${2-}; SET[TLS_SAN]=1; shift ;;
            --cert)             CERT=${2:?}; SET[CERT]=1; shift ;;
            --key)              KEY=${2:?}; SET[KEY]=1; shift ;;
            --proxy)            PROXY=${2:?}; SET[PROXY]=1; shift ;;
            --trusted-proxies)  TRUSTED_PROXIES=${2:?}; SET[TRUSTED_PROXIES]=1; shift ;;
            --no-origin-lock)   ORIGIN_LOCK=no; SET[ORIGIN_LOCK]=1 ;;
            --site-allow)       SITE_ALLOW=${2-}; SET[SITE_ALLOW]=1; shift ;;
            --admin-allow)      ADMIN_ALLOW=${2-}; SET[ADMIN_ALLOW]=1; shift ;;
            --agent-allow)      AGENT_ALLOW=${2-}; SET[AGENT_ALLOW]=1; shift ;;
            --no-basic-auth)    BASIC_AUTH=no; SET[BASIC_AUTH]=1 ;;
            --basic-auth-user)  BASIC_USER=${2:?}; SET[BASIC_USER]=1; shift ;;
            --site-open)        SITE_OPEN=yes; SET[SITE_OPEN]=1 ;;
            --import-links)     IMPORT_LINKS=${2:?}; shift ;;
            --no-oui)           OUI_DOWNLOAD=no ;;
            --dns)              DNS=yes; SET[DNS]=1 ;;
            --no-dns)           DNS=no; SET[DNS]=1 ;;
            --dns-listen)       DNS_LISTEN=${2:?}; SET[DNS_LISTEN]=1; shift ;;
            --dns-allow)        DNS_ALLOW=${2:?}; SET[DNS_ALLOW]=1; shift ;;
            --dns-forward)      DNS_FORWARD=${2-}; SET[DNS_FORWARD]=1; shift ;;
            --dns-zone)         DNS_ZONE=${2-}; SET[DNS_ZONE]=1; shift ;;
            --scanner)          SCANNER=yes; SET[SCANNER]=1 ;;
            --backup-dir)       BACKUP_DIR=${2:?}; SET[BACKUP_DIR]=1; BACKUP=yes; SET[BACKUP]=1; shift ;;
            --backup-keep)      BACKUP_KEEP=${2:?}; SET[BACKUP_KEEP]=1; shift ;;
            --backup-pass-file) BACKUP_PASS_FILE=${2:?}; shift ;;
            --no-backup)        BACKUP=no; SET[BACKUP]=1 ;;
            --restore)          RESTORE=${2:?}; shift ;;
            --no-scanner)       SCANNER=no; SET[SCANNER]=1 ;;
            --insecure-http)    INSECURE_HTTP=yes; SET[INSECURE_HTTP]=1 ;;
            -h|--help)          usage; exit 0 ;;
            *) die "ukjent valg: $1 (se --help)" ;;
        esac
        shift
    done
    if [[ -n $CERT && -z $TLS ]]; then TLS=custom; SET[TLS]=1; fi
    return 0
}

# ---------- Små hjelpere ----------
gen_pw()       { local s; s=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9'); printf '%s' "${s:0:20}"; }
pkg_installed(){ local st; st=$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true); [[ $st == *'install ok installed'* ]]; }
has_marker()   { [[ -f $1 ]] && grep -q "$MARKER" "$1"; }
nginx_version(){ local v; v=$(nginx -v 2>&1 || true); [[ $v =~ ([0-9]+\.[0-9]+\.[0-9]+) ]] && echo "${BASH_REMATCH[1]}"; return 0; }
version_ge()   { local x; x=$(printf '%s\n' "$2" "$1" | sort -V); [[ ${x%%$'\n'*} == "$2" ]]; }
plan()         { PLAN+=("$*"); }
csv_items()    { local IFS=','; local -a a; read -ra a <<<"$1"; local x; for x in "${a[@]}"; do x=${x// /}; [[ -n $x ]] && echo "$x"; done; return 0; }

valid_domain() { [[ $1 =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]]; }
valid_cidr()   {
    local ip=${1%/*} pfx=""; [[ $1 == */* ]] && pfx=${1#*/}
    if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        local o; for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
        [[ -z $pfx ]] || { [[ $pfx =~ ^[0-9]{1,2}$ ]] && (( 10#$pfx <= 32 )); }
    elif [[ $ip =~ ^[0-9A-Fa-f:]+$ && $ip == *:* ]]; then
        [[ -z $pfx ]] || { [[ $pfx =~ ^[0-9]{1,3}$ ]] && (( 10#$pfx <= 128 )); }
    else return 1; fi
}
valid_cidr_list() { local x; while read -r x; do [[ -z $x ]] || valid_cidr "$x" || return 1; done < <(csv_items "$1"); return 0; }

ask() { # ask VAR "Spørsmål" [standard]
    local __v=$1 __q=$2 __def=${3-} __ans=""
    if ! interactive; then printf -v "$__v" '%s' "$__def"; return 0; fi
    read -rp "  $__q${__def:+ [$__def]}: " __ans || true
    printf -v "$__v" '%s' "${__ans:-$__def}"
}
ask_choice() { # ask_choice VAR "Spørsmål" standard valg1 valg2 ...
    local __cv=$1 q=$2 def=$3; shift 3; local reply="" c
    while true; do
        ask reply "$q ($(IFS=/; echo "$*"))" "$def"
        for c in "$@"; do [[ $reply == "$c" ]] && { printf -v "$__cv" '%s' "$c"; return 0; }; done
        interactive || die "ugyldig svar: $reply"
        echo "    Svar en av: $*"
    done
}
ask_yn() { local yn=""; ask yn "$1 (j/n)" "$2"; [[ $yn =~ ^[jJyY] ]]; }
ask_secret() { # resultat i $SECRET
    local label=$1 a b
    if ! interactive; then SECRET=$(gen_pw); remember_generated "$label"; return 0; fi
    while true; do
        read -rsp "  $label (minst 12 tegn, tom = generer): " a; echo
        if [[ -z $a ]]; then SECRET=$(gen_pw); remember_generated "$label"; return 0; fi
        (( ${#a} >= 12 )) || { echo "    For kort."; continue; }
        read -rsp "  Gjenta: " b; echo
        [[ $a == "$b" ]] && { SECRET=$a; return 0; }
        echo "    Passordene er ikke like."
    done
}
remember_generated() {
    GENERATED+=("$1: $SECRET")
    echo "  ${Y}Generert${N} $1: ${B}$SECRET${N}  ← lagre i passordhvelvet nå"
}
confirm() {
    [[ $ASSUME_YES == yes ]] && return 0
    interactive || die "ikke-interaktiv kjøring krever --yes (kjør gjerne --check først)"
    local ans=""; read -rp "  $1 (j/N): " ans || true
    [[ $ans =~ ^[jJyY] ]]
}

# ---------- Lagrede valg ----------
readonly SAVED_VARS=(DOMAIN TLS TLS_SAN EMAIL CERT KEY PROXY TRUSTED_PROXIES ORIGIN_LOCK SITE_ALLOW ADMIN_ALLOW AGENT_ALLOW BASIC_AUTH BASIC_USER SITE_OPEN INSECURE_HTTP PHPV DNS DNS_LISTEN DNS_ALLOW DNS_FORWARD DNS_ZONE SCANNER BACKUP BACKUP_DIR BACKUP_KEEP)
load_conf() {
    [[ -f $CONF_FILE ]] || return 0
    INSTALLED=yes
    local line k v
    # Leses som data (ikke 'source'), kun kjente nøkler
    while IFS= read -r line; do
        [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || continue
        k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
        [[ " ${SAVED_VARS[*]} " == *" $k "* ]] || continue
        [[ -n ${SET[$k]+x} ]] && continue                     # flagg vinner
        if [[ $RECONFIGURE == yes && $k != PHPV ]]; then      # brukes som forslag ved spørsmål
            v=${v#\'}; v=${v%\'}; printf -v "$k" '%s' "$v"; continue
        fi
        v=${v#\'}; v=${v%\'}
        printf -v "$k" '%s' "$v"
    done <"$CONF_FILE"
    return 0
}
save_conf() {
    install -d -o root -g root -m 700 "$CONF_DIR"
    local tmp v; tmp=$(mktemp "$CONF_DIR/.install.conf.XXXXXX")
    {
        echo "# $MARKER – $(date -Is)"
        for v in "${SAVED_VARS[@]}"; do printf "%s='%s'\n" "$v" "${!v//\'/}"; done
    } >"$tmp"
    chmod 600 "$tmp"; mv "$tmp" "$CONF_FILE"
}

# ============================================================
#  1. KONTROLLER (endrer ingenting)
# ============================================================
check_system() {
    step "System"
    local id="" pretty=""
    if [[ -r /etc/os-release ]]; then id=$(. /etc/os-release; echo "${ID:-}"); pretty=$(. /etc/os-release; echo "${PRETTY_NAME:-}"); fi
    case $id in
        ubuntu|debian) ok "$pretty" ;;
        *) die "laget for Ubuntu/Debian – fant ${pretty:-ukjent OS}" ;;
    esac
    command -v systemctl >/dev/null || die "systemd mangler"
    local f cmd
    for f in "${APP_FILES[@]}" deploy/php-fpm-linkportal.conf deploy/logrotate-linkportal; do
        [[ -f $SRC_DIR/$f ]] || die "finner ikke $f – kjør skriptet fra en klon av repoet"
    done
    for cmd in openssl ss dpkg-query runuser; do command -v "$cmd" >/dev/null || die "mangler kommando: $cmd"; done
    [[ -f /proc/net/if_inet6 ]] || { HAVE_IPV6=no; warn "IPv6 er av på serveren – lytter kun på IPv4"; }
    ok "nødvendige verktøy finnes"
}

check_nginx() {
    step "nginx"
    command -v nginx >/dev/null || die "nginx er ikke installert. Installer først: sudo apt install nginx"
    local p found=no
    for p in nginx nginx-core nginx-full nginx-light nginx-extras; do pkg_installed "$p" && found=yes; done
    [[ $found == yes ]] || die "nginx ser ikke ut til å være installert fra apt"
    ok "nginx $(nginx_version) fra apt"
    [[ -f /etc/nginx/snippets/fastcgi-php.conf ]] || die "mangler /etc/nginx/snippets/fastcgi-php.conf"
    [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]] || die "mangler /etc/nginx/sites-available eller sites-enabled"

    # Eksisterende oppsett må være gyldig FØR vi rører noe
    if ! nginx -t >/dev/null 2>&1; then
        nginx -t 2>&1 | sed 's/^/    /' || true
        die "nåværende nginx-oppsett feiler 'nginx -t'. Rett dette først – skriptet endrer ikke et ødelagt oppsett."
    fi
    ok "eksisterende nginx-oppsett er gyldig (nginx -t)"

    local dump others hits clash
    dump=$(nginx -T 2>/dev/null)
    grep -qE '^\s*include\s+/etc/nginx/sites-enabled/\*' <<<"$dump" \
        || die "nginx.conf inkluderer ikke /etc/nginx/sites-enabled/* – tilpasset oppsett, installer manuelt"

    # Alt fra andre filer enn vår egen
    others=$(awk -v a="$NGINX_SITE" -v b="$NGINX_LINK" '
        /^# configuration file /{ f=$4; sub(/:$/,"",f); skip=(f==a||f==b); next }
        !skip' <<<"$dump")

    # Samme server_name i et annet nettsted?
    hits=$(awk -v a="$NGINX_SITE" -v b="$NGINX_LINK" -v d="$DOMAIN" '
        /^# configuration file /{ f=$4; sub(/:$/,"",f); next }
        f!=a && f!=b { sub(/#.*/, ""); buf[f] = buf[f] " " $0 }      # uten kommentarer, hele filen samlet
        END {
            for (f in buf) {
                t = buf[f]; gsub(/[{}]/, ";", t)                     # også én-linjes server { … }
                n = split(t, st, ";")
                for (j = 1; j <= n; j++) {
                    m = split(st[j], w, /[ \t\r\n]+/); k = 1; while (k <= m && w[k] == "") k++
                    if (w[k] != "server_name") continue
                    for (i = k + 1; i <= m; i++) if (tolower(w[i]) == tolower(d)) { print f; break }
                }
            }
        }' <<<"$dump" | sort -u)
    [[ -z $hits ]] || die "domenet $DOMAIN brukes allerede av et annet nettsted i nginx:
$(sed 's/^/      /' <<<"$hits")"
    ok "ingen andre nettsteder bruker $DOMAIN"

    # Navnekollisjoner i den felles http-konteksten
    clash=$(grep -oE "\b${NGINX_NAMES}\b" <<<"$others" | sort -u | tr '\n' ' ' || true)
    [[ -z $clash ]] || die "nginx-navn som skriptet bruker finnes allerede i annen konfig: $clash"
    ok "ingen kollisjon med zone-/variabelnavn i andre nettsteder"

    # Våre egne filer – finnes de uten å være laget av oss?
    if [[ -e $NGINX_SITE ]] && ! has_marker "$NGINX_SITE"; then die "$NGINX_SITE finnes og er ikke laget av dette skriptet"; fi
    if [[ -L $NGINX_LINK && $(readlink -f "$NGINX_LINK") != "$NGINX_SITE" ]]; then die "$NGINX_LINK peker et annet sted"; fi
    if [[ -e $NGINX_LINK && ! -L $NGINX_LINK ]]; then die "$NGINX_LINK finnes og er ikke en symlink fra dette skriptet"; fi
    if [[ -e $HTPASSWD && $INSTALLED == no ]]; then die "$HTPASSWD finnes allerede (ikke fra dette skriptet)"; fi
    ok "nginx-filene til Link Portal er ledige eller våre egne"

    if [[ $TLS != none ]] && ! grep -qE 'listen[^;]*443[^;]*default_server' <<<"$others"; then
        warn "ingen annen server er default_server på 443 – HTTPS-forespørsler med ukjent vertsnavn kan havne på Link Portal"
    fi
    return 0
}

check_ports() {
    step "Porter"
    local p line bad="" ports="80"
    [[ $TLS != none ]] && ports="80 443"
    for p in $ports; do
        while IFS= read -r line || [[ -n $line ]]; do
            [[ -z $line || $line == *'"nginx"'* ]] && continue
            bad+="      port $p: $line"$'\n'
        done < <(ss -H -ltnp "sport = :$p" 2>/dev/null || true)
    done
    [[ -z $bad ]] || die "andre programmer enn nginx lytter på web-portene:
$bad      Stopp/flytt dem først (f.eks. apache2)."
    ok "port ${ports// //} er ledig eller brukt av nginx"
}

check_php() {
    step "PHP"
    local -a fpmv=() cand=()
    local d v f clash="" cli
    for d in /etc/php/*/fpm; do [[ -d $d ]] && fpmv+=("$(basename "$(dirname "$d")")"); done
    if (( ${#fpmv[@]} )); then
        mapfile -t fpmv < <(printf '%s\n' "${fpmv[@]}" | sort -V)
        ok "PHP-FPM finnes fra før: ${fpmv[*]} (andre pooler og php.ini endres ikke)"
    fi

    if [[ -n $PHPV && -d /etc/php/$PHPV/fpm ]]; then
        ok "bruker PHP $PHPV (fra forrige installasjon)"
    elif (( ${#fpmv[@]} )); then
        for v in "${fpmv[@]}"; do version_ge "$v" 8.1 && cand+=("$v"); done
        (( ${#cand[@]} )) || die "installert PHP-FPM (${fpmv[*]}) er eldre enn 8.1. Installer php8.1-fpm eller nyere ved siden av."
        cli=$(php -r 'echo PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;' 2>/dev/null || true)
        PHPV=${cand[-1]}
        for v in "${cand[@]}"; do [[ $v == "$cli" ]] && PHPV=$v; done
        ok "bruker eksisterende PHP $PHPV med egen pool"
    else
        PHPV=""
        PKGS+=(php-fpm php-curl php-snmp php-sqlite3)
        plan "installere php-fpm, php-curl, php-snmp og php-sqlite3 (distribusjonens standardversjon)"
    fi

    if [[ -n $PHPV ]]; then
        pkg_installed "php$PHPV-fpm" || die "php$PHPV-fpm er ikke installert fra apt (fant /etc/php/$PHPV/fpm)"
        if ! pkg_installed "php$PHPV-curl"; then
            PKGS+=("php$PHPV-curl")
            plan "installere php$PHPV-curl (blir tilgjengelig for alle PHP $PHPV-pooler, endrer ikke oppførselen deres)"
        fi
        [[ -x /usr/bin/php$PHPV ]] || { PKGS+=("php$PHPV-cli"); plan "installere php$PHPV-cli (trengs for å sette admin-passord)"; }
        if ! pkg_installed "php$PHPV-sqlite3"; then
            PKGS+=("php$PHPV-sqlite3")
            plan "installere php$PHPV-sqlite3 (databasen for funn, hendelser og overvåkingshistorikk)"
        fi
        if ! pkg_installed "php$PHPV-snmp"; then
            PKGS+=("php$PHPV-snmp")
            plan "installere php$PHPV-snmp (FortiGate-data via SNMPv3; blir tilgjengelig for alle PHP $PHPV-pooler, endrer ikke oppførselen deres)"
        fi
        if ! "php-fpm$PHPV" -t >/dev/null 2>&1; then
            "php-fpm$PHPV" -t 2>&1 | sed 's/^/    /' || true
            die "nåværende PHP $PHPV-FPM-oppsett feiler 'php-fpm$PHPV -t'. Rett dette først."
        fi
        ok "eksisterende PHP $PHPV-FPM-oppsett er gyldig"
    fi

    # Pool-navn / socket brukt av noen andre?
    for f in /etc/php/*/fpm/pool.d/*.conf /etc/php/*/fpm/php-fpm.conf; do
        [[ -f $f ]] || continue
        if [[ $(basename "$f") == linkportal.conf ]]; then
            has_marker "$f" || die "$f finnes og er ikke laget av dette skriptet"
            continue
        fi
        if grep -qE '^\s*\[linkportal\]|linkportal\.sock' "$f"; then clash+=" $f"; fi
    done
    [[ -z $clash ]] || die "PHP-FPM-pool 'linkportal' eller $FPM_SOCK brukes allerede i:$clash"
    ok "pool-navn og socket er ledige eller våre egne"
}

check_paths() {
    step "Filer, mapper og bruker"
    local p
    if [[ $INSTALLED == yes ]]; then
        ok "eksisterende Link Portal-installasjon – oppdateres"
        id "$APP_USER" >/dev/null 2>&1 || plan "opprette systembruker $APP_USER (forrige kjøring ble avbrutt før den ble laget)"
        if [[ -e $LOGROTATE ]] && ! has_marker "$LOGROTATE"; then die "$LOGROTATE er ikke laget av dette skriptet"; fi
        return 0
    fi
    for p in "$APP_DIR" "$APP_DIR.new" "$DATA_DIR" "$LOG_DIR" "$CONF_DIR" "$LOGROTATE"; do
        [[ -e $p ]] && die "$p finnes allerede, men ingen Link Portal-installasjon er registrert. Flytt/fjern den først."
    done
    id "$APP_USER" >/dev/null 2>&1 && die "systembrukeren $APP_USER finnes allerede (ikke laget av dette skriptet)"
    getent group "$APP_USER" >/dev/null && die "gruppen $APP_USER finnes allerede"
    id www-data >/dev/null 2>&1 || die "brukeren www-data mangler (nginx fra apt forventes)"
    ok "ingen eksisterende filer, mapper eller brukere med samme navn"
}

check_tools() {
    command -v curl >/dev/null || { PKGS+=(curl); plan "installere curl"; }
    command -v ping >/dev/null || { PKGS+=(iputils-ping); plan "installere iputils-ping (ping og statussjekk)"; }
    command -v nslookup >/dev/null || { PKGS+=(dnsutils); plan "installere dnsutils (nslookup for DNS-verktøyet)"; }
    command -v sftp >/dev/null || { PKGS+=(openssh-client); plan "installere openssh-client (sftp til kopi av backupen på en annen maskin)"; }
    if [[ -n $IMPORT_LINKS ]]; then
        [[ -r $IMPORT_LINKS ]] || die "finner ikke filen for --import-links: $IMPORT_LINKS"
        if [[ -s $LINKS ]]; then
            warn "--import-links ignoreres: det finnes allerede lenker i $LINKS (importer heller i Admin → Data)"
            IMPORT_LINKS=""
        else
            plan "importere lenker fra $IMPORT_LINKS"
        fi
    fi
    if [[ $TLS == letsencrypt ]] && ! command -v certbot >/dev/null; then
        PKGS+=(certbot); plan "installere certbot"
    fi
    return 0
}

# ---------- Innstillinger ----------
configure() {
    step "Innstillinger"
    if [[ $INSTALLED == yes && $RECONFIGURE == no ]]; then
        ok "bruker lagrede innstillinger (endre med --reconfigure)"
        # --dns på en eksisterende installasjon: spør bare om DNS-valgene som mangler
        if [[ $DNS == yes && -z $DNS_ALLOW ]] && interactive; then dns_configure; fi
        return 0
    fi
    if interactive; then
        while [[ -z ${SET[DOMAIN]+x} ]]; do
            ask DOMAIN "Domene (f.eks. portal.firma.no)" "$DOMAIN"
            valid_domain "$DOMAIN" && break; echo "    Ugyldig domene."
        done

        if [[ -z ${SET[TLS]+x} ]]; then
            if ask_yn "Skal serveren ha eget SSL-sertifikat? (n = Cloudflare/proxy tar seg av SSL)" "$([[ $TLS == none ]] && echo n || echo j)"; then
                echo "    letsencrypt = gratis offentlig sertifikat (krever offentlig DNS og port 80 inn)"
                echo "    selfsigned  = portalens egen CA, for interne nett (agentene sjekker mot CA-en)"
                echo "    custom      = eget sertifikat du allerede har (f.eks. wildcard eller Cloudflare Origin)"
                ask_choice TLS "Type sertifikat" "${TLS:-letsencrypt}" letsencrypt selfsigned custom
                [[ $TLS == none ]] && TLS=letsencrypt
            else
                TLS=none
            fi
        fi
        if [[ $TLS == custom && -z ${SET[CERT]+x} ]]; then
            ask CERT "Sti til sertifikat (fullchain, PEM)" "$CERT"
            ask KEY  "Sti til privat nøkkel (PEM)" "$KEY"
        fi
        if [[ $TLS == selfsigned && -z ${SET[TLS_SAN]+x} ]]; then
            ask TLS_SAN "Ekstra navn/IP-er i sertifikatet (kommaseparert, tom = bare $DOMAIN og serverens IP-er)" "$TLS_SAN"
        fi
        if [[ $TLS == letsencrypt && -z ${SET[EMAIL]+x} ]]; then ask EMAIL "E-post til Let's Encrypt (tom = ingen)" "$EMAIL"; fi

        if [[ -z ${SET[PROXY]+x} ]]; then
            ask_choice PROXY "Står det en proxy foran serveren" "${PROXY:-$([[ $TLS == none ]] && echo cloudflare || echo none)}" none cloudflare other
        fi
        if [[ $PROXY == other && -z ${SET[TRUSTED_PROXIES]+x} ]]; then
            ask TRUSTED_PROXIES "IP-nett til proxyen (kommaseparert)" "$TRUSTED_PROXIES"
        fi
        if [[ $TLS == none && $PROXY == none && $INSECURE_HTTP != yes ]]; then
            warn "uten SSL og uten proxy går passord og data ukryptert over nettet"
            if ask_yn "Fortsette med ren HTTP (kun for test)?" n; then INSECURE_HTTP=yes; else die "avbrutt – velg SSL eller proxy"; fi
        fi

        echo
        echo "  Tilgang – portalen har portskanner og ping fra serveren, så den må beskyttes."
        echo "  IP-nett kommaseparert, f.eks. 10.0.0.0/8,192.168.1.0/24 (tom = ingen begrensning)"
        [[ -n ${SET[SITE_ALLOW]+x} ]]  || ask SITE_ALLOW  "Begrens hele siden til" "$SITE_ALLOW"
        if [[ -z ${SET[BASIC_AUTH]+x} ]]; then
            if ask_yn "Basic auth (brukernavn/passord i nginx) foran hele siden?" "$([[ $BASIC_AUTH == yes ]] && echo j || echo n)"; then BASIC_AUTH=yes; else BASIC_AUTH=no; fi
        fi
        [[ -n ${SET[ADMIN_ALLOW]+x} ]] || ask ADMIN_ALLOW "Begrens admin i tillegg til (valgfritt)" "$ADMIN_ALLOW"
        if [[ $BASIC_AUTH == yes && -z ${SET[BASIC_USER]+x} ]]; then ask BASIC_USER "Brukernavn for basic auth" "$BASIC_USER"; fi
        dns_configure
        scan_configure
    fi
    TLS=${TLS:-letsencrypt}
    PROXY=${PROXY:-none}
    ok "valg registrert"
}

validate() {
    [[ -n $DOMAIN ]]                 || die "domene mangler (--domain)"
    valid_domain "$DOMAIN"           || die "ugyldig domene: $DOMAIN"
    [[ $TLS =~ ^(letsencrypt|custom|selfsigned|none)$ ]] || die "--tls må være letsencrypt, custom, selfsigned eller none"
    local x; for x in ${TLS_SAN//,/ }; do valid_domain "$x" || valid_cidr "$x" || [[ $x =~ ^[A-Za-z0-9-]{1,63}$ ]] || die "ugyldig navn/IP i --tls-san: $x"; done
    [[ $PROXY =~ ^(none|cloudflare|other)$ ]]   || die "--proxy må være none, cloudflare eller other"
    valid_cidr_list "$SITE_ALLOW"      || die "ugyldig IP-liste (site-allow): $SITE_ALLOW"
    valid_cidr_list "$ADMIN_ALLOW"     || die "ugyldig IP-liste (admin-allow): $ADMIN_ALLOW"
    valid_cidr_list "$AGENT_ALLOW"     || die "ugyldig IP-liste (agent-allow): $AGENT_ALLOW"
    valid_cidr_list "$TRUSTED_PROXIES" || die "ugyldig IP-liste (trusted-proxies): $TRUSTED_PROXIES"
    [[ $BASIC_USER =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die "ugyldig brukernavn for basic auth"
    if [[ -n $EMAIL && ! $EMAIL =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; then die "ugyldig e-post: $EMAIL"; fi

    if [[ $TLS == custom ]]; then
        [[ -r $CERT && -r $KEY ]] || die "finner ikke sertifikat/nøkkel: '$CERT' / '$KEY'"
        openssl x509 -in "$CERT" -noout 2>/dev/null || die "$CERT er ikke et gyldig PEM-sertifikat"
        openssl pkey -in "$KEY" -noout 2>/dev/null  || die "$KEY er ikke en gyldig PEM-nøkkel"
        [[ $(openssl x509 -in "$CERT" -noout -pubkey | openssl sha256) == "$(openssl pkey -in "$KEY" -pubout | openssl sha256)" ]] \
            || die "sertifikat og nøkkel hører ikke sammen"
        openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null || die "sertifikatet $CERT er utløpt"
        [[ $(openssl x509 -in "$CERT" -noout -checkhost "$DOMAIN" 2>/dev/null || true) == *'does match'* ]] \
            || warn "sertifikatet ser ikke ut til å gjelde $DOMAIN"
        openssl x509 -in "$CERT" -noout -checkend $((30*86400)) >/dev/null || warn "sertifikatet utløper innen 30 dager"
        [[ $CERT == /etc/* || $CERT == /usr/* ]] || warn "sertifikatet ligger i $(dirname "$CERT") – flytt gjerne til /etc/ssl/ så det ikke slettes ved et uhell"
    fi
    if [[ $PROXY == other && -z $TRUSTED_PROXIES ]]; then die "--proxy other krever --trusted-proxies"; fi
    if [[ $TLS == none && $PROXY == none && $INSECURE_HTTP != yes ]]; then
        die "--tls none uten proxy betyr ukryptert trafikk. Bruk --proxy cloudflare/other, eller --insecure-http for test."
    fi
    if [[ $BASIC_AUTH == no && -z $SITE_ALLOW && $SITE_OPEN != yes ]]; then
        die "siden (med portskanner og ping) ville vært åpen for alle. Bruk basic auth, --site-allow, eller --site-open."
    fi
    if [[ $SITE_OPEN == yes && $BASIC_AUTH == no && -z $SITE_ALLOW ]]; then
        warn "siden er åpen for alle som når serveren – også portskanneren og ping"
    fi
    if [[ $PROXY == cloudflare && $TLS == letsencrypt ]]; then
        warn "Let's Encrypt bak Cloudflare kan feile («Always Use HTTPS»). Anbefalt: Cloudflare Origin Certificate med --tls custom og SSL-modus Full (strict)."
    fi
    if [[ $PROXY == cloudflare && $TLS == none ]]; then
        warn "trafikken mellom Cloudflare og serveren blir ukryptert (Cloudflare «Flexible»). Tryggere: Origin Certificate med --tls custom."
    fi
    if [[ $PROXY != none && $ORIGIN_LOCK == no ]]; then
        warn "uten origin-lås kan serveren nås direkte utenom proxyen"
    fi
    dns_validate
    return 0
}

resolve_proxy_ips() {
    PROXY_CIDRS=""
    case $PROXY in
        cloudflare)
            local list="" x all_ok=yes n=0
            if command -v curl >/dev/null; then
                list=$( { curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4 && echo && curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6; } 2>/dev/null | tr -s '\n' ',' ) || list=""
            fi
            list=${list%,}
            while read -r x; do [[ -z $x ]] && continue; n=$((n+1)); valid_cidr "$x" || all_ok=no; done < <(csv_items "$list")
            if [[ $all_ok == yes ]] && (( n >= 10 )); then
                PROXY_CIDRS=$list; ok "hentet Cloudflare sine IP-nett ($n stk)"
            else
                PROXY_CIDRS=$CF_FALLBACK; warn "kunne ikke hente Cloudflare sine IP-nett – bruker innebygd liste"
            fi ;;
        other) PROXY_CIDRS=$TRUSTED_PROXIES ;;
    esac
    return 0
}

show_plan() {
    step "Plan"
    case $TLS in
        letsencrypt) info "SSL        : Let's Encrypt (fornyes automatisk)" ;;
        custom)      info "SSL        : eget sertifikat $CERT" ;;
        selfsigned)  info "SSL        : selvsignert – portalens egen CA i $TLS_DIR (fornyes automatisk)" ;;
        none)        info "SSL        : ingen på serveren (kun port 80)" ;;
    esac
    case $PROXY in
        none)        info "Proxy      : ingen" ;;
        cloudflare)  info "Proxy      : Cloudflare – ekte klient-IP fra CF-Connecting-IP$([[ $ORIGIN_LOCK == yes ]] && echo ", kun trafikk via Cloudflare slippes inn")" ;;
        other)       info "Proxy      : $TRUSTED_PROXIES – X-Forwarded-For$([[ $ORIGIN_LOCK == yes ]] && echo ", kun trafikk via proxyen slippes inn")" ;;
    esac
    info "Domene     : $DOMAIN"
    local site=()
    [[ $BASIC_AUTH == yes ]] && site+=("basic auth ($BASIC_USER)")
    [[ -n $SITE_ALLOW ]] && site+=("kun fra $SITE_ALLOW")
    (( ${#site[@]} )) || site+=("ÅPEN (--site-open)")
    local joined="" a; for a in "${site[@]}"; do joined+="${joined:+ + }$a"; done
    info "Siden      : $joined"
    info "Admin      : appens admin-passord$([[ -n $ADMIN_ALLOW ]] && echo " + kun fra $ADMIN_ALLOW")"
    echo
    if [[ $INSTALLED == no ]]; then
        plan "opprette systembruker $APP_USER (ingen innlogging)"
        plan "opprette $APP_DIR (kode, root-eid, skrivebeskyttet), $DATA_DIR og $LOG_DIR"
    else
        plan "oppdatere koden i $APP_DIR (lenker, innstillinger og passord beholdes)"
    fi
    plan "skrive PHP-FPM-pool for PHP ${PHPV:-(ny)} og gjøre graceful reload (andre pooler kjører videre)"
    if [[ $TLS == letsencrypt && ! -f /etc/letsencrypt/live/$DOMAIN/fullchain.pem ]]; then
        plan "hente Let's Encrypt-sertifikat for $DOMAIN (certbot --webroot, rører ikke andre sertifikater)"
    fi
    plan "skrive $NGINX_SITE, teste med nginx -t og gjøre graceful reload (rulles tilbake ved feil)"
    plan "skrive $LOGROTATE"
    if [[ $OUI_DOWNLOAD == yes ]] && [[ ! -s $OUI || -n $(find "$OUI" -mtime +30 2>/dev/null) ]]; then
        plan "laste ned MAC-produsentlisten (IEEE OUI) til $OUI"
    fi
    local p; for p in "${PLAN[@]}"; do info "• $p"; done
    echo
    info "Endres IKKE: nginx.conf, php.ini, andre nettsteder/pooler, default-site, brannmur, andre sertifikater."
    info "Ingen cron-jobber legges inn."
    info "Ingen eksisterende pakker oppgraderes (apt --no-upgrade)."
}

# ============================================================
#  2. INSTALLASJON
# ============================================================
install_packages() {
    step "Pakker"
    if (( ${#PKGS[@]} == 0 )); then ok "alt som trengs er installert"; return 0; fi
    # needrestart (Ubuntu) kan ellers restarte andre tjenester etter apt – kun list, ikke restart
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
    apt-get update -qq
    apt-get install -y -qq --no-upgrade --no-install-recommends "${PKGS[@]}" >/dev/null
    if [[ -z $PHPV ]]; then
        local d; for d in /etc/php/*/fpm; do [[ -d $d ]] && PHPV=$(basename "$(dirname "$d")"); done
        [[ -n $PHPV ]] || die "fant ikke PHP-FPM etter installasjon"
        version_ge "$PHPV" 8.1 || die "PHP $PHPV er for gammel (krever 8.1+)"
    fi
    local extra=()
    [[ -x /usr/bin/php$PHPV ]] || extra+=("php$PHPV-cli")
    pkg_installed "php$PHPV-curl" || extra+=("php$PHPV-curl")
    pkg_installed "php$PHPV-snmp" || extra+=("php$PHPV-snmp")
    if (( ${#extra[@]} )); then
        apt-get install -y -qq --no-upgrade --no-install-recommends "${extra[@]}" >/dev/null
        PKGS+=("${extra[@]}")
    fi
    ok "installert: ${PKGS[*]}"
}

verify_php_modules() {
    compgen -G "/etc/php/$PHPV/fpm/conf.d/*curl*" >/dev/null || die "curl er ikke aktivert for PHP $PHPV-FPM"
    [[ -x /usr/bin/php$PHPV ]] || die "/usr/bin/php$PHPV mangler etter installasjon (php$PHPV-cli)"
    local mods; mods=$("/usr/bin/php$PHPV" -m 2>/dev/null || true)
    grep -qix 'json' <<<"$mods" || die "json mangler for php$PHPV-cli"
    grep -qix 'pdo_sqlite' <<<"$mods" || die "pdo_sqlite mangler for php$PHPV-cli (php$PHPV-sqlite3)"
    compgen -G "/etc/php/$PHPV/fpm/conf.d/*pdo_sqlite*" >/dev/null || die "pdo_sqlite er ikke aktivert for PHP $PHPV-FPM (php$PHPV-sqlite3)"
    if compgen -G "/etc/php/$PHPV/fpm/conf.d/*snmp*" >/dev/null; then ok "PHP $PHPV med curl og snmp"
    else ok "PHP $PHPV med curl"; warn "snmp er ikke aktivert for PHP $PHPV-FPM – FortiGate-data på forsiden virker ikke"; fi
}

create_user_dirs() {
    step "Bruker og mapper"
    if ! id "$APP_USER" >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$APP_USER"
        ok "systembruker $APP_USER"
    fi
    install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$DATA_DIR" "$DATA_DIR/sessions" "$DATA_DIR/backups" "$LOG_DIR"
    find "$DATA_DIR" "$LOG_DIR" -mindepth 1 \( ! -user "$APP_USER" -o ! -group "$APP_USER" \) -exec chown "$APP_USER:$APP_USER" {} +
    [[ -d $ACME_DIR ]] || install -d -o root -g root -m 755 "$ACME_DIR"
    ok "$DATA_DIR og $LOG_DIR (750, $APP_USER)"
}

# Én linje i portalens systemlogg om installasjonen/oppdateringen
log_install() {
    local ver hash="" dir=$DATA_DIR/log f
    ver=$(sed -n 's/^## \([0-9][0-9A-Za-z.-]*\).*/\1/p' "$SRC_DIR/CHANGELOG.md" 2>/dev/null | head -1)
    [[ -d $SRC_DIR/.git ]] && command -v git >/dev/null && hash=$(git -C "$SRC_DIR" rev-parse --short HEAD 2>/dev/null || true)
    [[ -d $DATA_DIR ]] || return 0
    install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$dir"
    f=$dir/$(date +%Y%m%d).jsonl
    printf '{"t":%s,"lvl":"ok","src":"system","msg":"Installert/oppdatert til versjon %s%s","ctx":{"gren":"%s"}}\n' \
        "$(date +%s)" "${ver:-?}" "${hash:+ ($hash)}" "$(git -C "$SRC_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null | tr -cd 'A-Za-z0-9._/-')" >>"$f"
    chown "$APP_USER:$APP_USER" "$f"; chmod 640 "$f"
}

deploy_code() {
    step "Kode → $APP_DIR"
    local new=$APP_DIR.new old=$APP_DIR.old f
    rm -rf "$new" "$old"
    install -d -o root -g root -m 755 "$new" "$new/bin" "$new/vendor" "$new/agent" "$new/sources" "$new/views" "$new/icons"
    for f in "${APP_FILES[@]}"; do install -o root -g root -m 644 "$SRC_DIR/$f" "$new/$f"; done
    local nopt=0
    for f in "${OPT_FILES[@]}"; do [[ -f $SRC_DIR/$f ]] && { install -o root -g root -m 644 "$SRC_DIR/$f" "$new/$f"; nopt=$((nopt + 1)); }; done
    [[ -d $APP_DIR ]] && mv "$APP_DIR" "$old"
    mv "$new" "$APP_DIR"
    rm -rf "$old"
    ok "${#APP_FILES[@]} appfiler, root-eid og skrivebeskyttet"
    if [[ -f $APP_DIR/agent/signing-pub.pem ]]; then
        if command -v openssl >/dev/null && ( for f in linkportal-agent.sh linkportal-agent.ps1; do
               openssl base64 -d -A -in "$APP_DIR/agent/$f.sig" 2>/dev/null | openssl dgst -sha256 -verify "$APP_DIR/agent/signing-pub.pem" -signature /dev/stdin "$APP_DIR/agent/$f" >/dev/null 2>&1 || exit 1
           done ); then ok "agentoppdateringer er signert ($nopt filer)"
        else warn "signaturene på agentene stemmer ikke – agentene får ikke tilbud om oppdatering. Signer på nytt med bin/sign-agent.sh"; fi
    fi
    log_install
    if [[ -d $SRC_DIR/.git ]] && command -v git >/dev/null; then ok "versjon $(git -C "$SRC_DIR" rev-parse --short HEAD 2>/dev/null || echo ?)"; fi
    return 0
}

fpm_reload() { # graceful – andre pooler avbrytes ikke
    local svc="php$1-fpm"
    if systemctl is-active --quiet "$svc"; then systemctl reload "$svc"; else systemctl enable --quiet --now "$svc"; fi
}

setup_php_fpm() {
    step "PHP-FPM-pool (PHP $PHPV)"
    local pool=/etc/php/$PHPV/fpm/pool.d/linkportal.conf f v backup="" i
    # Ved bytte av PHP-versjon: fjern vår pool fra gammel versjon
    for f in /etc/php/*/fpm/pool.d/linkportal.conf; do
        [[ -f $f && $f != "$pool" ]] && has_marker "$f" || continue
        v=${f#/etc/php/}; v=${v%%/*}
        rm -f "$f"; fpm_reload "$v" || true; ok "fjernet gammel pool for PHP $v"
    done
    [[ -f $pool ]] && { backup=$(mktemp); cp -a "$pool" "$backup"; }
    install -o root -g root -m 644 "$SRC_DIR/deploy/php-fpm-linkportal.conf" "$pool"
    # Admin → Data viser og laster ned de automatiske backupene, og «Back up now» bruker samme passfrase
    if [[ $BACKUP == yes ]]; then
        sed -i "s#^\(php_admin_value\[open_basedir\][^\n]*\)\$#\1:${BACKUP_DIR%/}/:$BK_PASS#" "$pool"
    fi
    if ! "php-fpm$PHPV" -t >/dev/null 2>&1; then
        "php-fpm$PHPV" -t 2>&1 | sed 's/^/    /' || true
        if [[ -n $backup ]]; then mv "$backup" "$pool"; else rm -f "$pool"; fi
        die "PHP-FPM-testen feilet med den nye poolen – fjernet igjen, ingenting er lastet"
    fi
    [[ -n $backup ]] && rm -f "$backup"
    fpm_reload "$PHPV"
    for i in {1..40}; do [[ -S $FPM_SOCK ]] && break; sleep 0.25; done
    [[ -S $FPM_SOCK ]] || die "$FPM_SOCK ble ikke opprettet – se: journalctl -u php$PHPV-fpm"
    install -o root -g root -m 644 "$SRC_DIR/deploy/logrotate-linkportal" "$LOGROTATE"
    ok "pool lastet med graceful reload"
}

# ---------- nginx-konfig ----------
listen_lines() { # listen_lines PORT [ssl]
    local port=$1 ssl=${2-}
    echo "    listen $port${ssl:+ ssl};"
    [[ $HAVE_IPV6 == yes ]] && echo "    listen [::]:$port${ssl:+ ssl};"
    return 0
}
allow_lines() { local x; while read -r x; do echo "$2allow $x;"; done < <(csv_items "$1"); echo "$2deny  all;"; }

app_server_body() {
    local https_param="" x
    [[ $TLS == none && $PROXY != none ]] && https_param="        fastcgi_param HTTPS \$linkportal_https if_not_empty;"
    if [[ $PROXY != none ]]; then
        echo "    # Ekte klient-IP fra proxyen"
        while read -r x; do echo "    set_real_ip_from $x;"; done < <(csv_items "$PROXY_CIDRS")
        if [[ $PROXY == cloudflare ]]; then
            echo "    real_ip_header CF-Connecting-IP;"
        else
            echo "    real_ip_header X-Forwarded-For;"
            echo "    real_ip_recursive on;"
        fi
        if [[ $ORIGIN_LOCK == yes ]]; then
            echo "    # Origin-lås: kun trafikk som kommer via proxyen (og localhost)"
            echo "    if (\$linkportal_from_proxy = 0) { return 444; }"
        fi
        echo
    fi
    echo "    root $APP_DIR;"
    echo "    server_tokens off;"
    echo "    client_max_body_size 2m;   # hele lenkelisten sendes ved lagring/import (samme grense som api.php)"
    echo
    # Ikke HSTS med selvsignert sertifikat: da kan nettleseren ikke slippe deg forbi før CA-en er importert
    [[ $TLS == letsencrypt || $TLS == custom ]] && echo '    add_header Strict-Transport-Security "max-age=31536000" always;'
    echo '    add_header X-Content-Type-Options "nosniff" always;'
    echo '    add_header X-Frame-Options "DENY" always;'
    echo '    add_header Referrer-Policy "same-origin" always;'
    echo
    echo "    # Logg uten query-string (mål for skanning/oppslag havner ikke i loggen)"
    echo "    access_log /var/log/nginx/linkportal.access.log linkportal_noquery;"
    echo "    error_log  /var/log/nginx/linkportal.error.log;"
    echo
    echo "    # Tilgang til hele nettstedet"
    if [[ -n $SITE_ALLOW ]]; then allow_lines "$SITE_ALLOW" "    "; else echo "    # (ingen IP-begrensning)"; fi
    if [[ $BASIC_AUTH == yes ]]; then
        echo "    auth_basic \"Link Portal\";"
        echo "    auth_basic_user_file $HTPASSWD;"
    fi
    echo
    echo "    # Kun disse filene er tilgjengelige – alt annet gir 404"
    echo "    location = / {"
    echo "        rewrite ^ /index.php last;"
    echo "    }"
    echo
    echo "    location = /index.php {"
    echo "        include snippets/fastcgi-php.conf;"
    [[ -n $https_param ]] && echo "$https_param"
    echo "        fastcgi_pass unix:$FPM_SOCK;"
    echo "    }"
    echo
    echo "    # JSON-API: statussjekk, portskanner, ping, DNS, e-post og SSL (kan ta tid)"
    echo "    location = /api.php {"
    echo "        limit_req zone=linkportal_api burst=200 nodelay;"
    echo "        limit_req_status 429;"
    echo "        include snippets/fastcgi-php.conf;"
    [[ -n $https_param ]] && echo "$https_param"
    echo "        fastcgi_read_timeout 120s;"
    echo "        fastcgi_pass unix:$FPM_SOCK;"
    echo "    }"
    echo
    echo "    location ~ ^/(admin|security)\\.php\$ {"
    if [[ -n $ADMIN_ALLOW ]]; then allow_lines "$ADMIN_ALLOW" "        "
    elif [[ -n $SITE_ALLOW ]]; then echo "        # (arver IP-begrensningen for nettstedet)"; fi
    echo
    echo "        limit_req zone=linkportal_admin burst=60 nodelay;"
    echo "        limit_req zone=linkportal_post  burst=10 nodelay;"
    echo "        limit_req_status 429;"
    echo
    echo "        include snippets/fastcgi-php.conf;"
    [[ -n $https_param ]] && echo "$https_param"
    echo "        fastcgi_read_timeout 120s;"
    echo "        fastcgi_pass unix:$FPM_SOCK;"
    echo "    }"
    echo
    echo "    # Agenter (Linux/Windows): egne tokens, derfor utenfor basic auth"
    echo "    location = /agent.php {"
    echo "        auth_basic off;"
    if [[ -n $AGENT_ALLOW ]]; then allow_lines "$AGENT_ALLOW" "        "
    elif [[ -n $SITE_ALLOW ]]; then echo "        # (arver IP-begrensningen for nettstedet)"; fi
    echo "        client_max_body_size 8m;   # pakkeliste fra agenten"
    echo "        limit_req zone=linkportal_api burst=60 nodelay;"
    echo "        limit_req_status 429;"
    echo "        include snippets/fastcgi-php.conf;"
    [[ -n $https_param ]] && echo "$https_param"
    echo "        fastcgi_read_timeout 130s;"
    echo "        fastcgi_pass unix:$FPM_SOCK;"
    echo "    }"
    echo "    # Den åpne linjen til agentene: forespørselen holdes til portalen har noe til dem (bin/agent-wait.php)"
    echo "    location = /agent-wait {"
    echo "        auth_basic off;"
    if [[ -n $AGENT_ALLOW ]]; then allow_lines "$AGENT_ALLOW" "        "; fi
    echo "        access_log off;"
    echo "        client_max_body_size 1k;"
    echo "        limit_req zone=linkportal_api burst=60 nodelay;"
    echo "        limit_req_status 429;"
    echo "        proxy_pass http://unix:$WAIT_SOCK;"
    echo "        proxy_http_version 1.1;"
    echo "        proxy_set_header Connection \"\";"
    echo "        proxy_set_header Host \$host;"
    echo "        proxy_set_header X-Real-IP \$remote_addr;"
    echo "        proxy_connect_timeout 5s;"
    echo "        proxy_read_timeout 90s;"
    echo "    }"
    if [[ $TLS == selfsigned ]]; then
        echo "    # Portalens CA (offentlig del) – til agenter og nettlesere"
        echo "    location = /agent/linkportal-ca.crt {"
        echo "        auth_basic off;"
        if [[ -n $AGENT_ALLOW ]]; then allow_lines "$AGENT_ALLOW" "        "; fi
        echo "        default_type application/x-x509-ca-cert;"
        echo "    }"
    fi
    echo "    location ~ ^/agent/(linkportal-agent\\.(sh|ps1)(\\.sig)?|signing-pub\\.(pem|xml))\$ {"
    echo "        auth_basic off;"
    if [[ -n $AGENT_ALLOW ]]; then allow_lines "$AGENT_ALLOW" "        "; fi
    echo "        default_type text/plain;"
    echo "        charset utf-8;"
    echo "    }"
    echo
    echo "    location = /style.css          { expires 1h; }"
    echo "    location = /app.js             { expires 1h; }"
    echo "    location = /theme.js           { expires 1h; }"
    echo "    location = /vendor/diff.min.js { expires 7d; }"
    echo "    location = /manifest.webmanifest { default_type application/manifest+json; expires 1h; }"
    echo "    # App-ikonet: telefonen henter det uten innlogging (bare et bilde)"
    echo "    location ~ ^/icons/icon-(180|192|512)\\.png\$ { auth_basic off; expires 7d; }"
    echo
    echo "    location / {"
    echo "        return 404;"
    echo "    }"
}

render_nginx() { # render_nginx full|bootstrap
    local mode=$1 x
    cat <<EOF
# $MARKER
# Ikke rediger – filen skrives på nytt ved neste kjøring. Endre med: sudo ./install.sh --reconfigure
# Domene: $DOMAIN · SSL: $TLS · Proxy: $PROXY

map \$request_method \$linkportal_post_key {
    POST    \$binary_remote_addr;
    default "";
}
limit_req_zone \$linkportal_post_key  zone=linkportal_post:10m  rate=20r/m;
limit_req_zone \$binary_remote_addr zone=linkportal_admin:10m rate=120r/m;
limit_req_zone \$binary_remote_addr zone=linkportal_api:10m   rate=30r/s;

log_format linkportal_noquery '\$remote_addr - \$remote_user [\$time_local] '
                             '"\$request_method \$uri \$server_protocol" \$status \$body_bytes_sent '
                             '"\$http_user_agent"';
EOF
    if [[ $PROXY != none ]]; then
        echo
        echo "# Kommer forespørselen fra proxyen? (brukes til origin-lås)"
        echo "geo \$realip_remote_addr \$linkportal_from_proxy {"
        echo "    default 0;"
        echo "    127.0.0.1 1;"
        echo "    ::1 1;"
        while read -r x; do echo "    $x 1;"; done < <(csv_items "$PROXY_CIDRS")
        echo "}"
        if [[ $TLS == none ]]; then
            echo
            echo "# Proxyen terminerer SSL – fortell PHP om den opprinnelige forespørselen var HTTPS"
            echo "map \$http_x_forwarded_proto \$linkportal_https {"
            echo "    default \"\";"
            echo "    https   on;"
            echo "}"
        fi
    fi
    echo

    if [[ $TLS == none ]]; then
        echo "server {"
        listen_lines 80
        echo "    server_name $DOMAIN;"
        echo
        app_server_body
        echo "}"
        return 0
    fi

    echo "server {"
    listen_lines 80
    echo "    server_name $DOMAIN;"
    echo "    server_tokens off;"
    echo
    echo "    location ^~ /.well-known/acme-challenge/ {"
    echo "        root $ACME_DIR;"
    echo "        default_type text/plain;"
    echo "    }"
    echo "    location / {"
    echo "        return 301 https://\$host\$request_uri;"
    echo "    }"
    echo "}"
    [[ $mode == bootstrap ]] && return 0

    echo
    echo "server {"
    listen_lines 443 ssl
    version_ge "$(nginx_version)" 1.25.1 && echo "    http2 on;"
    echo "    server_name $DOMAIN;"
    echo
    echo "    ssl_certificate     $SSL_CERT;"
    echo "    ssl_certificate_key $SSL_KEY;"
    echo "    ssl_protocols TLSv1.2 TLSv1.3;"
    echo "    ssl_prefer_server_ciphers off;"
    echo "    ssl_session_cache shared:linkportal_ssl:10m;"
    echo "    ssl_session_tickets off;"
    echo
    app_server_body
    echo "}"
}

write_nginx() { # write_nginx full|bootstrap
    local mode=$1 backup="" had_link=no tmp
    [[ -f $NGINX_SITE ]] && { backup=$(mktemp); cp -a "$NGINX_SITE" "$backup"; }
    [[ -L $NGINX_LINK ]] && had_link=yes
    tmp=$(mktemp /etc/nginx/sites-available/.linkportal.XXXXXX)
    render_nginx "$mode" >"$tmp"; chmod 644 "$tmp"; mv "$tmp" "$NGINX_SITE"
    ln -sfn "$NGINX_SITE" "$NGINX_LINK"
    if ! nginx -t >/dev/null 2>&1; then
        nginx -t 2>&1 | sed 's/^/    /' || true
        if [[ -n $backup ]]; then mv "$backup" "$NGINX_SITE"; else rm -f "$NGINX_SITE"; fi
        [[ $had_link == no ]] && rm -f "$NGINX_LINK"
        die "nginx -t feilet med ny konfig – forrige tilstand er lagt tilbake, nginx er ikke lastet på nytt"
    fi
    [[ -n $backup ]] && rm -f "$backup"
    if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl enable --quiet --now nginx; fi
    return 0
}

# ============================================================
#  SELVSIGNERT: portalens egen CA + serversertifikat
#  CA-en er navnebegrenset (nameConstraints) til portalens navn og IP-er, så selv om
#  noen stoler på den, kan den ikke brukes til å lage sertifikater for andre nettsteder.
# ============================================================
readonly TLS_DIR=$CONF_DIR/tls
readonly TLS_RENEW_BIN=/usr/local/sbin/linkportal-tls-renew
readonly TLS_RENEW_UNIT=/etc/systemd/system/linkportal-tls-renew.service
readonly TLS_RENEW_TIMER=/etc/systemd/system/linkportal-tls-renew.timer

# Navnene sertifikatet skal gjelde for: domenet, serverens IPv4-adresser og --tls-san
tls_san_list() {
    local x out=("DNS:$DOMAIN")
    for x in $(hostname -I 2>/dev/null); do [[ $x =~ ^[0-9.]+$ ]] && out+=("IP:$x"); done
    for x in ${TLS_SAN//,/ }; do
        if [[ $x =~ ^[0-9.]+$ ]]; then out+=("IP:$x"); else out+=("DNS:$x"); fi
    done
    printf '%s\n' "${out[@]}" | awk '!seen[$0]++'
}

setup_selfsigned() {
    install -d -o root -g root -m 700 "$TLS_DIR"
    local sans; mapfile -t sans < <(tls_san_list)
    local want; want=$(printf '%s\n' "${sans[@]}" | sort)

    # CA: lages én gang. Ny bare hvis den mangler eller ikke dekker et nytt navn/IP (navnebegrensningen).
    local newca=no
    if [[ ! -s $TLS_DIR/ca.key || ! -s $TLS_DIR/ca.crt ]]; then newca=yes
    elif [[ -n $(comm -23 <(echo "$want") <(sort "$TLS_DIR/ca.names" 2>/dev/null)) ]]; then
        warn "nye navn/IP-er som CA-en ikke dekker: $(comm -23 <(echo "$want") <(sort "$TLS_DIR/ca.names") | tr '\n' ' ')– lager ny CA"
        warn "agenter og nettlesere som stoler på den gamle CA-en, må få den nye (kjør installasjonskommandoen fra «Legg til agent» på nytt)"
        newca=yes
    fi
    if [[ $newca == yes ]]; then
        local nc="" x
        for x in "${sans[@]}"; do
            case $x in DNS:*) nc+="permitted;$x," ;; IP:*) nc+="permitted;$x/255.255.255.255," ;; esac
        done
        cat >"$TLS_DIR/ca.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = Link Portal CA ($DOMAIN)
O = Link Portal
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, ${nc%,}
CNF
        openssl ecparam -name prime256v1 -genkey -noout -out "$TLS_DIR/ca.key.new" 2>/dev/null
        openssl req -new -x509 -key "$TLS_DIR/ca.key.new" -sha256 -days 3650 -config "$TLS_DIR/ca.cnf" -out "$TLS_DIR/ca.crt.new" \
            || die "kunne ikke lage CA"
        chmod 600 "$TLS_DIR/ca.key.new"
        mv "$TLS_DIR/ca.key.new" "$TLS_DIR/ca.key"; mv "$TLS_DIR/ca.crt.new" "$TLS_DIR/ca.crt"
        echo "$want" >"$TLS_DIR/ca.names"
        rm -f "$TLS_DIR/server.crt"
        ok "ny CA: $(openssl x509 -in "$TLS_DIR/ca.crt" -noout -subject | sed 's/^subject=//') (10 år)"
    fi

    # Serversertifikat: 825 dager (grensen Apple godtar), fornyes automatisk 60 dager før
    { echo "[req]"; echo "distinguished_name = dn"; echo "prompt = no"; echo "[dn]"; echo "CN = $DOMAIN"
      echo "[v3]"; echo "basicConstraints = critical, CA:FALSE"; echo "keyUsage = critical, digitalSignature, keyEncipherment"
      echo "extendedKeyUsage = serverAuth"; echo "authorityKeyIdentifier = keyid"; echo "subjectAltName = $(IFS=,; echo "${sans[*]}")"
    } >"$TLS_DIR/server.cnf"
    local have=""
    [[ -s $TLS_DIR/server.crt ]] && have=$(openssl x509 -in "$TLS_DIR/server.crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ' | tr ',' '\n' | sed 's/^IPAddress:/IP:/' | sort)
    if [[ ! -s $TLS_DIR/server.crt || $have != "$want" ]] || ! openssl x509 -in "$TLS_DIR/server.crt" -noout -checkend $((60*86400)) >/dev/null; then
        [[ -s $TLS_DIR/server.key ]] || { openssl ecparam -name prime256v1 -genkey -noout -out "$TLS_DIR/server.key" 2>/dev/null; chmod 600 "$TLS_DIR/server.key"; }
        openssl req -new -key "$TLS_DIR/server.key" -config "$TLS_DIR/server.cnf" \
          | openssl x509 -req -CA "$TLS_DIR/ca.crt" -CAkey "$TLS_DIR/ca.key" -CAcreateserial -sha256 -days 825 \
              -extfile "$TLS_DIR/server.cnf" -extensions v3 -out "$TLS_DIR/server.crt.new" 2>/dev/null || die "kunne ikke lage serversertifikat"
        mv "$TLS_DIR/server.crt.new" "$TLS_DIR/server.crt"
        ok "serversertifikat for $(printf '%s ' "${sans[@]}")(gyldig til $(openssl x509 -in "$TLS_DIR/server.crt" -noout -enddate | cut -d= -f2))"
    else
        ok "serversertifikatet er gyldig til $(openssl x509 -in "$TLS_DIR/server.crt" -noout -enddate | cut -d= -f2)"
    fi
    # nginx leser hele kjeden (server + CA) – nøkkelen bare root
    cat "$TLS_DIR/server.crt" "$TLS_DIR/ca.crt" >"$TLS_DIR/fullchain.pem"
    SSL_CERT=$TLS_DIR/fullchain.pem SSL_KEY=$TLS_DIR/server.key
    write_tls_info
    setup_tls_renew
}

# Hva portalen trenger å vite om SSL (vises i «Legg til agent»): modus og CA-ens fingeravtrykk
write_tls_info() {
    [[ -d $DATA_DIR ]] || return 0
    local fp="" ca_end="" end=""
    if [[ $TLS == selfsigned ]]; then
        fp=$(openssl x509 -in "$TLS_DIR/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')
        ca_end=$(date -d "$(openssl x509 -in "$TLS_DIR/ca.crt" -noout -enddate | cut -d= -f2)" +%s)
        end=$(date -d "$(openssl x509 -in "$TLS_DIR/server.crt" -noout -enddate | cut -d= -f2)" +%s)
        install -o root -g root -m 644 "$TLS_DIR/ca.crt" "$APP_DIR/agent/linkportal-ca.crt"
    else
        rm -f "$APP_DIR/agent/linkportal-ca.crt"
    fi
    printf '{"mode":"%s","proxy":"%s","ca_sha256":"%s","ca_not_after":%s,"cert_not_after":%s}\n' \
        "$TLS" "$PROXY" "$fp" "${ca_end:-0}" "${end:-0}" >"$DATA_DIR/tls.json"
    chown "$APP_USER:$APP_USER" "$DATA_DIR/tls.json"; chmod 640 "$DATA_DIR/tls.json"
}

# Månedlig sjekk: nytt serversertifikat 60 dager før det går ut (samme CA – agentene merker ingenting)
setup_tls_renew() {
    local f
    for f in "$TLS_RENEW_BIN" "$TLS_RENEW_UNIT" "$TLS_RENEW_TIMER"; do
        [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"
    done
    write_file "$TLS_RENEW_BIN" root:root 755 <<SCRIPT
#!/usr/bin/env bash
# $MARKER
# Fornyer portalens selvsignerte serversertifikat 60 dager før det utløper.
set -euo pipefail
d=$TLS_DIR
openssl x509 -in "\$d/server.crt" -noout -checkend \$((60*86400)) >/dev/null && exit 0
openssl req -new -key "\$d/server.key" -config "\$d/server.cnf" \\
  | openssl x509 -req -CA "\$d/ca.crt" -CAkey "\$d/ca.key" -CAcreateserial -sha256 -days 825 -extfile "\$d/server.cnf" -extensions v3 -out "\$d/server.crt.new"
mv "\$d/server.crt.new" "\$d/server.crt"
cat "\$d/server.crt" "\$d/ca.crt" >"\$d/fullchain.pem"
nginx -t -q && systemctl reload nginx
end=\$(date -d "\$(openssl x509 -in "\$d/server.crt" -noout -enddate | cut -d= -f2)" +%s)
sed -i "s/\"cert_not_after\":[0-9]*/\"cert_not_after\":\$end/" $DATA_DIR/tls.json
printf '{"t":%s,"lvl":"ok","src":"system","msg":"Selvsignert sertifikat fornyet (gyldig til %s)"}\n' "\$(date +%s)" "\$(date -d @\$end +%d.%m.%Y)" >>$DATA_DIR/log/\$(date +%Y%m%d).jsonl
SCRIPT
    write_file "$TLS_RENEW_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – forny selvsignert sertifikat ved behov

[Service]
Type=oneshot
ExecStart=$TLS_RENEW_BIN
UNIT
    write_file "$TLS_RENEW_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sjekk selvsignert sertifikat hver uke

[Timer]
OnCalendar=weekly
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-tls-renew.timer
    ok "linkportal-tls-renew.timer: fornyer serversertifikatet automatisk"
}

remove_tls_renew() {
    has_marker "$TLS_RENEW_TIMER" || return 0
    systemctl disable --now --quiet linkportal-tls-renew.timer 2>/dev/null || true
    local f; for f in "$TLS_RENEW_TIMER" "$TLS_RENEW_UNIT" "$TLS_RENEW_BIN"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
}

setup_tls() {
    step "SSL"
    [[ $TLS == selfsigned ]] || remove_tls_renew
    case $TLS in
        none)
            write_tls_info
            ok "ingen sertifikat på serveren – $([[ $PROXY == none ]] && echo "ren HTTP (--insecure-http)" || echo "proxyen terminerer SSL")"; return 0 ;;
        custom)
            SSL_CERT=$CERT SSL_KEY=$KEY; ok "eget sertifikat $CERT"; write_tls_info; return 0 ;;
        selfsigned)
            setup_selfsigned; return 0 ;;
    esac
    SSL_CERT=/etc/letsencrypt/live/$DOMAIN/fullchain.pem
    SSL_KEY=/etc/letsencrypt/live/$DOMAIN/privkey.pem
    if [[ -f $SSL_CERT ]]; then ok "Let's Encrypt-sertifikat finnes for $DOMAIN"; write_tls_info; return 0; fi
    write_nginx bootstrap
    local mail=(--register-unsafely-without-email); [[ -n $EMAIL ]] && mail=(--email "$EMAIL")
    info "henter sertifikat for $DOMAIN (DNS må peke hit og port 80 være åpen inn)…"
    if ! certbot certonly --webroot -w "$ACME_DIR" -d "$DOMAIN" --cert-name "$DOMAIN" "${mail[@]}" \
            --agree-tos --non-interactive --keep-until-expiring --deploy-hook "systemctl reload nginx"; then
        if [[ $INSTALLED == no ]]; then rm -f "$NGINX_LINK" "$NGINX_SITE"; nginx -t >/dev/null 2>&1 && systemctl reload nginx || true; fi
        die "certbot feilet. Sjekk DNS for $DOMAIN og at port 80 er åpen inn. (Alternativ: --tls custom)"
    fi
    [[ -f $SSL_CERT ]] || die "certbot fullførte, men $SSL_CERT finnes ikke"
    ok "sertifikat hentet (fornyes automatisk av certbot)"
    write_tls_info
}

setup_basic_auth() {
    if [[ $BASIC_AUTH == no ]]; then rm -f "$HTPASSWD"; return 0; fi
    step "Basic auth for siden"
    if [[ -s $HTPASSWD && $RESET_PASSWORDS == no ]] && grep -q "^$BASIC_USER:" "$HTPASSWD"; then
        ok "beholder eksisterende passord for '$BASIC_USER'"; return 0
    fi
    ask_secret "Basic auth-passord for '$BASIC_USER'"
    local hash tmp
    hash=$(openssl passwd -6 -stdin <<<"$SECRET")
    tmp=$(mktemp /etc/nginx/.linkportal.htpasswd.XXXXXX)
    printf '%s:%s\n' "$BASIC_USER" "$hash" >"$tmp"
    chown root:www-data "$tmp"; chmod 640 "$tmp"; mv "$tmp" "$HTPASSWD"
    ok "$HTPASSWD (SHA-512, root:www-data 640)"
}

setup_admin_password() {
    step "Admin-passord i appen"
    local has=0
    if [[ -f $SETTINGS ]]; then
        has=$("/usr/bin/php$PHPV" -r '$d = json_decode((string)file_get_contents($argv[1]), true); echo empty($d["admin_hash"]) ? 0 : 1;' "$SETTINGS" 2>/dev/null || echo 0)
    fi
    if [[ $has == 1 && $RESET_PASSWORDS == no ]]; then ok "allerede satt (endre i admin eller med --reset-passwords)"; return 0; fi
    ask_secret "Admin-passord (innlogging i admin.php)"
    printf '%s\n%s\n' "$SECRET" "$SECRET" | runuser -u "$APP_USER" -- "/usr/bin/php$PHPV" "$APP_DIR/bin/set-password.php" >/dev/null
    ok "satt"
}

import_links() {
    [[ -n $IMPORT_LINKS ]] || return 0
    step "Import av lenker"
    local n
    n=$("/usr/bin/php$PHPV" -r '
        $d = json_decode((string)file_get_contents($argv[1]), true);
        if (is_array($d) && isset($d["links"]) && is_array($d["links"])) $d = $d["links"];
        if (!is_array($d) || ($d !== [] && array_keys($d) !== range(0, count($d) - 1))) { fwrite(STDERR, "ikke en liste med lenker\n"); exit(1); }
        echo count($d);' "$IMPORT_LINKS") || die "$IMPORT_LINKS er ikke en gyldig links.json"
    install -o "$APP_USER" -g "$APP_USER" -m 640 "$IMPORT_LINKS" "$LINKS"
    ok "$n lenker importert til $LINKS (ryddes og lagres i nytt format ved første endring)"
}

download_oui() {
    [[ $OUI_DOWNLOAD == yes ]] || return 0
    if [[ -s $OUI && -z $(find "$OUI" -mtime +30 2>/dev/null) ]]; then return 0; fi
    step "MAC-produsentliste (IEEE OUI)"
    local tmp; tmp=$(mktemp "$DATA_DIR/.oui.XXXXXX")
    if curl -fsSL --max-time 120 -A "Mozilla/5.0 (Link Portal install)" -o "$tmp" "$OUI_URL" \
       && [[ $(stat -c %s "$tmp") -gt 100000 ]] && head -c 200 "$tmp" | grep -q Assignment; then
        chown "$APP_USER:$APP_USER" "$tmp"; chmod 640 "$tmp"; mv "$tmp" "$OUI"
        ok "lastet ned ($(du -h "$OUI" | cut -f1))"
    else
        rm -f "$tmp"
        warn "kunne ikke laste ned $OUI_URL – MAC-verktøyet virker, men uten produsent. Prøv igjen i Admin → Data."
    fi
    return 0
}

verify() {
    step "Kontroll"
    local scheme=https port=443 code f bad=0
    local -a k=()
    [[ $TLS == none ]] && { scheme=http; port=80; }
    [[ $TLS == custom ]] && k=(-k)
    [[ $TLS == selfsigned ]] && k=(--cacert "$TLS_DIR/ca.crt")
    local base="$scheme://$DOMAIN"
    _get() { curl -s "${k[@]}" --resolve "$DOMAIN:$port:127.0.0.1" -o /dev/null -w '%{http_code}' --max-time 10 "$base/$1" 2>/dev/null || true; }
    for f in lib.php agent_pull.php agent_auto.php agent_health.php agent_docker.php agent_changes.php agent_actions.php agent_diag.php agent_live.php webtraffic.php geoip.php views/agent-ops.php views/sec-traffic.php config.php bin/set-password.php .git/config README.md install.sh deploy/php-fpm-linkportal.conf links.json settings.json dns.json dns.php fortigate.php fortigate.json scanner.php scan.json bin/scan.php agents.php agents.json accepted.json vuln.php bin/fgt-collect.php starlink.php sec_core.php sources/net.php views/sec-net.php bin/sec-maint.php sec-findings.json monitor.php monitors.json bin/mon-check.php backup.php bin/backup.php backup.json store.php linkportal.db mail.php mail.json fgt_vulns.php sources/fortinet.php nvd.json unifi.php sources/unifi.php unifi.json bin/unifi-collect.php meraki.php sources/meraki.php meraki.json bin/meraki-collect.php snmphost.php sources/snmphost.php snmphosts.json bin/snmp-collect.php fleet.php eol.php eol.json status.php bin/status-collect.php views/adm-status.php views/adm-notify.php incidents.php sys-status.json attention.php tlspin.php tls-pins.json push.php push.json push-queue.json offsite.php offsite.json offsite-state.json offsite_key offsite_key.pub offsite_known_hosts bin/offsite.php webcheck.php webserver.php web-check.json sources/web.php views/sec-web.php; do
        code=$(_get "$f"); if [[ $code == 200 ]]; then warn "/$f svarer 200 – skal ikke være tilgjengelig!"; bad=1; fi
    done
    (( bad == 0 )) && ok "interne filer er ikke tilgjengelige"
    code=$(_get index.php)
    case $code in
        401) ok "siden krever basic auth (401)" ;;
        403) ok "siden: 403 fra localhost (forventet med IP-begrensning)" ;;
        200) if [[ $BASIC_AUTH == no ]]; then ok "siden svarer (200)"; else warn "siden svarte 200 uten basic auth"; fi ;;
        *)   warn "siden svarte '${code:-ingen svar}' fra localhost" ;;
    esac
    code=$(_get "api.php?a=links")
    case $code in
        401|403) ok "API-et er beskyttet ($code)" ;;
        200)     if [[ $BASIC_AUTH == no ]]; then warn "API-et svarte 200 uten X-Portal-header"; else warn "API-et svarte 200 uten innlogging"; fi ;;
        *)       ;;
    esac
    local ufw_st=""; command -v ufw >/dev/null && ufw_st=$(ufw status 2>/dev/null || true)
    if [[ $ufw_st == *"Status: active"* ]]; then
        grep -qE "(^| )($port|Nginx)" <<<"$ufw_st" || warn "ufw er aktiv uten åpning for port $port – f.eks.: sudo ufw allow 'Nginx Full'"
    fi
    return 0
}

summary() {
    step "Ferdig"
    local scheme=https g w
    [[ $TLS == none && $PROXY == none ]] && scheme=http
    info "Portal    : $scheme://$DOMAIN/"
    info "Sikkerhet : $scheme://$DOMAIN/security.php (sårbarheter, enheter, skann og agenter)"
    info "Admin     : $scheme://$DOMAIN/admin.php (tekster, innstillinger, import/backup, FortiGate$([[ $DNS == yes ]] && echo ", DNS")$([[ $SCANNER == yes ]] && echo ", sårbarheter"))"
    [[ $BASIC_AUTH == yes ]] && info "            basic auth ('$BASIC_USER') for hele siden, deretter appens admin-passord i admin"
    info "Data      : $DATA_DIR (lenker, innstillinger, backup – ingen cron-jobber trengs)"
    if [[ $PROXY == cloudflare ]]; then
        info "Cloudflare: DNS-oppføringen må være «proxied» (oransje sky)."
        [[ $TLS != none ]] && info "            SSL/TLS-modus i Cloudflare: Full (strict)."
        info "            Kjør skriptet av og til for å oppdatere Cloudflare sine IP-nett."
    fi
    if [[ $SCANNER == yes ]]; then
        info "Skanner   : velg nett og tidsplan i Security → Network scan (malene oppdateres før hver skanning)"
        info "            ny Nuclei-versjon: kjør install.sh på nytt"
    fi
    if [[ $DNS == yes ]]; then
        info "Intern DNS: $DNS_LISTEN:53 for $DNS_ALLOW – sett denne som DNS-server i VPN-profilen"
        [[ -n $DNS_ZONE ]] && info "            split DNS: send $DNS_ZONE hit (eller all DNS ved full tunnel)"
    fi
    info "Valg      : $CONF_FILE (endre med --reconfigure)"
    info "Oppdater  : cd $SRC_DIR && git pull && sudo ./install.sh"
    if (( ${#GENERATED[@]} )); then
        echo; echo "  ${Y}Genererte passord – vises ikke igjen:${N}"
        for g in "${GENERATED[@]}"; do info "$g"; done
    fi
    if (( ${#WARNINGS[@]} )); then
        echo; echo "  ${Y}Advarsler underveis:${N}"
        for w in "${WARNINGS[@]}"; do info "! $w"; done
    fi
    return 0
}

# ============================================================
#  INTERN DNS (valgfritt): PowerDNS Recursor foran PowerDNS Authoritative
#   - Recursor lytter på valgt LAN/VPN-IP, bare tillatte nett får spørre
#   - Authoritative på 127.0.0.1:5300 med SQLite, API på 127.0.0.1:8081 (brukes av admin)
#   - Egne systemd-tjenester (linkportal-dns, linkportal-dns-auth) – distroens
#     pdns/pdns-recursor-tjenester og oppsett røres ikke
#   - Endringer fra admin trigger en path-unit (ingen cron)
# ============================================================
readonly DNS_AUTH_CONF=/etc/powerdns/pdns-linkportal.conf
readonly DNS_REC_CONF=/etc/powerdns/recursor-linkportal.conf
readonly DNS_REC_YML=/etc/powerdns/recursor-linkportal.yml     # Recursor 5.x leser YAML (gammelt format er av som standard)
readonly DNS_FWD_FILE=/etc/powerdns/linkportal-forward-zones.conf
readonly DNS_FWD_YML=/etc/powerdns/linkportal-forward-zones.yml   # samme liste i YAML (Recursor 5.x)
readonly DNS_DB=/var/lib/powerdns/linkportal.sqlite3
readonly DNS_UNIT_REC=/etc/systemd/system/linkportal-dns.service
readonly DNS_UNIT_AUTH=/etc/systemd/system/linkportal-dns-auth.service
readonly DNS_UNIT_SYNC=/etc/systemd/system/linkportal-dns-sync.service
readonly DNS_UNIT_PATH=/etc/systemd/system/linkportal-dns-sync.path
readonly DNS_SYNC_BIN=/usr/local/sbin/linkportal-dns-sync
readonly DNS_APP_CONF=$DATA_DIR/dns.json
readonly DNS_TRIGGER=$DATA_DIR/dns-sync.trigger
readonly DNS_API_PORT=8081
readonly DNS_AUTH_PORT=5300
readonly DNS_SCHEMA=/usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql
DNS_PKGS=()
DNS_WAS_INSTALLED=no
DNS_KEY=""

valid_ip()      { [[ $1 != */* ]] && valid_cidr "$1"; }
valid_ip_list() { local x n=0; while read -r x; do [[ -z $x ]] && continue; valid_ip "$x" || return 1; n=$((n+1)); done < <(csv_items "$1"); (( n > 0 )); }
default_ip()    { ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}'; }

dns_configure() {
    [[ -n ${SET[DNS]+x} ]] || {
        echo
        if ask_yn "Installere intern DNS-server (PowerDNS) for VPN-klienter og interne navn?" "$([[ $DNS == yes ]] && echo j || echo n)"; then DNS=yes; else DNS=no; fi
    }
    [[ $DNS == yes ]] || return 0
    echo "  Intern DNS – svarer bare nettene du oppgir (aldri åpen resolver)."
    [[ -n ${SET[DNS_LISTEN]+x} ]]  || ask DNS_LISTEN  "IP-adresse(r) DNS skal lytte på" "${DNS_LISTEN:-$(default_ip)}"
    [[ -n ${SET[DNS_ALLOW]+x} ]]   || ask DNS_ALLOW   "Nett som får bruke DNS (VPN-pool og LAN, kommaseparert)" "$DNS_ALLOW"
    [[ -n ${SET[DNS_FORWARD]+x} ]] || ask DNS_FORWARD "Videresend øvrige oppslag til (tom = slå opp selv fra rot-serverne)" "$DNS_FORWARD"
    [[ -n ${SET[DNS_ZONE]+x} ]]    || ask DNS_ZONE    "Første interne sone (valgfritt, f.eks. intern.firma.no)" "$DNS_ZONE"
    return 0
}

dns_validate() {
    [[ $DNS == yes ]] || return 0
    valid_ip_list "$DNS_LISTEN" || die "ugyldig eller manglende IP for DNS (--dns-listen): '$DNS_LISTEN'"
    [[ -n $DNS_ALLOW ]] || die "oppgi hvilke nett som får bruke DNS (--dns-allow), f.eks. VPN-poolen"
    valid_cidr_list "$DNS_ALLOW" || die "ugyldig IP-liste (--dns-allow): $DNS_ALLOW"
    local x
    while read -r x; do
        [[ $x == 0.0.0.0/0 || $x == ::/0 || $x == 0.0.0.0 ]] && die "--dns-allow $x ville gjort serveren til en åpen resolver"
    done < <(csv_items "$DNS_ALLOW")
    if [[ -n $DNS_FORWARD ]]; then valid_ip_list "$DNS_FORWARD" || die "ugyldig IP-liste (--dns-forward): $DNS_FORWARD"; fi
    if [[ -n $DNS_ZONE ]]; then
        DNS_ZONE=${DNS_ZONE,,}; DNS_ZONE=${DNS_ZONE%.}
        valid_domain "$DNS_ZONE" || die "ugyldig sonenavn: $DNS_ZONE"
        [[ $DNS_ZONE == *.local ]] && warn "$DNS_ZONE slutter på .local, som brukes av mDNS (Mac/iPhone) – velg heller f.eks. intern.firma.no"
    fi
    return 0
}

# Hvem lytter på PORT? Skriver «adresse prosess» per linje (TCP og UDP)
listeners() {
    { ss -H -ltnp "sport = :$1" 2>/dev/null; ss -H -lunp "sport = :$1" 2>/dev/null; } | awk '{
        addr=$4; sub(/:[0-9]+$/, "", addr); gsub(/[\[\]]/, "", addr); sub(/%.*/, "", addr)
        proc="?"; if (match($0, /users:\(\("[^"]+"/)) proc=substr($0, RSTART+9, RLENGTH-10)
        print addr, proc }' | sort -u
}

check_dns() {
    has_marker "$DNS_UNIT_REC" && DNS_WAS_INSTALLED=yes
    if [[ $DNS == no ]]; then
        [[ $DNS_WAS_INSTALLED == yes ]] && plan "fjerne intern DNS (tjenester og oppsett – sonene beholdes i $DNS_DB)"
        return 0
    fi
    step "Intern DNS"
    local f ip addr proc bad="" other=""
    for f in "$DNS_AUTH_CONF" "$DNS_REC_CONF" "$DNS_REC_YML" "$DNS_FWD_FILE" "$DNS_FWD_YML" "$DNS_UNIT_REC" "$DNS_UNIT_AUTH" "$DNS_UNIT_SYNC" "$DNS_UNIT_PATH" "$DNS_SYNC_BIN"; do
        if [[ -e $f ]] && ! has_marker "$f"; then die "$f finnes og er ikke laget av dette skriptet"; fi
    done
    [[ -f $SRC_DIR/deploy/linkportal-dns-sync ]] || die "finner ikke deploy/linkportal-dns-sync"
    command -v ip >/dev/null || die "mangler kommando: ip (iproute2)"

    # IP-ene må finnes på serveren
    while read -r ip; do
        [[ -z $ip ]] && continue
        ip -o addr show | awk '{print $4}' | sed 's#/.*##' | grep -qxF "$ip" \
            || die "IP-adressen $ip finnes ikke på serveren (ip addr) – DNS kan ikke lytte på den"
    done < <(csv_items "$DNS_LISTEN")
    ok "lytte-IP finnes på serveren: $DNS_LISTEN"

    # Port 53: konflikt hvis noe annet lytter på samme IP eller på alle adresser
    while read -r addr proc; do
        [[ -z $addr ]] && continue
        [[ $proc == pdns_recursor && $DNS_WAS_INSTALLED == yes ]] && continue          # vår egen
        [[ $proc == systemd-resolve && $addr == 127.0.0.5[34] ]] && continue           # Ubuntu sin stub – ingen konflikt
        if [[ $addr == 0.0.0.0 || $addr == '*' || $addr == :: ]] || csv_items "$DNS_LISTEN" | grep -qxF "$addr"; then
            bad+="      $addr:53 – $proc"$'\n'
        else
            other+=" $addr ($proc)"
        fi
    done < <(listeners 53)
    [[ -z $bad ]] || die "en annen DNS-tjeneste lytter allerede på port 53 der intern DNS skal lytte:
$bad      Stopp/flytt den først, eller velg en annen IP med --dns-listen."
    [[ -z $other ]] || warn "andre DNS-tjenester lytter på andre adresser (ingen konflikt):$other"
    ok "port 53 er ledig på $DNS_LISTEN (systemd-resolved på 127.0.0.53 røres ikke)"

    # Interne porter for den autoritative serveren og API-et
    local p
    for p in $DNS_AUTH_PORT $DNS_API_PORT; do
        while read -r addr proc; do
            [[ -z $addr ]] && continue
            [[ $proc == pdns_server && $DNS_WAS_INSTALLED == yes ]] && continue
            die "port $p er i bruk av $proc ($addr) – intern DNS trenger 127.0.0.1:$p"
        done < <(listeners "$p")
    done
    ok "port $DNS_AUTH_PORT og $DNS_API_PORT på 127.0.0.1 er ledige eller våre egne"

    for p in pdns-server pdns-backend-sqlite3 pdns-recursor sqlite3; do pkg_installed "$p" || DNS_PKGS+=("$p"); done
    (( ${#DNS_PKGS[@]} )) && plan "installere ${DNS_PKGS[*]} (startes ikke med standardoppsett – egne tjenester brukes)"
    plan "sette opp intern DNS: resolver på $DNS_LISTEN:53 for $DNS_ALLOW, soner på 127.0.0.1:$DNS_AUTH_PORT"
    [[ -n $DNS_ZONE ]] && plan "opprette sonen $DNS_ZONE (hvis den ikke finnes)"
    return 0
}

dns_install_packages() {
    (( ${#DNS_PKGS[@]} )) || return 0
    step "Pakker for intern DNS"
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l NEEDRESTART_SUSPEND=1
    # Hindre at pakkene starter pdns/pdns-recursor med standardoppsett (kunne tatt port 53)
    local prc=/usr/sbin/policy-rc.d created=no
    if [[ ! -e $prc ]]; then printf '#!/bin/sh\n# midlertidig fra Link Portal install.sh\nexit 101\n' >"$prc"; chmod 755 "$prc"; created=yes; fi
    # apt-get update kjøres ikke av install_packages når resten allerede er installert (f.eks. --dns senere)
    if ! apt-get update -qq || ! apt-get install -y -qq --no-upgrade --no-install-recommends "${DNS_PKGS[@]}" >/dev/null; then
        [[ $created == yes ]] && rm -f "$prc"
        die "installasjon av ${DNS_PKGS[*]} feilet"
    fi
    [[ $created == yes ]] && rm -f "$prc"
    # Distroens standardtjenester skal ikke kjøre – vi bruker egne (bare for pakker vi installerte nå)
    local p
    for p in "${DNS_PKGS[@]}"; do
        case $p in
            pdns-server)   systemctl disable --now --quiet pdns.service 2>/dev/null || true ;;
            pdns-recursor) systemctl disable --now --quiet pdns-recursor.service 2>/dev/null || true ;;
        esac
    done
    ok "installert: ${DNS_PKGS[*]} (standardtjenestene pdns/pdns-recursor er ikke aktivert)"
}

# Skriv fil atomisk med eier/rettigheter: write_file FIL EIER:GRUPPE MODUS < innhold
write_file() { local tmp; tmp=$(mktemp "$1.XXXXXX"); cat >"$tmp"; chown "$2" "$tmp"; chmod "$3" "$tmp"; mv "$tmp" "$1"; }

# Start/restart en tjeneste; ved feil legges forrige konfig tilbake
dns_restart_or_rollback() { # UNIT KONFIG BACKUP
    local unit=$1 conf=$2 backup=$3 i
    systemctl restart "$unit" || true
    for i in {1..20}; do systemctl is-active --quiet "$unit" && break; sleep 0.25; done
    sleep 1
    if ! systemctl is-active --quiet "$unit"; then
        journalctl -u "$unit" -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
        if [[ -n $backup ]]; then mv "$backup" "$conf"; systemctl restart "$unit" || true; else systemctl stop "$unit" 2>/dev/null || true; fi
        die "$unit startet ikke med ny konfig – forrige tilstand er lagt tilbake"
    fi
    [[ -n $backup ]] && rm -f "$backup"
    return 0
}

dns_api() { # METODE STI [JSON]
    local args=(-sS --noproxy '*' --max-time 10 -H "X-API-Key: $DNS_KEY" -X "$1" -w '\n%{http_code}')
    [[ -n ${3-} ]] && args+=(-H 'Content-Type: application/json' --data "$3")
    curl "${args[@]}" "http://127.0.0.1:$DNS_API_PORT/api/v1/servers/localhost$2" 2>/dev/null || echo $'\n000'
}

setup_dns() {
    [[ $DNS == yes ]] || return 0
    step "Intern DNS"
    [[ -f $DNS_SCHEMA ]] || die "finner ikke databaseskjemaet $DNS_SCHEMA (pakken pdns-backend-sqlite3)"
    id pdns >/dev/null 2>&1 || die "brukeren pdns mangler etter installasjon"
    local pdns_server rec_bin
    pdns_server=$(command -v pdns_server) || die "pdns_server mangler"
    rec_bin=$(command -v pdns_recursor) || die "pdns_recursor mangler"

    # API-nøkkel: gjenbruk fra forrige kjøring
    if [[ -f $DNS_APP_CONF ]]; then DNS_KEY=$(grep -oE '"key": *"[A-Za-z0-9]+"' "$DNS_APP_CONF" | sed -E 's/.*"([A-Za-z0-9]+)"$/\1/' || true); fi
    [[ -n $DNS_KEY ]] || DNS_KEY=$(openssl rand -hex 24)

    # Database
    install -d -o pdns -g pdns -m 750 /var/lib/powerdns
    if [[ ! -s $DNS_DB ]]; then
        sqlite3 "$DNS_DB" <"$DNS_SCHEMA"
        chown pdns:pdns "$DNS_DB"; chmod 640 "$DNS_DB"
        ok "database $DNS_DB opprettet"
    fi

    # PowerDNS Authoritative – bare på localhost
    local backup=""
    [[ -f $DNS_AUTH_CONF ]] && { backup=$(mktemp); cp -a "$DNS_AUTH_CONF" "$backup"; }
    write_file "$DNS_AUTH_CONF" root:pdns 640 <<EOF
# $MARKER
# Intern DNS for Link Portal – autoritativ for de interne sonene, bare på localhost.
launch=gsqlite3
gsqlite3-database=$DNS_DB
local-address=127.0.0.1:$DNS_AUTH_PORT
api=yes
api-key=$DNS_KEY
webserver=yes
webserver-address=127.0.0.1
webserver-port=$DNS_API_PORT
webserver-allow-from=127.0.0.1,::1
default-soa-content=ns.@ hostmaster.@ 0 10800 3600 604800 60
EOF
    write_file "$DNS_UNIT_AUTH" root:root 644 <<EOF
# $MARKER
[Unit]
Description=Link Portal intern DNS – PowerDNS Authoritative (127.0.0.1:$DNS_AUTH_PORT)
After=network.target

[Service]
ExecStart=$pdns_server --guardian=no --daemon=no --disable-syslog --log-timestamp=no --write-pid=no --config-dir=/etc/powerdns --config-name=linkportal --socket-dir=/run/linkportal-dns-auth
User=pdns
Group=pdns
RuntimeDirectory=linkportal-dns-auth
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --quiet linkportal-dns-auth.service
    dns_restart_or_rollback linkportal-dns-auth.service "$DNS_AUTH_CONF" "$backup"

    local i r code
    for i in {1..40}; do r=$(dns_api GET ""); [[ ${r##*$'\n'} == 200 ]] && break; sleep 0.25; done
    [[ ${r##*$'\n'} == 200 ]] || die "PowerDNS-API svarer ikke på 127.0.0.1:$DNS_API_PORT"
    ok "PowerDNS Authoritative kjører (API på 127.0.0.1:$DNS_API_PORT)"

    # Første sone
    if [[ -n $DNS_ZONE ]]; then
        r=$(dns_api GET "/zones/$DNS_ZONE."); code=${r##*$'\n'}
        if [[ $code == 404 || $code == 422 ]]; then
            local ip1; ip1=$(csv_items "$DNS_LISTEN" | grep -v ':' | head -1 || true)
            local rr=""
            [[ -n $ip1 ]] && rr=",\"rrsets\":[{\"name\":\"ns.$DNS_ZONE.\",\"type\":\"A\",\"ttl\":3600,\"records\":[{\"content\":\"$ip1\",\"disabled\":false}]}]"
            r=$(dns_api POST "/zones" "{\"name\":\"$DNS_ZONE.\",\"kind\":\"Native\",\"nameservers\":[\"ns.$DNS_ZONE.\"]$rr}")
            [[ ${r##*$'\n'} == 201 ]] && ok "sonen $DNS_ZONE opprettet" || warn "kunne ikke opprette $DNS_ZONE: ${r%$'\n'*}"
        else
            ok "sonen $DNS_ZONE finnes"
        fi
    fi

    # Synk-hjelper og path-unit (admin → resolver, uten cron)
    install -o root -g root -m 755 "$SRC_DIR/deploy/linkportal-dns-sync" "$DNS_SYNC_BIN"
    [[ -e $DNS_TRIGGER ]] || install -o "$APP_USER" -g "$APP_USER" -m 640 /dev/null "$DNS_TRIGGER"
    write_file "$DNS_UNIT_SYNC" root:root 644 <<EOF
# $MARKER
[Unit]
Description=Link Portal intern DNS – oppdater resolveren etter endring i admin

[Service]
Type=oneshot
ExecStart=$DNS_SYNC_BIN
EOF
    write_file "$DNS_UNIT_PATH" root:root 644 <<EOF
# $MARKER
[Unit]
Description=Link Portal intern DNS – følg med på endringer fra admin

[Path]
PathChanged=$DNS_TRIGGER
Unit=linkportal-dns-sync.service

[Install]
WantedBy=multi-user.target
EOF
    "$DNS_SYNC_BIN" || true     # lager sonelista før resolveren starter

    # PowerDNS Recursor – lytter på valgt IP, bare tillatte nett
    local allow=$DNS_ALLOW ip fwd=""
    while read -r ip; do allow+=",$ip"; done < <(csv_items "$DNS_LISTEN")
    allow+=",127.0.0.0/8,::1"
    [[ -n $DNS_FORWARD ]] && fwd="forward-zones-recurse=.=$(csv_items "$DNS_FORWARD" | paste -sd ';')"
    # Oppsettet skrives i gammelt format og konverteres til YAML med Recursors eget
    # verktøy (rec_control show-yaml) når versjonen er 5 eller nyere. Recursor 5.x
    # nekter gammelt format uten --enable-old-settings, som fjernes i en senere versjon.
    local oldstyle rec_major rec_file=$DNS_REC_CONF rec_flags="" yml
    oldstyle=$(mktemp)
    cat >"$oldstyle" <<EOF
# $MARKER
# Intern DNS for Link Portal – resolver for VPN/LAN.
local-address=$(csv_items "$DNS_LISTEN" | paste -sd ',')
local-port=53
non-local-bind=yes
allow-from=$(csv_items "$allow" | paste -sd ',')
forward-zones-file=$DNS_FWD_FILE
$fwd
# Interne navn finnes ikke i offentlig DNS – DNSSEC-validering ville avvist dem
dnssec=process-no-validate
max-negative-ttl=60
EOF
    rec_major=$("$rec_bin" --version 2>&1 | grep -oE 'Recursor [0-9]+' | grep -oE '[0-9]+' | head -1 || true)
    if (( ${rec_major:-4} >= 5 )); then
        # show-yaml legger også ved en konvertert sonefil nederst – den delen kuttes,
        # og oppsettet peker på YAML-versjonen av sonelista som linkportal-dns-sync skriver
        if yml=$(rec_control show-yaml "$oldstyle" 2>/dev/null) && grep -q 'incoming:' <<<"$yml" && grep -q 'Validation result: OK' <<<"$yml"; then
            yml=$(awk '/^# Converted .*forward_zones_file/ {exit} {print}' <<<"$yml" | sed "s#$DNS_FWD_FILE#$DNS_FWD_YML#")
            rec_file=$DNS_REC_YML
            { echo "# $MARKER"; echo "# Intern DNS for Link Portal – resolver for VPN/LAN (konvertert med rec_control show-yaml)"; echo "$yml"; } >"$oldstyle"
        else
            rec_flags=" --enable-old-settings"
            warn "kunne ikke konvertere oppsettet til YAML – starter Recursor $rec_major med --enable-old-settings"
        fi
    fi

    # Ta vare på forrige oppsett, skriv det nye og fjern det andre formatet (bare ett skal være aktivt)
    local bdir f
    bdir=$(mktemp -d)
    for f in "$DNS_REC_CONF" "$DNS_REC_YML"; do [[ -f $f ]] && cp -a "$f" "$bdir/"; done
    write_file "$rec_file" root:pdns 640 <"$oldstyle"
    rm -f "$oldstyle"
    for f in "$DNS_REC_CONF" "$DNS_REC_YML"; do
        [[ $f != "$rec_file" ]] && has_marker "$f" && rm -f "$f"
    done
    write_file "$DNS_UNIT_REC" root:root 644 <<EOF
# $MARKER
[Unit]
Description=Link Portal intern DNS – PowerDNS Recursor ($DNS_LISTEN:53)
Wants=network-online.target
After=network-online.target linkportal-dns-auth.service

[Service]
ExecStart=$rec_bin --daemon=no --write-pid=no --disable-syslog --log-timestamp=no --config-dir=/etc/powerdns --config-name=linkportal --socket-dir=/run/linkportal-dns$rec_flags
User=pdns
Group=pdns
RuntimeDirectory=linkportal-dns
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --quiet linkportal-dns.service
    systemctl restart linkportal-dns.service || true
    for i in {1..20}; do systemctl is-active --quiet linkportal-dns.service && break; sleep 0.25; done
    sleep 1
    if ! systemctl is-active --quiet linkportal-dns.service; then
        journalctl -u linkportal-dns.service -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
        rm -f "$DNS_REC_CONF" "$DNS_REC_YML"
        cp -a "$bdir"/. /etc/powerdns/ 2>/dev/null || true
        rm -rf "$bdir"
        # Start igjen med forrige oppsett (eller stopp, hvis det er første installasjon)
        if [[ -f $DNS_REC_CONF || -f $DNS_REC_YML ]]; then
            systemctl reset-failed linkportal-dns.service 2>/dev/null || true
            systemctl restart linkportal-dns.service 2>/dev/null || true
        else
            systemctl stop linkportal-dns.service 2>/dev/null || true
        fi
        die "linkportal-dns startet ikke med nytt oppsett – forrige oppsett er lagt tilbake"
    fi
    rm -rf "$bdir"
    systemctl enable --quiet --now linkportal-dns-sync.path
    ok "PowerDNS Recursor kjører på $DNS_LISTEN:53"

    # Oppsett for admin-panelet (API-nøkkel leses bare av appbrukeren)
    local listen_json allow_json
    listen_json=$(csv_items "$DNS_LISTEN" | sed 's/.*/"&"/' | paste -sd ',')
    allow_json=$(csv_items "$DNS_ALLOW" | sed 's/.*/"&"/' | paste -sd ',')
    write_file "$DNS_APP_CONF" "$APP_USER:$APP_USER" 640 <<EOF
{
  "api": "http://127.0.0.1:$DNS_API_PORT/api/v1/servers/localhost",
  "key": "$DNS_KEY",
  "server_ip": "$(csv_items "$DNS_LISTEN" | head -1)",
  "listen": [$listen_json],
  "allow": [$allow_json],
  "trigger": "$DNS_TRIGGER"
}
EOF
    "$DNS_SYNC_BIN" || true
    ok "admin-panelet har fått DNS-fanen"
}

remove_dns() { # brukes når DNS slås av, og ved avinstallering
    has_marker "$DNS_UNIT_REC" || has_marker "$DNS_UNIT_AUTH" || return 0
    step "Fjerner intern DNS"
    systemctl disable --now --quiet linkportal-dns-sync.path linkportal-dns.service linkportal-dns-auth.service 2>/dev/null || true
    local f
    for f in "$DNS_UNIT_PATH" "$DNS_UNIT_SYNC" "$DNS_UNIT_REC" "$DNS_UNIT_AUTH" "$DNS_SYNC_BIN" "$DNS_REC_CONF" "$DNS_REC_YML" "$DNS_AUTH_CONF" "$DNS_FWD_FILE" "$DNS_FWD_YML"; do
        has_marker "$f" && rm -f "$f"
    done
    rm -f "$DNS_APP_CONF" "$DNS_TRIGGER"
    systemctl daemon-reload
    if [[ $PURGE == yes ]]; then rm -f "$DNS_DB"; ok "tjenester, oppsett og soner fjernet"
    else ok "tjenester og oppsett fjernet – sonene er beholdt i $DNS_DB"; fi
    info "Pakkene pdns-server/pdns-recursor er ikke avinstallert (apt remove ved behov)."
}

verify_dns() {
    [[ $DNS == yes ]] || return 0
    local ip; ip=$(csv_items "$DNS_LISTEN" | head -1)
    if [[ -n $DNS_ZONE ]]; then
        if nslookup -timeout=3 -type=SOA "$DNS_ZONE" "$ip" 2>/dev/null | grep -q 'origin\|primary name server\|mail addr'; then ok "DNS svarer for $DNS_ZONE på $ip"
        else warn "fikk ikke SOA for $DNS_ZONE fra $ip – sjekk: journalctl -u linkportal-dns -u linkportal-dns-auth"; fi
    fi
    if nslookup -timeout=3 cloudflare.com "$ip" >/dev/null 2>&1; then ok "DNS slår opp eksterne navn"
    else warn "eksterne oppslag via $ip feilet – sjekk at serveren når internett på port 53 (eller bruk --dns-forward)"; fi
    local ufw_st=""; command -v ufw >/dev/null && ufw_st=$(ufw status 2>/dev/null || true)
    if [[ $ufw_st == *"Status: active"* ]] && ! grep -qE '(^| )53(/| |$)' <<<"$ufw_st"; then
        local x; while read -r x; do warn "ufw er aktiv – åpne for DNS: sudo ufw allow from $x to any port 53"; done < <(csv_items "$DNS_ALLOW")
    fi
    return 0
}

# ============================================================
#  FORTIGATE-HISTORIKK: et punkt i minuttet (7 dager) – systemd-timer, ingen cron
# ============================================================
readonly FGT_UNIT=/etc/systemd/system/linkportal-fgt.service
readonly FGT_TIMER=/etc/systemd/system/linkportal-fgt.timer

setup_fgt_collector() {
    step "FortiGate-historikk"
    local f
    for f in "$FGT_UNIT" "$FGT_TIMER"; do
        [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"
    done
    write_file "$FGT_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – logg FortiGate-data (SNMPv3)

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/fgt-collect.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=5
TimeoutStartSec=55
UNIT
    write_file "$FGT_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – FortiGate-historikk hvert minutt

[Timer]
OnCalendar=*:*:00
AccuracySec=2s

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-fgt.timer
    ok "linkportal-fgt.timer: et punkt i minuttet, 7 dager i $DATA_DIR/fgt-hist (gjør ingenting uten FortiGate i admin)"
}

# ============================================================
#  SIKKERHET: synk, CISA KEV/EPSS, frister og varsler – hver time (systemd-timer)
# ============================================================
readonly SEC_UNIT=/etc/systemd/system/linkportal-sec.service
readonly SEC_TIMER=/etc/systemd/system/linkportal-sec.timer
readonly SEC_PATH=/etc/systemd/system/linkportal-sec-now.path

setup_sec_maint() {
    step "Sikkerhet: vedlikehold hver time"
    local f
    for f in "$SEC_UNIT" "$SEC_TIMER" "$SEC_PATH"; do
        [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"
    done
    write_file "$SEC_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sikkerhet: synk, KEV/EPSS, frister og varsler
After=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/sec-maint.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=10
TimeoutStartSec=600
UNIT
    write_file "$SEC_PATH" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sjekk nettjenestene med en gang («Check now» i Security)

[Path]
PathChanged=$DATA_DIR/webcheck.trigger
Unit=linkportal-sec.service

[Install]
WantedBy=multi-user.target
UNIT
    write_file "$SEC_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sikkerhet hver time

[Timer]
OnCalendar=hourly
RandomizedDelaySec=120
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-sec.timer linkportal-sec-now.path
    systemctl start --no-block linkportal-sec.service 2>/dev/null || true   # første kjøring med en gang (synk etter oppgradering)
    ok "linkportal-sec.timer: hver time (henter CISA KEV fra cisa.gov og EPSS fra api.first.org – kan slås av i Security › Settings)"
}

remove_sec_maint() {
    has_marker "$SEC_UNIT" || return 0
    systemctl disable --now --quiet linkportal-sec-now.path linkportal-sec.timer 2>/dev/null || true
    local f; for f in "$SEC_PATH" "$SEC_TIMER" "$SEC_UNIT"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
}

# ============================================================
#  BACKUP: full backup av datamappa hver natt (systemd-timer), og --restore
# ============================================================
readonly BK_UNIT=/etc/systemd/system/linkportal-backup.service
readonly BK_TIMER=/etc/systemd/system/linkportal-backup.timer
readonly BK_PASS=/etc/linkportal-backup.pass   # utenfor $CONF_DIR (700, root) så tjenestebrukeren kan lese den

setup_backup() {
    step "Backup: full backup hver natt"
    [[ $BACKUP_KEEP =~ ^[0-9]+$ ]] && (( BACKUP_KEEP >= 1 && BACKUP_KEEP <= 365 )) || die "--backup-keep må være 1–365"
    [[ $BACKUP_DIR =~ ^/[A-Za-z0-9._/-]+$ && $BACKUP_DIR != "$DATA_DIR"* && $BACKUP_DIR != "$APP_DIR"* ]] || die "--backup-dir må være en absolutt sti (bokstaver, tall, . _ - /) utenfor $DATA_DIR og $APP_DIR"
    local f
    for f in "$BK_UNIT" "$BK_TIMER"; do [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"; done
    if [[ -d $BACKUP_DIR ]]; then
        chown "$APP_USER:$APP_USER" "$BACKUP_DIR" 2>/dev/null || warn "kunne ikke sette eier på $BACKUP_DIR (nettverksdisk?) – $APP_USER må kunne skrive der"
        chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    else
        install -d -o "$APP_USER" -g "$APP_USER" -m 700 "$BACKUP_DIR"
    fi
    local passenv=""
    if [[ -n $BACKUP_PASS_FILE ]]; then
        [[ -r $BACKUP_PASS_FILE ]] || die "finner ikke --backup-pass-file $BACKUP_PASS_FILE"
        (( $(tr -d '\n' <"$BACKUP_PASS_FILE" | wc -c) >= 12 )) || die "passfrasen i $BACKUP_PASS_FILE må ha minst 12 tegn"
        install -o root -g "$APP_USER" -m 640 "$BACKUP_PASS_FILE" "$BK_PASS"
        ok "automatiske backuper krypteres (passfrase i $BK_PASS) – TA VARE PÅ PASSFRASEN et annet sted"
    fi
    [[ -f $BK_PASS ]] && passenv="Environment=LINKPORTAL_BACKUP_PASS_FILE=$BK_PASS"
    # Portalen leser backup.json for å vise backupene i Admin → Data
    printf '{"enabled":true,"dir":"%s","keep":%d,"encrypted":%s,"pass_file":"%s"}\n' "$BACKUP_DIR" "$BACKUP_KEEP" "$([[ -f $BK_PASS ]] && echo true || echo false)" "$([[ -f $BK_PASS ]] && echo "$BK_PASS")" \
        | write_file "$DATA_DIR/backup.json" "$APP_USER:$APP_USER" 640
    write_file "$BK_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – full backup av datamappa
After=local-fs.target remote-fs.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
$passenv
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/backup.php
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DATA_DIR $BACKUP_DIR
RestrictAddressFamilies=AF_UNIX
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=1800
UNIT
    write_file "$BK_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – full backup hver natt

[Timer]
OnCalendar=*-*-* 02:47:00
RandomizedDelaySec=600
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-backup.timer
    ok "linkportal-backup.timer: hver natt til $BACKUP_DIR, beholder $BACKUP_KEEP"
}

remove_backup() {
    has_marker "$BK_UNIT" || return 0
    systemctl disable --now --quiet linkportal-backup.timer 2>/dev/null || true
    local f; for f in "$BK_TIMER" "$BK_UNIT"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
    printf '{"enabled":false}\n' | write_file "$DATA_DIR/backup.json" "$APP_USER:$APP_USER" 640
    ok "automatiske backuper er slått av (eksisterende filer i $BACKUP_DIR er beholdt)"
}

# Kopi av backupen på en annen maskin over SFTP. Settes opp i Admin → Data; jobben gjør ingenting før det er slått på der.
readonly OFF_UNIT=/etc/systemd/system/linkportal-offsite.service
readonly OFF_TIMER=/etc/systemd/system/linkportal-offsite.timer
readonly OFF_PATH=/etc/systemd/system/linkportal-offsite.path

setup_offsite() {
    local f
    for f in "$OFF_UNIT" "$OFF_TIMER" "$OFF_PATH"; do [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"; done
    write_file "$OFF_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – kopi av backupen til en annen maskin
After=network-online.target linkportal-backup.service
Wants=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/offsite.php
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=3600
UNIT
    write_file "$OFF_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – kopi av backupen til en annen maskin hver natt

[Timer]
OnCalendar=*-*-* 03:20:00
RandomizedDelaySec=600
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    write_file "$OFF_PATH" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – «Send now» fra admin

[Path]
PathChanged=$DATA_DIR/offsite.trigger
Unit=linkportal-offsite.service

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-offsite.timer linkportal-offsite.path
    ok "linkportal-offsite: kopi av backupen til en annen maskin (slås på i Admin → Data)"
}

remove_offsite() {
    has_marker "$OFF_UNIT" || return 0
    systemctl disable --now --quiet linkportal-offsite.timer linkportal-offsite.path 2>/dev/null || true
    local f; for f in "$OFF_TIMER" "$OFF_PATH" "$OFF_UNIT"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
}

# Gjenopprett datamappa fra en full backup. Den gamle datamappa flyttes til side, ingenting slettes.
restore_backup() {
    step "Gjenopprett fra $RESTORE"
    [[ $INSTALLED == yes ]] || die "portalen er ikke installert her ennå – kjør sudo ./install.sh først, så --restore"
    [[ -r $RESTORE ]] || die "finner ikke $RESTORE"
    local work; work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    local tgz="$work/backup.tar.gz"
    if [[ $(head -c 8 "$RESTORE") == Salted__ ]]; then
        local dec=(openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -md sha256 -in "$RESTORE" -out "$tgz")
        if [[ -n $BACKUP_PASS_FILE ]]; then
            "${dec[@]}" -pass "file:$BACKUP_PASS_FILE" 2>/dev/null || die "passfrasen i $BACKUP_PASS_FILE passer ikke, eller filen er skadet"
        elif [[ -f $BK_PASS ]] && "${dec[@]}" -pass "file:$BK_PASS" 2>/dev/null; then
            ok "dekryptert med passfrasen for de automatiske backupene ($BK_PASS)"
        else
            echo "  Backupen er kryptert. Skriv passfrasen:"
            "${dec[@]}" || die "feil passfrase eller skadet fil"
        fi
    else
        cp "$RESTORE" "$tgz"
    fi
    tar -tzf "$tgz" manifest.json >/dev/null 2>&1 || die "$RESTORE er ikke en full backup fra Link Portal (mangler manifest.json)"
    # Ingen absolutte stier eller ../ i arkivet
    tar -tzf "$tgz" | grep -qE '(^/|(^|/)\.\.(/|$))' && die "arkivet har ugyldige stier – avbryter"
    local created; created=$(tar -xzOf "$tgz" manifest.json | sed -n 's/.*"created": *\([0-9]*\).*/\1/p')
    echo "  Backup fra $(date -d "@${created:-0}" '+%d.%m.%Y %H:%M' 2>/dev/null || echo ukjent tid), $(tar -xzOf "$tgz" manifest.json | sed -n 's/.*"files": *\([0-9]*\).*/\1/p') filer"
    confirm "Erstatte datamappa $DATA_DIR med innholdet i backupen?" || die "avbrutt – ingenting er endret"
    local timers=(linkportal-mon.timer linkportal-unifi.timer linkportal-meraki.timer linkportal-snmp.timer linkportal-agent-pull.timer linkportal-wait.service linkportal-sec.timer linkportal-fgt.timer linkportal-backup.timer linkportal-offsite.timer linkportal-scan.timer) t
    for t in "${timers[@]}"; do systemctl stop "$t" 2>/dev/null || true; done
    local old="$DATA_DIR.pre-restore-$(date +%Y%m%d-%H%M%S)"
    mv "$DATA_DIR" "$old"
    install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$DATA_DIR"
    tar -xzf "$tgz" -C "$DATA_DIR" --no-same-owner --no-same-permissions
    rm -f "$DATA_DIR/manifest.json"
    # Det som hører til denne serveren, beholdes fra den gamle datamappa (TLS-info, backupoppsett)
    # oui.csv ligger ikke i backupen (lastes ned) – ta den med fra den gamle mappa
    for t in tls.json backup.json oui.csv; do [[ -f $old/$t ]] && cp -p "$old/$t" "$DATA_DIR/$t"; done
    install -d -o "$APP_USER" -g "$APP_USER" -m 750 "$DATA_DIR/sessions" "$DATA_DIR/backups"
    chown -R "$APP_USER:$APP_USER" "$DATA_DIR"
    find "$DATA_DIR" -type d -exec chmod 750 {} + ; find "$DATA_DIR" -type f -exec chmod 640 {} +
    for t in "${timers[@]}"; do systemctl start "$t" 2>/dev/null || true; done
    ok "gjenopprettet. Den forrige datamappa ligger i $old – slett den når alt ser riktig ut"
    echo "  Logg inn i admin og sjekk Security, Monitor og FortiGate. Agentene rapporterer som før (samme tokens)."
}

# ============================================================
#  OVERVÅKING: sjekker hvert minutt (ping, TCP, HTTP/HTTPS) – systemd-timer, ingen cron
# ============================================================
readonly MON_UNIT=/etc/systemd/system/linkportal-mon.service
readonly MON_TIMER=/etc/systemd/system/linkportal-mon.timer
readonly UNIFI_UNIT=/etc/systemd/system/linkportal-unifi.service
readonly UNIFI_TIMER=/etc/systemd/system/linkportal-unifi.timer
readonly MERAKI_UNIT=/etc/systemd/system/linkportal-meraki.service
readonly MERAKI_TIMER=/etc/systemd/system/linkportal-meraki.timer
readonly SNMP_UNIT=/etc/systemd/system/linkportal-snmp.service
readonly SNMP_TIMER=/etc/systemd/system/linkportal-snmp.timer
readonly PULL_UNIT=/etc/systemd/system/linkportal-agent-pull.service
readonly PULL_TIMER=/etc/systemd/system/linkportal-agent-pull.timer
readonly PULL_PATH=/etc/systemd/system/linkportal-agent-pull.path
readonly WAIT_UNIT=/etc/systemd/system/linkportal-wait.service
readonly WAIT_TMPF=/etc/tmpfiles.d/linkportal-wait.conf
readonly STATUS_UNIT=/etc/systemd/system/linkportal-status.service
readonly STATUS_TIMER=/etc/systemd/system/linkportal-status.timer

setup_monitor() {
    step "Overvåking"
    local f
    for f in "$MON_UNIT" "$MON_TIMER" "$UNIFI_UNIT" "$UNIFI_TIMER" "$MERAKI_UNIT" "$MERAKI_TIMER" "$SNMP_UNIT" "$SNMP_TIMER" "$PULL_UNIT" "$PULL_TIMER" "$PULL_PATH" "$STATUS_UNIT" "$STATUS_TIMER"; do
        [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"
    done
    write_file "$MON_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – overvåking av tjenester (ping, TCP, HTTP/HTTPS)

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/mon-check.php
UMask=0027
# ping trenger CAP_NET_RAW – bare den, og bare for denne tjenesten
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
Nice=5
TimeoutStartSec=58
UNIT
    write_file "$MON_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – overvåking hvert minutt

[Timer]
OnCalendar=*:*:05
AccuracySec=2s

[Install]
WantedBy=timers.target
UNIT
    # UniFi: leser kontrollerne (Admin → UniFi). Gjør ingenting før en kontroller er lagt til.
    write_file "$UNIFI_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – leser UniFi-kontrollerne (Integration API)
After=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/unifi-collect.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=5
TimeoutStartSec=170
UNIT
    write_file "$UNIFI_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – UniFi hvert minutt (henter når intervallet i Admin → UniFi er gått)

[Timer]
OnCalendar=*:*:35
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
    # Meraki: leser Meraki-kontoene (Admin → Meraki). Gjør ingenting før en konto er lagt til.
    write_file "$MERAKI_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – leser Cisco Meraki (Dashboard API v1)
After=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/meraki-collect.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=5
TimeoutStartSec=170
UNIT
    write_file "$MERAKI_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – Meraki hvert minutt (henter når intervallet i Admin → Meraki er gått)

[Timer]
OnCalendar=*:*:42
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
    # Synology / Proxmox: SNMP (og valgfritt Proxmox-API) hvert minutt (Admin → Synology & Proxmox). Gjør ingenting uten verter.
    write_file "$SNMP_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – leser Synology og Proxmox over SNMP
After=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/snmp-collect.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=5
TimeoutStartSec=55
UNIT
    write_file "$SNMP_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – Synology og Proxmox hvert minutt

[Timer]
OnCalendar=*:*:20
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
    # Agenter portalen kobler til selv (Security → Agents → Add agent). Gjør ingenting når det ikke finnes noen.
    write_file "$PULL_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – kobler til agentene som ikke når portalen
After=network-online.target

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/agent-pull.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Nice=5
TimeoutStartSec=180
UNIT
    write_file "$PULL_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – kobler til agentene hvert minutt

[Timer]
OnCalendar=*:*:35
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
    write_file "$PULL_PATH" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – kobler til agentene med en gang («Check now» og «Test connection»)

[Path]
PathChanged=$DATA_DIR/agent-pull.trigger

[Install]
WantedBy=multi-user.target
UNIT
    # Den åpne linjen til agentene. Mappa eies av portalen med nginx sin gruppe, så bare nginx når socketen.
    # tmpfiles.d lager den ved hver oppstart (systemds RuntimeDirectory kan ikke ha en annen gruppe enn tjenesten).
    write_file "$WAIT_TMPF" root:root 644 <<UNIT
# $MARKER
d ${WAIT_SOCK%/*} 2750 $APP_USER www-data -
UNIT
    systemd-tmpfiles --create "$WAIT_TMPF" || warn "kunne ikke lage ${WAIT_SOCK%/*}"
    write_file "$WAIT_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – holder linjen til agentene åpen, så de svarer med en gang
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/agent-wait.php $WAIT_SOCK
Restart=always
RestartSec=3
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR ${WAIT_SOCK%/*}
RestrictAddressFamilies=AF_UNIX
LimitNOFILE=2048
MemoryMax=256M

[Install]
WantedBy=multi-user.target
UNIT
    # Status til Admin → Status: leser tilstanden til jobbene og tjenestene fra systemd (bare lesing, over D-Bus)
    write_file "$STATUS_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – status for jobber og tjenester (Admin → Status)

[Service]
Type=oneshot
User=$APP_USER
Group=$APP_USER
Environment=LINKPORTAL_DATA=$DATA_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/status-collect.php
UMask=0027
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
ReadWritePaths=$DATA_DIR
# AF_INET*: varsel (webhook/e-post) når en bakgrunnsjobb har stoppet
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
Nice=10
TimeoutStartSec=40
UNIT
    write_file "$STATUS_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – status hvert minutt

[Timer]
OnCalendar=*:*:50
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-mon.timer
    systemctl enable --quiet --now linkportal-unifi.timer
    systemctl enable --quiet --now linkportal-meraki.timer
    systemctl enable --quiet --now linkportal-snmp.timer
    systemctl enable --quiet --now linkportal-agent-pull.timer linkportal-agent-pull.path
    systemctl enable --quiet linkportal-wait.service
    systemctl restart linkportal-wait.service || warn "linkportal-wait.service startet ikke – agentene svarer da bare hvert minutt (journalctl -u linkportal-wait)"
    systemctl enable --quiet --now linkportal-status.timer
    systemctl start --no-block linkportal-status.service 2>/dev/null || true   # siden har data med en gang
    ok "linkportal-mon.timer: sjekker hvert minutt (lenker med IP + det du velger i Admin → Monitoring)"
    ok "linkportal-unifi.timer: leser UniFi-kontrollerne fra Admin → UniFi (hvert 2. minutt som standard)"
    ok "linkportal-meraki.timer: leser Cisco Meraki fra Admin → Meraki (hvert 5. minutt som standard)"
    ok "linkportal-snmp.timer: leser Synology og Proxmox fra Admin → Synology & Proxmox hvert minutt"
    ok "linkportal-agent-pull.timer: kobler til agentene som ikke når portalen, hvert minutt (gjør ingenting uten slike)"
    ok "linkportal-wait.service: holder linjen til agentene åpen, så de svarer med en gang"
    ok "linkportal-status.timer: status for jobber og tjenester til Admin → Status hvert minutt"
}

remove_monitor() {
    has_marker "$MON_UNIT" || return 0
    systemctl disable --now --quiet linkportal-mon.timer linkportal-unifi.timer linkportal-meraki.timer linkportal-snmp.timer linkportal-agent-pull.path linkportal-agent-pull.timer linkportal-wait.service linkportal-status.timer 2>/dev/null || true
    local f; for f in "$MON_TIMER" "$MON_UNIT" "$UNIFI_TIMER" "$UNIFI_UNIT" "$MERAKI_TIMER" "$MERAKI_UNIT" "$SNMP_TIMER" "$SNMP_UNIT" "$PULL_PATH" "$PULL_TIMER" "$PULL_UNIT" "$WAIT_UNIT" "$WAIT_TMPF" "$STATUS_TIMER" "$STATUS_UNIT"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
}

remove_fgt_collector() {
    has_marker "$FGT_UNIT" || return 0
    systemctl disable --now --quiet linkportal-fgt.timer 2>/dev/null || true
    local f; for f in "$FGT_TIMER" "$FGT_UNIT"; do has_marker "$f" && rm -f "$f"; done
    systemctl daemon-reload
}

# ============================================================
#  SÅRBARHETSSKANNER (valgfritt): nmap + Nuclei
#   - Kjører som egen systembruker (linkportal-scan) via systemd, aldri i PHP-FPM
#   - CAP_NET_RAW/CAP_NET_ADMIN bare for skanne-tjenesten (SYN-skann), ingen setuid
#   - Timer hvert 15. min sjekker tidsplanen i admin; «Skann nå» trigger en path-unit (ingen cron)
#   - Nuclei-malene (kjente sårbarheter) oppdateres før hver skanning
# ============================================================
readonly SCAN_USER=linkportal-scan
readonly SCAN_DIR=/var/lib/linkportal-scan
readonly SCAN_BIN_DIR=/usr/local/lib/linkportal/bin
readonly SCAN_NUCLEI=$SCAN_BIN_DIR/nuclei
readonly SCAN_UNIT=/etc/systemd/system/linkportal-scan.service
readonly SCAN_TIMER=/etc/systemd/system/linkportal-scan.timer
readonly SCAN_PATH=/etc/systemd/system/linkportal-scan-now.path
readonly SCAN_STOP_PATH=/etc/systemd/system/linkportal-scan-stop.path
readonly SCAN_STOP_UNIT=/etc/systemd/system/linkportal-scan-stop.service
readonly SCAN_STOP_TRIGGER=$DATA_DIR/scan-stop.trigger
readonly SCAN_APP_CONF=$DATA_DIR/scanner.json
readonly SCAN_TRIGGER=$DATA_DIR/scan-now.trigger
SCAN_ARCH=""
SCAN_NUCLEI_LATEST=""

scan_configure() {
    [[ -n ${SET[SCANNER]+x} ]] && return 0
    echo
    if ask_yn "Installere sårbarhetsskanner (nmap + Nuclei) for interne nett? Nett velges i admin." "$([[ $SCANNER == yes ]] && echo j || echo n)"; then SCANNER=yes; else SCANNER=no; fi
}

check_scanner() {
    [[ $SCANNER == yes ]] || { has_marker "$SCAN_UNIT" && plan "fjerne sårbarhetsskanneren (tjenester; resultater beholdes i $SCAN_DIR)"; return 0; }
    step "Sårbarhetsskanner"
    case $(dpkg --print-architecture) in
        amd64) SCAN_ARCH=amd64 ;; arm64) SCAN_ARCH=arm64 ;;
        *) die "Nuclei finnes ikke for arkitekturen $(dpkg --print-architecture)" ;;
    esac
    if id "$SCAN_USER" >/dev/null 2>&1 && ! has_marker "$SCAN_UNIT"; then
        die "brukeren $SCAN_USER finnes allerede, men er ikke laget av dette skriptet"
    fi
    local f
    for f in "$SCAN_UNIT" "$SCAN_TIMER" "$SCAN_PATH" "$SCAN_STOP_PATH" "$SCAN_STOP_UNIT"; do
        [[ -e $f ]] && ! has_marker "$f" && die "$f finnes og er ikke laget av dette skriptet"
    done
    command -v nmap >/dev/null || { PKGS+=(nmap); plan "installere nmap"; }
    command -v unzip >/dev/null || { PKGS+=(unzip); plan "installere unzip (pakker ut Nuclei)"; }
    local mem; mem=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
    (( mem >= 1800 )) || warn "bare ${mem} MB minne – Nuclei bør ha minst 2 GB"
    ok "${mem} MB minne, arkitektur $SCAN_ARCH"
    SCAN_NUCLEI_LATEST=$(curl -fsS --max-time 15 https://api.github.com/repos/projectdiscovery/nuclei/releases/latest 2>/dev/null \
        | grep -m1 '"tag_name"' | sed -E 's/.*"v?([0-9][0-9.]*)".*/\1/' || true)
    local have=""
    [[ -x $SCAN_NUCLEI ]] && have=$("$SCAN_NUCLEI" -version -duc -nc 2>&1 | sed -nE 's/.*Engine Version: v?([0-9.]+).*/\1/p' | head -1)
    if [[ -z $SCAN_NUCLEI_LATEST ]]; then
        [[ -n $have ]] || die "fikk ikke kontakt med GitHub for å hente Nuclei (api.github.com)"
        warn "fikk ikke sjekket ny Nuclei-versjon – beholder $have"
    elif [[ $have != "$SCAN_NUCLEI_LATEST" ]]; then
        plan "laste ned Nuclei $SCAN_NUCLEI_LATEST fra GitHub (sjekksum kontrolleres) til $SCAN_NUCLEI${have:+ (har $have)}"
    else
        ok "Nuclei $have er nyeste"; SCAN_NUCLEI_LATEST=""
    fi
    has_marker "$SCAN_UNIT" || plan "opprette systembruker $SCAN_USER og systemd-tjenestene linkportal-scan (.service/.timer) og linkportal-scan-now.path"
    return 0
}

scan_install_nuclei() {
    [[ -n $SCAN_NUCLEI_LATEST ]] || return 0
    local v=$SCAN_NUCLEI_LATEST tmp zip sum
    tmp=$(mktemp -d)
    zip="nuclei_${v}_linux_${SCAN_ARCH}.zip"
    local base="https://github.com/projectdiscovery/nuclei/releases/download/v$v"
    curl -fsSL --max-time 300 -o "$tmp/$zip" "$base/$zip" || { rm -rf "$tmp"; die "nedlasting av $zip feilet"; }
    curl -fsSL --max-time 30 -o "$tmp/checksums.txt" "$base/nuclei_${v}_checksums.txt" || { rm -rf "$tmp"; die "fant ikke sjekksumfilen for Nuclei $v"; }
    sum=$(awk -v f="$zip" '$2 == f {print $1}' "$tmp/checksums.txt")
    [[ -n $sum ]] && echo "$sum  $tmp/$zip" | sha256sum -c --quiet - || { rm -rf "$tmp"; die "sjekksummen for $zip stemmer ikke – avbrutt"; }
    unzip -q -o "$tmp/$zip" nuclei -d "$tmp" || { rm -rf "$tmp"; die "kunne ikke pakke ut $zip"; }
    install -d -o root -g root -m 755 "$SCAN_BIN_DIR"
    install -o root -g root -m 755 "$tmp/nuclei" "$SCAN_NUCLEI.new"
    mv "$SCAN_NUCLEI.new" "$SCAN_NUCLEI"
    rm -rf "$tmp"
    ok "Nuclei $v installert (sjekksum OK)"
}

setup_scanner() {
    step "Sårbarhetsskanner"
    scan_install_nuclei
    [[ -x $SCAN_NUCLEI ]] || die "$SCAN_NUCLEI mangler"
    command -v nmap >/dev/null || die "nmap mangler etter installasjon"
    if ! id "$SCAN_USER" >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --home-dir "$SCAN_DIR" --shell /usr/sbin/nologin "$SCAN_USER"
        ok "systembruker $SCAN_USER"
    fi
    usermod -a -G "$APP_USER" "$SCAN_USER"           # lese mål/tidsplan i $DATA_DIR
    install -d -o "$SCAN_USER" -g "$APP_USER" -m 750 "$SCAN_DIR"   # portalen (gruppe) leser resultatene
    chmod g+s "$SCAN_DIR"
    find "$SCAN_DIR" -maxdepth 2 \( -name '*.json' -o -name 'runs' \) -exec chgrp "$APP_USER" {} + 2>/dev/null || true

    write_file "$SCAN_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sårbarhetsskanning (nmap + Nuclei)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=$SCAN_USER
Group=$SCAN_USER
SupplementaryGroups=$APP_USER
Environment=HOME=$SCAN_DIR
Environment=LINKPORTAL_DATA=$DATA_DIR
WorkingDirectory=$SCAN_DIR
ExecStart=/usr/bin/php$PHPV $APP_DIR/bin/scan.php
# Rydder status hvis skanningen ble stoppet («Stopp» i admin) eller krasjet
ExecStopPost=/usr/bin/php$PHPV $APP_DIR/bin/scan.php --cleanup
KillMode=control-group
UMask=0027
# Bare rå nettverkspakker (SYN-skann) – ingen andre rettigheter
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=$SCAN_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET
# Snill mot resten av serveren
Nice=10
IOSchedulingClass=idle
MemoryMax=1536M
TimeoutStartSec=6h
UNIT
    write_file "$SCAN_TIMER" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – sjekk om det er tid for sårbarhetsskanning

[Timer]
OnCalendar=*:0/15
AccuracySec=1min

[Install]
WantedBy=timers.target
UNIT
    write_file "$SCAN_PATH" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – «Skann nå» fra admin

[Path]
PathChanged=$SCAN_TRIGGER
Unit=linkportal-scan.service

[Install]
WantedBy=multi-user.target
UNIT
    printf '{"dir":"%s","nmap":"%s","nuclei":"%s"}\n' "$SCAN_DIR" "$(command -v nmap)" "$SCAN_NUCLEI" \
        | write_file "$SCAN_APP_CONF" "$APP_USER:$APP_USER" 640
    systemctl daemon-reload
    # «Stopp» i admin skriver en trigger-fil; root stopper da hele skanne-tjenesten (nmap og Nuclei med)
    write_file "$SCAN_STOP_UNIT" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – stopp sårbarhetsskanning («Stopp» i admin)

[Service]
Type=oneshot
ExecStart=/bin/systemctl stop --no-block linkportal-scan.service
UNIT
    write_file "$SCAN_STOP_PATH" root:root 644 <<UNIT
# $MARKER
[Unit]
Description=Link Portal – «Stopp» fra admin

[Path]
PathChanged=$SCAN_STOP_TRIGGER
Unit=linkportal-scan-stop.service

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --quiet --now linkportal-scan.timer linkportal-scan-now.path linkportal-scan-stop.path
    # Står status som «kjører» uten at tjenesten går (f.eks. stoppet før ExecStopPost fantes), ryddes den
    systemctl is-active --quiet linkportal-scan.service \
        || runuser -u "$SCAN_USER" -- env LINKPORTAL_DATA="$DATA_DIR" /usr/bin/php$PHPV "$APP_DIR/bin/scan.php" --cleanup >/dev/null 2>&1 || true
    ok "tjenester aktivert – velg nett og tidsplan i Security → Network scan"
    # Last ned malene allerede nå, så feil (f.eks. ingen tilgang til github.com) synes ved installasjon
    local tpl=$SCAN_DIR/nuclei-templates
    if ! find "$tpl" -name '*.yaml' -print -quit 2>/dev/null | grep -q .; then
        info "laster ned Nuclei-maler (første gang, 1–3 min) …"
        if timeout 900 runuser -u "$SCAN_USER" -- env HOME="$SCAN_DIR" "$SCAN_NUCLEI" -update-templates -update-template-dir "$tpl" -nc >/dev/null 2>&1 \
           && find "$tpl" -name '*.yaml' -print -quit | grep -q .; then
            ok "Nuclei-maler lastet ned til $tpl ($(find "$tpl" -name '*.yaml' | wc -l) maler)"
        else
            warn "fikk ikke lastet ned Nuclei-maler – sjekk at serveren når github.com (prøves igjen ved hver skanning)"
        fi
    fi
}

remove_scanner() {
    has_marker "$SCAN_UNIT" || return 0
    step "Fjerner sårbarhetsskanneren"
    systemctl disable --now --quiet linkportal-scan-stop.path linkportal-scan-now.path linkportal-scan.timer 2>/dev/null || true
    systemctl stop linkportal-scan.service 2>/dev/null || true
    local f; for f in "$SCAN_STOP_PATH" "$SCAN_STOP_UNIT" "$SCAN_PATH" "$SCAN_TIMER" "$SCAN_UNIT"; do has_marker "$f" && rm -f "$f"; done
    rm -f "$SCAN_APP_CONF" "$SCAN_TRIGGER"
    systemctl daemon-reload
    if [[ $PURGE == yes ]]; then
        rm -rf "$SCAN_DIR" "$SCAN_BIN_DIR"; rmdir /usr/local/lib/linkportal 2>/dev/null || true
        userdel "$SCAN_USER" 2>/dev/null || true
        ok "tjenester, Nuclei, resultater og bruker fjernet"
    else
        ok "tjenestene er fjernet – resultater i $SCAN_DIR og Nuclei i $SCAN_BIN_DIR er beholdt (--purge fjerner)"
    fi
}

verify_scanner() {
    [[ $SCANNER == yes ]] || return 0
    systemctl is-active --quiet linkportal-scan.timer && ok "skanne-timeren er aktiv" || warn "linkportal-scan.timer er ikke aktiv"
    if runuser -u "$SCAN_USER" -- env HOME="$SCAN_DIR" "$SCAN_NUCLEI" -version -duc -nc >/dev/null 2>&1; then ok "Nuclei kjører som $SCAN_USER"
    else warn "Nuclei startet ikke som $SCAN_USER – sjekk: journalctl -u linkportal-scan"; fi
    runuser -u "$APP_USER" -- test -r "$SCAN_DIR/." && ok "portalen kan lese resultatene" || warn "$APP_USER får ikke lest $SCAN_DIR"
    return 0
}

# ============================================================
#  3. AVINSTALLERING
# ============================================================
uninstall() {
    step "Avinstallerer Link Portal"
    [[ -f $CONF_FILE ]] || die "ingen Link Portal-installasjon er registrert ($CONF_FILE mangler)"
    load_conf
    info "Fjerner nginx-site, PHP-FPM-pool, kode og logrotate$([[ $PURGE == yes ]] && echo ", lenker/data, logger og systembruker")."
    info "Pakker (php-fpm, certbot …) og andre nettsteder røres ikke."
    confirm "Fortsette?" || die "avbrutt"
    local f v
    if has_marker "$NGINX_SITE"; then
        rm -f "$NGINX_LINK" "$NGINX_SITE" "$HTPASSWD"
        if nginx -t >/dev/null 2>&1; then systemctl reload nginx; else warn "nginx -t feiler etter fjerning – sjekk manuelt"; fi
        ok "nginx-site fjernet"
    fi
    for f in /etc/php/*/fpm/pool.d/linkportal.conf; do
        has_marker "$f" || continue
        v=${f#/etc/php/}; v=${v%%/*}
        rm -f "$f"; fpm_reload "$v" || true
        ok "PHP $v-pool fjernet (graceful reload)"
    done
    if has_marker "$LOGROTATE"; then rm -f "$LOGROTATE"; fi
    remove_dns
    remove_scanner
    remove_fgt_collector
    remove_sec_maint
    remove_backup
    remove_offsite
    [[ $PURGE == yes ]] && rm -f "$BK_PASS"   # backupfilene i $BACKUP_DIR slettes ikke
    remove_monitor
    remove_tls_renew
    rm -rf "$APP_DIR" "$CONF_DIR"
    ok "kode og lagrede valg fjernet"
    if [[ $PURGE == yes ]]; then
        rm -rf "$DATA_DIR" "$LOG_DIR"
        userdel "$APP_USER" 2>/dev/null || true
        ok "data, logger og systembruker slettet"
    else
        ok "lenker og data beholdt i $DATA_DIR (slett med --uninstall --purge)"
    fi
    [[ $TLS == letsencrypt ]] && info "Let's Encrypt-sertifikatet er beholdt. Fjern med: sudo certbot delete --cert-name $DOMAIN"
    return 0
}

# ============================================================
main() {
    parse_args "$@"
    [[ $EUID -eq 0 ]] || die "må kjøres som root (sudo $0)"
    if [[ $UNINSTALL == yes ]]; then uninstall; exit 0; fi
    if [[ -n $RESTORE ]]; then load_conf; restore_backup; exit 0; fi

    # 1. Kontroller – endrer ingenting
    load_conf
    check_system
    configure
    validate
    check_nginx
    check_ports
    check_php
    check_paths
    check_tools
    check_dns
    check_scanner
    resolve_proxy_ips
    show_plan

    if [[ $CHECK_ONLY == yes ]]; then
        step "Kun kontroll (--check)"; ok "alle kontroller bestått – ingenting er endret"; exit 0
    fi
    echo
    confirm "Utføre planen?" || die "avbrutt – ingenting er endret"
    save_conf   # registrer installasjonen før første endring, så en ny kjøring kan fullføre etter en feil

    # 2. Endringer
    install_packages
    dns_install_packages
    verify_php_modules
    create_user_dirs
    deploy_code
    setup_php_fpm
    setup_tls
    setup_basic_auth
    step "nginx"
    write_nginx full
    ok "$NGINX_SITE skrevet, testet og lastet (graceful reload)"
    setup_admin_password
    import_links
    download_oui
    if [[ $DNS == yes ]]; then setup_dns; else remove_dns; fi
    if [[ $SCANNER == yes ]]; then setup_scanner; else remove_scanner; fi
    setup_fgt_collector
    setup_sec_maint
    setup_monitor
    if [[ $BACKUP == yes ]]; then setup_backup; else remove_backup; fi
    setup_offsite
    save_conf
    verify
    verify_dns
    verify_scanner
    systemctl is-active --quiet linkportal-fgt.timer && ok "FortiGate-historikk logges hvert minutt" || warn "linkportal-fgt.timer er ikke aktiv"
    if systemctl is-active --quiet linkportal-sec.timer; then ok "Sikkerhet synkes hver time"; else warn "linkportal-sec.timer er ikke aktiv"; fi
    if systemctl is-active --quiet linkportal-mon.timer; then ok "Overvåkingen kjører hvert minutt"; else warn "linkportal-mon.timer er ikke aktiv"; fi
    if systemctl is-active --quiet linkportal-status.timer; then ok "Status for jobber og tjenester samles hvert minutt (Admin → Status)"; else warn "linkportal-status.timer er ikke aktiv"; fi
    if [[ $BACKUP == yes ]]; then
        if systemctl is-active --quiet linkportal-backup.timer; then ok "Full backup hver natt til $BACKUP_DIR"; else warn "linkportal-backup.timer er ikke aktiv"; fi
    fi
    summary
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
