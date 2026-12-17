#!/usr/bin/env bash
# Link Portal agent for Linux (Debian, Ubuntu, the RHEL family)
# POSIX awk (mawk) only, no jq/Python.
#
# Collects: OS, installed packages, pending updates, hardening, users and ports,
# and sends them to the portal every hour. Asks the portal every minute whether “Check now” was pressed,
# sends a new report about 30 s after apt/dpkg, and updates itself when the portal has a newer version. Needs only bash, coreutils and curl (or wget).
# Reads no file contents, only status/configuration. No passwords are sent.
#
# Install (as root):
#   curl -fsSL https://PORTAL/agent/linkportal-agent.sh | sudo bash -s -- --install --url https://PORTAL --key KEY
#   Troubleshooting: sudo linkportal-agent --status
#   Self-signed portal: add --ca FILE (the portal CA, see Add agent). Plain http:// requires --allow-http.
#   Signed updates: --sign-fp FINGERPRINT pins the portal signing key (see Add agent); without it the key is pinned on first use.
# Other options:
#   linkportal-agent --run        collect and send now
#   linkportal-agent --poll       (the timer) send if an hour has passed or the portal asks for it
#   linkportal-agent --print      show the report without sending
#   linkportal-agent --uninstall  remove the agent
set -uo pipefail
umask 077

readonly AGENT_VERSION=13
readonly CONF=/etc/linkportal-agent.conf
readonly CAFILE=/etc/linkportal-agent-ca.crt   # portalens egen CA (--tls selfsigned) – brukes bare av agenten
readonly SIGNPEM=/etc/linkportal-agent-sign.pem # offentlig nøkkel som oppdateringer må være signert med (festet)
readonly BIN=/usr/local/sbin/linkportal-agent
readonly UNIT=/etc/systemd/system/linkportal-agent.service
readonly TIMER=/etc/systemd/system/linkportal-agent.timer
readonly CRON=/etc/cron.d/linkportal-agent
readonly APT_HOOK=/etc/apt/apt.conf.d/99linkportal-agent
readonly STATE=/var/lib/linkportal-agent
readonly INTERVAL=3600

URL="" KEY="" TOKEN="" INSECURE=0 ALLOW_HTTP=0 CA="" SIGN_FP="" MODE=run

die()  { echo "linkportal-agent: $*" >&2; [[ -d ${STATE:-/nonexistent} ]] && printf '%s %s\n' "$(date +%s)" "$*" > "$STATE/last-error" 2>/dev/null; exit 1; }
info() { echo "linkportal-agent: $*"; }
# Alle kommandoer som kan henge (DNS, apt-lås, nettverksdisker, LDAP …) kjøres med tidsavbrudd
T() { local s=$1; shift; timeout -k 5 "$s" "$@" 9>&-; }   # 9>&-: barn arver ikke låsen
# Leser hele utdataen før den søker. «kommando | grep -q» virker ikke med pipefail: grep avslutter ved første treff,
# kommandoen får SIGPIPE, og røret feiler tilfeldig selv om linjen fantes (gav funn som ble løst og gjenåpnet om og om igjen).
out_has() { local pat=$1 o; shift; o=$(T 10 "$@" 2>/dev/null) || true; grep -Eq -- "$pat" <<<"$o"; }
# Fremdrift: vises når --run kjøres i en terminal, og lagres så --status kan si hvor den sist var
step() {
    [[ -t 2 ]] && echo "linkportal-agent: … $1" >&2
    [[ -d ${STATE:-/nonexistent} ]] && echo "$(date +%s) $1" > "$STATE/last-step" 2>/dev/null
    return 0
}
clean() { tr '\t\r\n' '   ' <<<"${1-}" | sed 's/  */ /g; s/^ //; s/ $//'; }
have() { command -v "$1" >/dev/null 2>&1; }

while (($#)); do
    case $1 in
        --install)   MODE=install ;;
        --uninstall) MODE=uninstall ;;
        --run)       MODE=run ;;
        --poll)      MODE=poll ;;
        --setup)     MODE=setup ;;
        --print)     MODE=print ;;
        --status)    MODE=status ;;
        --url)       URL=${2-}; shift ;;
        --key)       KEY=${2-}; shift ;;
        --insecure)  INSECURE=1 ;;
        --ca)        CA=${2-}; shift ;;
        --sign-fp)   SIGN_FP=$(tr 'a-f' 'A-F' <<<"${2-}"); shift ;;
        --allow-http) ALLOW_HTTP=1 ;;
        -h|--help)   sed -n '2,19p' "$0" 2>/dev/null; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
    shift
done
[[ $EUID -eq 0 ]] || die "must run as root (sudo)"

# ---------------------------------------------------------------------------
#  HTTP (curl eller wget)
# ---------------------------------------------------------------------------
HTTP_CODE=000 HTTP_BODY=""
# Sertifikatsjekk: festet CA-fil (selvsignert portal) > systemets CA-er; --insecure slår sjekken av
tls_curl() { if ((INSECURE)); then echo -k; elif [[ -s $CAFILE ]]; then echo --cacert "$CAFILE"; fi; }
tls_wget() { if ((INSECURE)); then echo --no-check-certificate; elif [[ -s $CAFILE ]]; then echo --ca-certificate="$CAFILE"; fi; }
transport() { # hvordan agenten snakker med portalen – vises i agentlisten
    if [[ $URL != https://* ]]; then echo http; elif ((INSECURE)); then echo https-unverified; elif [[ -s $CAFILE ]]; then echo https-pinned; else echo https; fi
}
http_post() { # http_post URL FIL [header ...]  → setter $HTTP_CODE og $HTTP_BODY
    local url=$1 file=$2; shift 2
    local out; out=$(mktemp)
    if have curl; then
        local args=(-sS --connect-timeout 15 --max-time 120 -o "$out" -w '%{http_code}' -X POST --data-binary "@$file" -H 'Content-Type: text/plain; charset=utf-8')
        local t; read -ra t <<<"$(tls_curl)"; args+=(${t[@]+"${t[@]}"})
        local h; for h in "$@"; do args+=(-H "$h"); done
        HTTP_CODE=$(curl "${args[@]}" "$url" 9>&-) || HTTP_CODE=000
    elif have wget; then
        local args=(-q -O "$out" --timeout=120 --post-file="$file" --header='Content-Type: text/plain; charset=utf-8' --server-response)
        local t; read -ra t <<<"$(tls_wget)"; args+=(${t[@]+"${t[@]}"})
        local h; for h in "$@"; do args+=(--header="$h"); done
        HTTP_CODE=$(wget "${args[@]}" "$url" 2>&1 | awk '/^  HTTP\//{c=$2} END{print c+0}')
    else
        rm -f "$out"; die "needs curl or wget"
    fi
    HTTP_BODY=$(head -c 2000 "$out"); rm -f "$out"
}
http_get() { # http_get URL FIL
    local t
    if have curl; then read -ra t <<<"$(tls_curl)"; curl -fsSL --max-time 60 ${t[@]+"${t[@]}"} -o "$2" "$1"
    else read -ra t <<<"$(tls_wget)"; wget -q --timeout=60 ${t[@]+"${t[@]}"} -O "$2" "$1"; fi
}

load_conf() {
    [[ -r $CONF ]] || die "missing $CONF – run with --install"
    local k v
    while IFS='=' read -r k v; do
        case $k in URL) URL=$v ;; TOKEN) TOKEN=$v ;; INSECURE) INSECURE=$v ;; ALLOW_HTTP) ALLOW_HTTP=$v ;; esac
    done < "$CONF"
    [[ -n $URL && -n $TOKEN ]] || die "$CONF is incomplete – run --install again"
}

# ---------------------------------------------------------------------------
#  Innsamling
# ---------------------------------------------------------------------------
. /etc/os-release 2>/dev/null || true
OS_ID=${ID:-linux}; OS_LIKE=${ID_LIKE:-}

collect_meta() {
    echo "@meta"
    echo "hostname=$(clean "$(T 5 hostname -s 2>/dev/null || cat /proc/sys/kernel/hostname)")"
    echo "fqdn=$(clean "$(T 5 hostname -f 2>/dev/null)")"
    echo "os_family=linux"
    echo "os_id=$(clean "$OS_ID")"
    echo "os_like=$(clean "$OS_LIKE")"
    echo "os_version=$(clean "${VERSION_ID:-}")"
    echo "os_codename=$(clean "${VERSION_CODENAME:-}")"
    echo "os_name=$(clean "${PRETTY_NAME:-Linux}")"
    echo "kernel=$(uname -r)"
    echo "arch=$(uname -m)"
    echo "uptime=$(cut -d. -f1 /proc/uptime)"
    echo "virt=$(clean "$(T 5 systemd-detect-virt 2>/dev/null || echo unknown)")"
    echo "cpu=$(clean "$(awk -F: '/model name/ {print $2; exit}' /proc/cpuinfo)") ($(nproc 2>/dev/null) cores)"
    echo "mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)"
    echo "disk_root=$(T 10 df -P / 2>/dev/null | awk 'NR==2 {print $5" used of "int($2/1048576)" GB"}')"
    echo "ips=$(T 5 ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | paste -sd, -)"
    echo "agent_version=$AGENT_VERSION"
    echo "transport=$(transport)"
    if [[ -f /var/run/reboot-required ]]; then
        echo "reboot_required=1"
        echo "reboot_reason=$(clean "$(paste -sd' ' /var/run/reboot-required.pkgs 2>/dev/null | cut -c1-200)")"
    elif have needs-restarting && ! T 30 needs-restarting -r >/dev/null 2>&1; then
        echo "reboot_required=1"; echo "reboot_reason=kernel or core library updated"
    else
        echo "reboot_required=0"
    fi
    local stamp=/var/lib/apt/periodic/update-success-stamp
    [[ -f $stamp ]] && echo "lists_updated=$(stat -c %Y "$stamp")"
    [[ -f /var/log/apt/history.log ]] && echo "last_upgrade=$(stat -c %Y /var/log/apt/history.log)"
}

collect_packages() {
    echo "@packages"
    if have dpkg-query; then
        T 120 dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\n' 2>/dev/null \
            | awk -F'\t' '$1 ~ /^ii/ {print $2"\t"$3"\t"$4"\t"$5"\t"$6}'
    elif have rpm; then
        T 180 rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t\t%{ARCH}\n' 2>/dev/null | sed 's/\t(none):/\t/'
    fi
}

collect_updates() {
    echo "@updates"
    if have apt-get; then
        # Pakkelistene oppdateres av apt-daily; er de eldre enn et døgn, oppdaterer vi dem selv.
        # «Check now» i portalen og --run (FRESH=1) oppdaterer dem alltid, med mindre det ble gjort for under 10 min siden.
        local stamp=/var/lib/apt/periodic/update-success-stamp max=86400
        [[ ${FRESH:-0} == 1 ]] && max=600
        if [[ ! -f $stamp ]] || (( $(date +%s) - $(stat -c %Y "$stamp") > max )); then
            step "apt-get update"
            T 120 apt-get update -qq -o DPkg::Lock::Timeout=10 >/dev/null 2>&1 && touch "$stamp" 2>/dev/null
        fi
        LC_ALL=C T 120 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '
            /^Inst / {
                name=$2; cur=""; rest=$0
                if ($3 ~ /^\[/) { cur=$3; gsub(/[\[\]]/, "", cur) }
                i=index(rest, "("); paren=substr(rest, i+1); split(paren, p, " ")
                new=p[1]; sec=(paren ~ /-security|Debian-Security|security\./) ? 1 : 0
                print name "\t" cur "\t" new "\t" sec "\t\t\t"
            }'
    elif have dnf || have yum; then
        local pm ref=(); pm=$(have dnf && echo dnf || echo yum)
        [[ ${FRESH:-0} == 1 && $pm == dnf ]] && ref=(--refresh)   # «Check now»: hent ferske metadata
        local sec; sec=$(T 180 $pm -q ${ref[@]+"${ref[@]}"} updateinfo list --security 2>/dev/null | awk '{print $3}' | sed -E 's/-[^-]+-[^-]+$//' | sort -u)
        T 180 $pm -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {print $1"\t"$2}' | while IFS=$'\t' read -r na ver; do
            local n=${na%.*} s=0
            grep -qxF "$n" <<<"$sec" && s=1
            printf '%s\t\t%s\t%s\t\t\t\n' "$n" "$ver" "$s"
        done
    fi
}

collect_ports() {
    echo "@ports"
    have ss || return 0
    T 15 ss -H -tulpn 2>/dev/null | awk '{
        proto=$1; local=$5; proc=$0
        n=split(local, a, ":"); port=a[n]; addr=substr(local, 1, length(local)-length(port)-1)
        gsub(/^\[|\]$/, "", addr); sub(/%.*/, "", addr)
        p=""; i=index(proc, "users:((\""); if (i > 0) { r=substr(proc, i+9); p=substr(r, 1, index(r, "\"")-1) }
        print proto "\t" addr "\t" port "\t" p
    }' | sort -u
}

collect_users() {
    echo "@users"
    local admins; admins=" $(T 15 getent group sudo wheel admin 2>/dev/null | cut -d: -f4 | tr ',' ' ' | xargs) "
    local name pw uid gid gecos home shell
    while IFS=: read -r name pw uid gid gecos home shell; do
        [[ $uid -eq 0 || $uid -ge 1000 ]] || continue
        [[ $uid -ge 60000 && $name != root ]] && continue
        local admin=0 enabled=1 st
        [[ $uid -eq 0 || $admins == *" $name "* ]] && admin=1
        st=$(T 5 getent shadow "$name" | cut -d: -f2)
        [[ $st == '!'* || $st == '*'* ]] && enabled=0
        [[ $shell == */nologin || $shell == */false ]] && enabled=0
        (( enabled == 0 && admin == 0 )) && continue    # tjenestekontoer uten innlogging er støy
        printf '%s\t%s\t%s\t%s\n' "$name" "$admin" "$enabled" "$(clean "uid $uid · $shell")"
    done < <(T 20 getent passwd)
}

check() { printf '%s\t%s\t%s\n' "$1" "$2" "$(clean "${3-}")"; }

collect_checks() {
    echo "@checks"
    # Brannmur
    if have ufw && out_has 'Status: active' ufw status; then check firewall pass "ufw is active"
    elif have firewall-cmd && T 10 firewall-cmd --state >/dev/null 2>&1; then check firewall pass "firewalld is active"
    elif have nft && out_has 'hook input.*policy drop|^\s+(tcp|udp|ip|ct|iif)' nft list ruleset; then check firewall pass "nftables rules"
    elif have iptables && out_has '^-[^P]|^-P INPUT (DROP|REJECT)' iptables -S INPUT; then check firewall pass "iptables rules"
    else check firewall fail "no active firewall rules found (ufw/firewalld/nftables/iptables)"; fi

    # SSH
    if have sshd; then
        local t; t=$(T 10 sshd -T 2>/dev/null)
        if [[ -z $t ]]; then check ssh_root na "sshd -T did not respond"; check ssh_password na ""; else
        case $(awk '$1=="permitrootlogin" {print $2}' <<<"$t") in
            yes) check ssh_root fail "PermitRootLogin yes" ;;
            "")  check ssh_root na "" ;;
            *)   check ssh_root pass "PermitRootLogin $(awk '$1=="permitrootlogin" {print $2}' <<<"$t")" ;;
        esac
        if [[ $(awk '$1=="passwordauthentication" {print $2}' <<<"$t") == yes ]]; then check ssh_password fail "PasswordAuthentication yes"
        else check ssh_password pass "keys only"; fi
        fi
    else
        check ssh_root na "sshd is not installed"; check ssh_password na ""
    fi

    # Automatiske sikkerhetsoppdateringer
    if have apt-config; then
        if [[ -e /usr/bin/unattended-upgrade ]] && out_has '^APT::Periodic::Unattended-Upgrade "(1|always)";' apt-config dump; then check auto_updates pass "unattended-upgrades"
        else check auto_updates fail "unattended-upgrades is not enabled"; fi
    elif have systemctl; then
        if out_has '^enabled' systemctl is-enabled dnf-automatic.timer dnf-automatic-install.timer; then check auto_updates pass "dnf-automatic"
        else check auto_updates fail "dnf-automatic is not enabled"; fi
    fi

    # Kontoer
    local x
    x=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | paste -sd, -)
    if [[ -n $x ]]; then check uid0 fail "$x"; else check uid0 pass ""; fi
    x=$(awk -F: '$2=="" {print $1}' /etc/shadow 2>/dev/null | paste -sd, -)
    if [[ -n $x ]]; then check empty_password fail "$x"; else check empty_password pass ""; fi

    # Usikre tjenester
    if have ss; then
        x=$(T 15 ss -H -tln 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}' | grep -xE '21|23|512|513|514' | sort -un | paste -sd, -)
        if [[ -n $x ]]; then check insecure_services fail "port $x listening"; else check insecure_services pass ""; fi
    fi

    # Diskkryptering (bare til info)
    if have lsblk && out_has '^crypt$' lsblk -rno TYPE; then check disk_encryption pass "LUKS"
    else check disk_encryption info "no encrypted disks"; fi
}

# Agentens egen logg (journalen til tjenesten, siste 80 linjer), så den kan leses i Security → Agents.
# Bare agentens egne meldinger og systemd-linjer for tjenesten; ingen filinnhold. Ser noe ut som en hemmelighet, skjules det.
collect_log() {
    echo "@log"
    have journalctl || return 0
    # Tjenesten startes hvert minutt; systemds start/stopp-linjer for vellykkede kjøringer tas bort, ellers fyller de alt
    T 15 journalctl -u linkportal-agent.service -n 2000 -o short-iso --no-pager -q 2>/dev/null \
      | grep -Ev 'systemd\[[0-9]+\]: (Start(ing|ed) |Finished |linkportal-agent\.service: (Deactivated successfully|Consumed ))' \
      | tail -n 80 | tr -d '\r' | tr '\t' ' ' \
      | sed -E 's/((token|key|secret|pass(word)?)[=:] ?|bearer )[^ &"]+/\1***/Ig' \
      | awk '{ ts = $1; $1 = ""; $2 = ""; sub(/^ +/, ""); print ts "\t" substr($0, 1, 300) }' || true
}

build_report() {
    echo "LPAGENT $AGENT_VERSION"
    step "machine info";   collect_meta
    step "packages";     collect_packages
    step "updates (apt/dnf – may take a couple of minutes)"; collect_updates
    step "ports";        collect_ports
    step "users";        collect_users
    step "hardening";    collect_checks
    collect_log
}

# ---------------------------------------------------------------------------
#  Kjøring
# ---------------------------------------------------------------------------
do_run() {
    load_conf
    mkdir -p "$STATE"
    [[ -s $SIGNPEM ]] || pin_sign_key "" || true   # portalen har fått signeringsnøkkel: fest den (første bruk)
    exec 9>/run/linkportal-agent.lock
    if have flock && ! flock -n 9; then
        # Står låsen fast i over 30 min (en prosess fra en tidligere kjøring som henger), ta den over
        local since; since=$(date +%s)
        if [[ -s $STATE/last-step ]]; then since=$(cut -d' ' -f1 "$STATE/last-step")
        elif [[ -f $STATE/last-run ]]; then since=$(stat -c %Y "$STATE/last-run"); fi
        if (( $(date +%s) - since > 1800 )); then
            info "the lock has been stuck for over 30 min – stopping the process holding it"
            if have fuser; then fuser -k -9 /run/linkportal-agent.lock >/dev/null 2>&1; sleep 1; fi
            exec 9>&-; rm -f /run/linkportal-agent.lock; exec 9>/run/linkportal-agent.lock
        fi
    fi
    if have flock && ! flock -n 9; then
        info "already running$( [[ -s $STATE/last-step ]] && echo " – at “$(cut -d' ' -f2- "$STATE/last-step")” since $(date -d "@$(cut -d' ' -f1 "$STATE/last-step")" '+%H:%M:%S')")"
        info "stop it with: sudo systemctl kill --signal=KILL linkportal-agent.service; sudo pkill -9 -f linkportal-agent"
        return 0
    fi
    # RETURN-trapen fjerner seg selv: ellers blir den stående etter do_run og slår til når do_poll returnerer,
    # der $f ikke finnes – «f: unbound variable» med set -u, og hver timeskjøring endte med status 1
    local f; f=$(mktemp); trap 'rm -f "${f-}"; trap - RETURN' RETURN
    build_report > "$f"
    step "sending report to $URL"
    http_post "$URL/agent.php?a=report" "$f" "Authorization: Bearer $TOKEN"
    local resp=$HTTP_BODY
    case $HTTP_CODE in
        200) info "report sent ($(wc -l < "$f") lines)"
             mkdir -p "$STATE"; touch "$STATE/last-run"; rm -f "$STATE/last-error"
             self_update "$resp" ;;
        401) die "the portal does not know this agent (deleted?) – run --install again with the enrolment key" ;;
        *)   die "sending failed (HTTP $HTTP_CODE): $resp" ;;
    esac
}

heartbeat() { # livstegn: versjon, oppstart, siste rapport, siste feil
    echo "version=$AGENT_VERSION"
    echo "boot=$(( $(date +%s) - $(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0) ))"
    echo "last_run=$1"
    if [[ -s $STATE/last-error ]]; then echo "error=$(head -c 300 "$STATE/last-error" | tr -d '\r\n')"; fi
    echo "transport=$(transport)"
    if [[ -s $SIGNPEM ]]; then echo "sign=pinned $(sign_fp "$SIGNPEM")"; else echo "sign=none"; fi
}

# Hvert minutt: send rapport hvis det er gått en time, eller hvis noen har trykket «Sjekk nå» i portalen
do_poll() {
    load_conf
    local last=0
    [[ -f $STATE/last-run ]] && last=$(stat -c %Y "$STATE/last-run")
    if (( $(date +%s) - last >= INTERVAL )); then do_run; return; fi
    mkdir -p "$STATE"
    # Livstegn til portalen: versjon, når maskinen startet, siste rapport og siste feil
    local f; f=$(mktemp); heartbeat "$last" > "$f"
    http_post "$URL/agent.php?a=poll" "$f" "Authorization: Bearer $TOKEN"
    rm -f "$f"
    # Pass på at timeren er slått på (overlever omstart)
    if have systemctl && [[ -d /run/systemd/system && -f $TIMER ]] && ! systemctl is-enabled --quiet linkportal-agent.timer 2>/dev/null; then
        timeout 20 systemctl enable linkportal-agent.timer >/dev/null 2>&1 && info "re-enabled linkportal-agent.timer"
    fi
    if [[ $HTTP_CODE != 200 ]]; then
        printf '%s %s\n' "$(date +%s)" "contact with the portal failed (HTTP $HTTP_CODE)${HTTP_BODY:+: ${HTTP_BODY:0:200}}" > "$STATE/last-error"
        return 0
    fi
    if grep -qx 'run=1' <<<"$HTTP_BODY"; then info "the portal asked for a new check"; FRESH=1 do_run; return; fi
    self_update "$HTTP_BODY"
}

# ---------------------------------------------------------------------------
#  Signerte oppdateringer: med festet nøkkel godtas bare skript signert med den (bin/sign-agent.sh)
# ---------------------------------------------------------------------------
# Fingeravtrykk = SHA-256 av RSA-modulus som store heks-tegn (samme regel på portalen og i Windows-agenten)
sign_fp() { have openssl || return 1; printf '%s' "$(openssl rsa -pubin -in "$1" -noout -modulus 2>/dev/null | cut -d= -f2 | tr 'a-f' 'A-F' | sed 's/^\(00\)*//' | tr -d '\n')" | openssl dgst -sha256 | awk '{print toupper($NF)}'; }

# Hent portalens offentlige nøkkel og fest den. Med fingeravtrykk må det stemme; uten festes den ved første bruk.
pin_sign_key() { # $1 = forventet fingeravtrykk (tomt = første bruk)
    have openssl || { [[ -z $1 ]] && return 0; die "--sign-fp needs openssl"; }
    local tmp; tmp=$(mktemp)
    # 404 er normalt når portalen ikke signerer – ikke skriv curl-feilen til loggen da
    if ! http_get "$URL/agent/signing-pub.pem" "$tmp" 2>/dev/null || ! grep -q 'BEGIN PUBLIC KEY' "$tmp"; then
        rm -f "$tmp"; [[ -z $1 ]] && return 0; die "the portal has no signing key (agent/signing-pub.pem)"
    fi
    local fp; fp=$(sign_fp "$tmp")
    if [[ -n $1 && $fp != "$1" ]]; then rm -f "$tmp"; die "the portal signing key does not match --sign-fp (got $fp) – not installed"; fi
    install -m 0644 -o root -g root "$tmp" "$SIGNPEM.new" && mv "$SIGNPEM.new" "$SIGNPEM"; rm -f "$tmp"
    info "signed updates: pinned key $fp$([[ -z $1 ]] && echo ' (first use)')"
}

# 0 = skriptet $1 er signert med den festede nøkkelen ($2 = adressen til skriptet; signaturen ligger på $2.sig)
verify_signed() {
    [[ -s $SIGNPEM ]] || return 0
    have openssl || { info "openssl is missing – cannot verify the signature"; return 1; }
    local s b; s=$(mktemp); b=$(mktemp)
    if http_get "$2.sig" "$s" && openssl base64 -d -A -in "$s" -out "$b" 2>/dev/null \
       && openssl dgst -sha256 -verify "$SIGNPEM" -signature "$b" "$1" >/dev/null 2>&1; then rm -f "$s" "$b"; return 0; fi
    rm -f "$s" "$b"; info "the signature of $2 is missing or invalid"
    # Vises i portalen (agentens detaljside og systemloggen) – kan bety at noen har tuklet med agenten på portalen
    [[ -d $STATE ]] && printf '%s %s\n' "$(date +%s)" "update refused: the signature of $(basename "$2") is missing or invalid" > "$STATE/last-error"
    return 1
}

# Portalen sier hvilken versjon som er nyest; last ned og bytt ut oss selv
self_update() {
    local latest; latest=$(sed -n 's/^latest=//p' <<<"$1" | head -1)
    [[ $latest =~ ^[0-9]+$ ]] && (( latest > AGENT_VERSION )) || return 0
    local tmp; tmp=$(mktemp)
    if http_get "$URL/agent/linkportal-agent.sh" "$tmp" && head -1 "$tmp" | grep -q bash && bash -n "$tmp" \
       && grep -q "^readonly AGENT_VERSION=$latest\$" "$tmp" && verify_signed "$tmp" "$URL/agent/linkportal-agent.sh"; then
        install -m 0750 -o root -g root "$tmp" "$BIN"
        rm -f "$tmp"
        info "updated from v$AGENT_VERSION to v$latest"
        rm -f "$STATE/last-run"   # neste kjøring (om et minutt, med ny versjon) sender full rapport, så det nye vises med en gang
        # Ikke kjør systemctl synkront herfra: vi kjører selv inne i linkportal-agent.service, og
        # «systemctl enable --now» på timeren kan da vente på oss selv (henger til noen dreper den).
        if have systemd-run && [[ -d /run/systemd/system ]]; then
            systemd-run --quiet --no-block --collect --unit="linkportal-agent-setup-$$" --on-active=5 "$BIN" --setup >/dev/null 2>&1 \
                || timeout 30 "$BIN" --setup >/dev/null 2>&1 || true
        else
            timeout 30 "$BIN" --setup >/dev/null 2>&1 || true
        fi
    else
        rm -f "$tmp"; info "found a new version (v$latest), but the download was invalid – will try again later"
    fi
}

# Timer, apt-hook (og cron uten systemd) – brukes av --install og ved selvoppdatering
setup_units() {
    if have systemctl && [[ -d /run/systemd/system ]]; then
        cat > "$UNIT" <<EOF
[Unit]
Description=Link Portal-agent – sender sikkerhetsstatus til portalen
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN --poll
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=15min
EOF
        cat > "$TIMER" <<EOF
[Unit]
Description=Link Portal agent: asks the portal every minute, full report every hour

[Timer]
# Kalender-timer: fyrer hvert minutt uansett hva som skjedde forrige gang, også rett etter omstart
OnBootSec=45s
OnCalendar=*-*-* *:*:00
RandomizedDelaySec=20
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF
        timeout 30 systemctl daemon-reload || true
        timeout 30 systemctl enable linkportal-agent.timer >/dev/null 2>&1 || true
        timeout 30 systemctl --no-block restart linkportal-agent.timer >/dev/null 2>&1 || true
        systemctl is-enabled --quiet linkportal-agent.timer 2>/dev/null \
            || echo "linkportal-agent: WARNING: could not enable linkportal-agent.timer – it will not start after a reboot (check: systemctl enable linkportal-agent.timer)" >&2
        rm -f "$CRON"
        if [[ -d /etc/apt/apt.conf.d ]]; then
            cat > "$APT_HOOK" <<'EOF'
// Link Portal agent: send a new report about 30 s after packages are installed/updated
DPkg::Post-Invoke { "if [ -x /usr/local/sbin/linkportal-agent ] && command -v systemd-run >/dev/null 2>&1; then systemd-run --quiet --no-block --collect --unit=linkportal-agent-apt --on-active=30 /usr/local/sbin/linkportal-agent --run >/dev/null 2>&1 || true; fi"; };
EOF
            chmod 644 "$APT_HOOK"
        fi
        echo "linkportal-agent.timer (every minute)$([[ -f $APT_HOOK ]] && echo " and apt hook")"
    else
        echo "* * * * * root $BIN --poll >/dev/null 2>&1" > "$CRON"
        echo "$CRON (every minute)"
    fi
}

do_install() {
    [[ $URL =~ ^https?:// ]] || die "--url https://portal is missing"
    [[ -n $KEY ]] || die "--key is missing (see Security → Agents)"
    URL=${URL%/}
    have curl || have wget || die "install curl first"
    if [[ $URL == http://* ]] && ((!ALLOW_HTTP)); then
        die "$URL is unencrypted HTTP – the token and reports would travel in clear text. Use https:// (the portal can get its own certificate with install.sh --tls selfsigned). To do it anyway, add --allow-http."
    fi
    if [[ -n $CA ]]; then
        [[ -r $CA ]] && grep -q 'BEGIN CERTIFICATE' "$CA" || die "--ca $CA is not a certificate (PEM)"
        install -m 0644 -o root -g root "$CA" "$CAFILE.new" && mv "$CAFILE.new" "$CAFILE"
        info "using the portal CA ($CAFILE) to verify the certificate"
    fi
    [[ -z $SIGN_FP || $SIGN_FP =~ ^[A-F0-9]{64}$ ]] || die "--sign-fp must be 64 hex characters (from Add agent)"
    pin_sign_key "$SIGN_FP"

    info "enrolling with $URL …"
    local f; f=$(mktemp)
    { echo "LPAGENT $AGENT_VERSION"; collect_meta; } > "$f"
    http_post "$URL/agent.php?a=enroll" "$f" "X-Enroll-Key: $KEY"
    local resp=$HTTP_BODY
    rm -f "$f"
    [[ $HTTP_CODE == 200 ]] || die "enrolment failed (HTTP $HTTP_CODE): $resp"
    TOKEN=$(sed -n 's/^token=//p' <<<"$resp")
    [[ $TOKEN =~ ^[a-f0-9]{64}$ ]] || die "got no token from the portal"

    local tmp; tmp=$(mktemp)
    http_get "$URL/agent/linkportal-agent.sh" "$tmp" || die "could not download the agent from $URL/agent/linkportal-agent.sh"
    head -1 "$tmp" | grep -q bash || die "the downloaded agent does not look right"
    verify_signed "$tmp" "$URL/agent/linkportal-agent.sh" || { rm -f "$tmp"; die "the downloaded agent is not signed with the pinned key – not installed"; }
    install -m 0750 -o root -g root "$tmp" "$BIN"; rm -f "$tmp"
    printf 'URL=%s\nTOKEN=%s\nINSECURE=%s\nALLOW_HTTP=%s\n' "$URL" "$TOKEN" "$INSECURE" "$ALLOW_HTTP" > "$CONF"
    chmod 600 "$CONF"
    info "installed: $BIN, $CONF and $(setup_units)"
    do_run
}

do_uninstall() {
    if have systemctl; then
        systemctl disable --now linkportal-agent.timer >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT" "$TIMER" "$CRON" "$CONF" "$BIN" "$APT_HOOK" "$CAFILE" "$SIGNPEM"
    rm -rf "$STATE"
    have systemctl && systemctl daemon-reload 2>/dev/null
    info "the agent has been removed (delete it in Security → Agents too)"
}

# Feilsøking: sudo linkportal-agent --status
do_status() {
    load_conf
    echo "Agent        : v$AGENT_VERSION, portal $URL ($(transport))"
    echo "Signing      : $( [[ -s $SIGNPEM ]] && echo "pinned key $(sign_fp "$SIGNPEM" || echo ?)" || echo "no key pinned – updates are not signature-checked")"
    if have systemctl && [[ -d /run/systemd/system ]]; then
        echo "Timer        : $(systemctl is-enabled linkportal-agent.timer 2>&1) / $(systemctl is-active linkportal-agent.timer 2>&1)"
        echo "Next         : $(systemctl show linkportal-agent.timer -p NextElapseUSecRealtime --value 2>/dev/null)"
        echo "Last run     : $(systemctl show linkportal-agent.service -p ExecMainExitTimestamp --value 2>/dev/null) (status $(systemctl show linkportal-agent.service -p ExecMainStatus --value 2>/dev/null))"
    else
        echo "Scheduling   : $( [[ -f $CRON ]] && echo "$CRON" || echo 'MISSING' )"
    fi
    local last=0; [[ -f $STATE/last-run ]] && last=$(stat -c %Y "$STATE/last-run")
    echo "Last report  : $( ((last)) && date -d "@$last" '+%d.%m.%Y %H:%M:%S' || echo never)"
    [[ -s $STATE/last-step ]] && echo "Last step    : $(date -d "@$(cut -d' ' -f1 "$STATE/last-step")" '+%d.%m %H:%M:%S') – $(cut -d' ' -f2- "$STATE/last-step")"
    [[ -s $STATE/last-error ]] && echo "Last error   : $(date -d "@$(cut -d' ' -f1 "$STATE/last-error")" '+%d.%m %H:%M') – $(cut -d' ' -f2- "$STATE/last-error")"
    local f; f=$(mktemp); heartbeat "$last" > "$f"
    http_post "$URL/agent.php?a=poll" "$f" "Authorization: Bearer $TOKEN"; rm -f "$f"
    echo "Contact now  : HTTP $HTTP_CODE $( [[ $HTTP_CODE == 200 ]] && echo OK || echo "– ${HTTP_BODY:0:200}")"
}

case $MODE in
    status)    do_status ;;
    install)   do_install ;;
    uninstall) do_uninstall ;;
    print)     build_report ;;
    run)       FRESH=1 do_run ;;
    poll)      do_poll ;;
    setup)     load_conf; setup_units >/dev/null ;;
esac
