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
#   linkportal-agent --actions on|off  let the portal install security updates and restart this machine (off by default)
# For servers that cannot reach the portal, the portal can connect to the agent instead: choose it under Add agent and run
# the install file from there (--install --pull). The agent then listens on one TCP port and never calls the portal.
set -uo pipefail
umask 077

readonly AGENT_VERSION=16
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
# Når portalen kobler til agenten (--pull): egen bruker, mappe og enheter for lytteren
readonly PULL_USER=lpagent
readonly PULL_DIR=/var/lib/linkportal-agent-pull
readonly PULL_LIB=/usr/local/lib/linkportal-agent
readonly PULL_SOCKET=/etc/systemd/system/linkportal-agent-listen.socket
readonly PULL_SERVICE=/etc/systemd/system/linkportal-agent-listen@.service

URL="" KEY="" TOKEN="" INSECURE=0 ALLOW_HTTP=0 CA="" SIGN_FP="" MODE=run
PULL=0 PULL_ID="" PORT="" ALLOW="" SECRET="" SIGN_PEM="" ACTIONS=0 DO=()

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
        --actions)   MODE=actions; DO=("${2-}"); shift ;;
        --do)        MODE=do; DO=("${2-}" "${3-}" "${4-}"); (($# > 3)) || die "--do is only used by the agent itself"; shift 3 ;;   # startes av agenten selv (take_action)
        --url)       URL=${2-}; shift ;;
        --key)       KEY=${2-}; shift ;;
        --insecure)  INSECURE=1 ;;
        --ca)        CA=${2-}; shift ;;
        --sign-fp)   SIGN_FP=$(tr 'a-f' 'A-F' <<<"${2-}"); shift ;;
        --allow-http) ALLOW_HTTP=1 ;;
        --pull)      PULL=1 ;;                 # portalen kobler til oss; nøkkelen leses fra stdin
        --id)        PULL_ID=${2-}; shift ;;
        --port)      PORT=${2-}; shift ;;
        --allow)     ALLOW=${2-}; shift ;;
        --sign-pem)  SIGN_PEM=${2-}; shift ;;
        -h|--help)   sed -n '2,24p' "$0" 2>/dev/null; exit 0 ;;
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
    if ((PULL)); then echo portal; elif [[ $URL != https://* ]]; then echo http; elif ((INSECURE)); then echo https-unverified; elif [[ -s $CAFILE ]]; then echo https-pinned; else echo https; fi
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
        case $k in URL) URL=$v ;; TOKEN) TOKEN=$v ;; INSECURE) INSECURE=$v ;; ALLOW_HTTP) ALLOW_HTTP=$v ;; ACTIONS) ACTIONS=$v ;;
            PULL) PULL=$v ;; ID) PULL_ID=$v ;; PORT) PORT=$v ;; ALLOW) ALLOW=$v ;; SECRET) SECRET=$v ;; esac
    done < "$CONF"
    if [[ $PULL == 1 ]]; then
        [[ $SECRET =~ ^[a-f0-9]{64}$ && $PULL_ID =~ ^[a-f0-9]{12}$ && $PORT =~ ^[0-9]+$ ]] || die "$CONF is incomplete – run the install file from the portal again"
        return 0
    fi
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
    if [[ -f /var/log/apt/history.log ]]; then echo "last_upgrade=$(stat -c %Y /var/log/apt/history.log)"
    elif ! have dpkg-query && have rpm; then echo "last_upgrade=$(T 60 rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1)"; fi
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

# Ventende oppdateringer i apt: navn, nå, ny, sikkerhet(0/1)
apt_pending() {
    LC_ALL=C T 120 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '
        /^Inst / {
            name=$2; cur=""; rest=$0
            if ($3 ~ /^\[/) { cur=$3; gsub(/[\[\]]/, "", cur) }
            i=index(rest, "("); paren=substr(rest, i+1); split(paren, p, " ")
            new=p[1]; sec=(paren ~ /-security|Debian-Security|security\./) ? 1 : 0
            print name "\t" cur "\t" new "\t" sec "\t\t\t"
        }'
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
        apt_pending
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

# Automatiske oppdateringer: innstillingene slik systemet selv leser dem, når det sist kjørte, og hva som ble installert.
# Setter AUTO_ST (pass|fail) og AUTO_WHY, som herdingssjekken bruker.
AUTO_ST="" AUTO_WHY=""
av() { local v; v=$(clean "${2-}"); [[ -n $v ]] || return 0; printf '%s\t%s\n' "$1" "${v:0:200}"; }
apt_val()  { sed -nE "s/^$1 \"(.*)\";\$/\1/Ip" <<<"$AUTO_CFG" | tail -1; }
apt_list() { sed -nE "s/^$1::[^ ]* \"(.*)\";\$/\1/Ip" <<<"$AUTO_CFG" | grep . | head -40; }
ini_val()  { # ini_val FIL SEKSJON NØKKEL
    awk -v s="[$2]" -v k="$3" '/^[ \t]*\[/ {gsub(/[ \t\r]/, ""); on = ($0 == s); next}
        on && /^[ \t]*[^#; \t]/ {i = index($0, "="); if (!i) next; n = substr($0, 1, i - 1); gsub(/[ \t]/, "", n); if (n == k) {v = substr($0, i + 1); gsub(/^[ \t]+|[ \t\r]+$/, "", v)}} END {print v}' "$1" 2>/dev/null
}
sysd() { have systemctl && [[ -d /run/systemd/system ]]; }
# Når en timer sist gikk og går neste gang, og om tjenesten den starter feilet
timer_info() {
    sysd || return 0
    local t; av timer "$1"
    av timer_enabled "$(T 5 systemctl is-enabled "$1" 2>/dev/null)"; av timer_active "$(T 5 systemctl is-active "$1" 2>/dev/null)"
    t=$(T 5 systemctl show "$1" -p NextElapseUSecRealtime --value 2>/dev/null); [[ -n $t && $t != n/a ]] && av next "$(date -d "$t" +%s 2>/dev/null)"
    [[ -f /var/lib/systemd/timers/stamp-$1 ]] && av triggered "$(stat -c %Y "/var/lib/systemd/timers/stamp-$1")"
    t=$(T 5 systemctl show "${1%.timer}.service" -p Result --value 2>/dev/null); [[ -n $t && $t != success ]] && av error "${1%.timer}.service: $t"
    return 0
}
timer_on() { ! sysd || { out_has '^(enabled|static)' systemctl is-enabled "$1" && out_has '^active' systemctl is-active "$1"; }; }

collect_auto() {
    echo "@auto"
    if have apt-config; then auto_apt
    elif have dnf || have yum; then auto_dnf
    else av tool unknown; fi
    # Omstart som alt er bestilt (shutdown -r KLOKKESLETT, som unattended-upgrades bruker)
    if grep -qs '^MODE=reboot' /run/systemd/shutdown/scheduled; then av reboot_at "$(sed -n 's/^USEC=\([0-9]*\)[0-9]\{6\}$/\1/p' /run/systemd/shutdown/scheduled)"; fi
}

auto_apt() {
    local AUTO_CFG inst=0 on every x id=${OS_ID^} U=Unattended-Upgrade
    AUTO_CFG=$(T 10 apt-config dump 2>/dev/null)
    av tool unattended-upgrades
    [[ -x /usr/bin/unattended-upgrade ]] && inst=1
    on=$(apt_val APT::Periodic::Enable); every=$(apt_val APT::Periodic::Unattended-Upgrade)
    av installed $inst; av enable "${on:-1}"; av every "${every:-0}"; av lists_every "$(apt_val APT::Periodic::Update-Package-Lists)"
    while IFS= read -r x; do   # samme utskifting som unattended-upgrades gjør
        x=${x//'${distro_id}'/$id}; x=${x//'${distro_codename}'/${VERSION_CODENAME:-}}; av origin "$x"
    done < <(apt_list $U::Allowed-Origins; apt_list $U::Origins-Pattern)
    while IFS= read -r x; do av exclude "$x"; done < <(apt_list $U::Package-Blacklist)
    while IFS= read -r x; do av only "$x"; done < <(apt_list $U::Package-Whitelist); av only_strict "$(apt_val $U::Package-Whitelist-Strict)"
    av reboot "$(apt_val $U::Automatic-Reboot)"; av reboot_time "$(apt_val $U::Automatic-Reboot-Time)"; av reboot_users "$(apt_val $U::Automatic-Reboot-WithUsers)"
    av on_shutdown "$(apt_val $U::InstallOnShutdown)"; av remove_kernels "$(apt_val $U::Remove-Unused-Kernel-Packages)"; av remove_deps "$(apt_val $U::Remove-Unused-Dependencies)"
    av mail "$(apt_val $U::Mail)"; av mail_when "$(apt_val $U::MailReport)"
    timer_info apt-daily-upgrade.timer

    # Siste fullførte kjøring, og feil i den siste kjøringen
    local log=/var/log/unattended-upgrades/unattended-upgrades.log s=/var/lib/apt/periodic/unattended-upgrades-stamp
    [[ -f $s ]] && av last_run "$(stat -c %Y "$s")"
    [[ -f $log ]] && av error "$(tail -n 400 "$log" | awk '/ INFO Starting unattended/ {e = ""} / ERROR / {if (e == "") e = $0} END {print e}' | sed -E 's/^([0-9-]+ [0-9:]+),[0-9]+ ERROR /\1 /')"
    # Hva som faktisk er installert automatisk, samlet per dag (apt lager én transaksjon per pakke)
    if ((inst)); then
        local d n p
        { zcat -f /var/log/apt/history.log.1.gz; cat /var/log/apt/history.log; } 2>/dev/null | awk '
            /^Start-Date: / {day = $2; tm = $3; mine = 0}
            /^Commandline: / {mine = ($0 ~ /^Commandline: ([^ ]*python3? )?([^ ]*\/)?unattended-upgrade( |$)/)}
            mine && /^(Upgrade|Install): / {
                sub(/^[A-Za-z]+: /, ""); gsub(/\([^)]*\)/, ""); k = split($0, a, ",")
                for (i = 1; i <= k; i++) {gsub(/[ \t]/, "", a[i]); sub(/:.*/, "", a[i]); if (a[i] != "" && !((day, a[i]) in seen)) {seen[day, a[i]] = 1; if (!(day in c)) o[++m] = day; c[day]++; t[day] = tm; l[day] = l[day] (l[day] == "" ? "" : ", ") a[i]}}
            }
            END {for (i = m; i > 0 && i > m - 10; i--) print o[i] " " t[o[i]] "\t" c[o[i]] "\t" substr(l[o[i]], 1, 290)}' \
        | while IFS=$'\t' read -r d n p; do printf 'done\t%s\t%s\tunattended-upgrades\t%s\n' "$(date -d "$d" +%s 2>/dev/null)" "$n" "$p"; done
    fi

    AUTO_ST=fail
    if ((!inst)); then AUTO_WHY="unattended-upgrades is not installed"
    elif [[ ${on:-1} =~ ^0+$ ]]; then AUTO_WHY="turned off with APT::Periodic::Enable \"0\""
    elif [[ ${every:-0} =~ ^0+[smhd]?$ ]]; then AUTO_WHY="unattended-upgrades is not enabled"
    elif ! timer_on apt-daily-upgrade.timer; then AUTO_WHY="apt-daily-upgrade.timer is not running"
    elif [[ -z $(apt_list $U::Allowed-Origins; apt_list $U::Origins-Pattern) ]]; then AUTO_WHY="no package sources are allowed"
    else AUTO_ST=pass AUTO_WHY="unattended-upgrades"; fi
}

auto_dnf() {
    local tool="" conf="" unit="" u apply
    if have dnf5 && [[ -e /usr/lib/systemd/system/dnf5-automatic.timer || -e /usr/lib/systemd/system/dnf-automatic.timer ]]; then tool=dnf5-automatic
    elif [[ -e /usr/bin/dnf-automatic || -e /etc/dnf/automatic.conf ]]; then tool=dnf-automatic
    elif [[ -e /etc/yum/yum-cron.conf ]]; then tool=yum-cron conf=/etc/yum/yum-cron.conf; fi
    if [[ -z $tool ]]; then av tool dnf-automatic; av installed 0; AUTO_ST=fail AUTO_WHY="dnf-automatic is not installed"; return 0; fi
    av tool "$tool"; av installed 1
    if [[ -z $conf ]]; then for u in /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf /usr/share/dnf5/dnf5-plugins/automatic.conf; do [[ -f $u ]] && { conf=$u; break; }; done; fi
    apply=$(ini_val "$conf" commands apply_updates)
    # Egne timere overstyrer innstillingen (dnf-automatic-install installerer alltid, de to andre aldri)
    if sysd; then
        for u in dnf-automatic-install.timer dnf5-automatic.timer dnf-automatic.timer dnf-automatic-download.timer dnf-automatic-notifyonly.timer yum-cron.service; do
            out_has '^enabled' systemctl is-enabled "$u" && { unit=$u; break; }
        done
    fi
    case $unit in dnf-automatic-install.timer) apply=yes ;; dnf-automatic-download.timer|dnf-automatic-notifyonly.timer) apply=no ;; esac
    av apply "${apply:-no}"; av download "$(ini_val "$conf" commands download_updates)"
    u=$(ini_val "$conf" commands upgrade_type); [[ -n $u ]] || u=$(ini_val "$conf" commands update_cmd)
    av type "${u:-default}"; av reboot "$(ini_val "$conf" commands reboot)"
    av exclude "$(ini_val "$conf" base exclude)"; av exclude "$(ini_val "$conf" base excludepkgs)"
    for u in /etc/dnf/dnf.conf /etc/yum.conf; do [[ -f $u && ! -L $u ]] && { av exclude "$(ini_val "$u" main exclude)"; av exclude "$(ini_val "$u" main excludepkgs)"; }; done
    [[ $(ini_val "$conf" emitters emit_via) == *email* ]] && av mail "$(ini_val "$conf" email email_to)"
    if [[ $unit == *.timer ]]; then timer_info "$unit"
    elif [[ -n $unit ]]; then av timer "$unit"; av timer_enabled enabled; av timer_active "$(T 5 systemctl is-active "$unit" 2>/dev/null)"; fi
    AUTO_ST=fail
    if [[ -z $unit ]]; then AUTO_WHY="$tool is installed, but no timer is enabled"
    elif [[ ! $apply =~ ^(yes|true|1|on)$ ]]; then AUTO_WHY="$tool only downloads or notifies (apply_updates = no)"
    else AUTO_ST=pass AUTO_WHY=$tool; fi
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
    if [[ -n $AUTO_ST ]]; then check auto_updates "$AUTO_ST" "$AUTO_WHY"; fi   # satt av collect_auto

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

# Drift: følger med i livstegnet hvert minutt, så portalen kan varsle uten å vente på neste rapport
health() {
    echo "load=$(awk '{print $1","$2}' /proc/loadavg),$(nproc 2>/dev/null || echo 1)"
    awk '/^MemTotal:/ {t=$2} /^MemAvailable:/ {a=$2} /^SwapTotal:/ {s=$2} /^SwapFree:/ {f=$2}
        END {if (t > 0) printf "mem=%d,%d,%d\n", (t-a)*100/t, t/1024, (s > 0 ? (s-f)*100/s : 0)}' /proc/meminfo
    # Lokale disker (nettverksdisker kan henge). Samme enhet montert flere steder tas med én gang.
    { T 5 df -PkTl 2>/dev/null; echo "@inodes"; T 5 df -Pil 2>/dev/null; } | awk '
        /^@inodes/ {ino=1; next}
        /^Filesystem/ {next}
        !ino {m=$7; for (i=8; i<=NF; i++) m=m " " $i
            if (m != "/" && $2 ~ /^(tmpfs|devtmpfs|squashfs|overlay|efivarfs|iso9660|udf|ramfs|fuse.*|nsfs|autofs)$/) next
            if (m ~ /^\/(proc|sys|dev|run|snap)\// || m ~ /[|]/ || $4+$5 <= 0 || ($1 in dev)) next
            dev[$1]=1; o[++n]=m; size[m]=$4+$5; used[m]=$4; next}
        {m=$6; for (i=7; i<=NF; i++) m=m " " $i; p=$5; sub(/%/, "", p); inode[m]=(p ~ /^[0-9]+$/ ? p : 0)}
        END {for (i=1; i<=n && i<=12; i++) print "disk=" o[i] "|" size[o[i]] "|" used[o[i]] "|" (inode[o[i]]+0)}'
    if sysd; then echo "failed=$(T 5 systemctl list-units --state=failed --plain --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -15 | paste -sd, -)"; fi
    if [[ -S /var/run/docker.sock ]] && have docker; then
        T 8 docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null | awk -F'|' '
            {n++; if ($2 == "running") r++; why = ""
             if ($2 == "restarting" || $2 == "dead") why = $2; else if ($3 ~ /\(unhealthy\)/) why = "unhealthy"
             if (why != "" && b++ < 15) print "cbad=" $1 "|" why}
            END {print "ctr=" (r+0) "," (n+0)}'
    fi
    if grep -qs '^MODE=reboot' /run/systemd/shutdown/scheduled; then sed -n 's/^USEC=\([0-9]*\)[0-9]\{6\}$/reboot_at=\1/p' /run/systemd/shutdown/scheduled; fi
    if actions_on; then echo "actions=1"; else echo "actions=0"; fi
    if [[ -s $STATE/action ]]; then echo "act=$(head -c 400 "$STATE/action" | tr -d '\r\n')"; fi
    return 0
}

# Containere (docker). Aldri miljøvariabler, etiketter eller kommandoer – der ligger det ofte passord.
collect_containers() {
    [[ -S /var/run/docker.sock ]] && have docker || return 0
    echo "@containers"
    local ids d; ids=$(T 15 docker ps -aq 2>/dev/null | head -200); [[ -n $ids ]] || return 0
    d=$(mktemp -d)
    T 15 docker ps -a --format '{{.Names}}	{{.Ports}}' > "$d/ports" 2>/dev/null
    # shellcheck disable=SC2086
    T 30 docker inspect --type container --format '{{.Image}}	{{.Name}}	{{.Config.Image}}	{{.State.Status}}	{{if .State.Health}}{{.State.Health.Status}}{{end}}	{{.RestartCount}}	{{.HostConfig.RestartPolicy.Name}}	{{.State.ExitCode}}	{{.State.StartedAt}}	{{.State.FinishedAt}}	{{index .Config.Labels "com.docker.compose.project"}}	{{index .Config.Labels "org.opencontainers.image.version"}}' $ids > "$d/c" 2>/dev/null
    cut -f1 "$d/c" | sort -u | while read -r i; do T 10 docker image inspect --format '{{.Id}}	{{join .RepoDigests ","}}	{{.Created}}	{{.Os}}/{{.Architecture}}' "$i" 2>/dev/null; done > "$d/i"
    awk -F'\t' -v OFS='\t' '
        FILENAME == ARGV[1] {ports[$1] = $2; next}
        FILENAME == ARGV[2] {dig[$1] = $2; made[$1] = $3; next}
        {n = $2; sub(/^\//, "", n); gsub(/<no value>/, ""); print n, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, substr($1, 8, 12), dig[$1], made[$1], substr(ports[n], 1, 190)}' "$d/ports" "$d/i" "$d/c"
    rm -rf "$d"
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
    step "containers";   collect_containers
    step "users";        collect_users
    step "automatic updates"; collect_auto
    step "hardening";    collect_checks
    collect_log
}

# ---------------------------------------------------------------------------
#  Kjøring
# ---------------------------------------------------------------------------
do_run() {
    load_conf
    mkdir -p "$STATE"
    ((PULL)) || [[ -s $SIGNPEM ]] || pin_sign_key "" || true   # portalen har fått signeringsnøkkel: fest den (første bruk)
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
    if ((PULL)); then   # portalen henter rapporten selv
        step "storing the report for the portal"
        seal report "$f" || die "could not store the report for the portal"
        info "report ready for the portal ($(wc -l < "$f") lines)"
        touch "$STATE/last-run"; rm -f "$STATE/last-error"
        return 0
    fi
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
    health
}

# Hvert minutt: send rapport hvis det er gått en time, eller hvis noen har trykket «Sjekk nå» i portalen
do_poll() {
    load_conf
    if ((PULL)); then pull_poll; return; fi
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
    local ln; ln=$(sed -n 's/^action=//p' <<<"$HTTP_BODY" | head -1)
    # shellcheck disable=SC2086
    if [[ $ln =~ ^[a-f0-9]{16}\ [a-z]+\ [a-z0-9:-]+\ [0-9]{10}$ ]]; then take_action $ln; fi
    if grep -qx 'run=1' <<<"$HTTP_BODY"; then info "the portal asked for a new check"; FRESH=1 do_run; return; fi
    self_update "$HTTP_BODY"
}

# ---------------------------------------------------------------------------
#  Handlinger fra portalen (av som standard)
# ---------------------------------------------------------------------------
# Slås på her på maskinen med «linkportal-agent --actions on». Portalen kan ikke slå det på selv.
# Bare disse faste handlingene finnes, og ingenting fra portalen blir noen gang kjørt som en kommando:
#   security          installer ventende sikkerhetsoppdateringer
#   reboot now|TT:MM  start på nytt (maskinens egen tid)
#   cancel            avbryt en bestilt omstart
# Godtas bare over HTTPS med sjekket sertifikat, eller når portalen kobler til (da er handlingen signert med agentens nøkkel).
actions_on() { [[ $ACTIONS == 1 ]] && [[ $(transport) =~ ^(https|https-pinned|portal)$ ]]; }
do_actions() {
    load_conf
    case $1 in on|off) ;; *) die "use --actions on or --actions off" ;; esac
    if [[ $1 == on && ! $(transport) =~ ^(https|https-pinned|portal)$ ]]; then
        die "actions need HTTPS with a verified certificate (now: $(transport)) – reinstall with the command under Add agent"
    fi
    local t; t=$(mktemp "$CONF.XXXXXX"); chmod 600 "$t"
    { grep -v '^ACTIONS=' "$CONF"; echo "ACTIONS=$([[ $1 == on ]] && echo 1 || echo 0)"; } > "$t" && mv "$t" "$CONF"
    if [[ $1 == on ]]; then info "actions are on: the portal can install security updates and restart this machine. Turn off with: sudo linkportal-agent --actions off"
    else info "actions are off: the portal can only read from this machine"; fi
}
act_state() { mkdir -p "$STATE"; printf '%s %s %s %s\n' "$1" "$2" "$(date +%s)" "$(clean "${3-}" | cut -c1-280)" > "$STATE/action.new" && mv "$STATE/action.new" "$STATE/action"; }
# take_action ID HANDLING VERDI UTLØPER – sjekk, husk ID-en (så samme bestilling aldri kjøres to ganger) og start
take_action() {
    local id=$1 kind=$2 arg=$3 exp=$4 done=$STATE/actions-done
    [[ $id =~ ^[a-f0-9]{16}$ && $exp =~ ^[0-9]{10}$ && "$kind $arg" =~ ^(security\ -|cancel\ -|reboot\ (now|([01][0-9]|2[0-3]):[0-5][0-9]))$ ]] || { info "ignored an unknown action from the portal"; return 0; }
    actions_on || { info "refused an action from the portal: actions are off on this machine"; return 0; }
    grep -qsx "$id" "$done" && return 0
    if have systemctl && systemctl is-active --quiet linkportal-agent-action.service 2>/dev/null; then return 0; fi   # én om gangen; portalen spør igjen
    { tail -n 200 "$done" 2>/dev/null; echo "$id"; } > "$done.new" && mv "$done.new" "$done"
    if (( $(date +%s) > exp )); then act_state "$id" failed "the request was too old when it reached the machine (is the clock right?)"; return 0; fi
    info "action from the portal: $kind $arg"
    act_state "$id" running "started"
    # Egen enhet, så den ikke stoppes sammen med dette minuttets kjøring
    if ! { sysd && systemd-run --quiet --no-block --collect --unit=linkportal-agent-action -p RuntimeMaxSec=3h "$BIN" --do "$id" "$kind" "$arg" >/dev/null 2>&1; }; then
        setsid nohup "$BIN" --do "$id" "$kind" "$arg" >/dev/null 2>&1 9>&- < /dev/null &
    fi
}
# Kjøres av take_action i egen enhet
do_action() {
    load_conf
    local id=$1 kind=$2 arg=$3 log=$STATE/action.log rc=0 n=0
    case $kind in
        security)
            local pk=()
            if have apt-get; then
                export DEBIAN_FRONTEND=noninteractive
                timeout 300 apt-get update -qq -o DPkg::Lock::Timeout=120 > "$log" 2>&1
                mapfile -t pk < <(apt_pending | awk -F'\t' '$4 == 1 {print $1}' | grep -E '^[a-z0-9][a-z0-9+.:-]*$')
                n=${#pk[@]}
                # Eksisterende konfigurasjonsfiler beholdes, og ingenting fjernes
                if ((n)); then timeout 7200 apt-get -y -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --no-remove install --only-upgrade -- "${pk[@]}" >> "$log" 2>&1 < /dev/null; rc=$?; fi
            elif have dnf; then n=-1; timeout 7200 dnf -y --refresh upgrade --security > "$log" 2>&1 < /dev/null; rc=$?
            elif have yum; then n=-1; timeout 7200 yum -y update --security > "$log" 2>&1 < /dev/null; rc=$?
            else act_state "$id" failed "no supported package manager"; return 0; fi
            chmod 600 "$log"
            if ((rc)); then act_state "$id" failed "$(grep -E '^(E|Error|Feil):' "$log" | head -1 | cut -c1-200 | grep . || echo "the package manager ended with status $rc") – see $log"
            else
                local r=""; if [[ -f /var/run/reboot-required ]] || { have needs-restarting && ! T 30 needs-restarting -r >/dev/null 2>&1; }; then r=" – restart needed"; fi
                if ((n == 0)); then act_state "$id" ok "no security updates were waiting$r"
                elif ((n < 0)); then act_state "$id" ok "security updates installed$r"
                else act_state "$id" ok "$n security updates installed$r"; fi
            fi ;;
        reboot)
            local m; m=$(shutdown -r "$([[ $arg == now ]] && echo +1 || echo "$arg")" "Link Portal" 2>&1) && act_state "$id" ok "$([[ $arg == now ]] && echo "restarts in one minute" || echo "restart booked for $arg")" || act_state "$id" failed "$m" ;;
        cancel)
            shutdown -c >/dev/null 2>&1; act_state "$id" ok "the booked restart was cancelled" ;;
    esac
    info "action $kind: $(cut -d' ' -f2,4- "$STATE/action")"
    [[ $kind == security ]] && FRESH=1 do_run
    return 0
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
        after_update "$latest"
    else
        rm -f "$tmp"; info "found a new version (v$latest), but the download was invalid – will try again later"
    fi
}

# Når $BIN er byttet ut med versjon $1
after_update() {
    info "updated from v$AGENT_VERSION to v$1"
    rm -f "$STATE/last-run"   # neste kjøring (om et minutt, med ny versjon) sender full rapport, så det nye vises med en gang
    # Ikke kjør systemctl synkront herfra: vi kjører selv inne i linkportal-agent.service, og
    # «systemctl enable --now» på timeren kan da vente på oss selv (henger til noen dreper den).
    if have systemd-run && [[ -d /run/systemd/system ]]; then
        systemd-run --quiet --no-block --collect --unit="linkportal-agent-setup-$$" --on-active=5 "$BIN" --setup >/dev/null 2>&1 \
            || timeout 30 "$BIN" --setup >/dev/null 2>&1 || true
    else
        timeout 30 "$BIN" --setup >/dev/null 2>&1 || true
    fi
}

# ---------------------------------------------------------------------------
#  Portalen kobler til agenten (--pull)
# ---------------------------------------------------------------------------
# For servere som ikke når portalen. Portalen kobler til en TCP-port her (gjerne gjennom NAT) hvert minutt.
#   - Portalen og agenten deler en tilfeldig 256-bits nøkkel. Egne nøkler for forespørsel, svar, innhold og oppdatering utledes av den.
#   - Innholdet er kryptert med AES-256 og beskyttet med HMAC-SHA256. Den som ikke har nøkkelen, får ikke noe svar.
#   - Lytteren er en liten egen fil som kjører som brukeren lpagent. Den har bare nøklene til forespørsel og svar, og kan
#     verken lese rapporten, lage en falsk en eller få noe installert. Den legger ferdig krypterte filer på linja.
#   - Alt som trenger root, gjøres av den vanlige timeren, som sjekker oppdateringer på nytt med en nøkkel lytteren ikke har.
pull_key() { printf 'linkportal-agent:%s:%s' "$1" "$SECRET" | openssl dgst -sha256 | awk '{print $NF}'; }
# HMAC-nøkkelen skrives som to ferdige blokker (ipad/opad), så den aldri står på en kommandolinje (synlig i ps)
pull_pads() { # pull_pads NØKKEL FIL  (nøkkelen er 64 tegn = én blokk)
    local i c x a="" b=""
    for ((i = 0; i < 64; i++)); do
        printf -v c '%d' "'${1:i:1}"
        printf -v x '\\x%02x' $((c ^ 0x36)); a+=$x
        printf -v x '\\x%02x' $((c ^ 0x5c)); b+=$x
    done
    # shellcheck disable=SC2059
    printf "$a" > "$2.i" && printf "$b" > "$2.o"
}
pull_hmac() { { cat "$1.i"; cat; } | openssl dgst -sha256 -binary | { cat "$1.o"; cat; } | openssl dgst -sha256 | awk '{print $NF}'; }
pull_sha() { openssl dgst -sha256 "$1" | awk '{print $NF}'; }

# Krypter filen $2 til den portalen henter ($1 = report|status)
seal() {
    local d ok=1 head; d=$(mktemp -d) || return 1
    pull_pads "$(pull_key blob)" "$d/k"; pull_key enc > "$d/p"
    head="LPB1 $1 $(date +%s)"
    # -iter 1: passordet er en tilfeldig 256-bits nøkkel, så det er ikke noe å gjette på
    gzip -c "$2" | openssl enc -aes-256-cbc -salt -pbkdf2 -iter 1 -md sha256 -pass "file:$d/p" -out "$d/c" \
        && { echo "$head $(printf '%s %s' "$head" "$(pull_sha "$d/c")" | pull_hmac "$d/k")"; cat "$d/c"; } > "$d/o" \
        && install -m 0640 -o root -g "$PULL_USER" "$d/o" "$PULL_DIR/out/.$1.new" && mv "$PULL_DIR/out/.$1.new" "$PULL_DIR/out/$1" && ok=0
    rm -rf "$d"
    return $ok
}
last_run() { if [[ -f $STATE/last-run ]]; then stat -c %Y "$STATE/last-run"; else echo 0; fi; }
seal_status() { local f; f=$(mktemp); heartbeat "$(last_run)" > "$f"; seal status "$f"; rm -f "$f"; }

pull_poll() {
    mkdir -p "$STATE"
    pull_update && return 0        # ny versjon er lagt inn; den tar over om et minutt
    if have systemctl && [[ -d /run/systemd/system ]] && ! systemctl is-active --quiet linkportal-agent-listen.socket; then
        if timeout 20 systemctl restart linkportal-agent-listen.socket >/dev/null 2>&1; then info "started the listener on port $PORT again"
        else printf '%s %s\n' "$(date +%s)" "the listener on port $PORT could not be started" > "$STATE/last-error"; fi
    fi
    seal_status
    local age run=0; age=$(( $(date +%s) - $(last_run) ))
    (( age >= INTERVAL )) && run=1
    # Minst to minutter mellom: en gammel forespørsel sendt på nytt av andre skal ikke kunne belaste maskinen
    if [[ -e $PULL_DIR/spool/run ]] && (( age >= 120 )); then
        rm -f "$PULL_DIR/spool/run"; info "the portal asked for a new check"; run=2
    fi
    ((run)) || return 0
    if ((run == 2)); then ( FRESH=1 do_run ); else ( do_run ); fi
    seal_status
}

# Oppdatering portalen har levert til lytteren. Alt sjekkes på nytt her. 0 = installert
pull_update() {
    local in=$PULL_DIR/spool/update
    [[ -f $in && ! -L $in ]] || return 1
    local d v=0 ls lg lp mac line="" why="" re='^LPU1 ([0-9]{1,6}) linux ([0-9]{1,7}) ([0-9]{1,5}) ([0-9]{1,5}) ([a-f0-9]{64})$'
    d=$(mktemp -d); timeout 20 head -c 2097152 "$in" > "$d/m"; rm -f "$in"
    IFS= read -r line < <(head -c 300 "$d/m" | tr -d '\0')
    # En handling i stedet for en oppdatering: LPC1 id handling verdi utløper mac
    if [[ $line =~ ^LPC1\ ([a-f0-9]{16})\ ([a-z]+)\ ([a-z0-9:-]+)\ ([0-9]{10})\ ([a-f0-9]{64})$ ]]; then
        local a1=${BASH_REMATCH[1]} a2=${BASH_REMATCH[2]} a3=${BASH_REMATCH[3]} a4=${BASH_REMATCH[4]} a5=${BASH_REMATCH[5]}
        pull_pads "$(pull_key act)" "$d/k"
        if [[ $(printf '%s' "${line% *}" | pull_hmac "$d/k") == "$a5" ]]; then take_action "$a1" "$a2" "$a3" "$a4"; else info "refused an action: wrong key"; fi
        rm -rf "$d"; return 1
    fi
    if [[ ! $line =~ $re ]]; then why="unknown format"
    else
        v=$((10#${BASH_REMATCH[1]})) ls=${BASH_REMATCH[2]} lg=${BASH_REMATCH[3]} lp=${BASH_REMATCH[4]} mac=${BASH_REMATCH[5]}
        tail -c +$((${#line} + 2)) "$d/m" > "$d/b"
        head -c "$ls" "$d/b" > "$d/s"
        tail -c +$((10#$ls + 1)) "$d/b" | head -c "$lg" > "$d/g"
        tail -c +$((10#$ls + 10#$lg + 1)) "$d/b" | head -c "$lp" > "$d/pem"
        pull_pads "$(pull_key upd)" "$d/k"
        if [[ $(printf '%s %s' "${line% *}" "$(pull_sha "$d/b")" | pull_hmac "$d/k") != "$mac" ]]; then why="wrong key"
        elif (( v <= AGENT_VERSION )); then rm -rf "$d"; return 1
        elif ! head -1 "$d/s" | grep -q bash || ! bash -n "$d/s" 2>/dev/null || ! grep -q "^readonly AGENT_VERSION=$v\$" "$d/s"; then why="the script is invalid"
        else
            # Portalen har fått signeringsnøkkel etter installasjonen: fest den (første bruk), som ellers
            if [[ ! -s $SIGNPEM ]] && grep -q 'BEGIN PUBLIC KEY' "$d/pem"; then
                install -m 0644 -o root -g root "$d/pem" "$SIGNPEM"; info "signed updates: pinned key $(sign_fp "$SIGNPEM") (first use)"
            fi
            if [[ -s $SIGNPEM ]] && ! { openssl base64 -d -A -in "$d/g" -out "$d/sig" 2>/dev/null \
                && openssl dgst -sha256 -verify "$SIGNPEM" -signature "$d/sig" "$d/s" >/dev/null 2>&1; }; then why="the signature is missing or invalid"; fi
        fi
    fi
    if [[ -n $why ]]; then
        rm -rf "$d"; info "update refused: $why"
        printf '%s %s\n' "$(date +%s)" "update refused: $why" > "$STATE/last-error"
        return 1
    fi
    install -m 0750 -o root -g root "$d/s" "$BIN"; rm -rf "$d"
    after_update "$v"
    return 0
}

pull_tools() {
    have openssl && have gzip || die "install openssl and gzip first"
    echo x | openssl enc -aes-256-cbc -pbkdf2 -iter 1 -md sha256 -pass pass:x >/dev/null 2>&1 || die "openssl 1.1.1 or newer is needed for the portal to connect to this agent"
}
# Lytteren: systemd tar imot forbindelsen og starter en liten fil som lpagent, én per forbindelse
setup_listener() {
    pull_tools
    id "$PULL_USER" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$PULL_DIR" --no-create-home --shell /usr/sbin/nologin "$PULL_USER" 2>/dev/null || die "could not create the user $PULL_USER"
    install -d -m 0750 -o root -g "$PULL_USER" "$PULL_DIR" "$PULL_DIR/keys" "$PULL_DIR/out"
    install -d -m 0700 -o "$PULL_USER" -g "$PULL_USER" "$PULL_DIR/spool"
    install -d -m 0755 -o root -g root "$PULL_LIB"
    pull_pads "$(pull_key req)" "$PULL_DIR/keys/req"; pull_pads "$(pull_key res)" "$PULL_DIR/keys/res"
    echo "$PULL_ID" > "$PULL_DIR/keys/id"; tr ', ' '\n\n' <<<"$ALLOW" | grep . > "$PULL_DIR/keys/allow" || true
    chown root:"$PULL_USER" "$PULL_DIR"/keys/*; chmod 0640 "$PULL_DIR"/keys/*
    cat > "$PULL_LIB/serve.new" <<'EOF'
#!/bin/bash
# Link Portal agent – answers the portal (started by systemd for each connection, as the user lpagent).
# Says nothing at all unless the request is signed with the shared key. Written by linkportal-agent; do not edit.
set -uo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
D=${LPA_DIR:-/var/lib/linkportal-agent-pull}; umask 077
hmac() { { cat "$D/keys/$1.i"; cat; } | openssl dgst -sha256 -binary | { cat "$D/keys/$1.o"; cat; } | openssl dgst -sha256 | awk '{print $NF}'; }
sha() { openssl dgst -sha256 "$1" | awk '{print $NF}'; }
num() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(( (10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d )); }
# Bare fra portalen, hvis det er satt opp slik (IPv4 med eller uten prefiks, IPv6 nøyaktig)
if [[ -s $D/keys/allow ]]; then
    ip=${REMOTE_ADDR-}; ip=${ip#::ffff:}; ok=0; v4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
    while IFS= read -r n; do
        net=${n%/*}; bits=${n#*/}; [[ $n == */* ]] || bits=32
        if [[ $ip =~ $v4 && $net =~ $v4 ]]; then
            m=$(( bits == 0 ? 0 : (0xffffffff << (32 - bits)) & 0xffffffff ))
            (( ($(num "$ip") & m) == ($(num "$net") & m) )) && ok=1
        elif [[ $ip == "$net" ]]; then ok=1; fi
    done < "$D/keys/allow"
    ((ok)) || { echo "refused: ${ip:-unknown address} is not allowed" >&2; exit 0; }
fi
# LPA1 id nonce run have bodylen bodysha mac
IFS= read -r -t 10 -n 400 q || exit 0
re='^LPA1 ([a-f0-9]{12}) ([a-f0-9]{32}) ([01]) ([0-9]{1,12}) ([0-9]{1,7}) ([a-f0-9]{64}) ([a-f0-9]{64})$'
[[ $q =~ $re ]] || exit 0
id=${BASH_REMATCH[1]} nonce=${BASH_REMATCH[2]} run=${BASH_REMATCH[3]} have=$((10#${BASH_REMATCH[4]})) len=$((10#${BASH_REMATCH[5]})) bsha=${BASH_REMATCH[6]} mac=${BASH_REMATCH[7]}
[[ $(printf '%s' "${q% *}" | hmac req) == "$mac" && $id == "$(cat "$D/keys/id")" ]] || { echo "refused: wrong key from ${REMOTE_ADDR-?}" >&2; exit 0; }
T=$(mktemp -d) || exit 1; trap 'rm -rf "$T"' EXIT
if (( len > 0 && len <= 2097152 )); then
    timeout 45 head -c "$len" > "$T/b"
    [[ $(sha "$T/b") == "$bsha" ]] || exit 0
    cp "$T/b" "$D/spool/.update" && mv "$D/spool/.update" "$D/spool/update"
fi
[[ $run == 1 ]] && : > "$D/spool/run"
: > "$T/s"; : > "$T/r"
cp "$D/out/status" "$T/s" 2>/dev/null
# Rapporten sendes bare når portalen har en annen enn den som ligger klar
if IFS=' ' read -r _ _ ts _ < <(head -n 1 "$D/out/report" 2>/dev/null) && [[ $ts =~ ^[0-9]+$ ]] && (( ts != have )); then cp "$D/out/report" "$T/r" 2>/dev/null; fi
h="LPA1 $nonce $(stat -c %s "$T/s") $(stat -c %s "$T/r") $(sha "$T/s") $(sha "$T/r")"
printf '%s %s\n' "$h" "$(printf '%s' "$h" | hmac res)"
cat "$T/s" "$T/r"
EOF
    chmod 0755 "$PULL_LIB/serve.new"; mv "$PULL_LIB/serve.new" "$PULL_LIB/serve"
    cat > "$PULL_SOCKET" <<EOF
[Unit]
Description=Link Portal agent: the portal connects here

[Socket]
ListenStream=$PORT
Accept=yes
MaxConnections=32
MaxConnectionsPerSource=8
# Mange forbindelser på kort tid skal ikke kunne slå av lytteren
TriggerLimitIntervalSec=0

[Install]
WantedBy=sockets.target
EOF
    # Isolasjonen systemd kan gi her. I noen containere (LXC uten nesting) finnes ikke alt, og da ville lytteren ikke startet
    local o box="" miss=""
    for o in "ProtectSystem=strict" ProtectHome=yes PrivateTmp=yes PrivateDevices=yes PrivateNetwork=yes; do
        if timeout 20 systemd-run --quiet --wait --collect -p "User=$PULL_USER" -p "$o" /bin/true >/dev/null 2>&1; then
            box+="$o"$'\n'; [[ $o == ProtectSystem* ]] && box+="ReadWritePaths=$PULL_DIR/spool"$'\n'
        else miss+=" $o"; fi
    done
    [[ -z $miss ]] || info "not available on this machine, so the listener runs without:$miss" >&2
    cat > "$PULL_SERVICE" <<EOF
[Unit]
Description=Link Portal agent: answers the portal
CollectMode=inactive-or-failed

[Service]
ExecStart=/bin/bash $PULL_LIB/serve
User=$PULL_USER
Group=$PULL_USER
StandardInput=socket
StandardOutput=socket
StandardError=journal
SyslogIdentifier=linkportal-agent-listen
# Avviste forsøk logges; systemds egne start/stopp-linjer hvert minutt gjør det ikke
SyslogLevel=notice
LogLevelMax=notice
RuntimeMaxSec=90
Nice=10
TasksMax=32
MemoryMax=128M
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX
${box}
EOF
    chmod 0644 "$PULL_SOCKET" "$PULL_SERVICE"
    timeout 30 systemctl daemon-reload || true
    timeout 30 systemctl enable linkportal-agent-listen.socket >/dev/null 2>&1 || true
    timeout 30 systemctl restart linkportal-agent-listen.socket || die "could not listen on port $PORT – is it in use? (ss -ltnp | grep :$PORT)"
}
remove_listener() {
    [[ -f $PULL_SOCKET || -d $PULL_DIR ]] || return 0
    have systemctl && systemctl disable --now linkportal-agent-listen.socket >/dev/null 2>&1
    rm -f "$PULL_SOCKET" "$PULL_SERVICE"; rm -rf "$PULL_DIR" "$PULL_LIB"
    id "$PULL_USER" >/dev/null 2>&1 && userdel "$PULL_USER" >/dev/null 2>&1
    return 0
}

do_install_pull() {
    [[ $PULL_ID =~ ^[a-f0-9]{12}$ ]] || die "--id is missing – use the install file from the portal"
    [[ $PORT =~ ^[1-9][0-9]{0,4}$ ]] && (( PORT <= 65535 )) || die "--port must be 1–65535"
    [[ $ALLOW =~ ^[0-9A-Fa-f.:/,\ ]*$ ]] || die "--allow is not a list of addresses"
    have systemctl && [[ -d /run/systemd/system ]] || die "systemd is needed for the portal to connect to this agent"
    pull_tools
    IFS= read -r -t 20 SECRET || true
    [[ $SECRET =~ ^[a-f0-9]{64}$ ]] || die "the key is missing – use the install file from the portal"
    grep -q "^readonly AGENT_VERSION=$AGENT_VERSION\$" "$0" 2>/dev/null || die "run the installer as a file, not through a pipe"
    if [[ -f $CONF ]] && ! grep -qx 'PULL=1' "$CONF"; then info "the agent that contacted the portal from this machine is replaced (delete the old one in Security → Agents)"; fi
    if [[ -n $SIGN_PEM ]]; then
        grep -q 'BEGIN PUBLIC KEY' "$SIGN_PEM" 2>/dev/null || die "--sign-pem is not a public key"
        install -m 0644 -o root -g root "$SIGN_PEM" "$SIGNPEM"
    fi
    install -m 0750 -o root -g root "$0" "$BIN"
    ACTIONS=$(sed -n 's/^ACTIONS=\([01]\)$/\1/p' "$CONF" 2>/dev/null)   # beholdes ved reinstallasjon
    printf 'PULL=1\nID=%s\nPORT=%s\nALLOW=%s\nSECRET=%s\nACTIONS=%s\n' "$PULL_ID" "$PORT" "$ALLOW" "$SECRET" "${ACTIONS:-0}" > "$CONF"
    chmod 600 "$CONF"; rm -f "$CAFILE"
    mkdir -p "$STATE"; rm -f "$STATE/last-run" "$STATE/last-error"
    local u; u=$(setup_units) || exit 1
    info "installed: $BIN, $CONF, $u and a listener on TCP port $PORT"
    ( do_run ); seal_status
    info "ready. Forward the port to this machine, then press “Test connection” in the portal."
    local from=${ALLOW%%[, ]*}
    if have ufw && out_has '^Status: active' ufw status; then info "ufw is on – open the port: sudo ufw allow $([[ -n $from ]] && echo "proto tcp from $from to any port $PORT" || echo "$PORT/tcp")"
    elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then info "firewalld is on – open the port: sudo firewall-cmd --permanent --add-port=$PORT/tcp && sudo firewall-cmd --reload"; fi
    return 0
}

# Timer, apt-hook (og cron uten systemd) – brukes av --install og ved selvoppdatering
setup_units() {
    if ((PULL)); then setup_listener; fi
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
    if ((PULL)); then do_install_pull; return; fi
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
    ACTIONS=$(sed -n 's/^ACTIONS=\([01]\)$/\1/p' "$CONF" 2>/dev/null)   # beholdes ved reinstallasjon
    printf 'URL=%s\nTOKEN=%s\nINSECURE=%s\nALLOW_HTTP=%s\nACTIONS=%s\n' "$URL" "$TOKEN" "$INSECURE" "$ALLOW_HTTP" "${ACTIONS:-0}" > "$CONF"
    chmod 600 "$CONF"
    remove_listener   # hvis portalen koblet til agenten før
    info "installed: $BIN, $CONF and $(setup_units)"
    do_run
}

do_uninstall() {
    if have systemctl; then
        systemctl disable --now linkportal-agent.timer >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT" "$TIMER" "$CRON" "$CONF" "$BIN" "$APT_HOOK" "$CAFILE" "$SIGNPEM"
    rm -rf "$STATE"
    remove_listener
    have systemctl && systemctl daemon-reload 2>/dev/null
    info "the agent has been removed (delete it in Security → Agents too)"
}

# Feilsøking: sudo linkportal-agent --status
do_status() {
    load_conf
    if ((PULL)); then echo "Agent        : v$AGENT_VERSION, the portal connects to TCP port $PORT${ALLOW:+ (only from $ALLOW)}"
    else echo "Agent        : v$AGENT_VERSION, portal $URL ($(transport))"; fi
    echo "Signing      : $( [[ -s $SIGNPEM ]] && echo "pinned key $(sign_fp "$SIGNPEM" || echo ?)" || echo "no key pinned – updates are not signature-checked")"
    echo "Actions      : $(actions_on && echo "on – the portal can install security updates and restart this machine" || echo "off – the portal can only read")"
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
    if ((PULL)); then
        echo "Listener     : $(systemctl is-enabled linkportal-agent-listen.socket 2>&1) / $(systemctl is-active linkportal-agent-listen.socket 2>&1), $(systemctl show linkportal-agent-listen.socket -p NAccepted --value 2>/dev/null) connections since it started"
        local ref; ref=$(journalctl -t linkportal-agent-listen -n 5 --no-pager -o short-iso 2>/dev/null | grep 'refused:')
        echo "Refused      : ${ref:-none}"
        return 0
    fi
    local f; f=$(mktemp); heartbeat "$last" > "$f"
    http_post "$URL/agent.php?a=poll" "$f" "Authorization: Bearer $TOKEN"; rm -f "$f"
    echo "Contact now  : HTTP $HTTP_CODE $( [[ $HTTP_CODE == 200 ]] && echo OK || echo "– ${HTTP_BODY:0:200}")"
}

case $MODE in
    status)    do_status ;;
    actions)   do_actions "${DO[0]}" ;;
    do)        do_action "${DO[@]}" ;;
    install)   do_install ;;
    uninstall) do_uninstall ;;
    print)     build_report ;;
    run)       FRESH=1 do_run ;;
    poll)      do_poll ;;
    setup)     load_conf; setup_units >/dev/null ;;
esac
