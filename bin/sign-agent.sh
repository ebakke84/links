#!/usr/bin/env bash
# Link Portal – sign the agent scripts (run on a trusted machine, NOT on the portal server)
#
#   ./bin/sign-agent.sh            sign agent/linkportal-agent.sh and .ps1 (creates the key the first time)
#   ./bin/sign-agent.sh --check    verify the signatures in agent/ against the public key
#   ./bin/sign-agent.sh --fp       show the key fingerprint
#
# The private key stays in ~/.linkportal-signing (or $LINKPORTAL_SIGN_DIR) and must never be committed.
# Commit and push the files the script writes in agent/: signing-pub.pem, signing-pub.xml and *.sig.
# Agents with a pinned key refuse any update that is not signed with this key.
# Works with OpenSSL and LibreSSL (macOS) – needs openssl and perl.
set -euo pipefail
cd "$(dirname "$0")/.."

KEYDIR=${LINKPORTAL_SIGN_DIR:-$HOME/.linkportal-signing}
KEY=$KEYDIR/agent-signing.key
PUB=agent/signing-pub.pem
XML=agent/signing-pub.xml
FILES=(agent/linkportal-agent.sh agent/linkportal-agent.ps1)

die() { echo "sign-agent: $*" >&2; exit 1; }
command -v openssl >/dev/null || die "openssl is missing"
command -v perl >/dev/null || die "perl is missing"

# Fingerprint = SHA-256 of the RSA modulus as uppercase hex (the same on the portal, Linux and Windows)
modhex() { openssl rsa -pubin -in "$1" -noout -modulus 2>/dev/null | cut -d= -f2 | tr 'a-f' 'A-F' | sed 's/^\(00\)*//' | tr -d '\n'; }
fp() { printf '%s' "$(modhex "$1")" | openssl dgst -sha256 | awk '{print toupper($NF)}'; }

check() {
    [[ -f $PUB ]] || die "$PUB is missing – nothing has been signed yet"
    local f bad=0 tmp; tmp=$(mktemp)
    for f in "${FILES[@]}"; do
        if [[ -f $f.sig ]] && openssl base64 -d -A -in "$f.sig" -out "$tmp" 2>/dev/null \
           && openssl dgst -sha256 -verify "$PUB" -signature "$tmp" "$f" >/dev/null 2>&1; then echo "OK    $f"
        else echo "BAD   $f"; bad=1; fi
    done
    rm -f "$tmp"
    echo "Key fingerprint: $(fp "$PUB")"
    return $bad
}

case ${1-} in
    --check) check; exit $? ;;
    --fp)    [[ -f $PUB ]] || die "$PUB is missing"; fp "$PUB"; exit 0 ;;
    "")      ;;
    *)       sed -n '2,13p' "$0"; exit 1 ;;
esac

v1=$(sed -n 's/^readonly AGENT_VERSION=\([0-9]*\)$/\1/p' agent/linkportal-agent.sh)
v2=$(sed -n 's/^\$AgentVersion = \([0-9]*\)\s*$/\1/p' agent/linkportal-agent.ps1 | tr -d '\r')
[[ -n $v1 && $v1 == "$v2" ]] || die "the Linux (v$v1) and Windows (v$v2) agents have different versions"

if [[ ! -f $KEY ]]; then
    ( umask 077; mkdir -p "$KEYDIR"; openssl genrsa -out "$KEY" 3072 2>/dev/null )
    echo "sign-agent: created a new signing key: $KEY"
    echo "sign-agent: BACK IT UP (password manager or offline). Without it you cannot sign new agent versions,"
    echo "            and agents with the key pinned must be reinstalled with a new key."
fi
chmod 600 "$KEY"

openssl rsa -in "$KEY" -pubout -out "$PUB" 2>/dev/null
hex=$(modhex "$PUB")
b64=$(perl -e 'print pack("H*", $ARGV[0])' "$hex" | openssl base64 -A)
printf '<RSAKeyValue><Modulus>%s</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>\n' "$b64" > "$XML"
openssl rsa -in "$KEY" -noout -text 2>/dev/null | grep -q 'publicExponent: 65537' || die "unexpected public exponent (expected 65537)"

for f in "${FILES[@]}"; do
    openssl dgst -sha256 -sign "$KEY" "$f" | openssl base64 -A > "$f.sig"
    echo >> "$f.sig"
done
echo "Signed agent v$v1:"
check
echo
echo "Next: git add agent/signing-pub.pem agent/signing-pub.xml agent/*.sig && git commit && git push,"
echo "then on the portal: git pull && sudo ./install.sh"
