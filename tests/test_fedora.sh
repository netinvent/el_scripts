#!/usr/bin/env bash

# Tests for the --fedora switch of el_configurator.sh
#
# --fedora takes Fedora for the EL release after the newest supported one, and turns the ANSSI profiles off,
# which Fedora does not have. Most of the script then just works. These tests hold the places where Fedora is
# not like EL and where the script would fail, or worse, report a success that is none: EPEL and CRB, cron,
# the settings of automatic updates with dnf5, the default firewalld zone, the boot arguments, and the
# banner files.
#
# This file sets the configuration globals the extracted code reads. The linter cannot see that code,
# so it reports them as unused, and the stubs as never called, hence a file wide waiver.
# shellcheck disable=SC2034,SC2329
#
# Usage: tests/test_fedora.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"' EXIT
CALLS="${WORK}/calls"
LOG_TEXT="${WORK}/log"
LOG_FILE=/dev/null
mkdir -p "${WORK}/etc/dnf" "${WORK}/usr/lib" "${WORK}/usr/share/dnf5/dnf5-plugins"

for fn in get_el_version is_enabled escape_bre set_conf_value; do
    if ! grep -q "^${fn}() {" "${SCRIPT}"; then
        echo "Cannot locate ${fn}() in [${SCRIPT}]"
        exit 2
    fi
    sed -n "/^${fn}() {/,/^}\$/p" "${SCRIPT}"
done | sed "s#/etc/os-release#${WORK}/os-release#g" > "${WORK}/helpers"
# shellcheck disable=SC1091
source "${WORK}/helpers"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }
log() { printf '%s: %s\n' "${2:-INFO}" "${1}" >> "${LOG_TEXT}"; }
log_quit() { log "${1}" "${2}"; echo "quit"; exit 1; }

FEDORA_RELEASE='NAME="Fedora Linux"
ID=fedora
VERSION_ID=44
PLATFORM_ID="platform:f44"'
ALMA_RELEASE='ID="almalinux"
ID_LIKE="rhel centos fedora"
VERSION_ID="10.1"
PLATFORM_ID="platform:el10"'

# detect <os-release> <FEDORA> <SCAP_PROFILE>: RESULT is quit, or what was detected
detect() {
    : > "${LOG_TEXT}"
    printf '%s\n' "${1}" > "${WORK}/os-release"
    RESULT=$(FEDORA="${2}"; SCAP_PROFILE="${3}"; get_el_version; echo "${DIST} ${FLAVOR} ${RELEASE} scap=${SCAP_PROFILE}")
}

echo "Testing --fedora in [${SCRIPT}]"
echo
echo "== the switch =="

newest=$(sed -n '/^get_el_version() {/,/^}$/p' "${SCRIPT}" | grep -oE 'PLATFORM_ID="\.\*el[0-9]+' | grep -oE '[0-9]+$' | sort -n | tail -n 1)
detect "${FEDORA_RELEASE}" true anssi_bp28_high
if [ "${RESULT}" = "fedora rhel $((newest + 1)) scap=false" ]; then
    pass "Fedora is taken for EL$((newest + 1)), one after the newest release the script knows, and an ANSSI profile turned off"
else
    fail "Fedora is taken for EL$((newest + 1)), and an ANSSI profile turned off" "got [${RESULT}]" "$(cat "${LOG_TEXT}")"
fi
if grep -q '^NOTICE: .*SCAP_PROFILE=anssi_bp28_high is ignored.*cis_server_l1' "${LOG_TEXT}"; then
    pass "the log says that an ANSSI profile is ignored, and which ones Fedora has"
else
    fail "the log says that an ANSSI profile is ignored, and which ones Fedora has" "$(cat "${LOG_TEXT}")"
fi
kept=""
for profile in cis cis_server_l1 cis_workstation_l1 cis_workstation_l2; do
    detect "${FEDORA_RELEASE}" true "${profile}"
    [ "${RESULT}" = "fedora rhel $((newest + 1)) scap=${profile}" ] && ! grep -q '^NOTICE' "${LOG_TEXT}" && kept="${kept} ${profile}"
done
if [ "${kept}" = " cis cis_server_l1 cis_workstation_l1 cis_workstation_l2" ]; then
    pass "the four CIS profiles of Fedora are kept"
else
    fail "the four CIS profiles of Fedora are kept" "kept:${kept}, last [${RESULT}]"
fi
detect "${FEDORA_RELEASE}" true false
if [ "${RESULT}" = "fedora rhel $((newest + 1)) scap=false" ] && ! grep -q '^NOTICE' "${LOG_TEXT}"; then
    pass "with SCAP_PROFILE=false there is nothing to say about it"
else
    fail "with SCAP_PROFILE=false there is nothing to say about it" "got [${RESULT}]" "$(cat "${LOG_TEXT}")"
fi
detect "${FEDORA_RELEASE}" "" anssi_bp28_high
if [ "${RESULT}" = quit ] && grep -q -- '--fedora' "${LOG_TEXT}"; then
    pass "Fedora without the switch stops the run, and the message names it"
else
    fail "Fedora without the switch stops the run, and the message names it" "got [${RESULT}]" "$(cat "${LOG_TEXT}")"
fi
detect "${ALMA_RELEASE}" true anssi_bp28_high
if [ "${RESULT}" = quit ]; then
    pass "the switch on another distribution stops the run"
else
    fail "the switch on another distribution stops the run" "got [${RESULT}]"
fi
detect "${ALMA_RELEASE}" "" anssi_bp28_high
if [ "${RESULT}" = "almalinux rhel 10 scap=anssi_bp28_high" ]; then
    pass "EL is detected as before, and keeps its SCAP_PROFILE"
else
    fail "EL is detected as before, and keeps its SCAP_PROFILE" "got [${RESULT}]"
fi

# Stops at --help before the first log line, so it is safe to run as anyone, anywhere
out=$(bash "${SCRIPT}" --fedora --help 2>&1)
rc=$?
if [ "${rc}" -eq 0 ] && grep -q '^  --fedora ' <<< "${out}"; then
    pass "the command line takes --fedora, and --help explains it"
else
    fail "the command line takes --fedora, and --help explains it" "rc=${rc}" "${out}"
fi

echo
echo "== the SCAP content =="

scap_start=$(awk '/^if \[ -n "\$\{SCAP_PROFILE\}" \]/ {n = NR} /^    SSG_DATASTREAM=/ {print n; exit}' "${SCRIPT}")
sed -n "${scap_start},\$p" "${SCRIPT}" | awk '{print} /^fi$/ {exit}' | sed "s#/root/openscap_report#${WORK}/report#g" > "${WORK}/scap"
mkdir -p "${WORK}/report"
# scap <DIST> <RELEASE> <SCAP_PROFILE> <ONLINE>
scap() {
    : > "${CALLS}"
    : > "${LOG_TEXT}"
    (
        DIST="${1}" RELEASE="${2}" SCAP_PROFILE="${3}" ONLINE="${4}" FLAVOR=rhel RUN_CLOSING_SCAP_SCAN=true
        dnf() { echo "dnf $*" >> "${CALLS}"; }
        oscap() { echo "oscap $*" >> "${CALLS}"; }
        setsebool() { echo "setsebool $*" >> "${CALLS}"; }
        sysctl() { :; }
        mkdir_if_not_exists() { :; }
        check_internet() { [ "${ONLINE}" = true ]; }
        add_scap_swap() { :; }
        # shellcheck disable=SC1091
        source "${WORK}/scap"
    )
}
for online in true false; do
    scap fedora 11 cis_server_l1 "${online}"
    remediation=$(grep -- '--remediate' "${CALLS}")
    if [[ "${remediation}" == *"--profile cis_server_l1 "*"/ssg-fedora-ds.xml" ]] && ! grep -q '^ERROR' "${LOG_TEXT}" && ! grep -q 'setsebool' "${CALLS}"; then
        pass "Fedora: a CIS profile runs from ssg-fedora-ds.xml, internet: ${online}"
    else
        fail "Fedora: a CIS profile runs from ssg-fedora-ds.xml, internet: ${online}" "$(cat "${CALLS}" "${LOG_TEXT}")"
    fi
done
if [[ "${remediation}" == *"--skip-rule xccdf_org.ssgproject.content_rule_service_systemd-journal-upload_enabled "* ]]; then
    pass "Fedora: the rule that enables a log upload without a log server is skipped"
else
    fail "Fedora: the rule that enables a log upload without a log server is skipped" "${remediation}"
fi
scap almalinux 10 cis true
if grep -q -- '--remediate .*/ssg-almalinux10-ds.xml' "${CALLS}" && ! grep -q -- '--skip-rule' "${CALLS}"; then
    pass "EL: the content still goes by distribution and release, and no rule is skipped"
else
    fail "EL: the content still goes by distribution and release, and no rule is skipped" "$(cat "${CALLS}")"
fi

echo
echo "== packages =="

# The body of the block that installs packages, which ends at the else for a machine without internet
awk '/^    log "Install available with internet/ {f = 1} f && /^else$/ {exit} f {print}' "${SCRIPT}" > "${WORK}/packages"
# packages <DIST> <RELEASE> [CONFIGURE_NODE_EXPORTER]
packages() {
    : > "${CALLS}"
    : > "${LOG_TEXT}"
    (
        DIST="${1}" RELEASE="${2}" FLAVOR=rhel
        CONFIGURE_AUTOMATIC_UPDATES=true AUTOMATIC_REBOOT=true CONFIGURE_TUNED=true CONFIGURE_NODE_EXPORTER="${3:-true}"
        dnf() { echo "dnf $*" >> "${CALLS}"; }
        enable_crb_repository() { echo "crb" >> "${CALLS}"; }
        systemctl() { echo "systemctl $*" >> "${CALLS}"; }
        # shellcheck disable=SC1091
        source "${WORK}/packages"
    )
}
packages fedora 11
if [ -s "${CALLS}" ] && ! grep -qE 'epel|crb' "${CALLS}" && grep -q '^dnf install -y htop atop' "${CALLS}"; then
    pass "Fedora: neither EPEL nor CRB, the packages come from its own repositories"
else
    fail "Fedora: neither EPEL nor CRB, the packages come from its own repositories" "$(cat "${CALLS}")"
fi
if grep -qx 'dnf install -y dnf5-plugin-automatic' "${CALLS}" && ! grep -q 'dnf-automatic' "${CALLS}"; then
    pass "Fedora: the automatic updates come from dnf5-plugin-automatic"
else
    fail "Fedora: the automatic updates come from dnf5-plugin-automatic" "$(cat "${CALLS}")"
fi
if grep -qx 'dnf install -y dnf5-plugins' "${CALLS}" && ! grep -q 'python3-dnf-plugins-core' "${CALLS}"; then
    pass "Fedora: dnf needs-restarting comes from dnf5-plugins"
else
    fail "Fedora: dnf needs-restarting comes from dnf5-plugins" "$(cat "${CALLS}")"
fi
if grep -qx 'dnf install -y cronie' "${CALLS}" && grep -qx 'systemctl enable --now crond' "${CALLS}"; then
    pass "Fedora: cron, which its cloud image lacks, is there for the metrics"
else
    fail "Fedora: cron, which its cloud image lacks, is there for the metrics" "$(cat "${CALLS}")"
fi
packages fedora 11 false
if [ -s "${CALLS}" ] && ! grep -qE 'cron' "${CALLS}"; then
    pass "Fedora: no cron when nothing needs it"
else
    fail "Fedora: no cron when nothing needs it" "$(cat "${CALLS}")"
fi
packages almalinux 10
if grep -qx 'dnf install -y epel-release' "${CALLS}" && grep -qx 'dnf update -y' "${CALLS}" && grep -qx crb "${CALLS}" && ! grep -q cron "${CALLS}" \
        && grep -qx 'dnf install -y dnf-automatic' "${CALLS}" && grep -qx 'dnf install -y python3-dnf-plugins-core' "${CALLS}"; then
    pass "EL: EPEL, CRB, dnf-automatic and the dnf4 plugins as before"
else
    fail "EL: EPEL, CRB, dnf-automatic and the dnf4 plugins as before" "$(cat "${CALLS}")"
fi

echo
echo "== the settings of the automatic updates =="

DNF5_DEFAULTS="${WORK}/usr/share/dnf5/dnf5-plugins/automatic.conf"
CONF="${WORK}/etc/dnf/automatic.conf"
# What dnf5 5.4 ships, cut down
cat > "${DNF5_DEFAULTS}" << 'CONF_EOF'
[commands]
upgrade_type = default
download_updates = yes
apply_updates = no
reboot = never

[emitters]
emit_via = stdio

[email]
email_from = root
CONF_EOF
awk '$0 == "    log \"Setting up automatic updates\"" {f = 1} f && /^    elif / {print "    fi"; exit} f {print}' "${SCRIPT}" \
    | sed -e "s#/etc/dnf/#${WORK}/etc/dnf/#g" -e "s#/usr/share/dnf5/#${WORK}/usr/share/dnf5/#g" > "${WORK}/updates"
updates() {
    : > "${LOG_TEXT}"
    # shellcheck disable=SC1091
    ( FLAVOR=rhel DIST="${1}" TYPE_OF_UPDATES=security; systemctl() { :; }; source "${WORK}/updates" )
}
# setting <section> <name>: its value in that section, which is the only place dnf reads it from
setting() { awk -F' *= *' -v s="[${1}]" -v n="${2}" '/^\[/ {in_s = ($0 == s)} in_s && $1 == n {print $2}' "${CONF}"; }
settings() { echo "$(setting commands upgrade_type) $(setting commands download_updates) $(setting commands apply_updates) $(setting emitters emit_via)"; }

updates fedora
if [ "$(settings)" = "security yes yes stdio" ] && ! grep -q '^ERROR' "${LOG_TEXT}"; then
    pass "Fedora: every setting lands in the section dnf5 reads it from"
else
    fail "Fedora: every setting lands in the section dnf5 reads it from" "got [$(settings)]" "$(cat "${CONF}" "${LOG_TEXT}")"
fi
if grep -qx 'apply_updates = no' "${DNF5_DEFAULTS}"; then
    pass "Fedora: the defaults of the package are not touched"
else
    fail "Fedora: the defaults of the package are not touched" "$(cat "${DNF5_DEFAULTS}")"
fi
printf '[commands]\nupgrade_type = default\napply_updates = no\ndownload_updates = no\nrandom_sleep = 17\n[emitters]\nemit_via = motd\n' > "${CONF}"
updates almalinux
if [ "$(settings)" = "security yes yes stdio" ] && [ "$(setting commands random_sleep)" = 17 ]; then
    pass "a file that is already there keeps its other settings"
else
    fail "a file that is already there keeps its other settings" "$(cat "${CONF}")"
fi

echo
echo "== the default firewalld zone =="

start=$(grep -n '^configure_firewalld_open_ports() {' "${SCRIPT}" | cut -d: -f1)
main=$(grep -n '^configure_firewalld() {' "${SCRIPT}" | cut -d: -f1)
{
    sed -n "${start},$(awk -v s="${main}" 'NR>s && /^}$/ {print NR; exit}' "${SCRIPT}")p" "${SCRIPT}"
    sed -n '/^is_enabled() {/,/^}$/p' "${SCRIPT}"
} > "${WORK}/firewalld"

# zone_after <DIST> <default zone> [keep]: keep makes firewalld refuse the change. ZONE is the result
zone_after() {
    : > "${LOG_TEXT}"
    echo "${2}" > "${WORK}/zone"
    (
        DIST="${1}" KEEP="${3}"
        FIREWALL_OPEN_PORTS="" FIREWALL_DEFAULT_ZONE_TARGET="" FIREWALL_SSH_INTERFACE="" FIREWALL_WHITELIST_IP_LIST=""
        firewall-offline-cmd() {
            case "${1}" in
                --get-default-zone) cat "${WORK}/zone" ;;
                --set-default-zone=*) [ -n "${KEEP}" ] || echo "${1#*=}" > "${WORK}/zone" ;;
            esac
        }
        # shellcheck disable=SC1091
        source "${WORK}/firewalld"
        configure_firewalld
    )
    RC=$?
    ZONE=$(cat "${WORK}/zone")
}
# zone_is <label> <expected zone> <expected return code> <arguments of zone_after>
zone_is() {
    local label="${1}" want="${2}" want_rc="${3}"
    shift 3
    zone_after "$@"
    if [ "${ZONE}" = "${want}" ] && [ "${RC}" -eq "${want_rc}" ]; then
        pass "${label}"
    else
        fail "${label}" "zone=${ZONE} rc=${RC}" "$(cat "${LOG_TEXT}")"
    fi
}
zone_is "Fedora Workstation: public replaces a zone that opens every port from 1025 up" public 0 fedora FedoraWorkstation
zone_is "Fedora Server: public too" public 0 fedora FedoraServer
zone_is "Fedora: a default zone someone chose stays" home 0 fedora home
zone_is "EL: the default zone is not looked at" FedoraWorkstation 0 almalinux FedoraWorkstation
zone_is "Fedora: a zone that cannot be replaced fails" FedoraWorkstation 1 fedora FedoraWorkstation keep
if grep -q '^ERROR: .*FedoraWorkstation' "${LOG_TEXT}"; then
    pass "and that is an ERROR, which names the zone"
else
    fail "and that is an ERROR, which names the zone" "$(cat "${LOG_TEXT}")"
fi

# The same with the real tool on a scratch configuration, see test_configure_firewalld.sh
if [ -f /usr/lib/firewalld/zones/FedoraWorkstation.xml ] && command -v firewall-offline-cmd > /dev/null 2>&1 && [ -d /etc/firewalld ] \
        && unshare -rm sh -c 'mount -t tmpfs none /etc/firewalld' > /dev/null 2>&1; then
    real=$(unshare -rm bash -s "${WORK}/firewalld" << 'NS' 2>&1
mount -t tmpfs none /etc/firewalld || exit 1
LOG_FILE=/dev/null
log() { [ "${2}" = "ERROR" ] && echo "ERROR: ${1}"; return 0; }
# shellcheck disable=SC1090
source "${1}"
FIREWALL_OPEN_PORTS="" FIREWALL_DEFAULT_ZONE_TARGET=DROP FIREWALL_SSH_INTERFACE="" FIREWALL_WHITELIST_IP_LIST=192.0.2.7
firewall-offline-cmd --set-default-zone=FedoraWorkstation > /dev/null 2>&1
for DIST in almalinux fedora; do
    configure_firewalld
    echo "${DIST}: rc=$? zone=$(firewall-offline-cmd --get-default-zone 2> /dev/null) ports=[$(firewall-offline-cmd --list-ports 2> /dev/null)] target=$(firewall-offline-cmd --get-target 2> /dev/null) ssh=$(firewall-offline-cmd --query-service=ssh 2> /dev/null)"
done
NS
)
    if grep -q '^almalinux: .*1025-65535' <<< "${real}" && grep -qx 'fedora: rc=0 zone=public ports=\[\] target=DROP ssh=no' <<< "${real}"; then
        pass "the real firewalld: those ports stay open without the change, and are closed with it"
    else
        fail "the real firewalld: those ports stay open without the change, and are closed with it" "${real}"
    fi
else
    echo "  skip no firewalld of Fedora, or no unprivileged mount namespace, on this machine"
fi

echo
echo "== the boot arguments =="

# The serial console block, from its own if to the fi in the first column
awk '/^if is_enabled "\$\{CONFIGURE_SERIAL_TERMINAL\}"; then$/ {f = 1} f {print} f && /^fi$/ {exit}' "${SCRIPT}" \
    | sed "s#/etc/#${WORK}/etc/#g" > "${WORK}/serial"
mkdir -p "${WORK}/etc/default" "${WORK}/etc/sysctl.d"
: > "${WORK}/etc/default/grub"
# serial <DIST> <RELEASE>: BOOT becomes the grub2-mkconfig call
serial() {
    : > "${CALLS}"
    : > "${LOG_TEXT}"
    (
        DIST="${1}" RELEASE="${2}" FLAVOR=rhel CONFIGURE_SERIAL_TERMINAL=true
        systemctl() { :; }
        grubby() { echo "grubby $*" >> "${CALLS}"; }
        grub2-mkconfig() { echo "grub2-mkconfig $*" >> "${CALLS}"; }
        # shellcheck disable=SC1091
        source "${WORK}/serial"
    )
    BOOT=$(grep '^grub2-mkconfig' "${CALLS}")
}
serial fedora 11
if [ "${BOOT}" = "grub2-mkconfig --no-grubenv-update -o /boot/grub2/grub.cfg" ] && grep -q '^grubby .*console=ttyS0' "${CALLS}" && ! grep -q '^ERROR' "${LOG_TEXT}"; then
    pass "Fedora: grub2-mkconfig leaves alone the boot entries that grubby just changed"
else
    fail "Fedora: grub2-mkconfig leaves alone the boot entries that grubby just changed" "$(cat "${CALLS}" "${LOG_TEXT}")"
fi
serial almalinux 10
if [ "${BOOT}" = "grub2-mkconfig -o /boot/grub2/grub.cfg" ]; then
    pass "EL: no such flag, which its grub2-mkconfig does not need"
else
    fail "EL: no such flag, which its grub2-mkconfig does not need" "${BOOT}"
fi

echo
echo "== the banners =="

{
    sed -n '/^for issue_file in /,/^done$/p' "${SCRIPT}"
    sed -n '/^cat << EOF > \/etc\/issue$/,/^EOF$/p' "${SCRIPT}"
    sed -n '/^cat << EOF > \/etc\/issue.net$/,/^EOF$/p' "${SCRIPT}"
} | sed "s#/etc/issue#${WORK}/etc/issue#g" > "${WORK}/banners"
for name in issue issue.net; do
    echo packaged > "${WORK}/usr/lib/${name}"
    ln -s "../usr/lib/${name}" "${WORK}/etc/${name}"
done
# shellcheck disable=SC1091
( BRAND_NAME=Brand EL_NAME=PMv1; source "${WORK}/banners" )
if [ ! -L "${WORK}/etc/issue" ] && [ ! -L "${WORK}/etc/issue.net" ] && grep -q Brand "${WORK}/etc/issue" && grep -q Brand "${WORK}/etc/issue.net" \
        && [ "$(cat "${WORK}/usr/lib/issue" "${WORK}/usr/lib/issue.net")" = $'packaged\npackaged' ]; then
    pass "the banners replace the links, and the files of the release package stay as they are"
else
    fail "the banners replace the links, and the files of the release package stay as they are" "$(ls -l "${WORK}/etc")" "$(cat "${WORK}/usr/lib/issue")"
fi

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
