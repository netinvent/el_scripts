#!/usr/bin/env bash

# Tests for the packages installed before the remediating oscap pass in el_configurator.sh
#
# oscap decides which rules apply when it starts, so a rule about a package that is only installed
# during the same run is skipped. On Debian these packages have to be there before oscap is.
#
# Usage: tests/test_scap_packages.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

# The whole SCAP block, from its own if to the fi in the first column
start=$(grep -n '^    SSG_DATASTREAM="/usr/share/xml/scap' "${SCRIPT}" | head -n 1 | cut -d: -f1)
start=$(awk -v s="${start:-0}" 'NR<s && /^if \[ -n "\$\{SCAP_PROFILE\}" \]/ {n=NR} END {print n}' "${SCRIPT}")
if [ -z "${start}" ]; then
    echo "Cannot locate the SCAP block in [${SCRIPT}]"
    exit 2
fi
end=$(awk -v s="${start}" 'NR>=s && /^fi$/ {print NR; exit}' "${SCRIPT}")

WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/openscap_report"
sed -n "${start},${end}p" "${SCRIPT}" | sed "s#/root/openscap_report#${WORK}/openscap_report#g" > "${WORK}/block.sh"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }

# run_block FLAVOR DIST RELEASE ONLINE APT_RC: runs the block with every command stubbed. Commands go
# to calls.log in the order they are made, log lines to log.log
run_block() {
    : > "${WORK}/calls.log"
    : > "${WORK}/log.log"
    # shellcheck disable=SC2034,SC2317,SC2329
    (
        FLAVOR="${1}" DIST="${2}" RELEASE="${3}" ONLINE="${4}" APT_RC="${5}"
        SCAP_PROFILE=anssi_bp28_high
        LOG_FILE=/dev/null
        RUN_CLOSING_SCAP_SCAN=true
        record() { echo "$*" >> "${WORK}/calls.log"; }
        apt-get() { record "apt-get $*"; case "$*" in *auditd*) return "${APT_RC}" ;; esac; }
        dnf() { record "dnf $*"; }
        oscap() { record "oscap $*"; }
        sysctl() { :; }
        setsebool() { :; }
        log() { echo "${2:-INFO} ${1}" >> "${WORK}/log.log"; }
        log_quit() { log "${1}" QUIT; exit 1; }
        mkdir_if_not_exists() { :; }
        check_internet() { [ "${ONLINE}" = true ]; }
        install_ssg_content() { :; }
        add_scap_swap() { :; }
        remove_scap_swap() { :; }
        is_enabled() { [ "${1}" = true ]; }
        # shellcheck disable=SC1091
        . "${WORK}/block.sh"
    )
}

# Line of calls.log of the first call matching the pattern, nothing when there is none
call_line() { grep -nE -- "${1}" "${WORK}/calls.log" | head -n 1 | cut -d: -f1; }

echo "Testing the packages installed ahead of oscap from [${SCRIPT}]"
echo
echo "== Debian, with internet =="
run_block debian debian 13 true 0
remediation=$(call_line '^oscap .*--remediate')
if [ -n "${remediation}" ]; then
    pass "the remediating pass runs"
else
    fail "the remediating pass runs" "$(cat "${WORK}/calls.log")"
fi
for package in auditd libpam-pwquality logrotate rsyslog chrony; do
    line=$(call_line "^apt-get install -y .*\\b${package}\\b")
    if [ -n "${line}" ] && [ "${line}" -lt "${remediation:-0}" ]; then
        pass "${package} is installed before the remediating pass"
    else
        fail "${package} is installed before the remediating pass" "$(cat "${WORK}/calls.log")"
    fi
done
# Its timer rule leaves a service that always fails on Debian, so it must not apply on a fresh machine
if [ -n "$(call_line '^apt-get install .*\baide\b')" ]; then
    fail "aide is not installed ahead of oscap" "$(cat "${WORK}/calls.log")"
else
    pass "aide is not installed ahead of oscap"
fi
if grep -q '^ERROR' "${WORK}/log.log"; then
    fail "nothing is logged as an error" "$(grep '^ERROR' "${WORK}/log.log")"
else
    pass "nothing is logged as an error"
fi

echo
echo "== Debian, when that install fails =="
run_block debian debian 13 true 100
if grep -q '^ERROR .*oscap will skip those rules' "${WORK}/log.log"; then
    pass "the failure is logged as an error"
else
    fail "the failure is logged as an error" "$(cat "${WORK}/log.log")"
fi
if [ -n "$(call_line '^oscap .*--remediate')" ]; then
    pass "the remediating pass still runs"
else
    fail "the remediating pass still runs" "$(cat "${WORK}/calls.log")"
fi

echo
echo "== elsewhere nothing changes =="
run_block debian debian 13 false 0
if [ -z "$(call_line '^apt-get')" ] && [ -n "$(call_line '^oscap .*--remediate')" ]; then
    pass "without internet, oscap runs and apt-get is not tried"
else
    fail "without internet, oscap runs and apt-get is not tried" "$(cat "${WORK}/calls.log")"
fi
run_block rhel almalinux 10 true 0
if [ -z "$(call_line '^apt-get')" ] && [ -n "$(call_line '^oscap .*--remediate')" ]; then
    pass "on EL, oscap runs and apt-get is not called"
else
    fail "on EL, oscap runs and apt-get is not called" "$(cat "${WORK}/calls.log")"
fi

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
