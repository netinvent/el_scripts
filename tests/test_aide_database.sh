#!/usr/bin/env bash

# Tests for rebuild_aide_database of el_configurator.sh
#
# aide reports every file that differs from its database, so one built before the script is done makes the
# daily check list the script's own changes for good. It has to be built again after the last change, and
# a build that fails must not cost the machine the database it had.
#
# This file sets the configuration globals the extracted code reads. The linter cannot see that code,
# so it reports them as unused, hence a file wide waiver.
# shellcheck disable=SC2034
#
# Usage: tests/test_aide_database.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi
if ! grep -q '^rebuild_aide_database() {' "${SCRIPT}"; then
    echo "Cannot locate rebuild_aide_database() in [${SCRIPT}]"
    exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"' EXIT
mkdir -p "${WORK}/aide"
sed -n '/^rebuild_aide_database() {/,/^}$/p' "${SCRIPT}" | sed "s#/var/lib/aide#${WORK}/aide#g" > "${WORK}/helpers"
# shellcheck disable=SC1091
source "${WORK}/helpers"

CALLS="${WORK}/calls"
LOG_TEXT="${WORK}/log"
LOG_FILE=/dev/null
DEBIAN_DB="${WORK}/aide/aide.db"
EL_DB="${WORK}/aide/aide.db.gz"

log() { printf '%s: %s\n' "${2:-INFO}" "${1}" >> "${LOG_TEXT}"; }
systemctl() { echo "systemctl $*" >> "${CALLS}"; }
sync() { :; }
# Both write the new database first, and fail after that. Only aideinit puts it in place itself
aideinit() {
    echo "aideinit $*" >> "${CALLS}"
    echo new > "${DEBIAN_DB}.new"
    [ "${BUILD_RC}" -eq 0 ] && cp "${DEBIAN_DB}.new" "${DEBIAN_DB}"
    return "${BUILD_RC}"
}
aide() {
    echo "aide $*" >> "${CALLS}"
    echo new > "${WORK}/aide/aide.db.new.gz"
    return "${BUILD_RC}"
}
type() { if [ "${1}" = aide ]; then [ "${AIDE}" = true ]; else builtin type "$@"; fi; }

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }

# rebuild <FLAVOR> <SCAP_PROFILE> <aide installed> <what the build returns> <content of the database, or none>
rebuild() {
    local db="${EL_DB}"
    FLAVOR="${1}" SCAP_PROFILE="${2}" AIDE="${3}" BUILD_RC="${4}"
    [ "${FLAVOR}" = debian ] && db="${DEBIAN_DB}"
    rm -f "${WORK}/aide"/*
    : > "${CALLS}"
    : > "${LOG_TEXT}"
    [ "${5}" = none ] || echo "${5}" > "${db}"
    rebuild_aide_database
    RC=$?
    DB=$(cat "${db}" 2> /dev/null)
    GOT="rc=${RC} database=[${DB}] calls=[$(tr '\n' ';' < "${CALLS}")] log=[$(cat "${LOG_TEXT}")]"
}

echo "Testing rebuild_aide_database in [${SCRIPT}]"
echo
echo "== the database is built again =="

rebuild debian anssi_bp28_high true 0 old
if [ "${RC}" -eq 0 ] && [ "${DB}" = new ] && ! grep -q '^ERROR' "${LOG_TEXT}"; then
    pass "Debian: the new database replaces the one of the profile"
else
    fail "Debian: the new database replaces the one of the profile" "${GOT}"
fi
if [ "$(tr '\n' ';' < "${CALLS}")" = "systemctl stop dailyaidecheck.service;systemctl reset-failed dailyaidecheck.service;aideinit -y -f;" ]; then
    pass "Debian: a running daily check is stopped first, and aideinit asks nothing"
else
    fail "Debian: a running daily check is stopped first, and aideinit asks nothing" "${GOT}"
fi

rebuild rhel anssi_bp28_high true 0 old
if [ "${RC}" -eq 0 ] && [ "${DB}" = new ] && [ "$(cat "${CALLS}")" = "aide --init" ]; then
    pass "EL: the new database replaces the one of the profile"
else
    fail "EL: the new database replaces the one of the profile" "${GOT}"
fi

for flavor in debian rhel; do
    rebuild "${flavor}" anssi_bp28_high true 17 old
    if [ "${RC}" -ne 0 ] && [ "${DB}" = old ] && grep -q '^ERROR: Failed to rebuild the aide database' "${LOG_TEXT}"; then
        pass "${flavor}: a failed build is an ERROR and leaves the database as it was"
    else
        fail "${flavor}: a failed build is an ERROR and leaves the database as it was" "${GOT}"
    fi
done

echo
echo "== aide is left alone where the profile does not use it =="

# untouched <label> <arguments of rebuild>
untouched() {
    local label="${1}"
    shift
    rebuild "$@"
    if [ "${RC}" -eq 0 ] && [ ! -s "${CALLS}" ] && ! grep -q '^ERROR' "${LOG_TEXT}"; then
        pass "${label}"
    else
        fail "${label}" "${GOT}"
    fi
}
untouched "SCAP_PROFILE=false, with a database of someone else" debian false true 0 old
untouched "an empty SCAP_PROFILE" rhel "" true 0 old
untouched "aide is not installed" debian anssi_bp28_minimal false 0 none
untouched "Debian: aide without a database" debian anssi_bp28_high true 0 none
untouched "EL: aide without a database at the default place" rhel anssi_bp28_high true 0 none

echo
echo "== el_configurator.sh wiring =="

order=$(sed -n '/^## Script entry point/,$p' "${SCRIPT}" | grep -oE '^(run_closing_scap_scan|cleanup_system|if ! rebuild_aide_database|log "Finished)' | tr '\n' ';')
if [ "${order}" = 'run_closing_scap_scan;cleanup_system;if ! rebuild_aide_database;log "Finished;' ]; then
    pass "the database is built after the closing scan and the cleanup"
else
    fail "the database is built after the closing scan and the cleanup" "order: ${order}"
fi

# The state file is written before the cleanup, so a failure here has to correct it
sed -n '/^if ! rebuild_aide_database; then$/,/^fi$/p' "${SCRIPT}" | sed "s#/etc/el_configurator#${WORK}#g" > "${WORK}/call"
for rc in 0 1; do
    echo "___EL POST SCRIPT: SUCCESS___" > "${WORK}/state"
    # shellcheck disable=SC1091,SC2329
    ( rebuild_aide_database() { return "${rc}"; }; source "${WORK}/call" )
    want=SUCCESS
    [ "${rc}" -ne 0 ] && want=FAILURE
    if [ -s "${WORK}/call" ] && [ "$(cat "${WORK}/state")" = "___EL POST SCRIPT: ${want}___" ]; then
        pass "the state of the run is ${want} when the build returns ${rc}"
    else
        fail "the state of the run is ${want} when the build returns ${rc}" "$(cat "${WORK}/state")"
    fi
done

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
