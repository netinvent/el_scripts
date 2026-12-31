#!/usr/bin/env bash

# Tests for the guarded sudoers edit helpers of el_configurator.sh
#
# sudo refuses to run at all when sudoers has a syntax error, and the ANSSI profile disables the
# root account on EL10, so a bad edit here can lock a machine out for good. The point of these
# helpers is that nothing reaches the real sudoers file until visudo has accepted it. These tests
# hold that line, and check that a rejected edit leaves the original byte for byte identical.
#
# Usage: tests/test_sudoers_edit.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

HELPERS=$(mktemp)
WORK=$(mktemp -d)
trap 'rm -f "${HELPERS}"; rm -rf "${WORK}"' EXIT

extract_function() {
    local first last
    first=$(grep -n "^${1}() {" "${SCRIPT}" | head -n 1 | cut -d: -f1)
    if [ -z "${first}" ]; then
        echo "Cannot locate ${1}() in [${SCRIPT}]"
        exit 2
    fi
    last=$(awk -v s="${first}" 'NR>=s && /^\}$/ {print NR; exit}' "${SCRIPT}")
    sed -n "${first},${last}p" "${SCRIPT}" >> "${HELPERS}"
    echo "${first}-${last}"
}

begin_lines=$(extract_function sudoers_begin_edit)
commit_lines=$(extract_function sudoers_commit_edit)
extract_function escape_bre > /dev/null
extract_function set_conf_value > /dev/null

# Stubs for what the extracted helpers expect from the surrounding script.
# These are read by the extracted code, which the linter cannot see, hence the SC2034 waivers
# shellcheck disable=SC2034
LOG_FILE=/dev/null
LOGGED_ERRORS=0
# shellcheck disable=SC2034
POST_INSTALL_SCRIPT_GOOD=true
log() {
    if [ "${2}" = "ERROR" ]; then
        LOGGED_ERRORS=$((LOGGED_ERRORS + 1))
        # shellcheck disable=SC2034
        POST_INSTALL_SCRIPT_GOOD=false
    fi
    [ -n "${VERBOSE}" ] && echo "    log[${2:-INFO}]: ${1}"
    return 0
}

# Stand-in for visudo. VISUDO_RC decides whether the edit is accepted, so both branches are
# exercised deterministically on a machine that has no sudo installed.
# shellcheck disable=SC2329
visudo() { return "${VISUDO_RC:-0}"; }
VISUDO_RC=0

# shellcheck disable=SC1090
source "${HELPERS}"

PASSED=0
FAILED=0
SKIPPED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }
skip() { SKIPPED=$((SKIPPED + 1)); printf '  skip %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }

SUDOERS="${WORK}/sudoers"
ORIGINAL='Defaults    env_reset
Defaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin
Defaults noexec
root ALL=(ALL) ALL
%wheel ALL=(ALL) ALL
'

# The real file is 0440, which root writes through without trouble. These tests do not run as
# root, so the fixture uses an owner writable mode instead. What matters here is that the mode is
# preserved across a commit, not what the mode happens to be.
reset_sudoers() {
    [ -f "${SUDOERS}" ] && chmod 0600 "${SUDOERS}"
    printf '%s' "${ORIGINAL}" > "${SUDOERS}"
    chmod 0640 "${SUDOERS}"
    LOGGED_ERRORS=0
}

echo "Testing the sudoers edit helpers in [${SCRIPT}]"
echo "  sudoers_begin_edit   lines ${begin_lines}"
echo "  sudoers_commit_edit  lines ${commit_lines}"
echo
echo "== an edit visudo rejects never reaches the real file =="

reset_sudoers
before_hash=$(sha256sum "${SUDOERS}" | cut -d' ' -f1)
VISUDO_RC=1
if sudoers_begin_edit "${SUDOERS}"; then
    printf 'this is not valid sudoers at all\n' >> "${SUDOERS_EDIT_FILE}"
    sudoers_commit_edit
    rc=$?
else
    rc=99
fi
VISUDO_RC=0
after_hash=$(sha256sum "${SUDOERS}" | cut -d' ' -f1)

if [ "${rc}" -eq 1 ]; then
    pass "a rejected edit returns 1"
else
    fail "a rejected edit returns 1" "returned ${rc}"
fi
if [ "${before_hash}" = "${after_hash}" ]; then
    pass "a rejected edit leaves sudoers byte for byte identical"
else
    fail "a rejected edit leaves sudoers byte for byte identical" "the file changed"
fi
if [ "${LOGGED_ERRORS}" -ge 1 ]; then
    pass "a rejected edit logs an ERROR"
else
    fail "a rejected edit logs an ERROR"
fi
if [ -z "${SUDOERS_EDIT_FILE}" ]; then
    pass "the temporary copy is cleaned up after a rejected edit"
else
    fail "the temporary copy is cleaned up after a rejected edit" "SUDOERS_EDIT_FILE=${SUDOERS_EDIT_FILE}"
fi

echo
echo "== an edit visudo accepts is applied =="

reset_sudoers
inode_before=$(stat -c %i "${SUDOERS}" 2>/dev/null || echo unknown)
mode_before=$(stat -c %a "${SUDOERS}" 2>/dev/null || echo unknown)
if sudoers_begin_edit "${SUDOERS}"; then
    sed -i 's/^Defaults noexec/#Defaults noexec/g' "${SUDOERS_EDIT_FILE}"
    set_conf_value "${SUDOERS_EDIT_FILE}" "Defaults timestamp_timeout" "15" "=" > /dev/null
    sudoers_commit_edit
    rc=$?
else
    rc=99
fi
inode_after=$(stat -c %i "${SUDOERS}" 2>/dev/null || echo unknown)
mode_after=$(stat -c %a "${SUDOERS}" 2>/dev/null || echo unknown)

if [ "${rc}" -eq 0 ]; then
    pass "an accepted edit returns 0"
else
    fail "an accepted edit returns 0" "returned ${rc}"
fi
if grep -q '^#Defaults noexec' "${SUDOERS}"; then
    pass "the noexec line was commented out"
else
    fail "the noexec line was commented out" "$(grep -n noexec "${SUDOERS}")"
fi
if grep -q '^Defaults timestamp_timeout=15$' "${SUDOERS}"; then
    pass "the CIS timestamp_timeout default was added"
else
    fail "the CIS timestamp_timeout default was added" "$(cat "${SUDOERS}")"
fi
if grep -q '^root ALL=(ALL) ALL$' "${SUDOERS}" && grep -q '^%wheel ALL=(ALL) ALL$' "${SUDOERS}"; then
    pass "the rest of the file survived the edit"
else
    fail "the rest of the file survived the edit" "$(cat "${SUDOERS}")"
fi
if [ "${inode_before}" = "${inode_after}" ]; then
    pass "the file keeps its inode, so permissions and SELinux context are untouched"
else
    fail "the file keeps its inode" "${inode_before} -> ${inode_after}"
fi
if [ "${mode_before}" = "${mode_after}" ]; then
    pass "the file keeps its mode (${mode_after})"
else
    fail "the file keeps its mode" "${mode_before} -> ${mode_after}"
fi
if [ "${LOGGED_ERRORS}" -eq 0 ]; then
    pass "an accepted edit logs no ERROR"
else
    fail "an accepted edit logs no ERROR" "errors=${LOGGED_ERRORS}"
fi

echo
echo "== the helpers refuse rather than guess =="

reset_sudoers
if sudoers_begin_edit "${WORK}/no_such_sudoers" || [ "${LOGGED_ERRORS}" -lt 1 ]; then
    fail "a missing sudoers file is refused with an ERROR"
else
    pass "a missing sudoers file is refused with an ERROR"
fi

reset_sudoers
before_hash=$(sha256sum "${SUDOERS}" | cut -d' ' -f1)
# Hide the stub so the helper sees a system without visudo
saved_visudo=$(declare -f visudo)
unset -f visudo
# Unsetting the stub is not enough where sudo is installed, as on the GitHub runner or a Fedora
# host: type finds the real visudo further down PATH. So the helper runs with a PATH that holds only
# the commands it uses past its visudo check. Those have to stay reachable, or a helper that lost
# the check would still fail on them and pass this test for the wrong reason.
NO_VISUDO_BIN="${WORK}/bin_without_visudo"
mkdir -p "${NO_VISUDO_BIN}"
for cmd in cat mktemp rm; do
    printf '#!/bin/sh\nexec "%s" "$@"\n' "$(command -v "${cmd}")" > "${NO_VISUDO_BIN}/${cmd}"
    chmod +x "${NO_VISUDO_BIN}/${cmd}"
done
saved_path="${PATH}"
PATH="${NO_VISUDO_BIN}"
sudoers_begin_edit "${SUDOERS}"
begin_rc=$?
PATH="${saved_path}"
if [ "${begin_rc}" -eq 0 ] || [ "${LOGGED_ERRORS}" -lt 1 ]; then
    fail "without visudo the helper refuses to edit"
else
    pass "without visudo the helper refuses to edit"
fi
eval "${saved_visudo}"
if [ "${before_hash}" = "$(sha256sum "${SUDOERS}" | cut -d' ' -f1)" ]; then
    pass "without visudo the file is left untouched"
else
    fail "without visudo the file is left untouched"
fi

LOGGED_ERRORS=0
SUDOERS_EDIT_FILE=""
if sudoers_commit_edit || [ "${LOGGED_ERRORS}" -lt 1 ]; then
    fail "committing with no edit in progress is refused with an ERROR"
else
    pass "committing with no edit in progress is refused with an ERROR"
fi

echo
echo "== el_configurator.sh no longer writes sudoers unguarded =="

if grep -qE '^[[:space:]]*(sed -i|echo).*[^_]/etc/sudoers' "${SCRIPT}"; then
    fail "no direct write to /etc/sudoers remains" \
         "$(grep -nE '^[[:space:]]*(sed -i|echo).*[^_]/etc/sudoers' "${SCRIPT}")"
else
    pass "no direct write to /etc/sudoers remains"
fi

if grep -qE '^[[:space:]]*set_conf_value[[:space:]]+/etc/sudoers' "${SCRIPT}"; then
    fail "no unvalidated set_conf_value on /etc/sudoers remains" \
         "$(grep -nE '^[[:space:]]*set_conf_value[[:space:]]+/etc/sudoers' "${SCRIPT}")"
else
    pass "no unvalidated set_conf_value on /etc/sudoers remains"
fi

if grep -qE '^[[:space:]]*if sudo -V \| grep' "${SCRIPT}"; then
    fail "the sudo-rs probe no longer runs sudo unconditionally" \
         "$(grep -nE '^[[:space:]]*if sudo -V \| grep' "${SCRIPT}")"
else
    pass "the sudo-rs probe no longer runs sudo unconditionally"
fi

echo
echo "== ALLOW_SUDO restores execute on sudo without granting read =="

# The scap profile locks sudo down immediately before this runs: file_permissions_sudo sets
# /usr/bin/sudo to 4110 and sudo_dedicated_group gives it to group root, so only root can execute
# it. Undoing that on purpose is what ALLOW_SUDO is for, so a fixed mode belongs here: a chmod u+s
# would leave 4110 in place and achieve nothing at all.
# Comment lines are excluded, because the reasoning in the script names these modes in prose.
sudo_chmod=$(grep -nE '^[[:space:]]*chmod [0-7]{3,4} /usr/bin/sudo' "${SCRIPT}" | grep -vE '^[0-9]+:[[:space:]]*#')

case "${sudo_chmod}" in
    '')
        fail "a mode is written to /usr/bin/sudo" \
             "nothing found. u+s alone would leave the profile's 4110 in place and do nothing" ;;
    *'chmod 4111 /usr/bin/sudo'*)
        pass "sudo is set to 4111, which is the mode RHEL itself ships" ;;
    *)
        fail "sudo is set to 4111" "${sudo_chmod}" ;;
esac

# 4755 additionally grants read to group and other, which nothing in this block needs
if printf '%s' "${sudo_chmod}" | grep -q '4755'; then
    fail "sudo is not made readable by group and other" "${sudo_chmod}"
else
    pass "sudo is not made readable by group and other"
fi

# The whole block is run on a stand-in binary and a sudoers file as the scap profile leaves them.
# FLAVOR matches neither distribution, so that it installs nothing
ALLOW_SUDO_BLOCK="${WORK}/allow_sudo.sh"
{
    sed -n '/^is_enabled() {/,/^}$/p' "${SCRIPT}"
    # shellcheck disable=SC2016
    sed -n '/^if is_enabled "${ALLOW_SUDO}" && \[ -n "${SCAP_PROFILE}" \]/,/^fi$/p' "${SCRIPT}" \
        | sed -e "s#/usr/bin/sudo#${WORK}/sudo#g" -e "s#sudoers_begin_edit;#sudoers_begin_edit \"${SUDOERS}\";#"
} > "${ALLOW_SUDO_BLOCK}"

# override_sudo ALLOW_SUDO: runs the block, and puts the resulting mode in SUDO_MODE
override_sudo() {
    reset_sudoers
    printf 'Defaults requiretty\nDefaults use_pty\n' >> "${SUDOERS}"
    rm -f "${WORK}/sudo"
    : > "${WORK}/sudo"
    chmod 4110 "${WORK}/sudo"
    # shellcheck disable=SC2034
    ALLOW_SUDO="${1}" SCAP_PROFILE=anssi_bp28_high FLAVOR=none
    # shellcheck disable=SC1090
    source "${ALLOW_SUDO_BLOCK}"
    SUDO_MODE=$(stat -c %a "${WORK}/sudo")
}

override_sudo true
if [ "${SUDO_MODE}" = 4111 ] && [ "${LOGGED_ERRORS}" -eq 0 ]; then
    pass "ALLOW_SUDO=true lets everyone execute sudo again"
else
    fail "ALLOW_SUDO=true lets everyone execute sudo again" "mode ${SUDO_MODE}, errors logged: ${LOGGED_ERRORS}"
fi
# requiretty refuses every sudo without a terminal: cron, ssh host sudo, ansible with pipelining
for option in noexec requiretty; do
    if grep -q "^#Defaults ${option}\$" "${SUDOERS}" && ! grep -q "^Defaults ${option}" "${SUDOERS}"; then
        pass "ALLOW_SUDO=true disables ${option}"
    else
        fail "ALLOW_SUDO=true disables ${option}" "$(grep -n "${option}" "${SUDOERS}")"
    fi
done
if grep -q '^Defaults use_pty$' "${SUDOERS}"; then
    pass "ALLOW_SUDO=true keeps the settings that do not prevent sudo"
else
    fail "ALLOW_SUDO=true keeps the settings that do not prevent sudo" "$(cat "${SUDOERS}")"
fi

override_sudo false
if [ "${SUDO_MODE}" = 4110 ] && grep -q '^Defaults noexec$' "${SUDOERS}" && grep -q '^Defaults requiretty$' "${SUDOERS}"; then
    pass "ALLOW_SUDO=false leaves sudo as the profile set it"
else
    fail "ALLOW_SUDO=false leaves sudo as the profile set it" "mode ${SUDO_MODE}" "$(cat "${SUDOERS}")"
fi

echo
echo "== the permissions of sudo last across package updates =="

# Without this, an update of the package restores the mode it ships and lifts the lock of the scap profile.
# The block is run against a stand-in binary, with dpkg-statoverride recording what it is asked for
KEEP_BLOCK="${WORK}/keep_permissions.sh"
TMPFILES_RULE="${WORK}/tmpfiles.d/el_configurator-sudo.conf"
awk '/^if / {block=""} {block=block $0 "\n"} /^fi$/ {if (block ~ /dpkg-statoverride/) printf "%s", block; block=""}' "${SCRIPT}" \
    | sed -e "s#/usr/bin/sudo#${WORK}/sudo#g" -e "s#/etc/tmpfiles.d#${WORK}/tmpfiles.d#g" > "${KEEP_BLOCK}"

# register_sudo FLAVOR SCAP_PROFILE MODE [RC]: runs the block on a sudo of that mode, or on none at all
# when MODE is empty. RC is what dpkg-statoverride returns, and removes the tmpfiles.d directory when it is
# not 0. REGISTERED is what dpkg-statoverride was given, or what went into tmpfiles.d
register_sudo() {
    rm -rf "${WORK}/sudo" "${WORK}/statoverride.log" "${WORK}/tmpfiles.d"
    [ "${4:-0}" -eq 0 ] && mkdir "${WORK}/tmpfiles.d"
    if [ -n "${3}" ]; then
        : > "${WORK}/sudo"
        chmod "${3}" "${WORK}/sudo"
    fi
    LOGGED_ERRORS=0
    # shellcheck disable=SC2034
    FLAVOR="${1}" SCAP_PROFILE="${2}" STATOVERRIDE_RC="${4:-0}"
    # shellcheck disable=SC2329
    dpkg-statoverride() { echo "$*" >> "${WORK}/statoverride.log"; return "${STATOVERRIDE_RC}"; }
    # shellcheck disable=SC1090
    source "${KEEP_BLOCK}" 2> /dev/null
    REGISTERED=$(cat "${WORK}/statoverride.log" "${TMPFILES_RULE}" 2> /dev/null)
}

if [ ! -s "${KEEP_BLOCK}" ]; then
    fail "the script registers the permissions of sudo" "no such block found"
else
    owner="$(id -un) $(id -gn)"

    for flavor in debian rhel; do
        for mode in 4110 4111; do
            register_sudo "${flavor}" anssi_bp28_high "${mode}"
            expected="--force-statoverride-add --add ${owner} ${mode} ${WORK}/sudo"
            [ "${flavor}" = rhel ] && expected="z ${WORK}/sudo ${mode} ${owner} - -"
            if [ "${REGISTERED}" = "${expected}" ] && [ "${LOGGED_ERRORS}" -eq 0 ]; then
                pass "${flavor}: a sudo of mode ${mode} is registered as it is"
            else
                fail "${flavor}: a sudo of mode ${mode} is registered as it is" "expected [${expected}]" "got      [${REGISTERED}]"
            fi
        done

        register_sudo "${flavor}" anssi_bp28_high 4110 2
        if [ "${LOGGED_ERRORS}" -eq 1 ]; then
            pass "${flavor}: a failure to register is logged as an error"
        else
            fail "${flavor}: a failure to register is logged as an error" "errors logged: ${LOGGED_ERRORS}"
        fi

        # check_untouched NAME SCAP_PROFILE MODE: nothing may be registered there
        check_untouched() {
            register_sudo "${flavor}" "${2}" "${3}"
            if [ -z "${REGISTERED}" ] && [ "${LOGGED_ERRORS}" -eq 0 ]; then
                pass "${flavor}: nothing is registered ${1}"
            else
                fail "${flavor}: nothing is registered ${1}" "got [${REGISTERED}], errors logged: ${LOGGED_ERRORS}"
            fi
        }
        check_untouched "with SCAP_PROFILE=false" false 4755
        check_untouched "with an empty SCAP_PROFILE" "" 4755
        check_untouched "when sudo is not installed" anssi_bp28_high ""
    done

    # The real tool has to understand the line. It is given a sudo that an update has just replaced
    if ! type systemd-tmpfiles > /dev/null 2>&1; then
        skip "systemd-tmpfiles puts the registered mode back" "systemd-tmpfiles is not installed"
    else
        for mode in 4110 4111; do
            register_sudo rhel anssi_bp28_high "${mode}"
            chmod 0755 "${WORK}/sudo"
            out=$(systemd-tmpfiles --create "${TMPFILES_RULE}" 2>&1)
            if [ "$(stat -c %a "${WORK}/sudo")" = "${mode}" ]; then
                pass "systemd-tmpfiles puts mode ${mode} back"
            elif [[ "${out}" == *"unsafe path transition"* ]]; then
                # Seen as simulated root, where /tmp belongs to nobody. It says nothing about /usr/bin
                skip "systemd-tmpfiles puts mode ${mode} back" "it refuses the path of this test: ${out}"
            else
                fail "systemd-tmpfiles puts mode ${mode} back" "got $(stat -c %a "${WORK}/sudo")" "${out}"
            fi
        done
    fi
fi

# The mode ALLOW_SUDO sets has to be the one registered, or the next update would lock sudo again
allow_at=$(grep -n '^    chmod 4111 /usr/bin/sudo' "${SCRIPT}" | head -n 1 | cut -d: -f1)
for registration in 'dpkg-statoverride .*--add' 'echo "z /usr/bin/sudo '; do
    register_at=$(grep -n "^ *${registration}" "${SCRIPT}" | head -n 1 | cut -d: -f1)
    if [ -n "${allow_at}" ] && [ "${register_at:-0}" -gt "${allow_at}" ]; then
        pass "ALLOW_SUDO sets the permissions before [${registration}] registers them"
    else
        fail "ALLOW_SUDO sets the permissions before [${registration}] registers them" "ALLOW_SUDO at ${allow_at:-missing}, registered at ${register_at:-missing}"
    fi
done

echo
if [ "${SKIPPED}" -gt 0 ]; then
    printf 'passed %d, failed %d, skipped %d\n' "${PASSED}" "${FAILED}" "${SKIPPED}"
else
    printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
fi
[ "${FAILED}" -eq 0 ]
