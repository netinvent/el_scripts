#!/usr/bin/env bash

# Tests for validate_root_access of el_configurator.sh
#
# The upper ANSSI levels leave sudo to root alone and refuse root over ssh. On a machine whose root has
# no password, as in cloud images, nobody can become root once the script is done. The script has to
# notice before it changes anything, and must not stop where a way to become root remains.
#
# Usage: tests/test_root_access.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

HELPERS=$(mktemp)
QUIT_TEXT=$(mktemp)
trap 'rm -f "${HELPERS}" "${QUIT_TEXT}"' EXIT

for fn in is_enabled validate_root_access; do
    if ! grep -q "^${fn}() {" "${SCRIPT}"; then
        echo "Cannot locate ${fn}() in [${SCRIPT}]"
        exit 2
    fi
    sed -n "/^${fn}() {/,/^}\$/p" "${SCRIPT}" >> "${HELPERS}"
done

# The real one exits too, so every case runs in a subshell
# shellcheck disable=SC2329
log_quit() {
    printf '%s\n' "${1}" > "${QUIT_TEXT}"
    exit 1
}

# shellcheck disable=SC1090
source "${HELPERS}"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }

HASH="\$y\$j9T\$salt\$hash"

# access <label> <stops or starts> <password field of root> <SCAP_PROFILE> <ALLOW_SUDO>
access() {
    local label="${1}" want="${2}" field="${3}" got=starts
    : > "${QUIT_TEXT}"
    # shellcheck disable=SC2034,SC2329
    (
        SCAP_PROFILE="${4}" ALLOW_SUDO="${5}"
        getent() { [ "$*" = "shadow root" ] && printf 'root:%s:20000:0:99999:7:::\n' "${field}"; }
        validate_root_access
    ) || got=stops
    if [ "${got}" = "${want}" ]; then
        pass "${want}: ${label}"
    else
        fail "${want}: ${label}" "it ${got} [$(cat "${QUIT_TEXT}")]"
    fi
}

echo "Testing validate_root_access in [${SCRIPT}]"
echo
echo "== the password of root =="
access "root has a password" starts "${HASH}" anssi_bp28_high false
access "a locked root, * as in Debian cloud images" stops '*' anssi_bp28_high false
access "a locked root, ! as passwd -l leaves without a password" stops '!' anssi_bp28_high false
access "a locked root, !! as on EL" stops '!!' anssi_bp28_high false
access "a password locked with passwd -l" stops "!${HASH}" anssi_bp28_high false
access "an empty password" stops '' anssi_bp28_high false

echo
echo "== what locks sudo =="
access "no root password, but ALLOW_SUDO=true" starts '*' anssi_bp28_high true
access "no root password, but ALLOW_SUDO=yes" starts '*' anssi_bp28_high yes
access "ALLOW_SUDO=no" stops '*' anssi_bp28_high no
access "the enhanced level locks sudo too" stops '*' anssi_bp28_enhanced false
access "a profile given by its full id" stops '*' xccdf_org.ssgproject.content_profile_anssi_bp28_high false
access "the intermediary level leaves sudo usable" starts '*' anssi_bp28_intermediary false
access "the minimal level leaves sudo usable" starts '*' anssi_bp28_minimal false
access "a CIS profile leaves sudo usable" starts '*' cis_level2_server false
access "SCAP_PROFILE=false" starts '*' false false
access "an empty SCAP_PROFILE" starts '*' '' false

echo
echo "== the message and the wiring =="
access "a last stop, for its message" stops '*' anssi_bp28_high false
if grep -q 'passwd root' "${QUIT_TEXT}" && grep -q 'ALLOW_SUDO=true' "${QUIT_TEXT}"; then
    pass "the message gives both ways out"
else
    fail "the message gives both ways out" "$(cat "${QUIT_TEXT}")"
fi

# check_internet comes right before the system update, the first thing that changes the machine
entry=$(sed -n '/^## Script entry point/,/^check_internet$/p' "${SCRIPT}" | grep -E '^(get_kernel_arguments|validate_boolean_options|validate_root_access|check_internet)$' | tr '\n' ' ')
if [ "${entry}" = "get_kernel_arguments validate_boolean_options validate_root_access check_internet " ]; then
    pass "it runs once the settings are known, and before anything is changed"
else
    fail "it runs once the settings are known, and before anything is changed" "order: ${entry}"
fi

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
