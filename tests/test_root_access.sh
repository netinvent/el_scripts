#!/usr/bin/env bash

# Tests for validate_root_access of el_configurator.sh
#
# The upper ANSSI levels leave sudo to root alone and refuse root over ssh. On a machine whose root has
# no password, as in cloud images, nobody can become root once the script is done. The script has to
# notice before it changes anything, and must not stop where a way to become root remains. ALLOW_SUDO=true
# is such a way only when somebody may use sudo.
#
# The CIS profiles leave sudo usable, but close su, and their level 2 removes the NOPASSWD rules.
#
# Usage: tests/test_root_access.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

HELPERS=$(mktemp)
QUIT_TEXT=$(mktemp)
LOG_TEXT=$(mktemp)
trap 'rm -f "${HELPERS}" "${QUIT_TEXT}" "${LOG_TEXT}"' EXIT

for fn in is_enabled has_usable_password has_sudo_user validate_root_access; do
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

# shellcheck disable=SC2329
log() { printf '%s %s\n' "${2:-INFO}" "${1}" >> "${LOG_TEXT}"; }

# shellcheck disable=SC1090
source "${HELPERS}"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }

HASH="\$y\$j9T\$salt\$hash"

# What sudo tells below is what sudo 1.9.13 to 1.9.17 told on Debian 12 and 13 and AlmaLinux 9 and 10.
# Accounts besides root, as name:uid:shell:password field:what sudo allows
ACCOUNTS=()
STARTED_BY=""

# access <label> <stops or starts> <password field of root> <SCAP_PROFILE> <ALLOW_SUDO>
access() {
    local label="${1}" want="${2}" field="${3}" got=starts
    : > "${QUIT_TEXT}"
    # shellcheck disable=SC2034,SC2329
    (
        SCAP_PROFILE="${4}" ALLOW_SUDO="${5}" SUDO_USER="${STARTED_BY}"
        # Returns 2 for an unknown name, as the real one
        getent() {
            local name uid shell password rc=2
            [ "${1}" = passwd ] && { rc=0; echo "root:x:0:0:root:/root:/bin/bash"; }
            [ "$*" = "shadow root" ] && { rc=0; printf 'root:%s:20000:0:99999:7:::\n' "${field}"; }
            while IFS=: read -r name uid shell password _; do
                [ "${1}" = passwd ] && echo "${name}:x:${uid}:${uid}::/home/${name}:${shell}"
                [ "$*" = "shadow ${name}" ] && { rc=0; echo "${name}:${password}:20000:0:99999:7:::"; }
            done < <(printf '%s\n' "${ACCOUNTS[@]}")
            return "${rc}"
        }
        # Asked as sudo -n -l -U USER [COMMAND]
        sudo() {
            local name allowed
            [ "${1} ${2} ${3}" = "-n -l -U" ] || return 1
            while IFS=: read -r name _ _ _ allowed; do
                [ "${name}" = "${4}" ] || continue
                case "${5}:${allowed}" in
                    /bin/bash:*ALL) echo /bin/bash; return 0 ;;
                    :*) echo "    ${allowed}"; return 0 ;;
                esac
            done < <(printf '%s\n' "${ACCOUNTS[@]}")
            return 1
        }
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
ACCOUNTS=("admin:1000:/bin/bash:${HASH}:(ALL) ALL")
access "no root password, but ALLOW_SUDO=true" starts '*' anssi_bp28_high true
access "no root password, but ALLOW_SUDO=yes" starts '*' anssi_bp28_high yes
ACCOUNTS=()
access "ALLOW_SUDO=no" stops '*' anssi_bp28_high no
access "the enhanced level locks sudo too" stops '*' anssi_bp28_enhanced false
access "a profile given by its full id" stops '*' xccdf_org.ssgproject.content_profile_anssi_bp28_high false
access "the intermediary level leaves sudo usable" starts '*' anssi_bp28_intermediary false
access "the minimal level leaves sudo usable" starts '*' anssi_bp28_minimal false
access "SCAP_PROFILE=false" starts '*' false false
access "an empty SCAP_PROFILE" starts '*' '' false

echo
echo "== ALLOW_SUDO=true needs somebody who may use it =="
# with_account <label> <stops or starts> <uid> <shell> <password field> <what sudo allows>
with_account() {
    ACCOUNTS=("daemon:2:/usr/sbin/nologin:*:" "someone:${3}:${4}:${5}:${6}")
    access "${1}" "${2}" '*' anssi_bp28_high true
}
ACCOUNTS=()
access "no user besides root" stops '*' anssi_bp28_high true
access "no user besides root, but root has a password" starts "${HASH}" anssi_bp28_high true
with_account "a user who may not use sudo" stops 1000 /bin/bash "${HASH}" ""
with_account "a user with a password, who may run everything" starts 1000 /bin/bash "${HASH}" "(ALL) ALL"
with_account "the same without a password, as sudo would ask for it" stops 1000 /bin/bash '!' "(ALL) ALL"
with_account "the user of a cloud image, without a password but with NOPASSWD" starts 1000 /bin/bash '!' "(ALL) NOPASSWD: ALL"
with_account "NOPASSWD together with another tag" starts 1000 /bin/bash '!' "(ALL) NOPASSWD: SETENV: ALL"
with_account "a user who may only run one command" stops 1000 /bin/bash "${HASH}" "(root) NOPASSWD: /usr/bin/id"
with_account "a service account that cannot log in" stops 990 /sbin/nologin "${HASH}" "(ALL) NOPASSWD: ALL"
with_account "a second account with uid 0" stops 0 /bin/bash "${HASH}" "(ALL) ALL"

ACCOUNTS=("first:1000:/bin/bash:${HASH}:" "second:1001:/bin/bash:${HASH}:(ALL : ALL) ALL")
access "the second user may use sudo, the first may not" starts '*' anssi_bp28_high true
access "a user may use sudo, but ALLOW_SUDO=false locks it" stops '*' anssi_bp28_high false

# Domain users are in neither getent passwd nor getent shadow
ACCOUNTS=()
STARTED_BY=jane@example.org
access "a domain user started the script with sudo" starts '*' anssi_bp28_high true
access "the same, but ALLOW_SUDO=false locks sudo" stops '*' anssi_bp28_high false
STARTED_BY=root
access "root started the script with sudo" stops '*' anssi_bp28_high true
STARTED_BY=""

echo
echo "== CIS profiles: sudo stays, root over ssh and su go =="
# cis_with <label> <stops or starts> <password field of root> <SCAP_PROFILE> <password field of the user> <what sudo allows>
cis_with() {
    ACCOUNTS=("daemon:2:/usr/sbin/nologin:*:" "someone:1000:/bin/bash:${5}:${6}")
    access "${1}" "${2}" "${3}" "${4}" false
}
cis_with "a user with a password, who may run everything" starts '*' cis "${HASH}" "(ALL) ALL"
cis_with "a user who may not use sudo" stops '*' cis_server_l1 "${HASH}" ""
# Level 1 leaves the NOPASSWD rules, level 2 takes them away, and with them the only way in for a cloud image
for profile in cis_server_l1 cis_workstation_l1 cis_level1_server cis_level1_workstation; do
    cis_with "${profile}: NOPASSWD without a password" starts '*' "${profile}" '!' "(ALL) NOPASSWD: ALL"
done
for profile in cis cis_workstation_l2 cis_level2_server cis_level2_workstation xccdf_org.ssgproject.content_profile_cis; do
    cis_with "${profile}: NOPASSWD without a password" stops '*' "${profile}" '!' "(ALL) NOPASSWD: ALL"
done
if grep -q 'NOPASSWD' "${QUIT_TEXT}" && grep -q 'passwd root' "${QUIT_TEXT}" && ! grep -q 'ALLOW_SUDO' "${QUIT_TEXT}"; then
    pass "the message names what goes and what to do, and not ALLOW_SUDO, which would not help"
else
    fail "the message names what goes and what to do, and not ALLOW_SUDO, which would not help" "$(cat "${QUIT_TEXT}")"
fi
STARTED_BY=someone
cis_with "the user who started the script has NOPASSWD and no password, level 2" stops '*' cis '!' "(ALL) NOPASSWD: ALL"
cis_with "the same with level 1" starts '*' cis_server_l1 '!' "(ALL) NOPASSWD: ALL"
STARTED_BY=jane@example.org
cis_with "a domain user started the script, whose password is kept elsewhere" starts '*' cis '!' ""
STARTED_BY=""
: > "${LOG_TEXT}"
cis_with "root has a password, nobody may use sudo" starts "${HASH}" cis "${HASH}" ""
if grep -q '^NOTICE .*Only the console' "${LOG_TEXT}"; then
    pass "and the log says that only the console is left"
else
    fail "and the log says that only the console is left" "$(cat "${LOG_TEXT}")"
fi
: > "${LOG_TEXT}"
cis_with "both ways are there" starts "${HASH}" cis "${HASH}" "(ALL) ALL"
if [ ! -s "${LOG_TEXT}" ]; then
    pass "and there is nothing to log"
else
    fail "and there is nothing to log" "$(cat "${LOG_TEXT}")"
fi
ACCOUNTS=()

echo
echo "== the message and the wiring =="
access "a last stop, for its message" stops '*' anssi_bp28_high false
if grep -q 'passwd root' "${QUIT_TEXT}" && grep -q 'ALLOW_SUDO=true' "${QUIT_TEXT}"; then
    pass "the message gives both ways out"
else
    fail "the message gives both ways out" "$(cat "${QUIT_TEXT}")"
fi
access "a stop with ALLOW_SUDO=true, for its message" stops '*' anssi_bp28_high true
if grep -q 'passwd root' "${QUIT_TEXT}" && grep -q 'start this script with sudo' "${QUIT_TEXT}" && ! grep -q 'set ALLOW_SUDO' "${QUIT_TEXT}"; then
    pass "that message does not advise what is already set"
else
    fail "that message does not advise what is already set" "$(cat "${QUIT_TEXT}")"
fi

# check_internet comes right before the system update, the first thing that changes the machine. get_el_version
# turns an ANSSI SCAP_PROFILE off on Fedora, where nothing locks sudo then
entry=$(sed -n '/^## Script entry point/,/^check_internet$/p' "${SCRIPT}" | grep -E '^(get_kernel_arguments|validate_boolean_options|get_el_version|validate_root_access|check_internet)$' | tr '\n' ' ')
if [ "${entry}" = "get_kernel_arguments validate_boolean_options get_el_version validate_root_access check_internet " ]; then
    pass "it runs once the settings are known, and before anything is changed"
else
    fail "it runs once the settings are known, and before anything is changed" "order: ${entry}"
fi

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
