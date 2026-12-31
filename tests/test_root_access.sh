#!/usr/bin/env bash

# Tests for validate_root_access of el_configurator.sh
#
# The upper ANSSI levels leave sudo to root alone and refuse root over ssh. On a machine whose root has
# no password, as in cloud images, nobody can become root once the script is done. The script has to
# notice before it changes anything, and must not stop where a way to become root remains. ALLOW_SUDO=true
# is such a way only when somebody may use sudo.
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
        getent() {
            local name uid shell password
            [ "${1}" = passwd ] && echo "root:x:0:0:root:/root:/bin/bash"
            [ "$*" = "shadow root" ] && printf 'root:%s:20000:0:99999:7:::\n' "${field}"
            while IFS=: read -r name uid shell password _; do
                [ "${1}" = passwd ] && echo "${name}:x:${uid}:${uid}::/home/${name}:${shell}"
                [ "$*" = "shadow ${name}" ] && echo "${name}:${password}:20000:0:99999:7:::"
            done < <(printf '%s\n' "${ACCOUNTS[@]}")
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
access "a CIS profile leaves sudo usable" starts '*' cis_level2_server false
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
