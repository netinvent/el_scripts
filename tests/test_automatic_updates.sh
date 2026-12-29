#!/usr/bin/env bash

# Tests for the automatic updates of el_configurator.sh: TYPE_OF_UPDATES, AUTOMATIC_REBOOT and
# AUTOMATIC_REBOOT_SCHEDULE
#
# A machine that reboots by itself is only acceptable when it does so for a reason, at the time it was
# told, and stops as soon as the setting is gone. dnf needs-restarting -r makes the first one a trap:
# it exits 1 when a reboot is needed, and also when dnf fails or lacks the plugin. These tests run the
# generated script against both.
#
# The type of updates fails silently: a wrong list of origins still looks like working updates. Where
# apt is there, apt itself reads the generated file back, next to a stand-in for Debian's own list.
#
# This file sets the configuration globals the extracted code reads. The linter cannot see that code,
# so it reports them as unused, hence a file wide waiver.
# shellcheck disable=SC2034
#
# Usage: tests/test_automatic_updates.sh [path/to/el_configurator.sh]

SCRIPT="${1:-$(dirname "${0}")/../el_configurator.sh}"

if [ ! -f "${SCRIPT}" ]; then
    echo "Cannot find el_configurator.sh at [${SCRIPT}]"
    exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "${WORK}"' EXIT
HELPERS="${WORK}/helpers"
BLOCK="${WORK}/block"
BIN="${WORK}/bin"
CALLS="${WORK}/calls"
LOG_TEXT="${WORK}/log"
export CALLS

for fn in is_enabled configure_apt_update_origins configure_automatic_reboot; do
    first=$(grep -n "^${fn}() {" "${SCRIPT}" | head -n 1 | cut -d: -f1)
    if [ -z "${first}" ]; then
        echo "Cannot locate ${fn}() in [${SCRIPT}]"
        exit 2
    fi
    last=$(awk -v s="${first}" 'NR>=s && /^\}$/ {print NR; exit}' "${SCRIPT}")
    sed -n "${first},${last}p" "${SCRIPT}" >> "${HELPERS}"
done
# The block that sets the updates up, from its log line's "if" to the call that follows it
awk '
    $0 == "    log \"Setting up automatic updates\"" { f = 1; print previous }
    f { print }
    f && $0 == "configure_automatic_reboot" { exit }
    { previous = $0 }
' "${SCRIPT}" > "${BLOCK}"
if [ "$(tail -n 1 "${BLOCK}")" != "configure_automatic_reboot" ]; then
    echo "Cannot locate the automatic updates block in [${SCRIPT}]"
    exit 2
fi

# Everything these write goes under WORK
sed -i -e "s#/etc/apt/#${WORK}/etc/apt/#g" -e "s#/etc/systemd/#${WORK}/etc/systemd/#g" \
    -e "s#/usr/local/bin/#${WORK}/usr/local/bin/#g" -e "s#/var/run/#${WORK}/var/run/#g" \
    -e "s#/sys/class/#${WORK}/sys/class/#g" -e "s#/dev/#${WORK}/dev/#g" -e "s#${WORK}/dev/null#/dev/null#g" "${HELPERS}"
sed -i -e "s#/etc/apt/#${WORK}/etc/apt/#g" "${BLOCK}"
mkdir -p "${BIN}" "${WORK}/etc/apt/apt.conf.d" "${WORK}/etc/systemd/system" "${WORK}/usr/local/bin" "${WORK}/var/run" \
    "${WORK}/sys/class/tty/console" "${WORK}/dev/pts"

APT_FILE="${WORK}/etc/apt/apt.conf.d/52el_configurator"
REBOOT_SCRIPT="${WORK}/usr/local/bin/el_configurator_reboot.sh"
SERVICE="${WORK}/etc/systemd/system/el_configurator_reboot.service"
TIMER="${WORK}/etc/systemd/system/el_configurator_reboot.timer"

LOG_FILE=/dev/null
log() {
    printf '%s: %s\n' "${2:-INFO}" "${1}" >> "${LOG_TEXT}"
    return 0
}
systemctl() { echo "systemctl $*" >> "${CALLS}"; }
set_conf_value() { echo "set_conf_value ${1##*/} ${2}=${3}" >> "${CALLS}"; }
DNF_HAS_PLUGIN=true
dnf() { echo "dnf $*" >> "${CALLS}"; [ "${DNF_HAS_PLUGIN}" = true ]; }

# The real apt-config reads the tree under WORK. Without one, the entries are taken from the file
REAL_APT=$(command -v apt-config)
printf 'Dir::Etc "%s/etc/apt";\n' "${WORK}" > "${WORK}/apt.conf"
APT_FAILS=false
apt-config() {
    if [ "${APT_FAILS}" = true ]; then
        return 100
    elif [ -n "${REAL_APT}" ]; then
        APT_CONFIG="${WORK}/apt.conf" "${REAL_APT}" "$@"
    else
        sed -nE 's/^    ("origin=.*";)$/Unattended-Upgrade::Origins-Pattern:: \1/p; s/^(Unattended-Upgrade::Automatic-Reboot )/\1/p' "${APT_FILE}"
    fi
}

# shellcheck disable=SC1090
source "${HELPERS}"

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); printf '  ok   %s\n' "${1}"; }
fail() { FAILED=$((FAILED + 1)); printf '  FAIL %s\n' "${1}"; shift; [ $# -gt 0 ] && printf '         %s\n' "$@"; }
reset() { : > "${CALLS}"; : > "${LOG_TEXT}"; }
errors() { grep '^ERROR' "${LOG_TEXT}"; }

echo "Testing the automatic updates of [${SCRIPT}]"
echo
echo "== Debian and Ubuntu: the origins of each type of updates =="

# What the package ships, cut down. Its entries must not survive next to ours
cat > "${WORK}/etc/apt/apt.conf.d/50unattended-upgrades" << 'EOF'
Unattended-Upgrade::Origins-Pattern {
        "origin=Debian,codename=${distro_codename},label=Debian";
        "origin=Debian,codename=${distro_codename},label=Debian-Security";
};
Unattended-Upgrade::Allowed-Origins {
        "${distro_id}:${distro_codename}-updates";
};
EOF
origins() { apt-config dump | sed -nE 's/^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins):: "(.*)";$/\2/p'; }

reset
TYPE_OF_UPDATES=security
configure_apt_update_origins
rc=$?
# The macros are for unattended-upgrades to expand, so they have to arrive as they are
# shellcheck disable=SC2016
want='origin=Debian,codename=${distro_codename},label=Debian-Security
origin=Debian,codename=${distro_codename}-security,label=Debian-Security
origin=Ubuntu,archive=${distro_codename}
origin=Ubuntu,archive=${distro_codename}-security
origin=UbuntuESM*,archive=${distro_codename}-*-security'
if [ "${rc}" -eq 0 ] && [ "$(origins)" = "${want}" ] && [ -z "$(errors)" ]; then
    pass "security allows the security archives only, and drops the list the package ships"
else
    fail "security allows the security archives only" "rc=${rc}" "$(origins)" "$(errors)"
fi

reset
TYPE_OF_UPDATES=all
configure_apt_update_origins
if [ "$(origins)" = "origin=*" ]; then
    pass "all allows every repository, and replaces the list of an earlier run"
else
    fail "all allows every repository" "$(origins)"
fi

if apt-config dump | grep -qx 'Unattended-Upgrade::Automatic-Reboot "false";'; then
    pass "unattended-upgrades does not reboot on its own next to our timer"
else
    fail "unattended-upgrades does not reboot on its own next to our timer" "$(cat "${APT_FILE}")"
fi
[ -z "${REAL_APT}" ] && echo "       (no apt here, the generated file was read instead)"

reset
APT_FAILS=true
configure_apt_update_origins
rc=$?
APT_FAILS=false
if [ "${rc}" -eq 1 ] && [ ! -e "${APT_FILE}" ] && [ -n "$(errors)" ]; then
    pass "a file apt cannot read is taken back, since it would stop every apt command"
else
    fail "a file apt cannot read is taken back" "rc=${rc} $(errors)"
fi

echo
echo "== the block sets up the type of updates =="

run_block() {
    reset
    # The functions are called by the block, which the linter cannot see
    # shellcheck disable=SC1090,SC2329
    ( configure_apt_update_origins() { echo "origins" >> "${CALLS}"; }
      configure_automatic_reboot() { echo "reboot" >> "${CALLS}"; }
      log_quit() { echo "quit" >> "${CALLS}"; }
      source "${BLOCK}" )
}
CONFIGURE_AUTOMATIC_UPDATES=true

FLAVOR=rhel DIST=almalinux TYPE_OF_UPDATES=security run_block
if grep -qx 'set_conf_value automatic.conf upgrade_type=security' "${CALLS}" && ! grep -q '^NOTICE' "${LOG_TEXT}"; then
    pass "EL: security is dnf-automatic's security"
else
    fail "EL: security is dnf-automatic's security" "$(cat "${CALLS}" "${LOG_TEXT}")"
fi
if grep -qx 'systemctl start dnf-automatic.timer' "${CALLS}"; then
    pass "EL: the timer is started too, not only enabled for after the next reboot"
else
    fail "EL: the timer is started too" "$(cat "${CALLS}")"
fi

FLAVOR=rhel DIST=almalinux TYPE_OF_UPDATES=all run_block
if grep -qx 'set_conf_value automatic.conf upgrade_type=default' "${CALLS}"; then
    pass "EL: all is what dnf-automatic calls default"
else
    fail "EL: all is what dnf-automatic calls default" "$(cat "${CALLS}")"
fi

FLAVOR=rhel DIST=centos TYPE_OF_UPDATES=security run_block
if grep -q '^NOTICE: .*TYPE_OF_UPDATES=all' "${LOG_TEXT}"; then
    pass "CentOS Stream: security is said to install nothing, as it has no advisories"
else
    fail "CentOS Stream: security is said to install nothing" "$(cat "${LOG_TEXT}")"
fi

FLAVOR=debian DIST=debian TYPE_OF_UPDATES=all run_block
if grep -qx origins "${CALLS}" && grep -qx reboot "${CALLS}"; then
    pass "Debian: the origins and the reboots are set up"
else
    fail "Debian: the origins and the reboots are set up" "$(cat "${CALLS}")"
fi

CONFIGURE_AUTOMATIC_UPDATES=false
FLAVOR=debian DIST=debian TYPE_OF_UPDATES=all run_block
if [ "$(cat "${CALLS}")" = "reboot" ]; then
    pass "without automatic updates, only the reboots are looked at, to take them away"
else
    fail "without automatic updates, only the reboots are looked at" "$(cat "${CALLS}")"
fi

echo
echo "== the timer =="

FLAVOR=rhel
CONFIGURE_AUTOMATIC_UPDATES=true
AUTOMATIC_REBOOT=false
AUTOMATIC_REBOOT_SCHEDULE="Sun 04:00"
reset
configure_automatic_reboot
if [ ! -s "${CALLS}" ] && [ ! -e "${TIMER}" ]; then
    pass "off, on a machine that never had it, does nothing"
else
    fail "off, on a machine that never had it, does nothing" "$(cat "${CALLS}")"
fi

reset
AUTOMATIC_REBOOT=true
configure_automatic_reboot
rc=$?
if [ "${rc}" -eq 0 ] && [ -x "${REBOOT_SCRIPT}" ] && grep -qx "ExecStart=${REBOOT_SCRIPT}" "${SERVICE}" \
        && grep -qx 'OnCalendar=Sun 04:00' "${TIMER}" && [ -z "$(errors)" ]; then
    pass "on writes the script, the service and the timer with the schedule"
else
    fail "on writes the script, the service and the timer" "rc=${rc}" "$(cat "${TIMER}")" "$(errors)"
fi
if [ "$(grep '^systemctl' "${CALLS}" | tr '\n' ';')" = "systemctl daemon-reload;systemctl enable el_configurator_reboot.timer;systemctl restart el_configurator_reboot.timer;" ]; then
    pass "systemd reads the units, then the timer is enabled and restarted"
else
    fail "systemd reads the units, then the timer is enabled and restarted" "$(cat "${CALLS}")"
fi
if grep -q '^After=.*dnf-automatic.service' "${SERVICE}" && grep -q '^After=.*apt-daily-upgrade.service' "${SERVICE}"; then
    pass "a reboot waits for automatic updates that are running"
else
    fail "a reboot waits for automatic updates that are running" "$(cat "${SERVICE}")"
fi
if grep -q '^Persistent=' "${TIMER}"; then
    fail "a missed schedule is not made up for at the next start" "$(cat "${TIMER}")"
else
    pass "a missed schedule is not made up for at the next start"
fi
if type systemd-analyze > /dev/null 2>&1; then
    # Units of their own only: verify also complains about whatever else this machine has
    verify=$(systemd-analyze verify "${TIMER}" "${SERVICE}" 2>&1 | grep el_configurator_reboot)
    if [ -z "${verify}" ]; then
        pass "systemd finds nothing to say about the units"
    else
        fail "systemd finds nothing to say about the units" "${verify}"
    fi
else
    echo "  skip no systemd-analyze here, the units are not verified"
fi

reset
AUTOMATIC_REBOOT_SCHEDULE="*-*-* 03:30"
configure_automatic_reboot
if [ "$(grep '^OnCalendar=' "${TIMER}")" = "OnCalendar=*-*-* 03:30" ]; then
    pass "a rerun replaces the schedule rather than adding one"
else
    fail "a rerun replaces the schedule" "$(cat "${TIMER}")"
fi

for off in AUTOMATIC_REBOOT CONFIGURE_AUTOMATIC_UPDATES; do
    AUTOMATIC_REBOOT=true
    CONFIGURE_AUTOMATIC_UPDATES=true
    configure_automatic_reboot
    printf -v "${off}" '%s' false
    reset
    configure_automatic_reboot
    if [ ! -e "${TIMER}" ] && [ ! -e "${SERVICE}" ] && [ ! -e "${REBOOT_SCRIPT}" ] \
            && grep -qx 'systemctl disable --now el_configurator_reboot.timer' "${CALLS}"; then
        pass "a run with ${off}=false takes the reboots of an earlier one away"
    else
        fail "a run with ${off}=false takes the reboots away" "$(ls "${WORK}/etc/systemd/system")" "$(cat "${CALLS}")"
    fi
done
AUTOMATIC_REBOOT=true
CONFIGURE_AUTOMATIC_UPDATES=true

reset
DNF_HAS_PLUGIN=false
configure_automatic_reboot
DNF_HAS_PLUGIN=true
if errors | grep -q 'python3-dnf-plugins-core'; then
    pass "EL: a missing needs-restarting plugin is an ERROR, not a machine that silently never reboots"
else
    fail "EL: a missing needs-restarting plugin is an ERROR" "$(cat "${LOG_TEXT}")"
fi

echo
echo "== the machine only reboots when updates need it =="

BASH_BIN=$(command -v bash)
cat > "${BIN}/shutdown" << EOF
#!${BASH_BIN}
echo "shutdown \$*" >> "\${CALLS}"
exit "\${SHUTDOWN_RC:-0}"
EOF
# LC_ALL is recorded, because the answers below are only in English under LC_ALL=C
cat > "${WORK}/dnf_stub" << EOF
#!${BASH_BIN}
echo "dnf \$* LC_ALL=\${LC_ALL}" >> "\${CALLS}"
printf '%s\n' "\${DNF_SAYS}"
exit "\${DNF_RC}"
EOF
cat > "${BIN}/systemctl" << EOF
#!${BASH_BIN}
echo "systemd 257 (257.9)"
echo "+PAM +AUDIT \${UTMP:-+UTMP} +SYSVINIT"
EOF
chmod +x "${BIN}/shutdown" "${BIN}/systemctl" "${WORK}/dnf_stub"
# What the script needs to write its warnings
for tool in date tee timeout; do
    ln -s "$(command -v "${tool}")" "${BIN}/${tool}"
done

# Nothing but the stubs and these tools in PATH, so that a dnf or a shutdown of this machine is never run
run_reboot_script() { reset; OUT=$(PATH="${BIN}" "${BASH_BIN}" "${REBOOT_SCRIPT}" 2>&1); RC=$?; }

cp "${WORK}/dnf_stub" "${BIN}/dnf"
export DNF_SAYS="Core libraries or services have been updated since boot-up:
  * kernel-core

Reboot is required to fully utilize these updates." DNF_RC=1
run_reboot_script
if [ "${RC}" -eq 0 ] && grep -q '^shutdown -r +5 ' "${CALLS}"; then
    pass "EL: a needed reboot is announced, 5 minutes ahead"
else
    fail "EL: a needed reboot is announced, 5 minutes ahead" "rc=${RC} ${OUT}" "$(cat "${CALLS}")"
fi
if grep -qx 'dnf needs-restarting -r LC_ALL=C' "${CALLS}"; then
    pass "EL: dnf is asked in English, whatever the language of the machine"
else
    fail "EL: dnf is asked in English" "$(cat "${CALLS}")"
fi

DNF_SAYS="No core libraries or services have been updated since boot-up.
Reboot should not be necessary." DNF_RC=0
run_reboot_script
if [ "${RC}" -eq 0 ] && ! grep -q '^shutdown' "${CALLS}"; then
    pass "EL: no reboot when none is needed"
else
    fail "EL: no reboot when none is needed" "rc=${RC} ${OUT}" "$(cat "${CALLS}")"
fi

# Same exit code as a needed reboot
DNF_SAYS="No such command: needs-restarting. Please use /usr/bin/dnf --help" DNF_RC=1
run_reboot_script
if [ "${RC}" -ne 0 ] && ! grep -q '^shutdown' "${CALLS}"; then
    pass "EL: a dnf that fails does not reboot the machine, and the service fails"
else
    fail "EL: a dnf that fails does not reboot the machine" "rc=${RC} ${OUT}" "$(cat "${CALLS}")"
fi

rm -f "${BIN}/dnf"
run_reboot_script
if [ "${RC}" -eq 0 ] && ! grep -q '^shutdown' "${CALLS}"; then
    pass "Debian: no reboot without /var/run/reboot-required"
else
    fail "Debian: no reboot without /var/run/reboot-required" "rc=${RC} ${OUT}" "$(cat "${CALLS}")"
fi
: > "${WORK}/var/run/reboot-required"
run_reboot_script
if [ "${RC}" -eq 0 ] && grep -q '^shutdown -r +5 ' "${CALLS}"; then
    pass "Debian: a reboot with it"
else
    fail "Debian: a reboot with it" "rc=${RC} ${OUT}" "$(cat "${CALLS}")"
fi

echo
echo "== the warning reaches the consoles and the ssh sessions =="

# Plain files stand in for the terminals, under WORK like everything else
DEV="${WORK}/dev"
ACTIVE="${WORK}/sys/class/tty/console/active"
reset_terminals() {
    rm -f "${DEV}"/tty* "${DEV}"/pts/*
    : | tee "${DEV}/tty0" "${DEV}/tty1" "${DEV}/ttyS0" "${DEV}/ttyS1" "${DEV}/pts/0" "${DEV}/pts/12" "${DEV}/pts/ptmx"
    echo "tty0 ttyS0" > "${ACTIVE}"
}
# warned <label> <terminal>...: exactly these terminals have to show the warning, once each
warned() {
    local label="${1}" got
    shift
    got=$(cd "${DEV}" && grep -c 'reboots in 5 minutes, at [0-9][0-9]:[0-9][0-9], .*shutdown -c cancels' tty* pts/* 2> /dev/null | grep -v ':0$' | tr '\n' ' ')
    if [ "${got}" = "$(printf '%s:1 ' "$@")" ]; then
        pass "${label}"
    else
        fail "${label}" "expected [$(printf '%s:1 ' "$@")]" "got      [${got}]" "rc=${RC} ${OUT}"
    fi
}

reset_terminals
export UTMP=-UTMP
run_reboot_script
warned "without utmp: the screen, the serial console and every ssh session" tty0 ttyS0 pts/0 pts/12
if [ "${RC}" -eq 0 ] && [ "${OUT}" = "Rebooting in 5 minutes to complete the installed updates" ]; then
    pass "the script succeeds, and only logs that it reboots"
else
    fail "the script succeeds, and only logs that it reboots" "rc=${RC} ${OUT}"
fi

reset_terminals
UTMP=+UTMP
run_reboot_script
warned "with utmp: the consoles only, as shutdown reaches the ssh sessions" tty0 ttyS0

reset_terminals
rm -f "${ACTIVE}"
run_reboot_script
warned "the screen, even when the kernel lists no console" tty0

reset_terminals
echo "ttyS1" > "${ACTIVE}"
run_reboot_script
warned "the screen, even when the kernel only uses a serial console" tty0 ttyS1

reset_terminals
rm -f "${DEV}/tty0"
run_reboot_script
warned "a machine without a screen, which must not get a file of that name" ttyS0

# Nobody reads this pipe, so writing to it blocks, as on a terminal paused with ctrl-s
reset_terminals
UTMP=-UTMP
rm -f "${DEV}/ttyS0"
mkfifo "${DEV}/ttyS0"
run_reboot_script
rm -f "${DEV}/ttyS0"
warned "a paused terminal does not keep the others from being warned" tty0 pts/0 pts/12

reset_terminals
export SHUTDOWN_RC=1
run_reboot_script
SHUTDOWN_RC=0
if [ "${RC}" -ne 0 ] && [ ! -s "${DEV}/tty0" ] && [ ! -s "${DEV}/pts/0" ]; then
    pass "no warning when shutdown fails, and the service fails"
else
    fail "no warning when shutdown fails, and the service fails" "rc=${RC} ${OUT}"
fi

reset_terminals
rm -f "${WORK}/var/run/reboot-required"
run_reboot_script
if [ "${RC}" -eq 0 ] && [ ! -s "${DEV}/tty0" ] && [ ! -s "${DEV}/pts/0" ]; then
    pass "no warning when no reboot is needed"
else
    fail "no warning when no reboot is needed" "rc=${RC} ${OUT}"
fi

echo
printf 'passed %d, failed %d\n' "${PASSED}" "${FAILED}"
[ "${FAILED}" -eq 0 ]
