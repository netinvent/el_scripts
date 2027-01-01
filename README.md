[![License](https://img.shields.io/badge/License-BSD%203--Clause-blue.svg)](https://opensource.org/licenses/BSD-3-Clause)
[![GitHub Release](https://img.shields.io/github/release/netinvent/el_scripts.svg?label=Latest)](https://github.com/netinvent/el_scripts/releases/latest)
[![Python linter](https://github.com/netinvent/el_scripts/actions/workflows/pylint.yml/badge.svg)](https://github.com/netinvent/el_scripts/actions/workflows/pylint.yml)
[![Bash linter](https://github.com/netinvent/el_scripts/actions/workflows/shellcheck.yml/badge.svg)](https://github.com/netinvent/el_scripts/actions/workflows/shellcheck.yml)


## Enterprise Linux configuration collection

This script collection is designed to work on:
- Redhat / AlmaLinux / RockyLinux / CentOS and other EL8, EL9 or EL10 clones
- Debian 12 & 13
- Minimal ubuntu support
- Fedora with the `--fedora` switch, where OpenSCAP has CIS but no ANSSI profiles


### Enterprise Linux configurator script

The script allows to configure an existing Enterprise Linux in order to be compliant with OpenSCAP security profiles like ANSSI BP-028, configure various security enhancements and optional improved settings.  
The script is already included in the kickstart file for Redhat systems.  On Debian, it must be run manually.

To configure an existing setup, you can download the main script with
```
curl -OL https://raw.githubusercontent.com/netinvent/el_scripts/main/el_configurator.sh
```
You should review the configuration directives in the script, or override them, than launch the script with `bash el_configurator.sh`


As a quick one liner, you can also run with
>[!WARNING]
>Danger Will Robinson - This one liner executes code you should download and review first unless you trust this repo, your dns and any intermediate proxy
```sh
curl -sSfL https://raw.githubusercontent.com/netinvent/el_scripts/main/el_configurator.sh | bash -
```


If Prometheus node_exporter option is installed, the script will also add two new metrics:
- `el_configurator_setup_date` which will contain the timestamp of the last el_configurator run
- `el_configurator_state` which will contain state (0=Success, 1=Failure/Missing) of last run

The `el_configurator` script will provide the following setups:

- OpenSCAP security profile configuration
- Various CIS security configurations
- Optional package installation if physical machine is detected
    - pre-configured smartmontools daemon
    - Optional IT8613 support
    - Intel TCO Watchdog support
    - Tuned config profiles el-eco and el-perf
        - On desktops with `tuned-ppd` (GNOME on Fedora and EL10), the power mode of the desktop decides instead, which is `balanced` unless changed. To use one of these profiles there, name it in `/etc/tuned/ppd.conf`, eg `balanced=el-eco`, then run `systemctl restart tuned-ppd`
- Optional package installation if virtual machine is detected
    - Qemu guest agent setup on KVM machines
- Optional enabling serial console on tty and grub interface
    - Add `resize_term` and `resize_term2` scripts which allow to deal with tty resizing in terminal
- Optional steps if machine has internet
    - Installation of non standard packages
    - SCAP Profile update before execution
    - Prometheus Node exporter installation (installer is vendored, see below)
    - Setup firewall
    - Setup fail2ban for SSH
    - Setup NTP servers
- Cleanup of image after setup


All variables in `el_configurator` script can be overridden by kernel arguments that have the `ELCONF_` prefix. 
Example, in order to override `SCAP_PROFILE` variable, set the following kernel argument: `ELCONF_SCAP_PROFILE=myvalue`

Rules for kernel argument overrides:
- A value containing spaces must be quoted, eg `ELCONF_BRAND_NAME="My Brand"`
- A value may contain `=` signs, only the first one separates the name from the value
- Values are never evaluated, so shell metacharacters are kept as literal text
- Exported environment variables such as `PATH` or `IFS` cannot be overridden, an attempt is logged as an error

### Profile files

The settings at the top of `el_configurator.sh` can be overridden by a profile file, so a fleet runs one unmodified script with a profile shipped beside it, the way `npfsecure.sh` takes its `--profile-file`:

```
bash el_configurator.sh --profile-file=/etc/el_configurator/server.profile
```

A profile overrides only the settings it holds; the script's own apply to the rest. Without `--profile-file`, the script behaves exactly as before. Kernel arguments still override the profile.

A profile is lines copied from the block at the top of the script and edited:

```
# Comments, and NAME=value, NAME="value" or NAME='value'
FIREWALL_WHITELIST_IP_LIST="192.0.2.0/24"
FIREWALL_ALLOW_ALL_PORTS_ON_WHITELISTS=false
NTP_SERVERS="nts.example.net"
NTP_USE_NTS=true
# The multi line settings, exactly as in the script
REMOTE_LOGIN_BANNER=$(cat << 'EOF'
Authorized access only
EOF
)
```

- It is read as data, never executed: a value with `$`, a backtick or a backslash inside double quotes, or any line that is not a comment, a setting or such a block, stops the run before anything is changed.
- Only the names of that block are accepted, each once. `SCRIPT_BUILD` and `LOG_FILE` are not.
- A profile that sets `FIREWALL_WHITELIST_IP_LIST` but not `FAIL2BAN_IGNORE_IP_LIST` gets the same list for fail2ban, as the block does.
- The file and every directory above it must belong to root and be writable by root only, with no symlink in its path and not on a network file system, as for npfsecure's profile files. A profile decides how the machine is hardened.

Settings for an access bastion, where every login reaches a server from one address over WireGuard. Each one's default is what the script did before, except `FIREWALL_DEFAULT_ZONE_TARGET`:

| Setting | Default | For |
|---|---|---|
| `FIREWALL_SSH_INTERFACE`, `FIREWALL_SSH_INTERFACE_SOURCES` | empty | ssh only on that interface, eg `wg0`, from those sources, eg the bastion. Like a whitelist, it takes ssh off the default zone. firewalld gets a zone of its own, `el-ssh`, rebuilt on every run |
| `FIREWALL_OPEN_PORTS` | empty | ports open to everyone, eg `51820/udp` for WireGuard |
| `FIREWALL_DEFAULT_ZONE_TARGET`, `FIREWALL_DEFAULT_ZONE_ALLOW_PING` | `DROP`, `false` | `DROP` makes the firewall drop what no rule allows, without a reply and without answering ping, while IPv6 neighbour discovery stays allowed. The DISA RHEL 9 STIG asks for it (RHEL-09-251020). `REJECT` refuses the same with an "administratively prohibited" reply, `default` puts the firewall's own target back, and empty leaves it as it is. A target stays until a run sets another one. ufw already drops by default, sets `reject` for `REJECT`, and refuses ping through its hook file `/etc/ufw/after.init`, taken over only while it is ufw's untouched template |
| `FAIL2BAN_MAXRETRY`, `FAIL2BAN_FINDTIME`, `FAIL2BAN_BANTIME` | `3`, `2h`, `30m` | a looser jail where many people share one address |
| `SSHD_PERSOURCE_PENALTY_EXEMPT_LIST` | empty | addresses exempt from OpenSSH 9.8+ PerSourcePenalties, eg the bastion. Skipped on an OpenSSH that has none |
| `SSHD_MAX_AUTH_TRIES`, `SSHD_MAX_STARTUPS`, `SSHD_LOGIN_GRACE_TIME` | `3`, `10:30:60`, `60` | the CIS values, eg more unauthenticated connections on a busy bastion |
| `NTP_USE_NTS` | `false` | NTS on every server of `NTP_SERVERS` |

The address lists are colon separated like the others, so they hold IPv4 only. A bad value of any of these stops the run before anything is changed.

### Automatic updates

With `CONFIGURE_AUTOMATIC_UPDATES`, updates are installed every day between 6 and 7 am, by dnf-automatic or unattended-upgrades.

| Setting | Default | For |
|---|---|---|
| `TYPE_OF_UPDATES` | `security` | `security` installs security updates only, `all` every update of every enabled repository, third party ones included |
| `AUTOMATIC_REBOOT` | `false` | reboot on the schedule below, only when the installed updates need it. A warning shows on the consoles and in ssh sessions 5 minutes ahead, and `shutdown -c` cancels |
| `AUTOMATIC_REBOOT_SCHEDULE` | `"*-*-* 04:00"` | when to do so, in local time, as a [systemd calendar expression](https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html#Calendar%20Events), eg `*-*-* 04:00` for every night or `Sun *-*-1..7 04:00` for the first sunday of the month. Keep it away from the updates themselves |

- CentOS Stream publishes no security advisories, so `security` installs nothing there. Use `all`.
- On Debian, `security` leaves out point releases, and holds back a security update that needs a new package from the main archive. `unattended-upgrade --dry-run --debug` shows what it would install.
- On EL, a reboot is needed after a new kernel, glibc, systemd, dbus or firmware, per `dnf needs-restarting -r`. On Debian, after a new kernel, per `/var/run/reboot-required`.
- The reboots are run by `el_configurator_reboot.timer`, see `systemctl list-timers` and `journalctl -u el_configurator_reboot`. A run with `AUTOMATIC_REBOOT=false` takes it away.

### Fedora

Start the script with `--fedora`, or the one liner with `| bash -s -- --fedora`. Without that switch, it stops on Fedora.

Fedora is then taken for the EL release after the newest supported one, EL11 at the moment, except that:

- OpenSCAP has no ANSSI profile for Fedora, so the default `SCAP_PROFILE` is ignored and OpenSCAP does not run. Set a CIS profile to run it, see below
- neither EPEL nor CRB is set up, Fedora's own repositories have those packages
- automatic updates come from `dnf5-plugin-automatic`, and `dnf needs-restarting` from `dnf5-plugins`
- `cronie` is installed when `CONFIGURE_NODE_EXPORTER` is on, as the cloud image has no cron and the metrics need it
- the default firewalld zone becomes `public`, as on EL, when it is `FedoraWorkstation` or `FedoraServer`. The first one opens every port from 1025 up, which `FIREWALL_DEFAULT_ZONE_TARGET` alone would not close

These CIS profiles exist for Fedora. OpenSCAP calls them drafts, based on the CIS benchmark for Fedora 40:

| `SCAP_PROFILE` | For |
|---|---|
| `cis_server_l1` | servers without a desktop, level 1. Turns Wi-Fi off |
| `cis` | servers without a desktop, level 2. Also removes the `NOPASSWD` rules of `sudo` |
| `cis_workstation_l1` | desktops, level 1 |
| `cis_workstation_l2` | desktops, level 2. Also removes the `NOPASSWD` rules of `sudo` |

They all remove packages such as `dnsmasq`, `httpd`, `rsync` and `samba`, and whatever depends on them. On Fedora Workstation 44, that includes GNOME Boxes and the networking of libvirt.

### RHEL specific Kickstart file

The kickstart file contains a python script which handles automagic partitioning and other small adjustemnts as pre script, and a machine setup script as post script, that will install additions and configure the system.  

With the pre-script, kickstart will handle MBR, GPT and LVM style partitioning, while being able to autosize partitions.  

The python script is to be executed as `%pre --interpreter=/bin/python3` script and will create the following:

Automatic setup of machines with

- Dynamic partition schema depending on selected target:
  - `hv`: Hypervisor layout with 30GB root partition and `/var/lib/livirt/images` maximum partition size
  - `hv-stateless`: The same as above but with a 30GB size partition with label `STATEFULRW` for stateful storage
  - `stateless`: A 50% size root partition and 50% size partition with label `STATEFULRW` for stateful storage
  - `generic`: A 100% size root partition
  - `web`: A secure web server (subset of ANSSI BP-028-High)
  - `anssi`: ANSSI BP-028-High compatible partition schema

Of course, you can adjust those values or create new partition schemas directly in the python script.

The kickstart post-script section includes the `el_configurtor.sh` script.

- Optional setups on virtual machines
    - Exclusion of firmware packages


##### Technical notes about the kickstart script

Instead of relying on anaconda for partitioning, the script will handle partitioning via parted to allow usage of non mounted partitions for readonly-root setups with stateful partitions which should not be mounted via fstab.

The script can also optionally reserve 5% disk space at the end of physical disk, in order to have some reserved space left for SSD drives.

If the installation fails for some reason, the logs will be found in `/tmp/prescript.log`

##### Restrictions

Using LVM partitioning is incompatible with stateless partitioning since the latter requires partitions without mountpoints.  
As of today, the python script only uses a single disk. Multi disk support can be added on request.

##### Troubleshooting

When anaconda install fails, you have to change the terminal (CTRL+ALT+F2) in order to check file `/tmp/prescript.log`.  
Using a serial console, you'll have to use ESC+TAB in order to change terminal.

When installing on an existing disk, the script is not capable to unload LVM partitions, hence it may zero the disk, but the kernel will still think the LVM partitions exist.  
In that case, just reboot and reinstall, since the disk has been emptied, everything will work properly.

## Configuration option values

Every `true` / `false` option in the block at the top of `el_configurator.sh` is read through one helper, so a value means the same thing everywhere in the script. Accepted, in any mix of upper and lower case:

| on | off |
|---|---|
| `true` `yes` `y` `on` `1` | `false` `no` `n` `off` `0` |

Anything else, including an empty value, stops the run before the machine is touched, listing every option it could not read. There is no safe way to guess one: the cautious reading of `CONFIGURE_FIREWALL` is on, and of `ALLOW_UNPROTECTED_FS_SYMLINKS` it is off. Validation happens after the kernel command line is parsed, so an option set through an `ELCONF_` boot argument is checked the same way.

This used to be three separate conventions. Twenty-six call sites tested `[ "${X}" != false ]`, two tested `[ "${X}" = true ]` and three `[ "${X}" == true ]`. They agree on exactly `true` and `false` and disagree on every other spelling, so one setting meant opposite things in different parts of the same run, with nothing logged:

- `ALLOW_SUDO=yes` left sudo locked down, and `FIREWALL_ALLOW_ALL_PORTS_ON_WHITELISTS=yes` quietly narrowed the whitelist to ssh, because both are read the `= true` way.
- `ALLOW_UNPROTECTED_FS_SYMLINKS=No` switched `fs.protected_symlinks` **off**, because `!= false` compares against a lowercase literal and `No` is not it.

Configurations holding `true` or `false` are unaffected. A configuration holding anything else was already only half working; it now either works as intended or refuses to start.

## Root access after the run

`anssi_bp28_high`, the default `SCAP_PROFILE`, and `anssi_bp28_enhanced` let nobody but root run `sudo`, and refuse root over ssh. That leaves `su` and the console, which both need a root password. So the script stops before it changes anything when root has no password or a locked one, as in Debian cloud images. Two ways out:

- set a root password with `passwd root`
- or set `ALLOW_SUDO=true`, which needs a user who may open a root shell with `sudo`, and who has a password or a `NOPASSWD: ALL` rule. The script stops when it finds none

That search needs `sudo` to be installed already, and only covers the accounts `getent passwd` lists, which usually leaves out domain users. When only those may use `sudo`, start the script with `sudo` from one of them: whoever starts it that way counts. A user who may only run some commands does not count.

The CIS profiles leave `sudo` usable, but refuse root over ssh and close `su` for everybody. That leaves `sudo`, and the console with the root password. Level 2 (`cis`, `cis_workstation_l2`, `cis_level2_*` on Debian) also removes the `NOPASSWD` rules, so a user without a password, as in cloud images, loses `sudo` too. The script stops when neither way would remain, and logs a notice when only the console does. `ALLOW_SUDO` does not change that.

In a kickstart install this leaves an installed machine without any hardening. The kickstart file sets a root password from `ROOT_PASSWORD`, so that only happens if you remove it.

## What happens to sudo

The ANSSI profiles above set `/usr/bin/sudo` to mode 4110, which only root can execute, and add `noexec` and `requiretty` to `/etc/sudoers`. `ALLOW_SUDO` decides whether that stays:

- `false` leaves `sudo` as the profile set it
- `true` lets every user execute `sudo` again, and disables both settings. With `noexec`, a program run by `sudo` could not run other programs. With `requiretty`, `sudo` would not work without a terminal, as in cron jobs, `ssh host sudo …` or Ansible with pipelining. Who may use `sudo` is still up to `/etc/sudoers`

Either way, an update of the `sudo` package would put back the mode it ships, which lifts the lock. So the script registers the owner and mode that `sudo` has at the end of the run, and they last across updates. To change the mode by hand later, remove that first:

- on Debian, with `dpkg-statoverride --remove /usr/bin/sudo`
- on EL, by deleting `/etc/tmpfiles.d/el_configurator-sudo.conf`, which systemd applies at boot and after every `sudo` update

## Interactive shell timeout

Idle interactive shells are timed out after 10 minutes, and the value is set readonly so a user cannot raise or clear it. Two files carry the same policy, because no shell reads both:

| written to | read by |
|---|---|
| `/etc/profile.d/tmout.sh` (`TMOUT=600`) | everything sh-like: `/etc/profile` loops `*.sh` on EL and `run-parts --regex '…\.sh$'` on Debian |
| EL: `/etc/profile.d/tmout.csh` (`autologout=10`) | `/etc/csh.cshrc` and `/etc/csh.login`, which loop `/etc/profile.d/*.csh` |
| Debian: `/etc/csh/cshrc.d/tmout.csh` | `/etc/csh.cshrc`, which sources `/etc/csh/cshrc.d/*` and never looks at `/etc/profile.d` |

`autologout` counts minutes and `TMOUT` counts seconds, so 10 and 600 are the same policy. Both files are written whether or not the matching shell is installed, so a shell added later is covered; the one that is never used is inert. On EL both live in `/etc/profile.d`, which is fine — the two loops glob different extensions, and the `setup` package already ships `lang.sh` beside `lang.csh` there.

Which shells this actually reaches:

| shell | timed out | why |
|---|---|---|
| bash, sh, ksh | yes | read `/etc/profile`, and all support `TMOUT` |
| zsh on EL | yes | `/etc/zprofile` sources `/etc/profile`, and `/etc/zshrc` loops `/etc/profile.d/*.sh` |
| tcsh, csh | yes | through the `.csh` file above |
| **zsh on Debian** | **no** | `/etc/zsh/zprofile` does not source `/etc/profile`, and zsh has no drop-in directory there |
| **dash** | **no** | dash implements no `TMOUT` at all |

Neither gap is closable from this script. For dash there is nothing to set: the variable does not exist in it, which is easy to confirm with `strings $(command -v dash) | grep TMOUT`. For zsh on Debian the only files zsh reads are `/etc/zsh/zprofile` and `/etc/zsh/zshrc`, both dpkg conffiles belonging to `zsh-common`, so writing to either means a prompt on every upgrade of that package. If you need it, add `TMOUT=600; readonly TMOUT` to `/etc/zsh/zprofile` by hand and accept the conffile prompt.

One caveat where it does work: zsh reschedules the alarm instead of exiting if a `TRAPALRM` handler is defined, so a determined user can sit under it even with `TMOUT` readonly.

## node_exporter privileges

`NODE_EXPORTER_USER` decides which account the service runs as. It defaults to `root`, but can also be set to a given user such as `prometheus`, created as a system
account with no home and no login shell if it does not already exist.

Every collector this script enables works unprivileged:

| collector | why it needs no root |
|---|---|
| `systemd`, `logind` | they go over the shared system bus. node_exporter only talks to systemd directly when given `--collector.systemd.private`, which its own help calls *"strongly discouraged since it requires root"*. This script never passes it |
| `interrupts` | `/proc/interrupts`, world readable |
| `processes` | `/proc/*/stat`, world readable |
| `textfile` | reads a directory, see below |
| the defaults | Debian's own `prometheus-node-exporter` package runs as `User=prometheus` with no capabilities at all |

What you give up is the **RAPL power metrics**: those sysfs counters became root-only after the PLATYPUS fix. node_exporter treats that as no data rather than a failed scrape, so the effect is missing metrics, not a broken exporter.
Other things you'll give up is exact memory mapping, as well as watchdog status.

### The textfile collector

The jobs that fill it cannot give up root, because `smartctl` and `nvme` both need it. They keep running as root, and only the reading side changes. Two things make that work:

- `/var/lib/node_exporter/textfile_collector` is **setgid** (`2750`, group `NODE_EXPORTER_USER`), so a file written there by root takes the directory's group rather than root's own.
- The cron jobs writing into it set **`umask 0027`**. This matters: the ANSSI profile sets the login umask to `0077`, and a file left at `0600` is unreadable to its group no matter who owns it. `el_configurator_metrics.sh` sets the same umask itself, since it does its own redirection rather than letting cron do it.

The parent `/var/lib/node_exporter` is explicitly set to `0755` for the same reason — `mkdir` honours whatever umask the run inherited, and at `0077` it would produce a directory nothing else can traverse.

### Before you switch a fleet

This was verified by reading node_exporter's source, its packaging and the ANSSI control file, not by running it. What reading cannot tell you is whether a given hardened machine has SELinux or AppArmor policy that stops a non-root process using the system bus. Set `NODE_EXPORTER_USER=root` on one machine and the default on another, and compare `curl -s localhost:9100/metrics | grep -c '^node_'` before rolling it out.

## Time synchronisation

`NTP_SERVERS` takes a colon separated list of servers, eg `NTP_SERVERS="192.168.200.254:10.0.0.1"`. They are written to the file the running distribution actually reads:

| Running | file the servers are written to |
|---|---|
| RHEL 8, 9, 10 | `/etc/chrony.conf` (the chrony package owns no sources directory on any EL release) |
| Debian | `/etc/chrony/sources.d/local-ntp-server.sources` (read by the `sourcedir` Debian already ships) |

`REPLACE_EXISTING_NTP` decides whether those servers are added to the distribution's own time sources or replace them:

- `false` (default): the distribution `pool` line stays, and your servers are used alongside it.
- `true`: the `pool` and `server` lines of chrony's main configuration are commented out, along with any `sourcedir` other than the one this script writes into, so only `NTP_SERVERS` remains. On RHEL that includes `/run/chrony-dhcp`, so a DHCP server can no longer inject time sources. Lines are commented rather than deleted, so the original configuration stays readable.

Set it to `true` on machines that must only talk to your own time servers.

## End of run cleanup

`CLEANUP_MODE` decides how much the script removes when it finishes. The same list of paths is right for a VM that is about to be cloned and destructive for one that is already in service, so preparing a golden image and re running this script on a production machine are not the same operation:

| | `live` (default) | `master` |
|---|---|---|
| kickstart files shredded (they carry the root password hash) | yes | yes |
| `/etc/*.bak`, `/etc/*~`, `/etc/sysconfig/*~` | yes | yes |
| package cache, through `dnf clean all` / `apt-get clean` | yes | yes |
| `/tmp` and `/var/tmp` | `systemd-tmpfiles --clean` | wiped |
| logs, journal, `/var/log/dmesg*` | kept | removed |
| package manager transaction history | kept | removed |
| NetworkManager state and DHCP leases | kept | removed |
| DNSSEC trust anchor, cloud-init state | kept | removed |
| `vm.drop_caches` | untouched | dropped |

Use `master` only on a VM you are about to clone. Everything in that column is a one way loss: `/var/lib/dnf/history.sqlite` is what `dnf history undo` and `dnf history rollback` read, `/var/log/apt` and `/var/backups` are the same record on Debian, and `/var/lib/authselect/backups` is what `authselect backup-restore` reads.

`live` does not need to trim logs at all, because the journal is already bounded by `JOURNAL_MAX_SIZE`. It also cleans temporary files with `systemd-tmpfiles --clean` rather than `rm`, so the age policy shipped in `tmpfiles.d` applies and nothing still in use is removed. A plain `rm -rf /tmp/*` would take out the socket directories systemd manages there, `/tmp/.X11-unix` and `/tmp/.ICE-unix`, along with the `/var/tmp/systemd-private-*` trees that back every `PrivateTmp=yes` service.

Neither mode touches `/etc/passwd-`, `/etc/shadow-`, `/etc/group-`, `/etc/gshadow-`, `/etc/subuid-` or `/etc/subgid-`. Those sit next to `/etc/*~` and read like editor leftovers, but they are the backup copies `useradd`, `passwd` and `vipw` maintain, and the only way back if one of the account databases is lost.

Machine identity is out of scope in both modes. A clone keeps the master's `/etc/machine-id`, its systemd random seed and its SSH host keys, so whatever builds the template still has to reset those. Note that removing SSH host keys is not symmetric between the two families: EL ships `sshd-keygen@.service` and regenerates them at boot, while Debian generates them only from the package postinst, so a Debian clone with no host keys fails `sshd -t` and never starts sshd.

The kickstart file embeds the script exactly as it stands, so set `CLEANUP_MODE=master` before generating it when the install is building a template.

## Closing verification scan

`RUN_CLOSING_SCAP_SCAN` re-evaluates the profile once every other change is done, and records how many rules pass. On by default; turn it off if the few minutes matter.

The remediating `oscap` pass runs near the *start* of the script. Everything after it changes the machine, and several of those changes deliberately undo a profile rule — `ALLOW_SUDO` restores the sudo binary, the firewall work reopens what the profile closed, the sshd drop-in sets its own values. Those are decisions.

What this catches is the other kind: a step that quietly undoes a remediation nobody meant to touch. It cannot tell the two apart, so it never fails the run over a rule count. It records the counts instead, where **a number that moves after a change to this script is the signal**. The absolute number means little on its own.

Three things it deliberately does not do:

- **No `--remediate`.** A closing scan that remediates would undo the deviations above, putting sudo back out of reach among other things.
- **No `--fetch-remote-resources`.** Fetching would make the count depend on whether the machine had internet that day, and the whole value here is that two runs are comparable. Rules whose content did not download count as neither passed nor failed, consistently.
- **No ERROR on failed rules.** `oscap` exits 0 when everything passed and 2 when something did not; only anything else is treated as a failure, because that means the check produced no answer at all.

Output goes to `/root/openscap_report/${SCAP_PROFILE}_verification_<timestamp>.html`, and the counts to the run log:

```
Verification scan: 900 passed, 40 failed, 60 neither. Report at /root/openscap_report/...
```

Compare that line between runs rather than reading its value. The number moving after a change to this script is the signal; the value on its own means little, since several of the deviations are intentional.

## aide database

The profile installs `aide`, whose daily check reports every file that differs from its database. The profile builds that database during the remediating pass, near the start of the script, so the check would report what the script changed afterwards, every day. So the script builds the database a second time, as its very last step. If that fails, the first one stays in place and the run ends as a failure.

- **A rerun replaces the database too.** Read the last `aide` report before running the script on a machine in service: whatever changed until then is accepted as normal.
- **Installed updates show up in the report.** The check lists the files of every installed update until the database is replaced, with `aideinit -y -f` on Debian, or `aide --init` and then `cp -p /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz` on EL.
- Without a `SCAP_PROFILE`, or without a database at the default place, `aide` is left alone.

## Temporary swap for the OpenSCAP run

Several rules in `anssi_bp28_high` walk the whole filesystem — their OVAL objects carry `recurse_direction="down"` with `max_depth="-1"` — and hold the result in memory. On a 4 GB machine that is enough to have `oscap` killed partway through remediation:

```
el_configurator.sh: line 1830:  3089 Killed   oscap xccdf eval --profile anssi_bp28_high ...
```

`SCAP_SWAP_SIZE_MB` covers that peak for the length of the run and no longer. The file is written before the remediating `oscap` call, taken away after it, and never goes near `/etc/fstab`. A machine with 8 GB of memory and swap between them is left alone, so this costs nothing on anything reasonably sized. `SCAP_SWAP_SIZE_MB=0` turns it off entirely.

### Where it goes

`SCAP_SWAP_FILE` left empty means the location is probed rather than fixed. That matters on an ANSSI partition layout, where `/var/tmp` is a partition of its own and frequently the smallest thing on the machine: the obvious place for a large temporary file is the one place with no room for it.

The candidates are `/var/tmp`, `/var`, `/`, `/home`, `/srv` and `/opt`, and the one with the most room free wins. `/tmp` is deliberately not among them — it is tmpfs as often as not, and what is left of it gets cleaned out from under long running processes.

A candidate is passed over when it does not exist, is mounted read only, or is of a type that cannot hold a swap file at all. That last check is not fussiness. A swap file needs its filesystem to map its blocks, either through its own `swap_activate` or through `bmap`, and tmpfs, overlayfs, the network filesystems and the rest have neither; the kernel turns them down with `swapfile has holes`, a message that names neither the file nor the real problem.

Measuring cannot predict everything — btrfs on a snapshot subvolume accepts the file and then refuses to swap it on — so a candidate that fails is cleaned up and the next one tried. Only running out of candidates is an error, and a machine that gets no swap still runs the profile, it just risks the kill above.

Set `SCAP_SWAP_FILE` to a full path to pin the file somewhere instead. Nothing is probed then, and a path whose filesystem has no room is reported rather than half written.

### How big

`SCAP_SWAP_SIZE_MB` is what the run asks for, not what it insists on. When the roomiest filesystem cannot spare that much, the swap file is cut down to what fits less a 256 MB margin, so that filling a partition is not the price of not being killed:

```
Adding 2344MB of temporary swap at /var/el_configurator_scap.swap for the OpenSCAP run, reduced from 4096MB because /var has 2600MB free
```

Below 1024 MB it gives up instead, rather than spending the minutes writing something too small to change the outcome. A `SCAP_SWAP_SIZE_MB` set smaller than that floor is still honoured as asked — the floor only ever guards a size that had to be cut down.

The file is written with `dd` rather than `fallocate`. A fallocated file has unwritten extents, which carry no block mapping yet, and `swapon` refuses those on XFS, which is what RHEL installs by default. On btrfs the file is marked no copy on write first, which can only be done while it is still empty.

## SCAP content on Debian

The distribution packages are always tried first, because apt verifies their signatures. Debian freezes its archive at release while SCAP content for a release lands upstream afterwards, so the shipped `scap-security-guide` usually covers the *previous* release:

| Running | `apt` provides | datastreams it carries |
|---|---|---|
| Debian 12 bookworm | ssg 0.1.65-1 | debian10, debian11 |
| Debian 13 trixie | ssg 0.1.76-1 | debian11, debian12 |
| — testing / unstable | ssg 0.1.80-1 | debian11, debian12, **debian13** |

No backports version exists in any suite. So the script checks whether the datastream it actually needs, `ssg-${DIST}${RELEASE}-ds.xml`, turned up after the apt install, and only then falls back to downloading the packages pinned in `SSG_DEBIAN_PACKAGES` from the Debian pool. Those are verified against the sha256 Debian publishes for each file before anything is installed, since a `.deb` taken out of the pool carries no signature dpkg can check.

Because the decision is made by looking at the machine rather than at the release number, the fallback stops firing on its own once the distribution catches up. To move to a newer pinned release, replace the lines in `SSG_DEBIAN_PACKAGES` with the values from `https://packages.debian.org/sid/all/<package>/download`.

`oscap` skips every rule about a package that is not installed when it starts, even if a rule installs that package later in the same run. So `auditd`, `libpam-pwquality`, `logrotate`, `rsyslog` and `chrony` are installed first. Without them, a fresh Debian 13 missed 67 rules of `anssi_bp28_high`, among them all the `auditd` ones and the password quality.

The rule that schedules the `aide` check, `aide_periodic_checking_systemd_timer`, is skipped on Debian. It writes a service of its own that runs `/usr/sbin/aide --check`, but Debian installs `/usr/bin/aide` and builds it without a default configuration file, so that service would fail at every boot. For Ubuntu, OpenSCAP enables the distribution's `dailyaidecheck.timer` instead. Debian ships the same timer, so the script enables it. The results go to `/var/log/aide/aide.log`. Debian only mails them to root when `s-nail` is installed and a mail server listens on localhost.

Debian 11 is refused outright rather than half supported. Its SCAP content carries only the older `anssi_np_nt28_*` profile names and no `anssi_bp28_*` at all, so the shipped `SCAP_PROFILE=anssi_bp28_high` has nothing to match there and `oscap` fails. The script now stops with that reason instead of accepting the release and failing later. If you ever need bullseye, `anssi_np_nt28_high` is the nearest equivalent, but nothing else in the script is tested on it.

## Building the kickstart file

`ks.el9-10.cfg` is generated, not edited. It carries verbatim copies of `el_configurator.sh` in its `%post` section and of `kickstart_partition_creator.py` in its `%pre` section, so editing it directly would be undone by the next rebuild.

```bash
bash kickstart_source_script/generate_kickstart.sh
```

Everything that is not one of those two scripts lives in `kickstart_source_script/ks.el9-10.cfg.in`, where the two `@@...@@` marker lines say where each script is spliced in.

To have the kickstart rebuilt for you whenever either script is committed:

```bash
git config core.hooksPath .githooks
```

The hook builds from the staged content rather than the working tree, so what lands in the kickstart is exactly what is in the commit, then stages the result. Because a hook can be skipped with `--no-verify` or simply never installed, CI runs `generate_kickstart.sh --check` as well and fails the build if the committed kickstart does not match the scripts it embeds. You can run that check yourself at any time:

```bash
bash kickstart_source_script/generate_kickstart.sh --check
```

Keeping these three files in step by hand did not work: the committed kickstart had drifted twenty hunks behind the configurator, so machines installed from it were missing fixes that had been in the repository for months.

## Vendored third party components

`el_configurator.sh` is distributed as a single self-contained file, and is also embedded verbatim in the kickstart `%post` section, so third party helpers are bundled inside it rather than fetched at run time. Nothing is piped from the network into a shell.

| Component | Upstream | License |
|---|---|---|
| `node_exporter` installer | [carlocorradini/node_exporter_installer](https://github.com/carlocorradini/node_exporter_installer) @ `08f4b4d` | MIT, see `LICENSES/` |
| `smartmon.py`, `nvme_metrics.py`, `smartmon.sh` | [prometheus-community/node-exporter-textfile-collector-scripts](https://github.com/prometheus-community/node-exporter-textfile-collector-scripts) | Apache 2.0, see `LICENSES/` |

The vendored node_exporter installer still downloads the node_exporter release itself from GitHub, but verifies the archive against the `sha256sums.txt` published with that release before installing it. Set `NODE_EXPORTER_VERSION` to pin a release, eg `v1.8.2`, so installs are reproducible; left empty, the latest release is resolved from the GitHub API at install time.

`tests/test_vendored_node_exporter_installer.sh` checks that the embedded copy still matches the sha256 recorded in its provenance comment, that it still verifies what it downloads, and that no `curl | sh` pipeline has crept back in.

## Other scripts

### Setup Hypervisor

Setup KVM environment including X11 forwarding and bridging on EL 9.

### Setup OPNSense

Download and install OPNSense firewall and passthrough PCI NICS according to their address on EL 9.

### Setup Readonly

Transform a EL 9 machine into readonly, especially if hypervisor exists.

### Setup Prometheus

Setup and run prometheus, including blackbox_exporter, ipmi_exporter and snmp_exporter

### Setup simplehelp

Setup simplehelp service, compatible with readonly linux
