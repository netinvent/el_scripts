Version 3.00
-----------

el_configurator

Breaking changes:
- `NPF_VARNAME=VALUE` kernel arguments have been renamed to `ELCONF_VARNAME=VALUE`
- el script status moved away from MOTD into separate file `/var/el_configurator/state`
- New default policy for public interface is DROP, including ping
- On Debian, automatic updates only install security updates by default, no longer point releases. See `TYPE_OF_UPDATES`

Main new features:
- Script now accepts a profile file that will be copied to `/etc/el_configurator/NAME.profile`
- `TYPE_OF_UPDATES` chooses between security and all updates, `AUTOMATIC_REBOOT` and `AUTOMATIC_REBOOT_SCHEDULE` reboot when updates need it
- Fedora support with the `--fedora` switch, with the CIS profiles of OpenSCAP
- Added unit testing

For all other changes, please read the git changelog.