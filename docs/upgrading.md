# Upgrading

1. On the Migration tab, export (or stop the service and copy `C:\ProgramData\web-access`).
2. `msiexec /i web-access-proxy-<new version>.msi /qn /l*v upgrade.log`. The new version is installed, the old one removed, and the service started again. A newer schema is applied at its first start, and the database as it was is kept as `backup-schema<N>-<time>.db`.
3. Check the log for the `listening` line and the version on the Migration tab.

A proxy without `[https]` goes on serving plain HTTP after an upgrade to 0.3, with a warning in its log and on the admin pages. Set `allow_plain_http = true` if another web server in front of it does HTTPS; otherwise run `web-access-proxy.exe setup` and add a certificate. A new installation refuses to start without one or the other.

To go back: uninstall, install the previous MSI, stop the service, move `web-access.db`, `web-access.db-wal` and `web-access.db-shm` out of the data directory together, rename the `backup-schema<N>-<time>.db` copy to `web-access.db`, and start the service. A database migrated by a newer version is refused by an older one.

Upgrading from 0.2 or earlier keeps `config.toml`: those packages registered the same config component. The program moves from `C:\Program Files (x86)\web-access` to `C:\Program Files\web-access`, so a scheduled task that names the old path needs the new one. From 0.1, add `[directory]`, `admins` and `[https]` to it after the upgrade, then `Start-Service WebAccessProxy`; its `[[target]]` entries are imported once into an "Imported" group, and `[[policy]]` is no longer read. Version 0.2 made a firewall exception named `web-access proxy`; the upgrade removes it, and the package keeps its own, `web-access RDP proxy`.
