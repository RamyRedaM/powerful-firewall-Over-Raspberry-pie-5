# Backup and restore

## What is backed up

Devices, people, groups, schedules, holidays, rules, overrides, app profiles, custom categories, allow/block lists, settings and user accounts (password hashes, never two-step secrets). Traffic history is not included.

## Automatic

Every night at 03:00 to `/var/lib/family-firewall/backups/ff-backup-YYYYMMDD-HHMMSS.json` (newest 30 kept). A backup is also saved automatically before every restore.

## Manual

- Dashboard: **Settings > Backup and restore > Download backup** (to your computer) or **Save backup on the Pi**.
- Command line: `sudo ff-backup` (also copies `firewall.env` to the backup folder), or `sudo ff-backup /media/usb/` to copy to a USB stick.

Keep a copy off the Pi.

## Restore

- Dashboard: **Settings > Restore from file**.
- Command line: `sudo ff-restore /path/ff-backup-....json`

Existing user accounts keep their current passwords; accounts that do not exist are recreated from the backup.

## Moving to a new SSD / Pi

1. Install fresh (phase 1) with the same `firewall.env` (`sudo ./installer/install.sh --config firewall.env.bak`).
2. `sudo ff-restore` the latest backup.
3. Run the cutover steps.

## Tested

The restore round trip is part of the automated tests (`tests/integration/test_api.py::test_backup_restore_roundtrip`).
