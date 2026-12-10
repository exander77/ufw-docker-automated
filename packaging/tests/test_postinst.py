#!/usr/bin/env python3
"""Exercise maintainer-script decisions using temporary paths and fake commands."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PACKAGING = Path(__file__).resolve().parents[1]
POSTINST = PACKAGING / "postinst"
SERVICE = "ufw-docker-automated.service"
LEGACY_UNIT = """[Unit]
Description=Ufw docker automated
Documentation=https://github.com/shinebayar-g/ufw-docker-automated
After=network-online.target ufw.service containerd.service
Wants=network-online.target
Requires=ufw.service

[Service]
# To manage ufw rules, binary has to run as a root or sudo privileged user.
User=ubuntu
# Provide /path/to/ufw-docker-automated
ExecStart=/usr/local/bin/ufw-docker-automated
Restart=always

[Install]
WantedBy=multi-user.target
"""


class PostinstTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ufw-postinst-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.runtime = self.root / "run/systemd/system"
        self.runtime.mkdir(parents=True)
        self.units = self.root / "etc/systemd/system"
        self.units.mkdir(parents=True)
        self.vendor_units = self.root / "usr/lib/systemd/system"
        self.vendor_units.mkdir(parents=True)
        self.local_bin = self.root / "usr/local/bin"
        self.local_bin.mkdir(parents=True)
        self.old_binary = self.local_bin / "ufw-docker-automated"
        self.state = self.root / "var/lib/ufw-docker-automated"
        self.backup_root = self.state / "legacy-systemd"
        self.legacy = self.units / SERVICE
        self.vendor = self.vendor_units / SERVICE
        self.vendor.write_text((PACKAGING / SERVICE).read_text())
        self.log = self.root / "commands"
        self.restarts = self.root / "restarts"
        self.checker = self.bin / "ufw-docker-automated"
        original = POSTINST.read_text()
        self.assertIn("/usr/bin/ufw-docker-automated check", original)
        self.assertIn("/run/systemd/system", original)
        # Rebind every path the script can mutate or execute, including migration
        # state and unit directories, so the host remains untouched even as root.
        for source, target in (
            ("/usr/bin/ufw-docker-automated", self.checker),
            ("/run/systemd/system", self.runtime),
            ("/etc/systemd/system", self.units),
            ("/usr/lib/systemd/system", self.vendor_units),
            ("/usr/local/bin/ufw-docker-automated", self.old_binary),
            ("/var/lib/ufw-docker-automated", self.state),
        ):
            original = original.replace(source, str(target))
        self.script = self.root / "postinst"
        self.script.write_text(original)
        stub = """#!/bin/sh
{
    printf '%s' "${0##*/}"
    printf '|%s' "$@"
    printf '\\n'
} >> "$TEST_COMMAND_LOG"
case "${0##*/}" in
    ufw-docker-automated) exit "$TEST_CHECK_STATUS" ;;
    systemctl)
        case " $* " in
            *' daemon-reload '*) exit "$TEST_RELOAD_STATUS" ;;
            *' is-active '*) exit "$TEST_ACTIVE_STATUS" ;;
            *' is-enabled '*) exit "$TEST_ENABLED_STATUS" ;;
        esac
        ;;
    deb-systemd-invoke)
        if [ "$TEST_RESTART_STATUS" != 0 ]; then
            exit "$TEST_RESTART_STATUS"
        fi
        if [ "$1" = try-restart ] && [ "$TEST_ACTIVE_STATUS" = 0 ]; then
            printf 'restarted\\n' >> "$TEST_RESTART_LOG"
        fi
        ;;
esac
exit 0
"""
        for name in ("ufw-docker-automated", "systemctl", "deb-systemd-helper", "deb-systemd-invoke"):
            path = self.bin / name
            path.write_text(stub)
            path.chmod(0o755)
        copy = self.bin / "cp"
        copy.write_text("""#!/bin/sh
if [ -n "$TEST_FAIL_COPY_SOURCE" ]; then
    for argument in "$@"; do
        if [ "$argument" = "$TEST_FAIL_COPY_SOURCE" ]; then
            exit 1
        fi
    done
fi
exec /bin/cp "$@"
""")
        copy.chmod(0o755)
        staging = self.bin / "mktemp"
        staging.write_text("""#!/bin/sh
if [ "$TEST_FAIL_STAGING" = 1 ]; then
    case "$*" in
        *"$TEST_UNIT_DIRECTORY/.ufw-docker-automated-migration."*) exit 1 ;;
    esac
fi
exec /bin/mktemp "$@"
""")
        staging.chmod(0o755)
        rename = self.bin / "mv"
        rename.write_text("""#!/bin/sh
if [ "$TEST_FAIL_RENAME" = 1 ]; then
    exit 1
fi
exec /bin/mv "$@"
""")
        rename.chmod(0o755)

    def invoke(self, *args, check_status=0, reload_status=0, restart_status=0, active=False,
               enabled=False, fail_copy_source="", fail_staging=False,
               fail_rename=False, expected_status=0):
        env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin",
                   TEST_COMMAND_LOG=str(self.log),
                   TEST_RESTART_LOG=str(self.restarts),
                   TEST_CHECK_STATUS=str(check_status),
                   TEST_RELOAD_STATUS=str(reload_status),
                   TEST_RESTART_STATUS=str(restart_status),
                   TEST_ACTIVE_STATUS="0" if active else "3",
                   TEST_ENABLED_STATUS="0" if enabled else "1",
                   TEST_FAIL_COPY_SOURCE=str(fail_copy_source),
                   TEST_FAIL_STAGING="1" if fail_staging else "0",
                   TEST_FAIL_RENAME="1" if fail_rename else "0",
                   TEST_UNIT_DIRECTORY=str(self.units),
                   DEBIAN_FRONTEND="noninteractive")
        result = subprocess.run(["/bin/sh", str(self.script), *args], env=env,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, expected_status, result.stderr)
        return result

    def commands(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def backups(self):
        return sorted(self.backup_root.glob(f"*/{SERVICE}"))

    def assert_checked(self):
        self.assertIn("ufw-docker-automated|check|--timeout=60s", self.commands())

    def assert_no_service_start(self):
        self.assertFalse(self.restarts.exists())
        self.assertFalse(any("|enable" in line or "|start" in line for line in self.commands()))

    def assert_no_restart_attempt(self):
        self.assert_no_service_start()
        self.assertFalse(any(line.startswith("deb-systemd-invoke|") for line in self.commands()))

    def assert_vendor_selected(self):
        self.assertTrue(self.legacy.is_symlink())
        self.assertEqual(self.legacy.resolve(), self.vendor.resolve())
        self.assertIn("User=root", self.legacy.read_text())
        self.assertIn("ExecStart=/usr/bin/ufw-docker-automated", self.legacy.read_text())

    def test_fresh_install_checks_without_starting(self):
        result = self.invoke("configure")
        self.assert_checked()
        self.assert_no_service_start()
        self.assertEqual(self.backups(), [])
        self.assertNotIn("WARNING", result.stderr)

    def test_failed_check_warns_but_completes_install(self):
        result = self.invoke("configure", check_status=1)
        self.assert_checked()
        self.assert_no_restart_attempt()
        self.assertIn("WARNING", result.stderr)
        self.assertIn("automatic service restart is skipped", result.stderr)
        self.assertIn("sudo ufw-docker-automated check", result.stderr)

    def test_upgrade_with_valid_setup_tries_only_existing_service(self):
        self.invoke("configure", "0.11.0", active=True)
        self.assert_checked()
        self.assertIn("deb-systemd-invoke|try-restart|" + SERVICE, self.commands())
        self.assertTrue(self.restarts.exists())
        self.assertFalse(any("|enable" in line or "|start|" in line for line in self.commands()))

    def test_upgrade_with_failed_check_skips_restart(self):
        result = self.invoke("configure", "0.11.0", check_status=1, active=True)
        self.assert_checked()
        self.assert_no_restart_attempt()
        self.assertIn("WARNING", result.stderr)

    def test_missing_checker_warns_and_skips_restart(self):
        self.checker.unlink()
        result = self.invoke("configure", "0.11.0", active=True)
        self.assert_no_restart_attempt()
        self.assertIn("WARNING", result.stderr)

    def test_legacy_template_migrates_with_backup_and_first_install_restart(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.legacy.chmod(0o640)
        result = self.invoke("configure", active=True, enabled=True)
        self.assert_vendor_selected()
        self.assertEqual(len(self.backups()), 1)
        backup = self.backups()[0]
        self.assertEqual(backup.read_text(), LEGACY_UNIT)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.backup_root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(backup.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.backup_root / "packaged-unit-link").read_text(),
                         str(self.vendor) + "\n")
        self.assertTrue(self.restarts.exists())
        self.assertIn("deb-systemd-invoke|try-restart|" + SERVICE, self.commands())
        self.assertNotIn("WARNING", result.stderr)
        reload_index = self.commands().index("systemctl|--system|daemon-reload")
        restart_index = self.commands().index("deb-systemd-invoke|try-restart|" + SERVICE)
        self.assertLess(reload_index, restart_index)

    def test_legacy_symlink_is_preserved_as_symlink_in_backup(self):
        target = self.root / "etc/systemd/legacy-unit.service"
        target.write_text(LEGACY_UNIT)
        self.legacy.symlink_to("../legacy-unit.service")
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assertEqual(len(self.backups()), 1)
        self.assertTrue(self.backups()[0].is_symlink())
        self.assertEqual(os.readlink(self.backups()[0]), "../legacy-unit.service")
        self.assertEqual(target.read_text(), LEGACY_UNIT)

    def test_dangling_legacy_symlink_is_migrated_and_preserved(self):
        target = "/nonexistent-legacy-ufw-unit.service"
        self.legacy.symlink_to(target)
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assertEqual(len(self.backups()), 1)
        self.assertTrue(self.backups()[0].is_symlink())
        self.assertEqual(os.readlink(self.backups()[0]), target)

    def test_existing_vendor_symlink_is_unchanged(self):
        self.legacy.symlink_to(self.vendor)
        inode = self.legacy.lstat().st_ino
        self.invoke("configure", "0.11.0")
        self.assert_vendor_selected()
        self.assertEqual(self.legacy.lstat().st_ino, inode)
        self.assertEqual(self.backups(), [])

    def test_relative_vendor_symlink_is_unchanged(self):
        self.legacy.symlink_to(os.path.relpath(self.vendor, self.units))
        original = os.readlink(self.legacy)
        self.invoke("configure", "0.11.0")
        self.assert_vendor_selected()
        self.assertEqual(os.readlink(self.legacy), original)
        self.assertEqual(self.backups(), [])

    def test_service_mask_is_preserved(self):
        self.legacy.symlink_to("/dev/null")
        self.invoke("configure", "0.11.0", active=True)
        self.assertTrue(self.legacy.is_symlink())
        self.assertEqual(os.readlink(self.legacy), "/dev/null")
        self.assertEqual(self.backups(), [])
        self.assert_no_restart_attempt()

    def test_relative_service_mask_is_preserved(self):
        target = os.path.relpath("/dev/null", self.units)
        self.legacy.symlink_to(target)
        self.invoke("configure", "0.11.0", active=True)
        self.assertTrue(self.legacy.is_symlink())
        self.assertEqual(os.readlink(self.legacy), target)
        self.assertEqual(self.backups(), [])
        self.assert_no_restart_attempt()

    def test_empty_unit_mask_is_preserved(self):
        self.legacy.touch()
        self.invoke("configure", "0.11.0")
        self.assertFalse(self.legacy.is_symlink())
        self.assertEqual(self.legacy.read_bytes(), b"")
        self.assertEqual(self.backups(), [])
        self.assert_no_restart_attempt()

    def test_enabled_links_keep_resolving_to_migrated_service(self):
        self.legacy.write_text(LEGACY_UNIT)
        wants = self.units / "multi-user.target.wants"
        wants.mkdir()
        link = wants / SERVICE
        link.symlink_to(self.legacy)
        self.invoke("configure", active=True, enabled=True)
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), str(self.legacy))
        self.assertEqual(link.resolve(), self.vendor.resolve())
        self.assertFalse(any("|enable" in line or "|disable" in line for line in self.commands()))

    def test_disabled_inactive_legacy_service_is_not_started_or_enabled(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assert_no_service_start()
        self.assertFalse((self.units / "multi-user.target.wants").exists())

    def test_enabled_inactive_legacy_service_is_not_started(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.invoke("configure", enabled=True)
        self.assert_vendor_selected()
        self.assert_no_service_start()

    def test_legacy_dropins_are_backed_up_and_removed(self):
        self.legacy.write_text(LEGACY_UNIT)
        dropins = self.units / (SERVICE + ".d")
        dropins.mkdir()
        override = dropins / "local.conf"
        contents = "[Service]\nUser=ubuntu\nExecStart=\nExecStart=/usr/local/bin/ufw-docker-automated\n"
        override.write_text(contents)
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assertFalse(dropins.exists())
        saved = self.backups()[0].parent / dropins.name / override.name
        self.assertEqual(saved.read_text(), contents)

    def test_packaged_service_dropins_are_preserved(self):
        self.legacy.symlink_to(self.vendor)
        dropins = self.units / (SERVICE + ".d")
        dropins.mkdir()
        override = dropins / "local.conf"
        contents = "[Service]\nEnvironment=UFW_DOCKER_AUTOMATED_LOG_LEVEL=debug\n"
        override.write_text(contents)
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assertEqual(override.read_text(), contents)

    def test_stale_binary_dropins_are_backed_up_without_full_legacy_unit(self):
        dropins = self.units / (SERVICE + ".d")
        dropins.mkdir()
        override = dropins / "legacy.conf"
        contents = f"[Service]\nExecStart=\nExecStart={self.old_binary}\nUser=ubuntu\n"
        override.write_text(contents)
        self.invoke("configure")
        self.assertFalse(dropins.exists())
        saved = list(self.backup_root.glob(f"*/{dropins.name}/{override.name}"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0].read_text(), contents)

    def test_failed_readiness_still_migrates_but_does_not_restart(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.old_binary.write_bytes(b"legacy executable")
        result = self.invoke("configure", check_status=1, active=True)
        self.assert_vendor_selected()
        self.assertEqual(self.backups()[0].read_text(), LEGACY_UNIT)
        self.assertFalse(self.old_binary.exists())
        self.assert_no_restart_attempt()
        self.assertIn("WARNING", result.stderr)

    def test_failed_daemon_reload_does_not_restart(self):
        self.legacy.write_text(LEGACY_UNIT)
        result = self.invoke("configure", reload_status=1, active=True, expected_status=1)
        self.assert_vendor_selected()
        self.assert_checked()
        self.assert_no_restart_attempt()
        self.assertIn("ERROR", result.stderr)
        self.assertIn("sudo dpkg --configure ufw-docker-automated", result.stderr)

    def test_failed_daemon_reload_preserves_binary_until_retry(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.old_binary.write_bytes(b"legacy executable")
        result = self.invoke("configure", reload_status=1, active=True, expected_status=1)
        self.assert_vendor_selected()
        self.assertEqual(self.old_binary.read_bytes(), b"legacy executable")
        backup = self.backups()[0].parent / "legacy-binary/ufw-docker-automated"
        self.assertEqual(backup.read_bytes(), b"legacy executable")
        self.assert_no_restart_attempt()
        self.assertIn("WARNING", result.stderr)
        self.invoke("configure", active=True)
        self.assertFalse(self.old_binary.exists())
        self.assertTrue(self.restarts.exists())

    def test_failed_restart_warns_but_completes_install(self):
        self.legacy.write_text(LEGACY_UNIT)
        result = self.invoke("configure", restart_status=1, active=True)
        self.assert_vendor_selected()
        self.assertIn("deb-systemd-invoke|try-restart|" + SERVICE, self.commands())
        self.assertIn("WARNING", result.stderr)

    def test_failed_backup_preserves_original_and_skips_restart(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.state.mkdir(parents=True)
        self.backup_root.write_text("prevent creating the backup directory")
        result = self.invoke("configure", active=True, expected_status=1)
        self.assertFalse(self.legacy.is_symlink())
        self.assertEqual(self.legacy.read_text(), LEGACY_UNIT)
        self.assert_no_restart_attempt()
        self.assertIn("ERROR", result.stderr)

    def test_legacy_binary_is_backed_up_and_removed(self):
        self.legacy.write_text(LEGACY_UNIT)
        contents = b"#!/bin/sh\nprintf 'legacy binary\\n'\n"
        self.old_binary.write_bytes(contents)
        self.old_binary.chmod(0o755)
        self.invoke("configure", active=True)
        self.assert_vendor_selected()
        self.assertFalse(self.old_binary.exists())
        backup = self.backups()[0].parent / "legacy-binary/ufw-docker-automated"
        self.assertEqual(backup.read_bytes(), contents)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o755)
        self.assertTrue(self.restarts.exists())

    def test_legacy_binary_symlink_removed_without_removing_target(self):
        target = self.root / "usr/local/legacy-binary"
        target.write_bytes(b"legacy executable")
        self.old_binary.symlink_to("../legacy-binary")
        self.invoke("configure")
        self.assertFalse(self.old_binary.is_symlink())
        self.assertEqual(target.read_bytes(), b"legacy executable")
        backups = list(self.backup_root.glob("*/legacy-binary/ufw-docker-automated"))
        self.assertEqual(len(backups), 1)
        self.assertTrue(backups[0].is_symlink())
        self.assertEqual(os.readlink(backups[0]), "../legacy-binary")

    def test_dangling_legacy_binary_symlink_is_backed_up_and_removed(self):
        self.old_binary.symlink_to("missing-legacy-binary")
        self.invoke("configure")
        self.assertFalse(self.old_binary.is_symlink())
        backups = list(self.backup_root.glob("*/legacy-binary/ufw-docker-automated"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(os.readlink(backups[0]), "missing-legacy-binary")

    def test_failed_binary_backup_preserves_originals_and_fails_configure(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.old_binary.write_bytes(b"legacy executable")
        result = self.invoke("configure", active=True, fail_copy_source=self.old_binary,
                             expected_status=1)
        self.assertFalse(self.legacy.is_symlink())
        self.assertEqual(self.legacy.read_text(), LEGACY_UNIT)
        self.assertEqual(self.old_binary.read_bytes(), b"legacy executable")
        self.assert_no_restart_attempt()
        self.assertFalse((self.backup_root / "packaged-unit-link").exists())
        self.assertIn("ERROR", result.stderr)

    def test_failed_staging_preserves_legacy_unit_and_binary(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.old_binary.write_bytes(b"legacy executable")
        result = self.invoke("configure", active=True, fail_staging=True,
                             expected_status=1)
        self.assertFalse(self.legacy.is_symlink())
        self.assertEqual(self.legacy.read_text(), LEGACY_UNIT)
        self.assertEqual(self.old_binary.read_bytes(), b"legacy executable")
        self.assertEqual(self.backups()[0].read_text(), LEGACY_UNIT)
        self.assert_no_restart_attempt()
        self.assertIn("ERROR", result.stderr)

    def test_failed_atomic_replacement_preserves_original_unit_and_backup(self):
        self.legacy.write_text(LEGACY_UNIT)
        result = self.invoke("configure", active=True, fail_rename=True,
                             expected_status=1)
        self.assertFalse(self.legacy.is_symlink())
        self.assertEqual(self.legacy.read_text(), LEGACY_UNIT)
        self.assertEqual(self.backups()[0].read_text(), LEGACY_UNIT)
        self.assertEqual(list(self.units.glob(".ufw-docker-automated-migration.*")), [])
        self.assert_no_restart_attempt()
        self.assertIn("ERROR", result.stderr)

    def test_separate_legacy_replacements_have_unique_backups(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.invoke("configure")
        original_backup = self.backups()[0]
        self.legacy.unlink()
        replacement = LEGACY_UNIT.replace("User=ubuntu", "User=second-admin")
        self.legacy.write_text(replacement)
        self.invoke("configure")
        self.assert_vendor_selected()
        self.assertEqual(len(self.backups()), 2)
        self.assertEqual(original_backup.read_text(), LEGACY_UNIT)
        self.assertEqual({path.read_text() for path in self.backups()}, {LEGACY_UNIT, replacement})

    def test_repeated_configure_does_not_duplicate_migration_backup(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.invoke("configure", check_status=1)
        original_backups = self.backups()
        self.invoke("configure", check_status=1)
        self.assert_vendor_selected()
        self.assertEqual(self.backups(), original_backups)
        self.assertEqual(len(original_backups), 1)
        self.assertEqual(self.commands().count("ufw-docker-automated|check|--timeout=60s"), 2)
        self.assert_no_restart_attempt()

    def test_other_maintainer_invocations_do_nothing(self):
        self.legacy.write_text(LEGACY_UNIT)
        self.invoke("abort-upgrade", "0.11.0")
        self.invoke("abort-remove")
        self.assertEqual(self.commands(), [])
        self.assertEqual(self.legacy.read_text(), LEGACY_UNIT)
        self.assertEqual(self.backups(), [])

    def test_no_systemd_runtime_still_migrates_and_checks(self):
        self.runtime.rmdir()
        self.legacy.write_text(LEGACY_UNIT)
        self.old_binary.write_bytes(b"legacy executable")
        self.invoke("configure", "0.11.0", active=True)
        self.assert_vendor_selected()
        self.assertFalse(self.old_binary.exists())
        self.assert_checked()
        self.assert_no_restart_attempt()
        self.assertFalse(any(line.startswith("systemctl|") for line in self.commands()))

if __name__ == "__main__":
    unittest.main()
