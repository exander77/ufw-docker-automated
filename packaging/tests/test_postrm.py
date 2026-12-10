#!/usr/bin/env python3
"""Check removal of migration-owned links without touching host systemd state."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


POSTRM = Path(__file__).resolve().parents[1] / "postrm"


class PostrmTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ufw-postrm-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.units = self.root / "units"
        self.units.mkdir()
        self.local_unit = self.units / "ufw-docker-automated.service"
        self.vendor = self.root / "vendor"
        self.vendor.mkdir()
        # Model remove/purge after dpkg has removed the packaged unit.
        self.packaged_unit = self.vendor / self.local_unit.name
        self.state = self.root / "state"
        self.backups = self.state / "legacy-systemd"
        self.backups.mkdir(parents=True)
        self.backup = self.backups / "migration.example"
        self.backup.mkdir()
        (self.backup / self.local_unit.name).write_text("legacy service backup\n")
        self.marker = self.backups / "packaged-unit-link"
        self.marker.write_text(f"{self.packaged_unit}\n")
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "commands"
        original = POSTRM.read_text()
        for source, target in {
            "/etc/systemd/system": self.units,
            "/usr/lib/systemd/system": self.vendor,
            "/var/lib/ufw-docker-automated": self.state,
            "/run/systemd/system": self.runtime,
        }.items():
            self.assertIn(source, original)
            original = original.replace(source, str(target))
        self.script = self.root / "postrm"
        self.script.write_text(original)
        stub = """#!/bin/sh
{
    printf '%s' "${0##*/}"
    printf '|%s' "$@"
    printf '\\n'
} >> "$TEST_COMMAND_LOG"
exit 0
"""
        for command in ("systemctl", "deb-systemd-helper"):
            path = self.bin / command
            path.write_text(stub)
            path.chmod(0o755)

    def invoke(self, operation):
        env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin",
                   TEST_COMMAND_LOG=str(self.log))
        result = subprocess.run(["/bin/sh", str(self.script), operation],
                                env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.backup / self.local_unit.name).read_text(),
                         "legacy service backup\n")
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_remove_cleans_owned_link_and_keeps_backup(self):
        self.local_unit.symlink_to(self.packaged_unit)
        commands = self.invoke("remove")
        self.assertFalse(self.local_unit.is_symlink())
        self.assertFalse(self.marker.exists())
        self.assertIn("systemctl|--system|daemon-reload", commands)

    def test_purge_cleans_owned_link_and_keeps_backup(self):
        self.local_unit.symlink_to(self.packaged_unit)
        commands = self.invoke("purge")
        self.assertFalse(self.local_unit.is_symlink())
        self.assertIn("deb-systemd-helper|purge|ufw-docker-automated.service", commands)

    def test_unowned_vendor_link_is_preserved(self):
        self.marker.unlink()
        self.local_unit.symlink_to(self.packaged_unit)
        self.invoke("purge")
        self.assertTrue(self.local_unit.is_symlink())

    def test_different_marker_does_not_claim_link(self):
        self.marker.write_text("/another/unit\n")
        self.local_unit.symlink_to(self.packaged_unit)
        self.invoke("remove")
        self.assertTrue(self.local_unit.is_symlink())

    def test_symlink_marker_is_not_followed(self):
        self.marker.unlink()
        target = self.root / "admin-marker"
        target.write_text(f"{self.packaged_unit}\n")
        self.marker.symlink_to(target)
        self.local_unit.symlink_to(self.packaged_unit)
        self.invoke("remove")
        self.assertTrue(self.local_unit.is_symlink())
        self.assertTrue(target.exists())

    def test_admin_unit_replacement_is_preserved(self):
        self.local_unit.write_text("administrator unit\n")
        self.invoke("remove")
        self.assertEqual(self.local_unit.read_text(), "administrator unit\n")

    def test_mask_is_preserved(self):
        self.local_unit.symlink_to("/dev/null")
        self.invoke("purge")
        self.assertEqual(os.readlink(self.local_unit), "/dev/null")

    def test_admin_symlink_replacement_is_preserved(self):
        self.local_unit.symlink_to("/another/custom.service")
        self.invoke("remove")
        self.assertEqual(os.readlink(self.local_unit), "/another/custom.service")

    def test_upgrade_retains_link_and_marker(self):
        self.local_unit.symlink_to(self.packaged_unit)
        commands = self.invoke("upgrade")
        self.assertTrue(self.local_unit.is_symlink())
        self.assertTrue(self.marker.exists())
        self.assertEqual(commands, [])

    def test_no_runtime_still_cleans_link(self):
        self.runtime.rmdir()
        self.local_unit.symlink_to(self.packaged_unit)
        commands = self.invoke("remove")
        self.assertFalse(self.local_unit.is_symlink())
        self.assertEqual(commands, [])


if __name__ == "__main__":
    unittest.main()
