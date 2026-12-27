"""Firmware check: version from /usr/local/opnsense/version/core, updates from /tmp/pkg_upgrade.json."""
import json
import unittest

from harness import FakeOPNsense

NOW = 1_795_000_000  # 2026-11-18, after the release dates in CHANGELOG

CORE = {"product_name": "OPNsense", "product_version": "26.7.9", "product_series": "26.7", "product_id": "opnsense"}
CHANGELOG = [
    {"series": "26.7", "version": "26.7.9", "date": "November 05, 2026"},
    {"series": "26.7", "version": "26.7.8", "date": "October 22, 2026"},
    {"series": "26.1", "version": "26.1.12", "date": "July 15, 2026"},
]


def pkg_upgrade(upgrade_packages=(), major=""):
    return {
        "api_version": "2", "connection": "ok", "repository": "ok", "product_version": "26.7.9",
        "upgrade_major_version": major, "upgrade_major_message": "", "new_packages": [],
        "upgrade_packages": list(upgrade_packages),
    }


def run_firmware(files):
    base = {"/usr/local/opnsense/version/core": json.dumps(CORE),
            "/usr/local/opnsense/changelog/index.json": json.dumps(CHANGELOG),
            "/conf/config.xml": "<opnsense/>"}
    base.update(files)
    for path, content in list(base.items()):
        if content is None:
            del base[path]
    with FakeOPNsense(files=base, commands={"hostname": "fw.example.org\n"}, now=NOW) as checker:
        checker._getosinfo()
        return checker.checklocal_firmware()[0]


class TestFirmware(unittest.TestCase):
    def test_no_updates(self):
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(pkg_upgrade())})
        self.assertTrue(line.startswith("0 Firmware update_available=0"), line)
        self.assertIn("Version 26.7.9", line)

    def test_no_pkg_upgrade_json(self):
        line = run_firmware({})
        self.assertTrue(line.startswith("0 Firmware update_available=0"), line)

    def test_core_update(self):
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9", "new_version": "26.7.10"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertTrue(line.startswith("1 Firmware update_available=1"), line)
        self.assertIn("26.7.10 available", line)

    def test_business_core_update(self):
        upgrade = pkg_upgrade([{"name": "opnsense-business", "current_version": "26.4", "new_version": "26.4.1"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertTrue(line.startswith("1 Firmware update_available=1"), line)

    def test_major_upgrade(self):
        """#46: a major upgrade (e.g. 26.7 -> 27.1) is offered without packages in upgrade_packages."""
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(pkg_upgrade(major="27.1"))})
        self.assertTrue(line.startswith("1 Firmware update_available=1"), line)
        self.assertIn("27.1 available", line)

    def test_package_only_update(self):
        """#84: updates of plugins/packages without a new core version were not reported."""
        upgrade = pkg_upgrade([{"name": "openvpn", "current_version": "2.6.14", "new_version": "2.6.15"},
                               {"name": "os-netbird", "current_version": "1.3_2", "new_version": "1.3_3"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertTrue(line.startswith("1 Firmware update_available=1|"), line)
        self.assertIn("|package_updates=2 Version 26.7.9, 2 package updates: openvpn, os-netbird Config changed:", line)

    def test_many_package_updates_are_shortened(self):
        upgrade = pkg_upgrade([{"name": f"pkg{i:02d}", "current_version": "1", "new_version": "2"} for i in range(15)])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertIn("15 package updates: pkg00, pkg01, pkg02, pkg03, pkg04, pkg05, pkg06, pkg07, pkg08, pkg09, ... Config", line)

    def test_core_update_counts_packages(self):
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9", "new_version": "26.7.10"},
                               {"name": "openvpn", "current_version": "2.6.14", "new_version": "2.6.15"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertIn("|package_updates=1 Version 26.7.9 (26.7.10 available", line)

    def test_missing_changelog(self):
        """#74: the changelog is missing on a fresh install, air-gapped or with an own mirror."""
        line = run_firmware({"/usr/local/opnsense/changelog/index.json": None,
                             "/tmp/pkg_upgrade.json": json.dumps(pkg_upgrade())})
        self.assertTrue(line.startswith("0 Firmware update_available=0"), line)
        self.assertIn("Version 26.7.9", line)

    def test_missing_changelog_with_update(self):
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9", "new_version": "26.7.10"}])
        line = run_firmware({"/usr/local/opnsense/changelog/index.json": None,
                             "/tmp/pkg_upgrade.json": json.dumps(upgrade)})
        self.assertTrue(line.startswith("1 Firmware update_available=1"), line)
        self.assertIn("26.7.10 available", line)

    def test_broken_changelog_26_7_9(self):
        """#87 / opnsense/core#11198: 26.7.9 writes a perl warning into index.json and an entry without date."""
        good = json.dumps(CHANGELOG[0])
        broken = ("[\n" + good + ",\n"
                  "Use of uninitialized value $date in concatenation (.) or string at "
                  "/usr/local/opnsense/scripts/firmware/changelog/webify.pl line 128.\n"
                  '{"series":"26.7","version":"26.7.","date":""}\n]\n')
        line = run_firmware({"/usr/local/opnsense/changelog/index.json": broken,
                             "/tmp/pkg_upgrade.json": json.dumps(pkg_upgrade())})
        self.assertTrue(line.startswith("0 Firmware update_available=0"), line)
        self.assertIn("Version 26.7.9", line)

    def test_changelog_entry_without_date(self):
        """valid JSON, but entries without date must not break the version age."""
        changelog = [{"series": "26.7", "version": "26.7.", "date": ""}] + CHANGELOG
        line = run_firmware({"/usr/local/opnsense/changelog/index.json": json.dumps(changelog),
                             "/tmp/pkg_upgrade.json": json.dumps(pkg_upgrade())})
        self.assertTrue(line.startswith("0 Firmware update_available=0"), line)
        self.assertRegex(line, r"last_updated=\d+\|")

    def test_broken_pkg_upgrade_json(self):
        """#87: broken JSON from the OPNsense must not stop the agent."""
        line = run_firmware({"/tmp/pkg_upgrade.json": '{"api_version":"2","upgrade_packages":[{"name":'})
        self.assertIn("Version 26.7.9", line)


# index.json of a 26.7.9_1 from issue #3: not sorted, the last entry of the series is 26.7.2
CHANGELOG_ISSUE_3 = [
    {"series": "26.7", "version": "26.7", "date": "July 15, 2026"},
    {"series": "26.7", "version": "26.7.r2", "date": "July 09, 2026"},
    {"series": "26.7", "version": "26.7.9", "date": "November 11, 2026"},
    {"series": "26.7", "version": "26.7.7", "date": "October 13, 2026"},
    {"series": "26.7", "version": "26.7.1", "date": "July 21, 2026"},
    {"series": "26.7", "version": "26.7.6", "date": "October 08, 2026"},
    {"series": "26.7", "version": "26.7.8", "date": "October 30, 2026"},
    {"series": "26.7", "version": "26.7.r1", "date": "July 07, 2026"},
    {"series": "26.7", "version": "26.7.3", "date": "August 27, 2026"},
    {"series": "26.7", "version": "26.7.4", "date": "September 15, 2026"},
    {"series": "26.7", "version": "26.7.5", "date": "September 30, 2026"},
    {"series": "26.7", "version": "26.7.2", "date": "August 12, 2026"},
]


class TestReleaseDate(unittest.TestCase):
    """#3: the date of the offered version came from the last changelog entry of the series"""

    def test_revision_of_the_installed_version(self):
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9_1", "new_version": "26.7.9_3"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade),
                             "/usr/local/opnsense/changelog/index.json": json.dumps(CHANGELOG_ISSUE_3)})
        self.assertIn("Version 26.7.9_1 (26.7.9_3 available November 11, 2026) Config changed:", line)

    def test_new_version_with_unsorted_changelog(self):
        changelog = CHANGELOG_ISSUE_3 + [{"series": "26.7", "version": "26.7.10", "date": "November 26, 2026"}]
        changelog.insert(0, changelog.pop())
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9", "new_version": "26.7.10"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade),
                             "/usr/local/opnsense/changelog/index.json": json.dumps(changelog)})
        self.assertIn("(26.7.10 available November 26, 2026)", line)

    def test_version_not_yet_in_the_changelog(self):
        """no date instead of a wrong one"""
        upgrade = pkg_upgrade([{"name": "opnsense", "current_version": "26.7.9", "new_version": "26.7.10"}])
        line = run_firmware({"/tmp/pkg_upgrade.json": json.dumps(upgrade),
                             "/usr/local/opnsense/changelog/index.json": json.dumps(CHANGELOG_ISSUE_3)})
        self.assertIn("Version 26.7.9 (26.7.10 available) Config changed:", line)

    def test_changelog_order(self):
        with FakeOPNsense() as checker:
            versions = sorted(["26.7.10", "26.7", "26.7.r2", "26.7.9_3", "26.7.1", "26.7.r1", "26.7.9"], key=checker._changelog_key)
        self.assertEqual(versions, ["26.7.r1", "26.7.r2", "26.7", "26.7.1", "26.7.9_3", "26.7.9", "26.7.10"])


if __name__ == "__main__":
    unittest.main()
