"""Old agent copies in rc.syshook.d/start (e.g. 99-checkmk-agent 1.2.11 next to 99-checkmk_agent): at boot the first
file in alphabetical order starts and holds port 6556, the automatic update only renews its own file."""
import os
import signal
import tempfile
import unittest
from unittest import mock

from harness import FakeOPNsense, load_agent

HEAD = '#!/usr/local/bin/python3\n## copy to /usr/local/etc/rc.syshook.d/start/99-checkmk_agent and chmod +x\n' \
       '__VERSION__ = "{0}"\n'


class StartDir:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def add(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            f.write(content)
        return path


class TestFindAndRemove(unittest.TestCase):
    def setUp(self):
        self.agent = load_agent()
        self.start = StartDir()
        self.addCleanup(self.start.tmp.cleanup)
        self.own = self.start.add("99-checkmk_agent", HEAD.format("1.2.22"))

    def test_finds_only_other_agent_copies(self):
        old = self.start.add("99-checkmk-agent", HEAD.format("1.2.11"))
        self.start.add("50-other-script", "#!/bin/sh\necho hello\n")
        self.start.add("60-python", '__VERSION__ = "2.0"\nprint("not the agent")\n')
        os.mkdir(os.path.join(self.start.dir, "subdir"))
        self.assertEqual(self.agent.find_old_agents(self.own, self.start.dir), [(old, "1.2.11")])

    def test_symlink_to_the_own_file_is_no_copy(self):
        os.symlink(self.own, os.path.join(self.start.dir, "98-link"))
        self.assertEqual(self.agent.find_old_agents(self.own, self.start.dir), [])

    def test_oldest_header(self):
        """0.6 (2022) has the same header lines"""
        old = self.start.add("99-checkmk_agent.old", HEAD.format("0.6"))
        self.assertEqual(self.agent.find_old_agents(self.own, self.start.dir), [(old, "0.6")])

    def test_remove_stops_the_process_and_deletes_the_file(self):
        old = self.start.add("99-checkmk-agent", HEAD.format("1.2.11"))
        alive = {21}

        def kill(pid, sig):
            if sig == signal.SIGTERM:
                alive.discard(pid)

        with mock.patch.object(self.agent, "_agent_pids", return_value=[21]), \
             mock.patch.object(self.agent, "check_pid", side_effect=lambda pid: pid in alive), \
             mock.patch.object(self.agent.os, "kill", side_effect=kill) as killed, \
             mock.patch.object(self.agent, "log") as log, mock.patch("builtins.print"):
            removed = self.agent.remove_old_agents(self.own, self.start.dir)
        self.assertEqual(removed, [(old, "1.2.11", [21])])
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(self.own))
        killed.assert_called_once_with(21, signal.SIGTERM)
        log.assert_called_once_with(f"removed old agent {old} (1.2.11), stopped pid 21")

    def test_process_ignoring_sigterm_is_killed(self):
        self.start.add("99-checkmk-agent", HEAD.format("1.2.11"))
        with mock.patch.object(self.agent, "_agent_pids", return_value=[21]), \
             mock.patch.object(self.agent, "check_pid", return_value=True), \
             mock.patch.object(self.agent.time, "sleep"), \
             mock.patch.object(self.agent.os, "kill") as killed, \
             mock.patch.object(self.agent, "log"), mock.patch("builtins.print"):
            self.agent.remove_old_agents(self.own, self.start.dir)
        self.assertEqual(killed.call_args_list, [mock.call(21, signal.SIGTERM), mock.call(21, signal.SIGKILL)])

    def test_agent_pids_from_ps(self):
        ps = mock.Mock(stdout="   21 python3 /x/99-checkmk-agent\n   22 python3 /x/99-checkmk_agent --start\n"
                              "   23 /usr/local/bin/python3 /x/99-checkmk-agent --start\n   24 less /x/99-checkmk-agent.txt\n")
        with mock.patch.object(self.agent.subprocess, "run", return_value=ps):
            self.assertEqual(self.agent._agent_pids("/x/99-checkmk-agent"), [21, 23])
            self.assertEqual(self.agent.subprocess.run.call_args[0][0], ["ps", "-axww", "-o", "pid=", "-o", "command="])


class TestUpdateService(unittest.TestCase):
    OLD = [("/usr/local/etc/rc.syshook.d/start/99-checkmk-agent", "1.2.11")]

    def line(self, scriptpath, old=()):
        agent = load_agent()
        with mock.patch.object(agent, "__VERSION__", "1.2.22"), mock.patch.object(agent, "SCRIPTPATH", scriptpath), \
             mock.patch.object(agent, "find_old_agents", return_value=list(old)):
            with FakeOPNsense() as checker:
                with mock.patch.object(checker, "_fetch_agent_version", return_value="1.2.22"):
                    return checker.checklocal_agentupdate()[0]

    def test_warning_names_the_old_file(self):
        self.assertEqual(self.line("/usr/local/etc/rc.syshook.d/start/99-checkmk_agent", self.OLD),
                         '1 "Checkmk Agent Update" update_available=0 Version 1.2.22 is up to date (release 1.2.22, '
                         'testing 1.2.22), auto update off - old agent in /usr/local/etc/rc.syshook.d/start: '
                         '99-checkmk-agent (1.2.11), starts at boot instead of this one; --update or --start removes it')

    def test_no_old_agent_no_change(self):
        self.assertTrue(self.line("/usr/local/etc/rc.syshook.d/start/99-checkmk_agent").startswith("0 "))

    def test_running_under_another_name(self):
        """the copy with the wrong name never deletes the installed 99-checkmk_agent, it only warns"""
        line = self.line("/usr/local/etc/rc.syshook.d/start/99-checkmk-agent", self.OLD)
        self.assertTrue(line.startswith("1 ") and line.endswith(
            "- agent runs as 99-checkmk-agent, installed name is 99-checkmk_agent; install it as "
            "/usr/local/etc/rc.syshook.d/start/99-checkmk_agent, its --update removes the other files"), line)

    def test_copy_outside_the_boot_directory(self):
        self.assertTrue(self.line("/tmp/agent.py", self.OLD).startswith("0 "))

    def test_installed_name(self):
        agent = load_agent()
        self.assertTrue(agent.is_installed_agent("/usr/local/etc/rc.syshook.d/start/99-checkmk_agent"))
        self.assertFalse(agent.is_installed_agent("/usr/local/etc/rc.syshook.d/start/99-checkmk-agent"))
        self.assertFalse(agent.is_installed_agent("/tmp/agent.py"))


if __name__ == "__main__":
    unittest.main()
