"""The Check Point API password can stay off every command line (issue #19). No network.

A process's argv is readable by every local user in the process list while the collect
runs. ``checkpoint_collect_data.py`` takes the password from ``--password``, else the
``CHECKPOINT_PASSWORD`` environment variable, else a hidden prompt; ``run_collect.bat``
uses the environment variable and never puts the password on the command line.

Run from checkpoint/smartconsole:
  python -B -m unittest -v test_checkpoint_password_input
"""
from __future__ import annotations

import ast
import builtins
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import checkpoint_collect_data as cp

HERE = Path(__file__).resolve().parent
SYNTHETIC_PASSWORD = "Synthetic-Pw-0000-not-real"
ARGV = ["checkpoint_collect_data.py", "--mgmt-ip", "192.0.2.10", "--username", "api_ro"]


class _Captured(Exception):
    pass


class PasswordSourceTests(unittest.TestCase):
    def _password_seen(self, argv: list[str], env: dict[str, str], prompt: str | None = None) -> str:
        seen: dict[str, str] = {}

        def fake_collector(mgmt_ip, port, username, password, output, **_kw):
            seen["password"] = password
            raise _Captured()

        base = {k: v for k, v in os.environ.items() if k != "CHECKPOINT_PASSWORD"}
        base.update(env)
        prompt_mock = mock.Mock(return_value=prompt) if prompt is not None else mock.Mock(
            side_effect=AssertionError("prompted although a password was given"))
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.dict(os.environ, base, clear=True), \
                mock.patch.object(cp, "getpass", prompt_mock, create=True), \
                mock.patch.object(cp, "CheckpointCollector", fake_collector), \
                mock.patch("builtins.print"):
            with self.assertRaises(_Captured):
                cp.main()
        if prompt is not None:
            prompt_mock.assert_called_once()
        return seen["password"]

    def test_env_password_is_used_without_a_flag_or_prompt(self):
        self.assertEqual(self._password_seen(ARGV, {"CHECKPOINT_PASSWORD": SYNTHETIC_PASSWORD}),
                         SYNTHETIC_PASSWORD)

    def test_prompt_when_neither_flag_nor_env(self):
        self.assertEqual(self._password_seen(ARGV, {}, prompt=SYNTHETIC_PASSWORD), SYNTHETIC_PASSWORD)

    def test_flag_still_accepted_and_wins_over_env(self):
        argv = ARGV + ["--password", SYNTHETIC_PASSWORD]
        self.assertEqual(self._password_seen(argv, {"CHECKPOINT_PASSWORD": "other-synthetic"}),
                         SYNTHETIC_PASSWORD)

    def test_env_password_is_not_inherited_by_later_children(self):
        # --verify-export runs export_quality_audit.py as a child; it needs no password.
        seen: dict[str, object] = {}

        def fake_collector(*_a, **_kw):
            seen["env"] = os.environ.get("CHECKPOINT_PASSWORD")
            raise _Captured()

        base = {k: v for k, v in os.environ.items() if k != "CHECKPOINT_PASSWORD"}
        base["CHECKPOINT_PASSWORD"] = SYNTHETIC_PASSWORD
        with mock.patch.object(sys, "argv", ARGV), \
                mock.patch.dict(os.environ, base, clear=True), \
                mock.patch.object(cp, "CheckpointCollector", fake_collector), \
                mock.patch("builtins.print"):
            with self.assertRaises(_Captured):
                cp.main()
        self.assertIsNone(seen["env"], "CHECKPOINT_PASSWORD still set for child processes")

    def _refused(self, prompt_effect) -> str:
        base = {k: v for k, v in os.environ.items() if k != "CHECKPOINT_PASSWORD"}
        collector = mock.Mock(side_effect=AssertionError("collector started without a password"))
        with mock.patch.object(sys, "argv", ARGV), \
                mock.patch.dict(os.environ, base, clear=True), \
                mock.patch.object(cp, "getpass", mock.Mock(side_effect=prompt_effect)), \
                mock.patch.object(cp, "CheckpointCollector", collector), \
                mock.patch("builtins.print") as printed:
            with self.assertRaises(SystemExit) as ctx:
                cp.main()
        self.assertEqual(ctx.exception.code, 2)
        return " ".join(str(c) for c in printed.call_args_list)

    def test_empty_prompt_answer_is_refused_not_sent(self):
        self.assertIn("CHECKPOINT_PASSWORD", self._refused([""]))

    def test_no_terminal_to_prompt_fails_clearly(self):
        self.assertIn("CHECKPOINT_PASSWORD", self._refused(EOFError()))


class RemediationTextTests(unittest.TestCase):
    def test_recollect_advice_does_not_put_the_password_on_the_command_line(self):
        import collection_remediation
        self.assertNotIn("--password", collection_remediation.COLLECTOR_BASE)
        html = (HERE / "build_html.py").read_text(encoding="utf-8")
        self.assertNotIn("--username <USER> --password <PASS>", html)


class DependencyBootstrapTests(unittest.TestCase):
    def test_missing_requests_bootstrap_does_not_inherit_password(self):
        # Execute the actual import/bootstrap block with a missing first import.
        # No pip or network runs; Check Point's retry is exercised too.
        tree = ast.parse((HERE / "checkpoint_collect_data.py").read_text(encoding="utf-8"))
        block = next(node for node in tree.body if isinstance(node, ast.Try)
                     and any(isinstance(stmt, ast.Import)
                             and any(alias.name == "requests" for alias in stmt.names)
                             for stmt in node.body))
        code = compile(ast.Module(body=[block], type_ignores=[]), "bootstrap", "exec")
        real_import = builtins.__import__
        imports = 0
        calls = []

        def import_requests_missing_once(name, *args, **kwargs):
            nonlocal imports
            if name == "requests":
                imports += 1
                if imports == 1:
                    raise ImportError("synthetic missing requests")
            return real_import(name, *args, **kwargs)

        def capture_install(command, **kwargs):
            calls.append((command, dict(kwargs.get("env", os.environ))))
            if len(calls) == 1:
                raise subprocess.CalledProcessError(1, command)

        with mock.patch.dict(os.environ, {"CHECKPOINT_PASSWORD": SYNTHETIC_PASSWORD,
                                         "NC_BOOTSTRAP_MARKER": "synthetic-retained"}, clear=True), \
                mock.patch("builtins.__import__", side_effect=import_requests_missing_once), \
                mock.patch.object(subprocess, "check_call", side_effect=capture_install), \
                mock.patch("builtins.print"):
            exec(code, {"os": os, "sys": sys, "safe_print": mock.Mock()})
            self.assertEqual(os.environ["CHECKPOINT_PASSWORD"], SYNTHETIC_PASSWORD,
                             "the collection process still needs its credential")
        self.assertEqual(len(calls), 2)
        for command, child_env in calls:
            self.assertEqual(command[:5], [sys.executable, "-m", "pip", "install", "requests"])
            self.assertNotIn("CHECKPOINT_PASSWORD", child_env)
            self.assertEqual(child_env.get("NC_BOOTSTRAP_MARKER"), "synthetic-retained")


class RunCollectBatTests(unittest.TestCase):

    def test_bat_bootstrap_never_inherits_the_password(self):
        # Static Windows contract: bootstrap completes before a password is accepted,
        # and an inherited value is removed before any bootstrap child can start.
        lines = [ln.strip().lower() for ln in
                 (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()]
        pip = next(i for i, ln in enumerate(lines) if ln.startswith("python -m pip install "))
        prompt = next(i for i, ln in enumerate(lines) if ln.startswith("set /p checkpoint_password="))
        collect = next(i for i, ln in enumerate(lines) if ln.startswith("python checkpoint_collect_data.py"))
        clear = 'set "checkpoint_password="'
        self.assertLess(pip, prompt, "dependency installation must finish before password entry")
        self.assertLess(prompt, collect)
        self.assertIn(clear, lines[lines.index("setlocal") + 1:pip],
                      "an inherited password must be cleared before bootstrap")
        self.assertIn(clear, lines[collect + 1:], "clear the password after collection")
        self.assertFalse(any(ln.startswith(("python ", "pip ", "call ", "start "))
                             for ln in lines[prompt + 1:collect]),
                         "only the collection child may start after password entry")

    def test_bat_scopes_the_password_to_this_run(self):
        lines = [ln.strip().lower() for ln in
                 (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()]
        first_set = next(i for i, ln in enumerate(lines) if ln.startswith("set "))
        self.assertIn("setlocal", lines[:first_set],
                      "without setlocal the password stays in the caller's cmd session")

    def test_bat_does_not_put_the_password_on_the_command_line(self):
        lines = (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()
        collect = [ln for ln in lines
                   if "checkpoint_collect_data.py" in ln and not ln.lstrip().upper().startswith(("REM", "ECHO"))]
        self.assertEqual(len(collect), 1)
        self.assertNotIn("--password", collect[0])
        self.assertNotIn("PASSWORD", collect[0].upper())
        self.assertTrue(any("set /p CHECKPOINT_PASSWORD=" in ln for ln in lines),
                        "the bat must hand the password over in CHECKPOINT_PASSWORD")


if __name__ == "__main__":
    unittest.main()
