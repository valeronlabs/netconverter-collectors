"""The FMC password never reaches a child process's command line (issue #19). No network.

A child's argv is readable by every local user in the process list while the collect
runs; its environment is not. The wrappers hand the password to ``fmc_collect_data.py``
through ``FMC_PASSWORD`` and leave ``--password`` out of the child's argv.

Run from cisco/fmc:
  python -B -m unittest -v test_fmc_password_argv
"""
from __future__ import annotations

import ast
import builtins
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import collect_for_netconverter as wrapper
import fmc_collect_data

HERE = Path(__file__).resolve().parent
SYNTHETIC_PASSWORD = "Synthetic-Pw-0000-not-real"


class _Recorder:
    """Stands in for subprocess.call; creates the run-* folder the collect would."""

    def __init__(self, output: Path) -> None:
        self.output = output
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def __call__(self, cmd, cwd=None, env=None):
        self.calls.append((list(cmd), dict(env or {})))
        if str(cmd[1]).endswith("fmc_collect_data.py"):
            (self.output / "run-20990101-000000").mkdir(exist_ok=True)
        return 0


class WrapperArgvTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.recorder = _Recorder(self.tmp)

    def _run(self, extra: list[str], env: dict[str, str]):
        base = {k: v for k, v in os.environ.items() if k != "FMC_PASSWORD"}
        base.update(env)
        argv = ["--host", "fmc.example.net", "--user", "api_ro", "--output", str(self.tmp)] + extra
        with mock.patch.dict(os.environ, base, clear=True), \
                mock.patch.object(wrapper.subprocess, "call", self.recorder), \
                mock.patch("builtins.print"):
            rc = wrapper.main(argv)
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.recorder.calls), 3, "collect, HTML and package children")
        return self.recorder.calls

    def _assert_never_in_argv(self, calls) -> None:
        for cmd, _env in calls:
            self.assertNotIn("--password", cmd)
            self.assertFalse(any(SYNTHETIC_PASSWORD in str(a) for a in cmd),
                             "password appeared in a child argv")
        for _cmd, env in calls[1:]:
            self.assertNotIn("FMC_PASSWORD", env, "only the collect child needs the password")

    def test_password_flag_goes_to_child_env_not_argv(self):
        calls = self._run(["--password", SYNTHETIC_PASSWORD], {})
        self._assert_never_in_argv(calls)
        self.assertEqual(calls[0][1].get("FMC_PASSWORD"), SYNTHETIC_PASSWORD)

    def test_password_env_goes_to_child_env_not_argv(self):
        calls = self._run([], {"FMC_PASSWORD": SYNTHETIC_PASSWORD})
        self._assert_never_in_argv(calls)
        self.assertEqual(calls[0][1].get("FMC_PASSWORD"), SYNTHETIC_PASSWORD)

    def test_flag_overrides_env_for_the_child(self):
        calls = self._run(["--password", SYNTHETIC_PASSWORD], {"FMC_PASSWORD": "other-synthetic"})
        self._assert_never_in_argv(calls)
        self.assertEqual(calls[0][1].get("FMC_PASSWORD"), SYNTHETIC_PASSWORD)

    def test_no_password_leaves_the_child_to_prompt(self):
        calls = self._run([], {})
        self._assert_never_in_argv(calls)
        self.assertNotIn("FMC_PASSWORD", calls[0][1])


class ChildReadsEnvTests(unittest.TestCase):
    """fmc_collect_data.py takes FMC_PASSWORD from the environment without prompting."""

    class _Stop(Exception):
        pass

    def test_child_uses_env_password_and_does_not_prompt(self):
        seen: dict[str, str] = {}
        stop = self._Stop

        def fake_client(host, user, password, **_kw):
            seen["password"] = password
            raise stop()

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        argv = ["fmc_collect_data.py", "--host", "fmc.example.net", "--user", "api_ro",
                "--output", str(tmp)]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch.dict(os.environ, {"FMC_PASSWORD": SYNTHETIC_PASSWORD}), \
                mock.patch.object(fmc_collect_data, "getpass",
                                  side_effect=AssertionError("prompted although FMC_PASSWORD was set")), \
                mock.patch.object(fmc_collect_data, "FMCClient", fake_client), \
                mock.patch.object(fmc_collect_data, "safe_print"):
            with self.assertRaises(stop):
                fmc_collect_data.main()
        self.assertEqual(seen["password"], SYNTHETIC_PASSWORD)


@unittest.skipIf(os.name == "nt" or shutil.which("bash") is None, "needs bash")
class RunCollectShTests(unittest.TestCase):
    """run_collect.sh exports FMC_PASSWORD for the Python child instead of passing a flag."""

    FAKE_PY = """#!/usr/bin/env bash
{ printf 'ARGV'; printf ' %s' "$@"; printf '\\n'; printf 'ENV %s\\n' "${FMC_PASSWORD-<unset>}"; env | grep -q 'Synthetic-Pw' && printf 'LEAK %s\\n' "$1"; } >> calls.txt
if [[ "$1" == fmc_collect_data.py ]]; then mkdir -p run-20990101-000000; fi
if [[ "$1" == package_run.py ]]; then : > fmc_audit_20990101-000000.zip; fi
exit 0
"""

    def _run(self, args: list[str], env_password: str | None, extra_env: dict[str, str] | None = None) -> str:
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        shutil.copy2(HERE / "run_collect.sh", tmp / "run_collect.sh")
        fake = tmp / ".venv" / "bin" / "python"
        fake.parent.mkdir(parents=True)
        fake.write_text(self.FAKE_PY, encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        env = {k: v for k, v in os.environ.items() if not k.startswith("FMC_")}
        if env_password is not None:
            env["FMC_PASSWORD"] = env_password
        env.update(extra_env or {})
        proc = subprocess.run(["bash", str(tmp / "run_collect.sh"), "--host", "fmc.example.net",
                               "--user", "api_ro"] + args,
                              cwd=str(tmp), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return (tmp / "calls.txt").read_text(encoding="utf-8")

    def _assert(self, calls: str, expect_env: str) -> None:
        argv_lines = [ln for ln in calls.splitlines() if ln.startswith("ARGV")]
        self.assertEqual(len(argv_lines), 3, calls)
        for line in argv_lines:
            self.assertNotIn("--password", line)
            self.assertNotIn(SYNTHETIC_PASSWORD, line)
        self.assertIn(f"ENV {expect_env}", calls.splitlines()[1])
        # The HTML and packaging children get no password, under any variable name.
        self.assertEqual(calls.count("ENV <unset>"), 2 if expect_env != "<unset>" else 3, calls)
        self.assertNotIn("LEAK build_html.py", calls)
        self.assertNotIn("LEAK package_run.py", calls)

    def test_flag_password_is_exported_not_passed(self):
        self._assert(self._run(["--password", SYNTHETIC_PASSWORD, "full"], None), SYNTHETIC_PASSWORD)

    def test_env_password_is_not_passed(self):
        self._assert(self._run(["full"], SYNTHETIC_PASSWORD), SYNTHETIC_PASSWORD)

    def test_no_password_leaves_the_child_to_prompt(self):
        self._assert(self._run(["full"], None), "<unset>")

    def test_an_exported_PASSWORD_variable_does_not_carry_it_to_other_children(self):
        # The script's own PASSWORD variable must not inherit an export attribute from
        # the caller's environment, or every child would receive the FMC password.
        calls = self._run(["--password", SYNTHETIC_PASSWORD, "full"], None,
                          {"PASSWORD": "caller-synthetic"})
        self._assert(calls, SYNTHETIC_PASSWORD)


class DependencyBootstrapTests(unittest.TestCase):
    def test_missing_requests_bootstrap_does_not_inherit_password(self):
        # Execute the actual import/bootstrap block with a missing first import.
        # No pip or network runs; Check Point's retry is exercised too.
        tree = ast.parse((HERE / "fmc_collect_data.py").read_text(encoding="utf-8"))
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

        with mock.patch.dict(os.environ, {"FMC_PASSWORD": SYNTHETIC_PASSWORD,
                                         "NC_BOOTSTRAP_MARKER": "synthetic-retained"}, clear=True), \
                mock.patch("builtins.__import__", side_effect=import_requests_missing_once), \
                mock.patch.object(subprocess, "check_call", side_effect=capture_install), \
                mock.patch("builtins.print"):
            exec(code, {"os": os, "sys": sys, "safe_print": mock.Mock()})
            self.assertEqual(os.environ["FMC_PASSWORD"], SYNTHETIC_PASSWORD,
                             "the collection process still needs its credential")
        self.assertEqual(len(calls), 1)
        for command, child_env in calls:
            self.assertEqual(command[:5], [sys.executable, "-m", "pip", "install", "requests"])
            self.assertNotIn("FMC_PASSWORD", child_env)
            self.assertEqual(child_env.get("NC_BOOTSTRAP_MARKER"), "synthetic-retained")


class RunCollectBatTests(unittest.TestCase):
    """run_collect.bat leaves the password in FMC_PASSWORD (set /p) and off the command line."""

    def test_bat_bootstrap_never_inherits_the_password(self):
        # Static Windows contract: bootstrap completes before a password is accepted,
        # and an inherited value is removed before any bootstrap child can start.
        lines = [ln.strip().lower() for ln in
                 (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()]
        pip = next(i for i, ln in enumerate(lines) if ln.startswith("python -m pip install "))
        prompt = next(i for i, ln in enumerate(lines) if ln.startswith("set /p fmc_password="))
        collect = next(i for i, ln in enumerate(lines) if ln.startswith("python fmc_collect_data.py"))
        clear = 'set "fmc_password="'
        self.assertLess(pip, prompt, "dependency installation must finish before password entry")
        self.assertLess(prompt, collect)
        self.assertIn(clear, lines[lines.index("setlocal") + 1:pip],
                      "an inherited password must be cleared before bootstrap")
        self.assertIn(clear, lines[collect + 1:], "clear the password after collection")
        self.assertFalse(any(ln.startswith(("python ", "pip ", "call ", "start "))
                             for ln in lines[prompt + 1:collect]),
                         "only the collection child may start after password entry")


    def test_bat_does_not_put_the_password_on_the_command_line(self):
        lines = (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()
        collect = [ln for ln in lines if "fmc_collect_data.py" in ln and not ln.lstrip().upper().startswith("REM")]
        self.assertEqual(len(collect), 1)
        self.assertNotIn("--password", collect[0])
        self.assertNotIn("PASSWORD", collect[0].upper())

    def test_bat_scopes_the_password_to_the_collect_step(self):
        lines = [ln.strip().lower() for ln in
                 (HERE / "run_collect.bat").read_text(encoding="utf-8").splitlines()]
        first_set = next(i for i, ln in enumerate(lines) if ln.startswith("set "))
        self.assertIn("setlocal", lines[:first_set],
                      "without setlocal the password stays in the caller's cmd session")
        collect = next(i for i, ln in enumerate(lines) if ln.startswith("python fmc_collect_data.py"))
        html = next(i for i, ln in enumerate(lines) if ln.startswith("python build_html.py"))
        self.assertTrue(any(ln in ('set "fmc_password="', "set fmc_password=")
                            for ln in lines[collect + 1:html]),
                        "FMC_PASSWORD must be cleared before the HTML and packaging steps")


class UsageTextTests(unittest.TestCase):
    def test_usage_examples_do_not_put_the_password_on_the_command_line(self):
        import fmc_test_auth
        for module in (fmc_test_auth, fmc_collect_data):
            self.assertNotIn("--password '", module.__doc__ or "", module.__name__)


if __name__ == "__main__":
    unittest.main()
