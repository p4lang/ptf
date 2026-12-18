# Copyright 2019 Antonin Bas
# SPDX-License-Identifier: Apache-2.0

import pytest
import subprocess
import sys

TESTDIR = "utests/specs"


def run_ptf(args=None, input=None):
    # redirect stderr to stdout so we can get error messages
    r = subprocess.run(
        [sys.executable, "./ptf"] + (args or []),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        input=input,
        universal_newlines=True,
    )
    return r.returncode, r.stdout


def parse_params(out):
    params = {}
    for line in out.splitlines():
        if not line.startswith(">>>"):
            continue
        line = line[3:]
        if line == "None":
            return None
        k, v = line.split("=")
        params[k] = int(v)
    return params


def do_test_params(testspec, test_params_str):
    rc, out = run_ptf(
        args=[
            "--test-dir",
            TESTDIR,
            f"--test-params={test_params_str}",
            "--platform",
            "dummy",
            "--allow-user",
            testspec,
        ]
    )
    assert rc == 0
    return out


@pytest.mark.parametrize(
    ("test_params_str", "expected_params"),
    [("k1=9;k2=18", {"k1": 9, "k2": 18}), ("k1=9;k2=18;", {"k1": 9, "k2": 18})],
)
def test_test_params_get(test_params_str, expected_params):
    out = do_test_params("test.TestParamsGet", test_params_str)
    assert parse_params(out) == expected_params


@pytest.mark.parametrize("test_params_str", ["bad"])
def test_test_params_get_error(test_params_str):
    out = do_test_params("test.TestParamsGet", test_params_str)
    assert "Error when parsing test params" in out


@pytest.mark.parametrize(
    ("test_params_str", "expected_value"),
    [("k1=9;k2=18", 9), ("k1=9;k2=18;", 9), ("k2=18", -1)],
)
def test_test_param_get(test_params_str, expected_value):
    out = do_test_params("test.TestParamGet", test_params_str)
    params = parse_params(out)
    assert params["k1"] == expected_value


@pytest.mark.parametrize("test_params_str", ["bad"])
def test_test_param_get_error(test_params_str):
    out = do_test_params("test.TestParamGet", test_params_str)
    assert "Error when parsing test params" in out


def test_module_and_class_fixtures_run():
    rc, out = run_ptf(
        args=[
            "--test-dir",
            TESTDIR,
            "--platform",
            "dummy",
            "--allow-user",
            "fixtures.ModuleFixtureProbeOne",
            "fixtures.ModuleFixtureProbeTwo",
        ]
    )
    assert rc == 0
    assert out.count(">>>setUpModule") == 1
    assert out.count(">>>tearDownModule") == 1
    assert out.count(">>>ModuleFixtureProbeOne.setUpClass") == 1
    assert out.count(">>>ModuleFixtureProbeOne.tearDownClass") == 1
    assert out.count(">>>ModuleFixtureProbeTwo.setUpClass") == 1
    assert out.count(">>>ModuleFixtureProbeTwo.tearDownClass") == 1
    assert ">>>ModuleFixtureProbeOne.runTest" in out
    assert ">>>ModuleFixtureProbeTwo.runTest" in out


def write_test_file(path, body="pass", prefix=""):
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        f"import unittest\n{prefix}\n"
        "class Example(unittest.TestCase):\n"
        f"    def runTest(self):\n        {body}\n"
    )


def run_ptf_dir(test_dir, *args):
    return run_ptf(
        ["--test-dir", str(test_dir), "--platform", "dummy", "--allow-user", *args]
    )


def list_test_names(test_dir):
    rc, out = run_ptf_dir(test_dir, "--list-test-names")
    assert rc == 0
    return [line for line in out.splitlines() if not line.startswith("Using ")]


def test_file_named_like_loaded_module(tmp_path):
    write_test_file(
        tmp_path / "logging.py",
        body="import logging; logging.getLogger(); print('>>>runTest')",
        prefix="def setUpModule():\n    print('>>>setUpModule')\n",
    )

    rc, out = run_ptf_dir(tmp_path, "--list")
    assert rc == 0
    assert "Module logging:" in out
    assert "1 modules shown with a total of 1 tests" in out

    assert list_test_names(tmp_path) == ["logging.Example"]

    rc, out = run_ptf_dir(tmp_path, "logging.Example")
    assert rc == 0
    assert out.count(">>>setUpModule") == 1
    assert out.count(">>>runTest") == 1


def test_files_with_same_name_in_different_directories(tmp_path):
    write_test_file(tmp_path / "a" / "same.py", body="print('>>>a')")
    write_test_file(tmp_path / "b" / "same.py", body="print('>>>b')")
    other = tmp_path / "b" / "same.py"
    other.write_text(other.read_text().replace("Example", "Other"))

    rc, out = run_ptf_dir(tmp_path, "same")
    assert rc == 0
    assert ">>>a" in out
    assert ">>>b" in out


def test_first_of_two_identically_named_tests_is_kept(tmp_path):
    write_test_file(tmp_path / "a" / "same.py", body="print('>>>a')")
    write_test_file(tmp_path / "b" / "same.py", body="print('>>>b')")

    rc, out = run_ptf_dir(tmp_path, "same.Example")
    assert rc == 0
    assert ">>>a" in out
    assert ">>>b" not in out


def test_imported_test_file_is_loaded_once(tmp_path):
    write_test_file(tmp_path / "zzz.py", prefix="print('>>>loaded')\n")
    (tmp_path / "aaa.py").write_text("import zzz\n")

    assert list_test_names(tmp_path) == [">>>loaded", "zzz.Example"]


def test_nested_package_init_is_not_run_as_a_test(tmp_path):
    write_test_file(tmp_path / "example.py")
    (tmp_path / "__init__.py").write_text("")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("from . import helper\n")
    (tmp_path / "pkg" / "helper.py").write_text("")

    assert list_test_names(tmp_path) == ["example.Example"]
