# Copyright 2019 Antonin Bas
# SPDX-License-Identifier: Apache-2.0

import pytest
import subprocess
import sys
from textwrap import dedent

TESTDIR = "utests/specs"


def run_ptf(args=None, input=None, *, python_args=()):
    # redirect stderr to stdout so we can get error messages
    r = subprocess.run(
        [sys.executable, *python_args, "./ptf", *(args or [])],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        input=input,
        universal_newlines=True,
        timeout=15,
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


@pytest.fixture
def launch_ptf(tmp_path):
    (tmp_path / "test_case.py").write_text(
        dedent("""
        import sys
        import unittest

        import ptf.ptfutils

        # The test module must be registered before its code is executed.
        assert sys.modules[__name__].__file__ == __file__

        class SampleTest(unittest.TestCase):
            def runTest(self):
                self.assertEqual(ptf.ptfutils.default_timeout, 0.25)
        """)
    )

    def run(*args, platform="dummy", block_xmlrunner=False):
        python_args = ()
        if block_xmlrunner:
            python_args = (
                "-c",
                "import runpy, sys\n"
                "sys.modules['xmlrunner'] = None\n"
                "runpy.run_path(sys.argv.pop(1), run_name='__main__')",
            )
        return run_ptf(
            args=[
                "--allow-user",
                "--platform",
                platform,
                "--test-dir",
                str(tmp_path),
                "--log-file",
                str(tmp_path / "ptf.log"),
                "--packet-manipulation-module",
                "bf_pktpy.ptf.packet_pktpy",
                "--default-timeout",
                "0.25",
                *args,
            ],
            python_args=python_args,
        )

    return run


def test_launcher_discovers_and_runs_custom_test(launch_ptf):
    code, output = launch_ptf("--list-test-names")
    assert code == 0, output
    assert "test_case.SampleTest" in output
    code, output = launch_ptf()
    assert code == 0, output
    assert "Ran 1 test" in output


def test_launcher_reexecutes_cached_platform_module(launch_ptf, tmp_path):
    (tmp_path / "custom_platform.py").write_text(
        dedent("""
        loads = globals().get("loads", 0) + 1

        def platform_config_update(config):
            assert loads == 2
            config["port_map"] = {}
        """)
    )
    code, output = launch_ptf(
        "--platform-dir", str(tmp_path), platform="custom_platform"
    )
    assert code == 0, output


def test_launcher_reports_missing_platform(launch_ptf):
    code, output = launch_ptf(platform="ptf_missing_platform")
    assert code != 0
    assert "ModuleNotFoundError: No module named 'ptf_missing_platform'" in output


def test_launcher_preserves_missing_xmlrunner_error_without_ports(launch_ptf, tmp_path):
    code, output = launch_ptf(
        "--xunit", "--xunit-dir", str(tmp_path / "xunit"), block_xmlrunner=True
    )
    assert code != 0
    assert "ModuleNotFoundError" in output
    assert "xmlrunner" in output
    assert "AttributeError" not in output


def test_launcher_checks_xmlrunner_before_opening_capture(launch_ptf, tmp_path):
    reports = tmp_path / "xunit"
    reports.mkdir()
    previous_report = reports / "previous.xml"
    previous_report.write_text("<testsuite/>")
    (tmp_path / "capture_platform.py").write_text(
        dedent("""
        from ptf.ptfutils import EventDescriptor

        class Port:
            def __init__(self, *args):
                self.source = EventDescriptor()

            def get_packet_source(self):
                return self.source

            def __del__(self):
                self.source.close()

        def platform_config_update(config):
            config["port_map"] = {(0, 1): "probe"}
            config["dataplane"] = {"portclass": Port}
        """)
    )
    code, output = launch_ptf(
        "--platform-dir",
        str(tmp_path),
        "--xunit",
        "--xunit-dir",
        str(reports),
        platform="capture_platform",
        block_xmlrunner=True,
    )
    assert code != 0
    assert "ModuleNotFoundError" in output and "xmlrunner" in output
    assert previous_report.is_file()
    assert not (tmp_path / "ptf.pcap").exists()
