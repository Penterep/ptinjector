import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.cookies import CookieError
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ptlibs.ptjsonlib import PtJsonLib
from ptinjector import ptinjector as core


class CookieErrorReportingTest(unittest.TestCase):
    def make_script(self):
        return SimpleNamespace(
            ptjsonlib=PtJsonLib(),
            scan_errors=[],
            run=Mock(side_effect=CookieError("Illegal key 'bad name'")),
            stop_local_server=Mock(),
        )

    def invoke_main(self, script, use_json=True, initialization_error=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        args = SimpleNamespace(json=use_json)
        with (
            patch.object(sys, "argv", ["ptinjector", "--json"]),
            patch.object(core, "parse_args", return_value=args),
            patch.object(
                core, "PtInjector", return_value=script,
                side_effect=initialization_error,
            ),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            result = core.main()
        return result, stdout.getvalue(), stderr.getvalue()

    def test_cookie_error_returns_json_and_cleans_up(self):
        script = self.make_script()
        previous_error = {
            "context": "earlier request",
            "type": "ConnectionError",
            "message": "offline",
        }
        script.scan_errors.append(previous_error)
        script.ptjsonlib.add_vulnerability("TEST-EXISTING")

        result, stdout, stderr = self.invoke_main(script)

        output = json.loads(stdout)
        self.assertEqual(result, 2)
        self.assertEqual(output["status"], "error")
        self.assertIn("Invalid Cookie header", output["message"])
        properties = output["results"]["properties"]
        self.assertTrue(properties["incomplete"])
        self.assertEqual(properties["requestErrors"][0], previous_error)
        self.assertEqual(properties["requestErrors"][1]["type"], "CookieError")
        self.assertEqual(
            output["results"]["vulnerabilities"][0]["vulnCode"],
            "TEST-EXISTING",
        )
        self.assertNotIn("Traceback", stdout + stderr)
        script.run.assert_called_once()
        script.stop_local_server.assert_called_once_with()

    def test_cookie_error_returns_text_and_cleans_up(self):
        script = self.make_script()

        result, stdout, stderr = self.invoke_main(script, use_json=False)

        self.assertEqual(result, 2)
        self.assertIn("Invalid Cookie header", stdout)
        self.assertIn("bad name", stdout)
        self.assertNotIn("Traceback", stdout + stderr)
        script.run.assert_called_once()
        script.stop_local_server.assert_called_once_with()

    def test_initialization_cookie_error_returns_json(self):
        result, stdout, stderr = self.invoke_main(
            None, initialization_error=CookieError("Invalid cookie name"),
        )

        output = json.loads(stdout)
        self.assertEqual(result, 2)
        self.assertEqual(output["status"], "error")
        self.assertTrue(output["results"]["properties"]["incomplete"])
        self.assertNotIn("Traceback", stdout + stderr)

    def test_normal_exit_codes_and_cleanup_are_preserved(self):
        for completed, expected_code in ((True, 0), (False, 2)):
            with self.subTest(completed=completed):
                script = self.make_script()
                script.run = Mock(return_value=completed)

                result, stdout, stderr = self.invoke_main(script)

                self.assertEqual(result, expected_code)
                self.assertEqual(stdout + stderr, "")
                script.stop_local_server.assert_called_once_with()

    def test_unrelated_error_is_not_swallowed_and_cleanup_runs(self):
        script = self.make_script()
        script.run = Mock(side_effect=RuntimeError("unexpected failure"))

        with self.assertRaisesRegex(RuntimeError, "unexpected failure"):
            self.invoke_main(script)

        script.stop_local_server.assert_called_once_with()
