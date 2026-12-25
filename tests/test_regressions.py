import datetime
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from ptinjector.response_utils import make_evidence_response
from ptinjector import payloadgenerator
from ptinjector.modules import BOOLEAN, HEADER, HOST_HEADER, HTML_ATTR, HTML_TAG, REDIRECT, REGEX, REQUEST, TIME
from ptlibs import ptprinthelper


def make_response(*, seconds=0, text="", content=None, headers=None, status_code=200):
    return SimpleNamespace(
        elapsed=datetime.timedelta(seconds=seconds),
        text=text,
        content=text.encode() if content is None else content,
        headers=headers or {},
        status_code=status_code,
    )


class RecordingInjector:
    RANDOM_STRING = "1234567890"

    def __init__(self, responses):
        self.responses = iter(responses)
        self.payloads = []

    def run_payload_str(
        self, request_data, payload, log_group=None, log_payload=True
    ):
        self.payloads.append(payload)
        return next(self.responses), {"request": payload, "response": ""}



class BooleanDefinitionTest(unittest.TestCase):
    def test_boolean_payload_pairs_cover_requested_comment_variants(self):
        definition_path = os.path.join(
            os.path.dirname(__file__),
            "..",
            "ptinjector",
            "definitions",
            "sqli_boolean.json",
        )
        with open(definition_path, encoding="utf-8") as definition_file:
            definition = json.load(definition_file)

        pairs = [
            tuple(pair)
            for payload_object in definition["payloads"]
            for pair in payload_object["payload"]
        ]
        pair_set = set(pairs)

        self.assertEqual(len(pairs), len(pair_set))
        self.assertIn(
            ('[VALUE]" and "a"="a', '[VALUE]" and "a"="b'),
            pair_set,
        )
        self.assertIn(("or 1=1", "or 1=0"), pair_set)
        self.assertIn(("' or 'a'='a", "' or 'a'='b"), pair_set)

        families = (
            ("and 1=1", "and 1=0"),
            ("or 1=1", "or 1=0"),
            ("' or 'a'='a'", "' or 'a'='b'"),
            ("' and 'a'='a'", "' and 'a'='b'"),
            ('" or "a"="a"', '" or "a"="b"'),
            ('" and "a"="a"', '" and "a"="b"'),
        )
        for first, second in families:
            for marker in ("-- ", "#", "/*"):
                for closing_parentheses in ("", ")", "))"):
                    with self.subTest(
                        first=first,
                        marker=marker,
                        closing_parentheses=closing_parentheses,
                    ):
                        self.assertIn(
                            (
                                first + closing_parentheses + marker,
                                second + closing_parentheses + marker,
                            ),
                            pair_set,
                        )


class TimeVerifierTest(unittest.TestCase):


    def test_control_is_refreshed_when_required(self):
        cases = [
            (TIME.CONTROL_MAX_AGE_SECONDS, 0, False),
            (0, TIME.CONTROL_MAX_USES, False),
            (0, 0, True),
        ]

        for age, uses, force in cases:
            with self.subTest(age=age, uses=uses, force=force):
                old_response = make_response(seconds=0.2)
                new_response = make_response(seconds=0.3)
                injector = RecordingInjector([
                    old_response,
                    new_response,
                ])
                request_data = {}

                with patch.object(
                    TIME, "monotonic", return_value=0
                ) as clock:
                    TIME.get_control(
                        request_data, injector, "control-first"
                    )

                    clock.return_value = age
                    request_data["time_control"]["uses"] = uses

                    result = TIME.get_control(
                        request_data,
                        injector,
                        "control-new",
                        force=force,
                    )

                self.assertIs(result, new_response)
                self.assertEqual(
                    injector.payloads,
                    ["control-first", "control-new"],
                )


    def test_control_is_reused(self):
        response = make_response(seconds=0.2)
        injector = RecordingInjector([response])
        request_data = {}

        with patch.object(TIME, "monotonic", return_value=0):
            first = TIME.get_control(
                request_data, injector, "control-first"
            )
            second = TIME.get_control(
                request_data, injector, "control-second"
            )

        self.assertIs(first, response)
        self.assertIs(second, response)
        self.assertEqual(injector.payloads, ["control-first"])

    def test_progressive_delay_threshold_is_inclusive(self):
        for baseline_seconds, response_seconds, expected in (
            (0.25, 2.749999, False),
            (0.25, 2.75, True),
            (0.25, 2.750001, True),
            (0.2, 2.699999, False),
            (1.000001, 3.500001, True),
        ):
            with self.subTest(baseline=baseline_seconds, response=response_seconds):
                self.assertEqual(
                    TIME.pair_has_expected_delay(
                        make_response(seconds=baseline_seconds),
                        make_response(seconds=response_seconds),
                        5,
                        progressive=True,
                    ),
                    expected,
                )

    def test_half_delay_is_vulnerable_and_reported_with_inclusive_threshold(self):
        injector = RecordingInjector([
            make_response(seconds=t) for t in (0.25, 2.75)
        ])
        with patch.object(TIME, "delay_steps", return_value=[5]):
            result = next(TIME.run(
                {"payload": ["sleep(PTINJECTORDELAY)"], "verify": [5]},
                {}, {}, injector,
            ))
        responses = result[1]
        self.assertEqual(len(injector.payloads), 2)
        self.assertTrue(TIME.check_if_vulnerable(responses, [5], injector))
        evidence = TIME.find_evidence(responses, [5], injector)
        self.assertIn("Required increase over control: >= 2.500000 s.", evidence["poc"])

    def test_nonprogressive_threshold_uses_half_the_configured_delay(self):
        for elapsed, expected in ((2.749999, False), (2.75, True), (2.750001, True)):
            with self.subTest(elapsed=elapsed):
                self.assertEqual(
                    TIME.pair_has_expected_delay(
                        make_response(seconds=0.25), make_response(seconds=elapsed),
                        5, progressive=False,
                    ),
                    expected,
                )

    def test_evidence_response_trims_whitespace_around_payload_line(self):
        response_dump = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html\r\n\r\n"
        )
        text = "   <h1>nadpis PAYLOAD</h1>   \n"
        start = text.index("PAYLOAD")

        result = make_evidence_response(
            response_dump,
            text,
            [(start, start + len("PAYLOAD"))],
        )

        body = result.split("\r\n\r\n", 1)[1]
        self.assertEqual(body, "<h1>nadpis **PAYLOAD**</h1>")

    def test_delay_in_redirect_response_is_detected(self):
        baseline = make_response(seconds=0.1)

        payload_response = make_response(seconds=0.1)
        payload_response.history = [
            make_response(seconds=1.1, status_code=302),
        ]

        self.assertTrue(
            TIME.pair_has_expected_delay(
                baseline, payload_response, 1.0
            )
        )
    
    

    def test_run_reuses_control_for_negative_payloads(self):
        injector = RecordingInjector([
            make_response(seconds=0.1),
            make_response(seconds=0.2),
            make_response(seconds=0.2),
        ])
        results = list(TIME.run(
            {"payload": ["sleep-a", "sleep-b"], "verify": [5]},
            {}, {}, injector,
        ))
        self.assertEqual(injector.payloads, [
            f"{injector.RANDOM_STRING}-control-0-1",
            "sleep-a", "sleep-b",
        ])
        self.assertEqual(len(results), 2)
        self.assertIs(results[0][1][0], results[1][1][0])

    def test_run_stops_after_first_positive_pair(self):
        injector = RecordingInjector([
            make_response(seconds=t) for t in (0.1, 2.6)
        ])
        results = list(TIME.run(
            {"payload": ["sleep-a"], "verify": [5]}, {}, {}, injector,
        ))
        self.assertEqual(injector.payloads, [
            f"{injector.RANDOM_STRING}-control-0-1", "sleep-a",
        ])
        responses = results[0][1]
        self.assertEqual(len(responses), 2)
        self.assertEqual(TIME.response_time(responses[0]), 0.1)
        self.assertTrue(TIME.check_if_vulnerable(responses, [5], injector))

    def test_read_timeout_at_half_delay_is_vulnerable_and_not_a_scan_error(self):
        from requests.exceptions import ReadTimeout

        class TimeoutInjector(RecordingInjector):
            timeout = 30

            def __init__(self):
                super().__init__([make_response(seconds=0.2)])
                self.scan_errors = []
                self.consecutive_request_errors = 3
                self.timeouts = []

            def run_payload_str_with_timeout(
                self,
                request_data,
                payload,
                timeout,
                log_group=None,
                log_payload=True,
            ):
                self.payloads.append(payload)
                self.timeouts.append(timeout)
                error = ReadTimeout("read timeout at timing threshold")
                error.ptinjector_request_dump = {
                    "request": "GET /?id=sleep(5) HTTP/1.1",
                    "response": "",
                }
                raise error

        injector = TimeoutInjector()
        with patch.object(TIME, "delay_steps", return_value=[5]):
            results = list(TIME.run(
                {"payload": ["sleep(PTINJECTORDELAY)"], "verify": [5]},
                {}, {}, injector,
            ))

        self.assertEqual(injector.timeouts, [(30, 2.5)])
        self.assertEqual(injector.consecutive_request_errors, 0)
        self.assertEqual(len(injector.scan_errors), 0)
        self.assertTrue(TIME.check_if_vulnerable(results[0][1], [5], injector))
        evidence = TIME.find_evidence(results[0][1], [5], injector)
        self.assertIn("request was closed", evidence["poc"])
        self.assertEqual(results[0][2]["request"], "GET /?id=sleep(5) HTTP/1.1")

    def test_time_cutoff_respects_a_lower_global_request_timeout(self):
        injector = RecordingInjector([
            make_response(seconds=0.1),
            make_response(seconds=0.2),
        ])
        injector.timeout = 1
        injector.run_payload_str_with_timeout = MagicMock()

        results = list(TIME.run(
            {"payload": ["sleep-a"], "verify": [5]}, {}, {}, injector,
        ))

        injector.run_payload_str_with_timeout.assert_not_called()
        self.assertFalse(TIME.check_if_vulnerable(results[0][1], [5], injector))

    def test_progressive_steps_use_one_control(self):
        injector = RecordingInjector([
            make_response(seconds=0.1) for _ in range(7)
        ])
        results = list(TIME.run(
            {"payload": ["sleep(PTINJECTORDELAY)"], "verify": [5]},
            {}, {}, injector,
        ))
        self.assertEqual(injector.payloads, [
            f"{injector.RANDOM_STRING}-control-0-0-1",
            "sleep(0.0001)", "sleep(0.001)", "sleep(0.01)",
            "sleep(0.1)", "sleep(1)", "sleep(5.0)",
        ])
        self.assertTrue(all(
            not TIME.check_if_vulnerable(responses, [5], injector)
            for _, responses, _ in results
        ))

    def test_run_rejects_a_response_below_half_delay(self):
        injector = RecordingInjector([
            make_response(seconds=0.1), make_response(seconds=2.59)
        ])
        results = list(TIME.run(
            {"payload": ["sleep-a"], "verify": [5]}, {}, {}, injector,
        ))

        self.assertEqual(len(injector.payloads), 2)
        self.assertFalse(TIME.check_if_vulnerable(results[0][1], [5], injector))
        self.assertIsNone(TIME.find_evidence(results[0][1], [5], injector))

    def test_run_refreshes_control_after_use_limit(self):
        count = TIME.CONTROL_MAX_USES + 1
        injector = RecordingInjector([
            make_response(seconds=0.1) for _ in range(count + 2)
        ])
        with patch.object(TIME, "monotonic", return_value=0):
            results = list(TIME.run(
                {"payload": ["sleep-a"] * count, "verify": [5]},
                {}, {}, injector,
            ))
        self.assertEqual(len(injector.payloads), count + 2)
        self.assertIs(results[0][1][0], results[-2][1][0])
        self.assertIsNot(results[0][1][0], results[-1][1][0])


    def test_half_delay_is_vulnerable(self):
        responses = [make_response(seconds=3.0), make_response(seconds=5.5)]
        self.assertTrue(TIME.check_if_vulnerable(responses, [5], None))

    def test_slow_baseline_does_not_cause_false_positive(self):
        responses = [make_response(seconds=5.0), make_response(seconds=7.49)]
        self.assertFalse(TIME.check_if_vulnerable(responses, [5], None))

    def test_changed_status_code_is_rejected(self):
        responses = [
            make_response(seconds=0.1),
            make_response(seconds=2.6, status_code=500),
        ]
        self.assertFalse(TIME.check_if_vulnerable(responses, [5], None))

    def test_server_error_responses_are_rejected(self):
        responses = [
            make_response(seconds=0.1, status_code=500),
            make_response(seconds=2.6, status_code=500),
        ]
        self.assertFalse(TIME.check_if_vulnerable(responses, [5], None))

    def test_invalid_verification_value_is_rejected(self):
        responses = [make_response(seconds=0.1) for _ in range(2)]
        with redirect_stdout(io.StringIO()):
            self.assertFalse(TIME.check_if_vulnerable(responses, [0], None))
            self.assertFalse(TIME.check_if_vulnerable(responses, ["invalid"], None))


class RegexVerifierTest(unittest.TestCase):

    def test_other_function_injection_signatures(self):
        from ptinjector.definitions._loader import DefinitionsLoader

        definition = DefinitionsLoader.read_definition_file(
            "function.json"
        )
        baseline = make_response(text="normal page")

        cases = {
            "python": (
                ["<class 'str'>", "<class 'int'>", "<class 'NoneType'>"],
                ["type", "<class>", "<class ''>"],
            ),
            "java": (
                ["Optional[hello]", "Optional.empty", "Optional[[1, 2]]"],
                ["Optional.emptyXYZ", "NotOptional[123]"],
            ),
            "dotnet": (
                ["String", "Int32", "Object", "Empty", "\n Boolean \t"],
                ["Error converting String", "<html>String</html>"],
            ),
            "asp": (
                ["String", "Integer", "Null", "Variant()", "\n Boolean \t"],
                ["Error converting String", "<html>String</html>",
                 "MyCustomClass"],
            ),
        }

        for technology, (positive, negative) in cases.items():
            payload = next(
                item for item in definition["payloads"]
                if technology in item.get("technologies", [])
            )
            verify = payload["verify"]

            for text in positive:
                with self.subTest(technology=technology, text=text):
                    response = make_response(text=text)
                    self.assertTrue(REGEX.check_if_vulnerable(
                        [baseline, response], verify, None
                    ))
                    self.assertFalse(REGEX.check_if_vulnerable(
                        [response, response], verify, None
                    ))

            for text in negative + payload["payload"]:
                with self.subTest(technology=technology, text=text):
                    self.assertFalse(REGEX.check_if_vulnerable(
                        [baseline, make_response(text=text)],
                        verify,
                        None,
                    ))

    def test_php_function_injection_signatures(self):
        from ptinjector.definitions._loader import DefinitionsLoader

        definition = DefinitionsLoader.read_definition_file(
            "function.json"
        )
        verify = definition["payloads"][0]["verify"]
        baseline = make_response(text="normal page")

        samples = [
            "bool(true)",
            "int(123)",
            "float(12.5)",
            'string(5) "hello"',
            "array(0) { }",
            "object(stdClass)#1 (0) { }",
            "NULL",
            "resource(5) of type (stream)",
        ]

        for sample in samples:
            with self.subTest(sample=sample):
                response = make_response(text=sample)
                self.assertTrue(REGEX.check_if_vulnerable(
                    [baseline, response], verify, None
                ))
                self.assertFalse(REGEX.check_if_vulnerable(
                    [response, response], verify, None
                ))

        self.assertFalse(REGEX.check_if_vulnerable(
            [baseline, make_response(text="action=var_dump")],
            verify,
            None,
        ))

    def test_run_reuses_original_response_across_payload_objects(self):
        baseline = make_response(text="normal")
        injector = RecordingInjector([make_response() for _ in range(3)])

        injector.initial_response = baseline
        injector.redirect_target_url = None
        injector.send_original_request = MagicMock(return_value=baseline)
        request_data = {"parameter": "q"}

        results = list(REGEX.run(
            {"payload": ["first", "second"]}, {}, request_data, injector,
        ))
        results.extend(REGEX.run(
            {"payload": ["third"]}, {}, request_data, injector,
        ))
        injector.send_original_request.assert_not_called()
        self.assertEqual(injector.payloads, ["first", "second", "third"])
        self.assertEqual(len(results), 3)
        self.assertTrue(all(responses[0] is baseline for _, responses, _ in results))


    def test_run_detects_error_in_redirect_response(self):
        baseline = make_response(text="normal")

        redirect_response = make_response(
            status_code=302,
            text="SQL syntax error",
            headers={"Location": "/final"},
        )
        final_response = make_response(text="normal")
        final_response.history = [redirect_response]


        injector = RecordingInjector([final_response])
        injector.initial_response = baseline
        injector.redirect_target_url = None

        results = list(REGEX.run(
            {"payload": ["'"]}, {}, {"parameter": "q"}, injector,
        ))

        self.assertEqual(len(results), 2)
        self.assertEqual(injector.payloads, ["'"])

        self.assertTrue(
            REGEX.check_if_vulnerable(
                results[0][1], ["SQL syntax"], injector
            )
        )

        self.assertFalse(
            REGEX.check_if_vulnerable(
                results[1][1], ["SQL syntax"], injector
            )
        )

    def test_run_reuses_initial_response_across_injection_points(self):

        baseline = make_response(text="normal")

        injector = RecordingInjector([
            make_response(text="SQL syntax error"),
            make_response(text="SQL syntax error"),
        ])
        injector.initial_response = baseline
        injector.redirect_target_url = None
        injector.send_original_request = MagicMock()
        
        findings = []

        for parameter in ("first", "second"):
            results = list(REGEX.run(
                {"payload": ["'"]}, {}, {"parameter": parameter}, injector,
            ))
            _, responses, _ = results[0]
            self.assertIs(responses[0], baseline)
            findings.append(REGEX.check_if_vulnerable(
                results[0][1], ["SQL syntax"], injector,
            ))

        injector.send_original_request.assert_not_called()
        self.assertEqual(injector.payloads, ["'", "'"])
        self.assertEqual(findings, [True, True])

    def test_new_pattern_after_payload_is_vulnerable(self):
        responses = [make_response(text="normal"), make_response(text="SQL syntax error")]
        self.assertTrue(REGEX.check_if_vulnerable(responses, ["SQL syntax"], None))

    def test_pattern_present_in_baseline_is_rejected(self):
        responses = [make_response(text="SQL syntax error"), make_response(text="SQL syntax error")]
        self.assertFalse(REGEX.check_if_vulnerable(responses, ["SQL syntax"], None))

    def test_invalid_pattern_is_rejected(self):
        responses = [make_response(text="normal"), make_response(text="anything")]
        self.assertFalse(REGEX.check_if_vulnerable(responses, ["[invalid"], None))


class StructuredInjectionDefinitionTest(unittest.TestCase):
    RANDOM = "12345678"

    def load_definition(self, name):
        from ptinjector.definitions._loader import DefinitionsLoader

        definition = DefinitionsLoader.read_definition_file(f"{name}.json")
        for payload_object in definition["payloads"]:
            payload_object["verify"] = [
                value.replace("[RANDOM_8]", self.RANDOM)
                for value in payload_object["verify"]
            ]
        return definition

    def assert_detected(self, definition, response_text):
        baseline = make_response(text="normal response")
        response = make_response(text=response_text)
        self.assertTrue(any(
            REGEX.check_if_vulnerable(
                [baseline, response], payload["verify"], None
            )
            for payload in definition["payloads"]
        ))

    def assert_not_detected(self, definition, response_text):
        baseline = make_response(text="normal response")
        response = make_response(text=response_text)
        self.assertFalse(any(
            REGEX.check_if_vulnerable(
                [baseline, response], payload["verify"], None
            )
            for payload in definition["payloads"]
        ))

    def test_json_definition_covers_string_and_numeric_breakout(self):
        definition = self.load_definition("json")
        self.assertEqual(definition["description"], "JSON injection")
        self.assertTrue(all(item["type"] == "REGEX" for item in definition["payloads"]))

        self.assert_detected(definition, '{"name": "Roman"ptinjector12345678}')
        self.assert_detected(definition, "{'name': ''ptinjector12345678}")
        self.assert_detected(definition, '{"id": foo12345678}')

        self.assert_not_detected(definition, '{"name": "Roman"}')
        self.assert_not_detected(definition, '{"name": "\\\"ptinjector12345678"}')
        self.assert_not_detected(definition, '{"id": "foo12345678"}')

    def test_xml_definition_requires_injected_tag_inside_element_text(self):
        definition = self.load_definition("xml")
        self.assertEqual(definition["description"], "XML injection")
        self.assertTrue(all(item["type"] == "REGEX" for item in definition["payloads"]))

        self.assert_detected(definition, "<name>Roman<ptinjector12345678>")
        self.assert_detected(definition, "<name>Roman</ptinjector12345678>")
        self.assert_detected(
            definition,
            "<name>Roman<ptinjector12345678>12345678</ptinjector12345678>",
        )
        self.assert_not_detected(definition, "<name>Roman</name>")


class HeaderVerifierTest(unittest.TestCase):

    def test_run_detects_header_without_control_request(self):
        response = make_response(
            status_code=302,
            headers={
                "Location": "http://www.example.com",
                "TH1234": "injected",
            },
        )
        injector = RecordingInjector([response])
        payload = "http://www.example.com%0D%0ATH1234:injected"

        results = list(HEADER.run(
            {"payload": [payload]}, {}, {"parameter": "q"}, injector,
        ))

        self.assertEqual(injector.payloads, [payload])
        self.assertEqual(len(results), 1)
        self.assertTrue(
            HEADER.check_if_vulnerable(
                results[0][1], ["TH1234:injected"], injector
            )
        )

    def test_header_verification(self):
        cases = [
            ("matching", {"TH1234": "injected"}, "", True),
            ("name_case", {"th1234": "injected"}, "", True),
            ("wrong_value", {"TH1234": "other"}, "", False),
            ("value_case", {"TH1234": "INJECTED"}, "", False),
            ("partial_name", {"X-TH1234": "injected"}, "", False),
            ("partial_value", {"TH1234": "injected-extra"}, "", False),
            ("missing_header", {}, "", False),
            ("body_only", {}, "TH1234:injected", False),
        ]

        for label, headers, body, expected in cases:
            with self.subTest(case=label):
                responses = [
                    make_response(headers=headers, text=body)
                ]
                self.assertEqual(
                    HEADER.check_if_vulnerable(
                        responses, ["TH1234:injected"], None
                    ),
                    expected,
                )


class HostHeaderVerifierTest(unittest.TestCase):
    def test_new_host_reflection_is_vulnerable(self):
        responses = [
            make_response(
                text="generated link: example.com",
                headers={"Content-Type": "text/html; charset=utf-8"},
            ),
            "example.com",
        ]
        self.assertTrue(HOST_HEADER.check_if_vulnerable(responses, [], None))

    def test_missing_host_reflection_is_rejected(self):
        responses = [

            make_response(text="<p>Normal page</p>", headers={"Content-Type": "text/html"}),
            "example.com",
        ]
        self.assertFalse(HOST_HEADER.check_if_vulnerable(responses, [], None))

    def test_run_does_not_mutate_original_headers(self):
        calls = []
        request_data = {"parameter": "id", "headers": {"Original": "value"}}

        class Injector:

            def run_payload_str(self, current_request_data, payload):
                calls.append((payload, dict(current_request_data["headers"])))
                return make_response(text=payload, headers={"Content-Type": "text/html"}), {
                    "request": payload,
                    "response": "",
                }

        list(HOST_HEADER.run({"payload": ["www.example.com"]}, {}, request_data, Injector()))

        self.assertEqual(request_data["headers"], {"Original": "value"})
        self.assertEqual(calls,[("www.example.com", {"Original": "value"})],)


class XssVerifierTest(unittest.TestCase):
    def test_markup_detection(self):
        marker = "foo1234567890"
        cases = [
            (HTML_TAG, f"<{marker}>test</{marker}>", True),
            (HTML_TAG, "<foo>existing</foo>", False),
            (HTML_TAG, f"&lt;{marker}&gt;test", False),
            (HTML_TAG, f"<!-- <{marker}>test</{marker}> -->", False),
            (HTML_ATTR, f'<div {marker}="test"></div>', True),
            (HTML_ATTR, '<div foo="existing"></div>', False),
            (HTML_ATTR, f'<div title="{marker}"></div>', False),
            (HTML_ATTR, f'<!-- <div {marker}="test"></div> -->', False),
        ]

        for module, html, expected in cases:
            with self.subTest(module=module.__name__, html=html):
                result = module.check_if_vulnerable(
                    [make_response(text=html)], [marker], None
                )
                self.assertEqual(result, expected)

    def test_modules_send_only_defined_payloads(self):
        for module in (HTML_TAG, HTML_ATTR):
            with self.subTest(module=module.__name__):
                injector = RecordingInjector([
                    make_response(),
                    make_response(),
                ])

                results = list(module.run(
                    {"payload": ["first", "second"]},
                    {},
                    {},
                    injector,
                ))

                self.assertEqual(injector.payloads, ["first", "second"])
                self.assertTrue(
                    all(len(responses) == 1 for _, responses, _ in results)
                )


class RedirectVerifierTest(unittest.TestCase):
    def test_new_exact_redirect_is_vulnerable(self):
        payload = "https://www.example.com"
        responses = [
            make_response(status_code=302, headers={"Location": payload}),
            payload,
        ]
        self.assertTrue(REDIRECT.check_if_vulnerable(responses, ["REDIRECT"], None))

    def test_non_redirect_response_is_rejected(self):
        payload = "https://www.example.com"
        responses = [

            make_response(status_code=200, headers={"Location": payload}),
            payload,
        ]
        self.assertFalse(REDIRECT.check_if_vulnerable(responses, ["REDIRECT"], None))

    def test_different_redirect_target_is_rejected(self):
        responses = [

            make_response(status_code=302, headers={"Location": "https://safe.example"}),
            "https://www.example.com",
        ]
        self.assertFalse(REDIRECT.check_if_vulnerable(responses, ["REDIRECT"], None))


class BooleanVerifierTest(unittest.TestCase):

    def test_static_wildcard_characters_are_not_a_finding(self):
        cases = [
            ("%", "<p>Progress: 100%</p>"),
            ("*", "<p>Required field *</p>"),
        ]

        for payload, text in cases:
            with self.subTest(payload=payload):
                comparison = {
                    "baseline": {"dynamic_models": []},
                    "true_response": make_response(text=text),
                    "false_response": make_response(text=text),
                    "true_payload": "0123456789",
                    "false_payload": payload,
                }

                self.assertFalse(
                    BOOLEAN.check_if_vulnerable(
                        comparison, [], None
                    )
                )

    def test_evidence_reuses_cleaned_responses(self):
        comparison = {
            "baseline": {
                "dynamic_models": [
                    BOOLEAN.find_dynamic_regions(
                        "<p>result</p><nonce>100</nonce>",
                        "<p>result</p><nonce>200</nonce>",
                    ),
                ],
            },
            "true_response": make_response(
                text="<p>found</p><nonce>300</nonce>",
            ),
            "false_response": make_response(
                text="<p>empty</p><nonce>400</nonce>",
            ),
            "true_payload": "",
            "false_payload": "",
        }

        # Důkazy vypočítané samostatně slouží jako reference.
        expected = BOOLEAN.find_boolean_evidence(dict(comparison))

        with patch.object(
            BOOLEAN,
            "remove_dynamic_content",
            wraps=BOOLEAN.remove_dynamic_content,
        ) as clean:
            self.assertTrue(
                BOOLEAN.check_if_vulnerable(comparison, [], None)
            )
            self.assertEqual(clean.call_count, 2)

            actual = BOOLEAN.find_boolean_evidence(comparison)

            self.assertEqual(clean.call_count, 2)

        self.assertEqual(actual, expected)
        self.assertTrue(actual["true"])
        self.assertTrue(actual["false"])

    def test_dynamic_content_does_not_hide_real_difference(self):
        model = BOOLEAN.find_dynamic_regions(
            "<p>result</p><nonce>100</nonce>",
            "<p>result</p><nonce>200</nonce>",
        )

        for false_result, expected in [
            ("found", False),
            ("empty", True),
        ]:
            with self.subTest(false_result=false_result):
                comparison = {
                    "baseline": {"dynamic_models": [model]},
                    "true_response": make_response(
                        text="<p>found</p><nonce>300</nonce>",
                    ),
                    "false_response": make_response(
                        text=f"<p>{false_result}</p><nonce>400</nonce>",
                    ),
                    "true_payload": "",
                    "false_payload": "",
                }

                self.assertEqual(
                    BOOLEAN.check_if_vulnerable(comparison, [], None),
                    expected,
                )

        
    def test_identical_baseline_skips_diff(self):
        text = "<div>Stejný obsah</div>" * 300

        with patch.object(BOOLEAN, "SequenceMatcher") as matcher:
            model = BOOLEAN.find_dynamic_regions(text, text)

        self.assertEqual(model["reference"], BOOLEAN.split_content(text))
        self.assertEqual(model["regions"], [])
        matcher.assert_not_called()

    def test_changed_baseline_still_finds_dynamic_region(self):
        first = "<p>Token: AAA</p>"
        second = "<p>Token: BBB</p>"

        model = BOOLEAN.find_dynamic_regions(first, second)
        token_index = model["reference"].index("AAA")

        self.assertEqual(
            model["regions"],
            [(token_index, token_index + 1)],
        )


    def test_json_content_type_with_charset_is_parsed(self):
        response = make_response(
            text='{"result": "five"}',
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
        self.assertEqual(BOOLEAN.tagset(response), {"result: five"})

    def test_missing_or_malformed_content_type_falls_back_to_raw_content(self):
        missing_header = make_response(content=b"raw response")
        malformed_json = make_response(
            text="not-json",
            content=b"not-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(BOOLEAN.tagset(missing_header), {b"raw response"})
        self.assertEqual(BOOLEAN.tagset(malformed_json), {b"not-json"})

    def test_equivalent_expression_responses_are_detected(self):
        responses = [
            make_response(content=b"false"),
            make_response(content=b"one"),
            make_response(content=b"unique"),
            make_response(content=b"same"),
            make_response(content=b"same"),
        ]
        self.assertTrue(BOOLEAN.equivalence_check(responses, []))

    def test_distinct_expression_responses_are_rejected(self):
        responses = [
            make_response(content=b"false"),
            make_response(content=b"one"),
            make_response(content=b"three"),
            make_response(content=b"four"),
            make_response(content=b"five"),
        ]
        self.assertFalse(BOOLEAN.equivalence_check(responses, []))

    def test_increasing_limit_requires_successful_responses(self):
        responses = [
            make_response(text="one", status_code=200),
            make_response(text="one\ntwo", status_code=500),
        ]
        self.assertFalse(BOOLEAN.increasing_limit_check(responses, []))


class RequestVerifierTest(unittest.TestCase):
    def test_confirmed_callback_is_vulnerable(self):
        response = SimpleNamespace(status_code=200, json=lambda: {"msg": "true"})
        self.assertTrue(REQUEST.check_if_vulnerable([response], [], None))

    def test_missing_or_invalid_callback_is_rejected(self):
        missing = SimpleNamespace(status_code=200, json=lambda: {"msg": "false"})
        invalid = SimpleNamespace(status_code=200, json=lambda: {"invalid": True})
        error = SimpleNamespace(status_code=503, json=lambda: {"msg": "true"})
        self.assertFalse(REQUEST.check_if_vulnerable([missing], [], None))
        self.assertFalse(REQUEST.check_if_vulnerable([invalid], [], None))
        self.assertFalse(REQUEST.check_if_vulnerable([error], [], None))

    @patch("ptinjector.modules.REQUEST.requests.get")
    def test_run_queries_verification_url_after_target_payload(self, get):
        verification_response = SimpleNamespace(status_code=200, json=lambda: {"msg": "true"})
        get.return_value = verification_response

        injector = SimpleNamespace(
            VERIFICATION_URL="https://callback.example/verify/code",
            proxy={"http": "http://proxy", "https": "http://proxy"},
            timeout=30,
            run_payload_str=lambda request_data, payload: (
                make_response(text="target response"),
                {"request": payload, "response": "target response"},
            ),
        )

        results = list(REQUEST.run(
            {
                "payload": ["callback-payload"],
                "verification_urls": ["https://callback.example/verify/unique-code"],
            },
            {},
            {"parameter": "url"},
            injector,
        ))

        get.assert_called_once_with(
            "https://callback.example/verify/unique-code",
            proxies=injector.proxy,
            verify=False,
            timeout=5,
        )
        self.assertIs(results[0][1][0], verification_response)

    @patch("ptinjector.modules.REQUEST.time.sleep")
    @patch("ptinjector.modules.REQUEST.requests.get")
    def test_run_polls_until_delayed_callback_arrives(self, get, sleep):
        missing = SimpleNamespace(status_code=200, json=lambda: {"msg": "false"})
        confirmed = SimpleNamespace(status_code=200, json=lambda: {"msg": "true"})
        get.side_effect = [missing, missing, confirmed]
        injector = SimpleNamespace(
            VERIFICATION_URL="https://callback.example/verify/fallback",
            proxy={"http": None, "https": None},
            timeout=90,
            run_payload_str=lambda request_data, payload: (
                make_response(),
                {"request": payload, "response": ""},
            ),
        )

        results = list(REQUEST.run(
            {
                "payload": ["callback-payload"],
                "verification_urls": ["https://callback.example/verify/unique-code"],
            },
            {},
            {"parameter": "url"},
            injector,
        ))

        self.assertEqual(get.call_count, 3)
        self.assertEqual(sleep.call_count, 2)
        self.assertTrue(REQUEST.check_if_vulnerable(results[0][1], [], injector))

    @patch("ptinjector.modules.REQUEST.requests.get")
    def test_unreachable_verifier_does_not_crash_scan(self, get):
        get.side_effect = REQUEST.requests.exceptions.ConnectionError("offline")
        record_request_error = MagicMock()
        injector = SimpleNamespace(
            VERIFICATION_URL="https://callback.example/verify/code",
            proxy={"http": None, "https": None},
            timeout=90,
            run_payload_str=lambda request_data, payload: (
                make_response(),
                {"request": payload, "response": ""},
            ),
            record_request_error=record_request_error,
        )

        results = list(REQUEST.run(
            {"payload": ["callback-payload"]},
            {},
            {"parameter": "url"},
            injector,
        ))

        self.assertEqual(results[0][1], [])
        self.assertFalse(REQUEST.check_if_vulnerable(results[0][1], [], injector))
        record_request_error.assert_called_once()

    def test_ssrf_payloads_receive_unique_verification_urls(self):
        from ptinjector.definitions._loader import DefinitionsLoader

        args = SimpleNamespace(
            json=True,
            verification_url="https://callback.example",
            technology=set(),
            tests=["ssrf"],
            request_file=None,
            url="https://target.example/?url=value",
        )
        payload_objects = DefinitionsLoader(args, "1234567890").load_definitions()["ssrf"]["payloads"]
        callback_pairs = [
            (payload, verification_url)
            for payload_object in payload_objects
            for payload, verification_url in zip(
                payload_object["payload"], payload_object["verification_urls"]
            )
        ]

        self.assertEqual(len(callback_pairs), 2)
        self.assertEqual(len({url for _, url in callback_pairs}), 2)
        for payload, verification_url in callback_pairs:
            callback_code = verification_url.rsplit("/", 1)[1]
            self.assertIn(f"/save/{callback_code}", payload)

    def test_local_server_base_url_is_exposed_to_definition_loader(self):
        from ptinjector.ptinjector import PtInjector

        injector = object.__new__(PtInjector)
        injector.RANDOM_STRING = "1234567890"
        injector.get_local_ip = lambda: "127.0.0.1"
        injector.start_local_server = lambda host, port: None
        args = SimpleNamespace(start_local_server="5000", verification_url=None)

        verification_url, _ = injector.setup_verification_url(args)

        self.assertEqual(args.verification_url, "http://127.0.0.1:5000")
        self.assertEqual(verification_url, "http://127.0.0.1:5000/verify/1234567890")


class CallbackServerTest(unittest.TestCase):
    def test_callback_code_can_only_be_verified_once(self):
        from ptinjector.server.app import MyAPI

        with tempfile.TemporaryDirectory() as config_path:
            api = MyAPI(None, 0, config_path=config_path, start_scheduler=False)
            client = api.app.test_client()

            self.assertEqual(client.get("/save/unique-code").status_code, 200)
            self.assertEqual(client.get("/verify/unique-code").get_json(), {"msg": "true"})
            self.assertEqual(client.get("/verify/unique-code").get_json(), {"msg": "false"})

    @patch("ptinjector.ptinjector.atexit.register")
    @patch("ptinjector.ptinjector.socket.create_connection")
    @patch("ptinjector.ptinjector.subprocess.Popen")
    def test_local_server_is_stopped_after_successful_start(self, popen, create_connection, register):
        from ptinjector.ptinjector import PtInjector

        process = popen.return_value
        process.poll.return_value = None
        create_connection.return_value = MagicMock()
        injector = object.__new__(PtInjector)
        injector.local_server_process = None

        self.assertIs(injector.start_local_server("127.0.0.1", "5000"), process)
        injector.stop_local_server()

        register.assert_called_once()
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=3)
        self.assertIsNone(injector.local_server_process)

    @patch("ptinjector.ptinjector.time.monotonic", side_effect=[0, 6])
    @patch("ptinjector.ptinjector.subprocess.Popen")
    def test_local_server_startup_has_a_deadline(self, popen, monotonic):
        from ptinjector.ptinjector import PtInjector

        process = popen.return_value
        injector = object.__new__(PtInjector)
        injector.local_server_process = None

        with self.assertRaisesRegex(RuntimeError, "did not start"):
            injector.start_local_server("127.0.0.1", "5000")

        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=3)


class RequestPreparationTest(unittest.TestCase):
    def test_cookie_user_agent_and_header_values_are_prepared(self):
        from ptinjector.ptinjector import headers_cookies_prepare

        args = SimpleNamespace(
            cookie=[["PHPSESSID=abc", "language=en"]],
            user_agent="Custom Agent",
            data=None,
            headers=[["Authorization: Bearer abc:def"]],
        )

        headers = headers_cookies_prepare(args)

        self.assertEqual(headers["Cookie"], "PHPSESSID=abc;language=en")
        self.assertEqual(headers["User-Agent"], "Custom Agent")
        self.assertEqual(headers["Authorization"], "Bearer abc:def")

    @patch("ptinjector.ptinjector.ptmisclib.load_url_from_web_or_temp")
    def test_cookie_header_is_sent_raw_without_ptlibs_cookie_parsing(self, load_url):
        from ptinjector.ptinjector import PtInjector

        load_url.return_value = (SimpleNamespace(url="http://example.test/"), "")
        injector = object.__new__(PtInjector)
        injector.proxy = {"http": None, "https": None}
        injector.timeout = 5

        headers = {"Cookie": "PHPSESSID={{*}}"}
        injector._send_payload_request(
            "http://example.test/", "GET", headers, "", redirects=False
        )

        self.assertEqual(load_url.call_args.kwargs["cookies"], {})
        self.assertIs(load_url.call_args.kwargs["headers"], headers)

    def test_parse_args_resolves_request_file_from_working_directory(self):
        from ptinjector import ptinjector as core

        core.SCRIPTNAME = "ptinjector"
        argv = [
            "ptinjector",
            "--request-file", "fixtures/request.txt",
            "--user-agent", "Custom Agent",
            "--verify-url", "https://callback.example",
            "--timeout", "15",
            "--headers", "Authorization: Bearer abc:def",
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            request_path = os.path.join(temp_dir, "request.txt")

            with open(request_path, "w") as file:
                file.write("GET /?login=test HTTP/1.1\nHost: example.test\n\n")

            argv[2] = os.path.relpath(request_path)

            with patch.object(sys, "argv", argv), patch.object(core.ptprinthelper, "print_banner"):
                args = core.parse_args()

        self.assertEqual(args.request_file, os.path.abspath(argv[2]))
        self.assertEqual(args.user_agent, "Custom Agent")
        self.assertEqual(args.verification_url, "https://callback.example")
        self.assertEqual(args.timeout, 15)
        self.assertEqual(args.headers, [["Authorization: Bearer abc:def"]])


class ErrorHandlingTest(unittest.TestCase):
    def make_injector(self):
        from ptinjector.ptinjector import PtInjector
        from ptlibs import ptjsonlib

        injector = object.__new__(PtInjector)
        injector.use_json = True
        injector.ptjsonlib = ptjsonlib.PtJsonLib()
        injector.scan_errors = []
        injector.payload_log = []

        injector.abort_scan = False
        injector.consecutive_request_errors = 0
        injector.send_initial_request = MagicMock(return_value=make_response())
        injector.prepare_initial_redirect = MagicMock()

        return injector

    def test_three_consecutive_request_errors_trigger_circuit_breaker(self):
        injector = self.make_injector()

        for attempt in range(3):
            injector.record_request_error(
                REQUEST.requests.exceptions.ConnectionError(f"offline-{attempt}"),
                context="test target",
            )

        self.assertTrue(injector.abort_scan)
        self.assertEqual(len(injector.scan_errors), 3)

    def test_scan_continues_after_recoverable_payload_error_and_marks_result_incomplete(self):
        injector = self.make_injector()
        injector.LOADED_DEFINITIONS = {
            "test": {
                "description": "Test vulnerability",
                "payloads": [{"type": "REGEX", "payload":["first"]}, {"type": "REGEX", "payload": ["second"]}],
            }
        }
        injector.is_valid_request = MagicMock()
        injector.generate_request_data = MagicMock(return_value=[{"parameter": "id"}])
        injector.run_payload_object = MagicMock(side_effect=[
            REQUEST.requests.exceptions.ConnectionError("temporary failure"),
            ([], []),
        ])
        injector.print_results = MagicMock()
        args = SimpleNamespace(technology=set())

        with redirect_stdout(io.StringIO()):
            completed = injector.run(args)

        self.assertFalse(completed)
        self.assertEqual(injector.run_payload_object.call_count, 2)
        injector.print_results.assert_called_once_with(
            parameter="id",
            confirmed_payloads=[],
            sent_payloads=[],
            vulnerability_name="test",
            vulnerability_description="Test vulnerability",
            incomplete=True,
        )
        properties = injector.ptjsonlib.json_object["results"]["properties"]
        self.assertTrue(properties["incomplete"])
        self.assertEqual(len(properties["requestErrors"]), 1)

    def test_scan_prints_test_and_parameter_before_sending_payloads(self):
        injector = self.make_injector()
        injector.use_json = False
        injector.LOADED_DEFINITIONS = {
            "test": {
                "description": "Test vulnerability",
                "payloads": [{"type": "REGEX", "payload": ["test"]}],
            }
        }
        injector.is_valid_request = MagicMock()
        injector.generate_request_data = MagicMock(return_value=[{"parameter": "id"}])
        injector.print_results = MagicMock()
        injector.args = SimpleNamespace(verbose=False)
        events = []

        def record_payload(*args, **kwargs):
            events.append("payload")
            return [], []

        injector.run_payload_object = record_payload
        args = SimpleNamespace(technology=set())

        with patch.object(ptprinthelper, "ptprint") as print_mock:
            print_mock.side_effect = lambda message, *args, **kwargs: events.append(message)
            injector.run(args)

        self.assertLess(events.index("Test vulnerability"), events.index("payload"))
        parameter_event = next(
            event for event in events if isinstance(event, str) and event.startswith("Testing parameter:")
        )
        self.assertLess(
            events.index(parameter_event),
            events.index("Test vulnerability"),
        )


class PayloadGeneratorTest(unittest.TestCase):
    def test_numeric_markers_match_arithmetic_results(self):
        import random
        import re
        from urllib.parse import unquote
        from ptinjector import ptinjector as core

        argv = [
            "ptinjector", "-u", "http://127.0.0.1/?q=1",
            "-ts", "sqli_union", "oscommand", "-j",
        ]
        with (
            patch.object(sys, "argv", argv),
            patch.object(core, "SCRIPTNAME", "ptinjector", create=True),
            patch.object(core, "random", random.Random(2)),
        ):
            injector = core.PtInjector(core.parse_args())

        self.assertRegex(injector.RANDOM_STRING, r"^[0-9]{10}$")
        for name, definition in injector.LOADED_DEFINITIONS.items():
            with self.subTest(definition=name):
                payload = definition["payloads"][0]
                expression = re.search(r"(\d+)\s*\*\s*10", unquote(payload["payload"][0]))
                self.assertIsNotNone(expression)
                response = make_response(text=str(int(expression[1]) * 10))
                self.assertTrue(REGEX.check_if_vulnerable(
                    [make_response(text="normal page"), response],
                    payload["verify"],
                    injector,
                ))

    def test_mysql_time_operators_are_separated_from_sleep(self):
        import json
        import re
        from pathlib import Path
        from urllib.parse import unquote

        path = Path(__file__).parents[1] / "ptinjector/definitions/sqli_time.json"
        definition = json.loads(path.read_text())
        self.assertTrue(all(
            item["verify"] == [5] for item in definition["payloads"]
        ))
        mysql = next(
            item for item in definition["payloads"]
            if "mysql" in item.get("technologies", [])
        )
        payloads = [
            TIME.render_payload(unquote(payload), 5.0)
            for item in payloadgenerator.prepare_templates([mysql])
            for payload in item["payload"]
        ]
        self.assertIn("' and sleep(5.0)='#", payloads)
        self.assertFalse(any(
            re.search(r"(?:and|or)sleep\(", payload, re.IGNORECASE)
            for payload in payloads
        ))

    def test_generated_payload_objects_are_distinct_and_reusable(self):
        template = {
            "payload": ["value"],
            "verify": ["marker"],
            "type": "REGEX",
            "tags": ["payload_template"],
            "vars": {"value": ["first", "second"]},
        }

        payloads = list(payloadgenerator.prepare_templates([template]))
        first_pass = [payload["payload"] for payload in payloads]
        second_pass = [payload["payload"] for payload in payloads]

        self.assertEqual(first_pass, [["first"], ["second"]])
        self.assertEqual(second_pass, first_pass)
        self.assertEqual(len({id(payload) for payload in payloads}), len(payloads))

    def test_template_expansion_preserves_callback_metadata(self):
        template = {
            "payload": ["value"],
            "verify": ["marker"],
            "verification_urls": ["https://callback.example/verify/code"],
            "type": "REQUEST",
            "tags": ["payload_template"],
            "vars": {"value": ["first"]},
        }

        payload = next(payloadgenerator.prepare_templates([template]))

        self.assertEqual(payload["verification_urls"], template["verification_urls"])

    def test_template_expansion_evenly_limits_large_variant_sets(self):
        template = {
            "payload": ["value", "'prefix-' value"],
            "verify": ["marker"],
            "type": "REGEX",
            "tags": ["payload_template"],
            "max_variants": 3,
            "vars": {"value": [str(value) for value in range(100)]},
        }

        payloads = list(payloadgenerator.prepare_templates([template]))

        self.assertEqual(
            [payload["payload"] for payload in payloads],
            [["0", "prefix-0"], ["49", "prefix-49"], ["99", "prefix-99"]],
        )
        self.assertTrue(all("max_variants" not in payload for payload in payloads))

    def test_command_injection_templates_have_a_bounded_scan_size(self):
        import json
        from pathlib import Path

        definition_path = (
            Path(__file__).parents[1]
            / "ptinjector"
            / "definitions"
            / "oscommand.json"
        )
        definition = json.loads(definition_path.read_text())

        payloads = list(payloadgenerator.prepare_templates(definition["payloads"]))

        self.assertLessEqual(len(payloads), 200)
        self.assertLessEqual(sum(len(payload["payload"]) for payload in payloads), 350)
        self.assertEqual({payload["type"] for payload in payloads}, {"REGEX", "TIME"})


if __name__ == "__main__":
    unittest.main()
