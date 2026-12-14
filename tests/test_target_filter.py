import unittest

from ptinjector.ptinjector import PtInjector, INJECTION_MARKER


class TargetFilterTest(unittest.TestCase):
    def setUp(self):
        self.injector = object.__new__(PtInjector)
        self.injector.PLACEHOLDER_SYMBOL = INJECTION_MARKER
        self.definition = {"target": {"header": ["Host"]}}

    def test_other_header_is_rejected(self):
        request_data = {
            "headers": {
                "Host": "example.invalid",
                "User-Agent": INJECTION_MARKER,
            }
        }

        self.assertFalse(
            self.injector.is_target_allowed(
                self.definition, request_data
            )
        )

    def test_query_parameter_is_rejected(self):
        request_data = {
            "url": f"http://example.invalid/?query={INJECTION_MARKER}",
            "headers": {"Host": "example.invalid"},
        }

        self.assertFalse(
            self.injector.is_target_allowed(
                self.definition, request_data
            )
        )

    def test_definition_without_target_allows_query_parameter(self):
        request_data = {
            "url": f"http://example.invalid/?query={INJECTION_MARKER}",
            "headers": {"Host": "example.invalid"},
        }

        self.assertTrue(
            self.injector.is_target_allowed(
                {}, request_data
            )
        )