import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from ptinjector import ptinjector as core
from ptinjector.definitions._loader import DefinitionsLoader


class RedirectTarget(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond(urlsplit(self.path).query)

    def do_POST(self):
        self.respond(self.rfile.read(int(self.headers['Content-Length'])).decode())

    def respond(self, query):
        self.server.paths.append(self.path)
        if urlsplit(self.path).path == '/redirect':
            self.send_response(302)
            self.send_header('Location', parse_qs(query)['next'][0])
            body = b'redirect body'
        else:
            self.send_response(200)
            body = b'final-marker'
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class RedirectPolicyTest(unittest.TestCase):



    def setUp(self):
        self.server = HTTPServer(('127.0.0.1', 0), RedirectTarget)
        self.server.paths = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f'http://127.0.0.1:{self.server.server_port}'

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()

    def make_injector(self, post=False, test_name="openredirect"):
        argv = ['ptinjector', '-u', self.base_url + '/redirect',
                '-P', 'next', '-ts', test_name , '-j']
        if post:
            argv.extend(['--data', 'next=/original'])
        else:
            argv[2] += '?next=/original'
        core.SCRIPTNAME = 'ptinjector'
        with patch.object(sys, 'argv', argv), redirect_stdout(io.StringIO()):
            args = core.parse_args()
            injector = core.PtInjector(args)
        return injector, args

    def run_scan(self, injector, args):
        with redirect_stdout(io.StringIO()) as output:
            self.assertTrue(injector.run(args))
        return json.loads(output.getvalue())['results']['vulnerabilities']



    def test_crlf_does_not_send_control_or_follow_redirects(self):
        for post in (False, True):
            with self.subTest(post=post):
                self.server.paths.clear()
                injector, args = self.make_injector(
                    post=post, test_name="crlf"
                )

                definition = injector.LOADED_DEFINITIONS["crlf"]
                self.assertIs(definition["redirect"], False)

                payload_object = definition["payloads"][0]
                expected_header = payload_object["verify"][0]
                name, value = expected_header.split(":", 1)

                payload_object["payload"] = [
                    self.base_url + "/destination%0D%0A" + expected_header
                ]

                vulnerabilities = self.run_scan(injector, args)

                self.assertEqual(len(self.server.paths), 2)
                self.assertTrue(all(
                    urlsplit(path).path == "/redirect"
                    for path in self.server.paths
                ))
                self.assertEqual(len(vulnerabilities), 1)
                self.assertIn(
                    f"**{name}: {value}**",
                    vulnerabilities[0]["vulnResponse"],
                )

    def test_openredirect_does_not_send_control_or_follow_redirects(self):
        for post in (False, True):
            with self.subTest(post=post):
                self.server.paths.clear()
                injector, args = self.make_injector(post)
                definition = injector.LOADED_DEFINITIONS['openredirect']
                self.assertIs(definition['redirect'], False)
                payload = self.base_url + '/destination'
                definition['payloads'][0]['payload'] = [payload]
                vulnerabilities = self.run_scan(injector, args)
                self.assertEqual(len(self.server.paths), 2)  # Initial request and payload.
                self.assertTrue(all(path.startswith('/redirect') for path in self.server.paths))
                self.assertEqual(len(vulnerabilities), 1)
                self.assertIn('**Location: ' + payload + '**', vulnerabilities[0]['vulnResponse'])
                self.assertNotIn('redirect body', vulnerabilities[0]['vulnResponse'])

    def test_policy_applies_to_other_modules_and_defaults_to_following(self):
        injector, args = self.make_injector()
        # Running consecutive definitions also checks that false does not leak into the next test.
        injector.LOADED_DEFINITIONS = {}
        for name, options in [('disabled', {'redirect': False}),
                              ('enabled', {'redirect': True}), ('default', {})]:
            injector.LOADED_DEFINITIONS[name] = {
                'description': name, 'vulnerability': name, **options,
                'payloads': [{'type': 'REGEX', 'verify': ['final-marker'],
                              'payload': [self.base_url + '/destination']}],
            }
        vulnerabilities = self.run_scan(injector, args)
        self.assertEqual([item['vulnCode'] for item in vulnerabilities], ['enabled', 'default'])
        self.assertEqual(self.server.paths.count('/destination'), 2)
        self.assertEqual(len(self.server.paths), 6)

    def test_disabled_policy_preserves_original_endpoint(self):
        injector, args = self.make_injector()
        injector.initial_url = args.url
        injector.redirect_target_url = self.base_url + '/redirect/?next=/original'
        direct, = injector.generate_request_data(args, redirect=False)
        redirected, = injector.generate_request_data(args)
        self.assertEqual(urlsplit(direct['url']).path, '/redirect')
        self.assertEqual(urlsplit(redirected['url']).path, '/redirect/')


class RedirectDefinitionValidationTest(unittest.TestCase):
    def test_redirect_must_be_a_boolean_when_present(self):
        loader = object.__new__(DefinitionsLoader)
        for options, expected in [({}, True), ({'redirect': True}, True),
                                  ({'redirect': False}, True), ({'redirect': 'false'}, False),
                                  ({'redirect': None}, False), ({'redirect': 0}, False)]:
            with self.subTest(options=options):
                definition = {'description': 'test', 'payloads': [], **options}
                self.assertEqual(loader.validate_json_structure_and_values(definition, 'test.json'), expected)


if __name__ == '__main__':
    unittest.main()
