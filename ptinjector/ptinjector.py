#!/usr/bin/python3
"""
    Copyright (c) 2024 Penterep Security s.r.o.

    ptinjector is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    ptinjector is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with ptinjector.  If not, see <https://www.gnu.org/licenses/>.
"""

import argparse
import atexit
from contextlib import closing
import base64
from http.cookies import CookieError
from urllib.parse import urljoin, urlsplit
import random
import re
import os
import json
import sys; sys.path.append(__file__.rsplit("/", 1)[0])
import subprocess
import socket
import time
import urllib
from ptinjector.response_utils import (
    get_response_chain,
    make_evidence_response,
    format_request_dump,
)
from typing import Tuple, List
import importlib
import requests
from bs4 import BeautifulSoup
from ptlibs import ptprinthelper, ptmisclib, ptjsonlib, ptnethelper, ptcharsethelper
from request_parser import InjectionRequestParser

from _version import __version__
from definitions._loader import DefinitionsLoader

MAX_CONSECUTIVE_REQUEST_ERRORS = 3
INJECTION_MARKER = "{{*}}"

def headers_cookies_prepare(args):
    headers_dict = dict()
    if args.cookie:
        headers_dict["Cookie"] = ";".join(cookie for cookie_group in args.cookie for cookie in cookie_group)

    if args.user_agent:
        headers_dict["User-Agent"] = args.user_agent

    if args.data:
        headers_dict["Content-Type"] = "application/x-www-form-urlencoded"

    if args.headers is None:
        return headers_dict

    for header_lst in args.headers:
        for header in header_lst:
            header_name, header_value = map(str.strip, header.split(":", 1))
            headers_dict[header_name] = header_value
    return headers_dict


def cookies_argument_for_headers(headers):
    """Keep the raw Cookie header out of ptlibs' SimpleCookie parser.

    Request headers can contain an injection marker (or a payload which is
    intentionally not a valid cookie value). ptlibs converts a Cookie header
    to a cookie dictionary when ``cookies`` is omitted, which makes header
    injection fail before the request is sent. Passing an explicit empty
    cookie mapping tells ptlibs/requests that the raw header is already
    prepared and must be sent unchanged.
    """
    if any(name.casefold() == "cookie" for name in (headers or {})):
        return {}
    return None





def header_pair(value):
    """Validate a header while allowing colons in its value."""
    header_name, separator, _ = value.partition(":")
    if not separator or not header_name.strip():
        raise argparse.ArgumentTypeError("Header must use the 'Name: Value' format")
    return value
def normalize_cli_markers(value, input_marker):
    if value is None: 
        return None

    parts = value.split(INJECTION_MARKER)
    result = []

    for part in parts:
        changed_part = part.replace(input_marker, INJECTION_MARKER)
        result.append(changed_part)
        
    return INJECTION_MARKER.join(result) 


def read_request_input(value):
    raw_request = read_request_bytes(value)
    headers, body = split_request_bytes(raw_request)

    headers_text = headers.decode("utf-8", errors="surrogateescape")
    headers_text = headers_text.replace("\r\n", "\n")

    body_text = body.decode("utf-8", errors="surrogateescape")

    return headers_text + "\n\n" + body_text




    

def split_request_bytes(raw_request):
    parts = re.split(rb"\r?\n\r?\n", raw_request, maxsplit=1)

    if len(parts) == 2:
        return parts[0], parts[1]

    headers = raw_request.rstrip(b"\r\n")

    for line in headers.split(b"\n")[1:]:
        name, separator, value = line.partition(b":")

        if not separator or not re.fullmatch(
            rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name
        ):
            raise ValueError("Missing blank line after HTTP headers")

        name = name.lower()

        if name == b"transfer-encoding":
            raise ValueError(
                "Missing header/body separator for Transfer-Encoding"
            )

        if name == b"content-length":
            length = value.strip()
            if not length.isdigit() or int(length) != 0:
                raise ValueError(
                    "Missing header/body separator for Content-Length"
                )

    return headers, b""

def read_request_bytes(value):
    request_path = os.path.expanduser(value)
    if os.path.isfile(request_path):
        with open(request_path, "rb") as file:
            return file.read()
    else:
        return base64.b64decode(value, validate=True)

def get_redirect_target(original_url, response):
    redirect_codes = {301,302, 303, 307, 308}

    if response.status_code not in redirect_codes:
        return None

    location = response.headers.get("Location")

    if not location:
        return None

    target_url = urljoin(original_url, location)

    return target_url

def is_allowed_redirect(original_url, target_url):
    if not target_url: 
        return False

    default_ports={"http": 80, "https": 443}


    try: 
        old = urlsplit(original_url)
        new = urlsplit(target_url)

        old_port = old.port
        new_port = new.port
    except ValueError:
        return False 

    if old.scheme not in default_ports or new.scheme not in default_ports:
        return False


    if not old.hostname or old.hostname != new.hostname:
        return False

    if (old.username, old.password) != (new.username, new.password):
        return False

    if old.query != new.query or old.fragment != new.fragment:
        return False

    https_upgrade = old.scheme == "http" and new.scheme == "https"

    if old.scheme != new.scheme and not https_upgrade:
        return False

    if old_port is None:
        old_port = default_ports[old.scheme]

    if new_port is None:
        new_port = default_ports[new.scheme]

    standard_upgrade = https_upgrade and old_port == 80 and new_port == 443

    if old_port != new_port and not standard_upgrade:
        return False

    old_path = old.path or "/"
    new_path = new.path or "/"

    slash_added = not old_path.endswith("/") and new_path == old_path + "/"

    if old_path != new_path and not slash_added:
        return False

    return https_upgrade or slash_added




class PtInjector:
    def __init__(self, args):
        self.ptjsonlib: object                              = ptjsonlib.PtJsonLib()
        self.use_json: bool                                 = args.json
        self.http_headers                                   = headers_cookies_prepare(args)
        self.proxy: dict                                    = {"http": args.proxy, "https": args.proxy}
        self.parameter: str                                 = args.parameter
        self.keep_testing                                   = args.keep_testing
        self.PLACEHOLDER_SYMBOL: str                        = args.placeholder
        # Arithmetic payloads must not lose leading digits when evaluated.
        self.RANDOM_STRING: str = random.choice("123456789") + ''.join(
            random.choice(ptcharsethelper.get_charset(["numbers"])) for _ in range(9)
        )
        self.local_server_process                          = None
        self.scan_errors                                   = []
        self.consecutive_request_errors                    = 0
        self.abort_scan                                    = False
        self.VERIFICATION_URL, self.BASE64_VERIFICATION_URL = self.setup_verification_url(args)
        self.PLACEHOLDER_EXISTS: bool                       = self.check_if_placeholder_exists(args)
        self.URL_PLACEHOLDER_INDEX: int                     = -1
        self.LOADED_DEFINITIONS: dict                       = self.load_definitions(args, random_string=self.RANDOM_STRING)
        self.request_parser: object                         = InjectionRequestParser(ptjsonlib=self.ptjsonlib, use_json=self.use_json, placeholder=self.PLACEHOLDER_SYMBOL)
        self.args                                                      = args
        self.modules                                               = self.load_modules(os.path.join(os.path.dirname(__file__), 'modules'))
        self.timeout = args.timeout
        self.initial_request_attempted = False
        self.initial_response = None
        self.initial_url = None
        self.redirect_target_url = None
        self.progress_active = False
        self.payload_log = []



    def is_target_allowed(self, definition_contents, request_data):
        if "target" not in definition_contents:
            return True

        target = definition_contents["target"]
        allowed_headers = [
            name.casefold() for name in target["header"]
        ]

        for field in ("url", "data"):
            value = request_data.get(field) or ""

            if self.PLACEHOLDER_SYMBOL in value:
                return False

        selected_headers = []

        for header_name, header_value in request_data.get("headers", {}).items():

            if self.PLACEHOLDER_SYMBOL in header_name:
                return False

            if self.PLACEHOLDER_SYMBOL in header_value:
                selected_headers.append(header_name.casefold())



        if not selected_headers:
            return False

        for header in selected_headers:
            if header not in allowed_headers:
                return False

        return True 


    def validate_requested_parameter(self, http_request, parameter):
        if not parameter:
            return

        available = []
        while True:
            try:
                name = self.request_parser.get_parameter_name_by_index(
                    http_request, len(available)
                )
            except IndexError:
                break
            available.append(name)

        if parameter.isdigit():
            exists = int(parameter) < len(available)
        else:
            exists = parameter in available

        if not exists:
            names = ", ".join(repr(name) for name in available) or "(none)"
            self.ptjsonlib.end_error(
                f"Parameter {parameter!r} was not found in the request. "
                f"Available parameters: {names}.",
                self.use_json,
            )

    def calculate_number_of_payloads(self, payloads):
        total = 0
        for item in payloads:
            total += len(item["payload"])

        return total

    def show_progress(self, completed, total):
        if total == 0 or self.use_json:
            return

        percent = round(completed / total * 100)
        width = 20
        filled = int(completed / total * width) 

        bar = "["

        for i in range(0, width):
            if (i < filled):
                bar += "█"
            else:
                bar += "-"

        bar += "] " + str(percent) + " % (" + str(completed) + "/" + str(total) + ")"
        if percent >= 100:
             ptprinthelper.ptprint("")
        else:
            ptprinthelper.ptprint("\r" + bar, bullet_type="ADDITIONS", condition=  not self.use_json, colortext=True, flush=True, end="", clear_to_eol=True,)

    def write_payload_log(self):
        last_by_group = {}

        for index, entry in enumerate(self.payload_log):
            group = entry.get("log_group")
            if group is not None:
                last_by_group[group] = index

        for index, entry in enumerate(self.payload_log):
            group = entry.get("log_group")

            if group is not None and last_by_group[group] != index:
                continue

            if entry["successful"]:
                self.ptjsonlib.add_to_log(f"    **{entry['payload']}**")
            else:
                self.ptjsonlib.add_to_log(f"    {entry['payload']}")

        self.payload_log.clear()

    def print_message(self, *args, **kwargs):
        if self.use_json or kwargs.get("condition") is False:
            return

        if self.progress_active:
            ptprinthelper.ptprint(
                "\r\033[2K",
                end="",
                flush=True
            )

        ptprinthelper.ptprint(*args, **kwargs)

        if self.progress_active:
            self.show_progress(
                self.progress_completed,
                self.progress_total,
            )
        

    def update_progress(self):
        self.progress_completed += 1

        self.show_progress(
            self.progress_completed, self.progress_total
        )


    def payloads_with_progress(self, payloads):
        for payload in payloads:
            self.current_payload_log_start=len(self.payload_log)
            try: 
                yield payload
            finally:
                self.update_progress()


    def load_modules(self, path: str):
        "loads from path, modules for testing different vulnerabilities, each should implement run() and check_if_vulnerable(), otherwise the defaults are used"

        module_names = [f[:-3] for f in os.listdir(path) if os.path.isfile(os.path.join(path, f)) and not f[0] == '_' and f[-3:] == ".py"]
        modules = dict()

        for name in module_names:
            spec = importlib.util.spec_from_file_location(name, os.path.join(path, f"{name}.py"))
            modules[name] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(modules[name])

        for mod in modules:
            try:
                modules[mod].run
            except AttributeError as e:
                modules[mod].run = DefaultVulnerability.run
            try:
                modules[mod].check_if_vulnerable
            except AttributeError as e:
                modules[mod].check_if_vulnerable = DefaultVulnerability.check_if_vulnerable

        return modules


    def run_payload_str(
        self,
        request_data,
        payload_str,
        log_group=None,
        timeout=None,
        log_payload=True,
    ):
        if log_payload:
            self.print_message(f"Sending payload: {payload_str}", bullet_type = "ADDITIONS", condition= self.args.verbose and not self.use_json, colortext=True, flush=True, end="\n", indent=8)
            self.payload_log.append(
                {
                    "payload": payload_str,
                    "successful": False,
                    "log_group": log_group,
                }
            )
        result = self._send_payload(payload_str, request_data, timeout=timeout)
        self.consecutive_request_errors = 0
        return result


    def run_payload_str_with_timeout(
        self, request_data, payload_str, timeout, log_group=None, log_payload=True
    ):
        return self.run_payload_str(
            request_data,
            payload_str,
            log_group=log_group,
            timeout=timeout,
            log_payload=log_payload,
        )


    def build_initial_request(self, args):
        if args.request_file:
            raw_request = args.request_text
            scheme = "http"
        else:
            parsed_url = urlsplit(args.url)
            scheme = parsed_url.scheme

            request_url = parsed_url._replace(
                path=parsed_url.path or "/"
            ).geturl()


            initial_headers = self.http_headers.copy()
            if self.PLACEHOLDER_SYMBOL in initial_headers.get("Host", ""):
                initial_headers["Host"] = parsed_url.netloc
            
            raw_request = self.request_parser.build_request(
                url=request_url,
                headers=initial_headers,
                request_data=args.data,
            )

        original_request = raw_request.replace(
            self.PLACEHOLDER_SYMBOL, ""
        )

        return self.request_parser.parse_http_request(
            http_request=original_request,
            scheme=scheme,
        )

    def send_initial_request(self, args):
        if self.initial_request_attempted:
            return self.initial_response

        url, method, headers, data = self.build_initial_request(args)

        self.initial_url = url
        self.initial_request_attempted = True

        if isinstance(data, str):
            data=data.encode("utf-8", errors="surrogateescape")

        try:
            response, _ = ptmisclib.load_url_from_web_or_temp(
                url,
                method=method,
                headers=headers,
                cookies=cookies_argument_for_headers(headers),
                data=data,
                proxies=self.proxy,
                timeout=self.timeout,
                redirects=False,
                verify=False,
                cache=False,
                max_retries=0,
                dump_response=True,
            )
        except requests.exceptions.RequestException as error:
            self.record_request_error(
                error,
                context="initial target request",
            )
            self.abort_scan = True
            return None

        self.initial_response = response
        self.initial_url = response.url or url
        self.consecutive_request_errors = 0

        return response

    def prepare_initial_redirect(self):
        if self.initial_response is None:
            return 
        try: 
            target_url = get_redirect_target(
                self.initial_url,
                self.initial_response,
            )
        except ValueError:
            return 

        if not is_allowed_redirect(self.initial_url, target_url):
            return 

        self.redirect_target_url = target_url

        ptprinthelper.ptprint(
            f"Allowed redirect detected: {self.initial_url} -> {target_url}",
            "WARNING",
            condition=not self.use_json,
            colortext=False,
        )

        self.ptjsonlib.add_properties({
         "urlChange": {
             "from": self.initial_url,
             "to": target_url,
         }
     })
    def apply_initial_redirect(self, url, headers):
        if self.redirect_target_url is None:
            return url, headers

        original = urlsplit(self.initial_url)
        target = urlsplit(self.redirect_target_url)
        current = urlsplit(url)

        path = current.path or "/"
        original_path = original.path or "/"
        target_path = target.path or "/"

        if target_path == original_path + "/":
            path += "/"

        updated_url = current._replace(
        scheme=target.scheme,
        netloc=target.netloc,
        path=path,
        ).geturl()

        updated_headers = headers.copy()

        for name, value in headers.items():
            if name.casefold() == "host":
                if self.PLACEHOLDER_SYMBOL not in value:
                    updated_headers[name] = target.netloc

        return updated_url, updated_headers


    def send_original_request(self, request_data):
        scheme = request_data["url"].split("://", 1)[0]

        url, method, headers, data = self.request_parser.parse_http_request(
            http_request=request_data["original_http_request"],
            scheme=scheme,
        )

        if request_data.get("redirect", True):
            url, headers = self.apply_initial_redirect(url, headers)

        response, _ = self._send_payload_request(
            url, method, headers, data, redirects=request_data.get("redirect", True)
        )

        self.consecutive_request_errors = 0
        return response

    def record_request_error(self, error, context, count_toward_abort=True):
        """Record a recoverable request failure without misreporting a negative result."""
        error_record = {
            "context": context,
            "type": type(error).__name__,
            "message": str(error),
        }
        self.scan_errors.append(error_record)

        if count_toward_abort:
            self.consecutive_request_errors += 1
            if self.consecutive_request_errors >= MAX_CONSECUTIVE_REQUEST_ERRORS:
                self.abort_scan = True

        self.print_message(
            f"Request failed during {context}: {error}",
            "WARNING",
            condition=not self.use_json,
            colortext=False,
            clear_to_eol=True,
            indent=8,
        )


    def run_payload_object(self, payload_object, definition_contents, request_data, vulnerability_name):
        request_data["redirect"] = definition_contents.get("redirect", True)
        confirmed_payloads = list()
        mod = self.modules.get(payload_object["type"].upper(), DefaultVulnerability)
        sent_payloads = []

        


        with closing(
            self.payloads_with_progress(payload_object["payload"])
        ) as tracked_payloads:
            module_payload_object = {
                **payload_object,
                "payload": tracked_payloads,
            }   

            for payloads, responses, dump in mod.run(
                module_payload_object,
                definition_contents,
                request_data,
                injector=self,
            ):
                if self.args.verbose:
                    sent_payloads.extend(payloads)

                if mod.check_if_vulnerable(
                    responses, payload_object.get("verify", []), self
                ):


                    for entry in self.payload_log[self.current_payload_log_start:]:
                        if entry["payload"] in payloads:
                            entry["successful"] = True



                    confirmed_payloads.extend(payloads)

                    content_type = self.request_parser.get_content_type(
                        request_data["headers"]
                    )
                    extra_fields = {}

                    if payload_object["type"].upper() == "BOOLEAN":
                        evidence = mod.find_boolean_evidence(responses)

                        for variant in ("true", "false"):
                            variant_dump = responses[f"{variant}_dump"]

                            variant_dump["request"] = format_request_dump(
                                variant_dump["request"],
                                responses[f"{variant}_response"],
                                request_data,
                                [responses[f"{variant}_payload"]],
                                self.PLACEHOLDER_SYMBOL,
                                content_type,
                            )

                            variant_dump["response"] = make_evidence_response(
                                variant_dump["response"],
                                responses[f"{variant}_response"].text,
                                evidence[variant],
                            )

                        dump = responses["true_dump"]
                        false_dump = responses["false_dump"]
                        extra_fields["vulnRequest2"] = false_dump["request"]
                        extra_fields["vulnResponse2"] = false_dump["response"]
                    else:
                        report_response = dump.get("target_response")
                        injected_headers = ()
                        evidence_finder = getattr(mod, "find_evidence", None)

                        if evidence_finder is not None:
                            evidence = evidence_finder(
                                responses, payload_object.get("verify", []), self
                            )
                            if evidence is not None:
                                report_response = evidence.get("response", report_response)
                                injected_headers = evidence.get("request_header_names", ())

                                dump["response"] = make_evidence_response(
                                    dump["response"],
                                    getattr(report_response, "text", ""),
                                    evidence["spans"],
                                    header_names=evidence.get("header_names", ()),
                                )

                                if "poc" in evidence:
                                    extra_fields["poc"] = evidence["poc"]

                        dump["request"] = format_request_dump(
                            dump["request"],
                            report_response,
                            request_data,
                            payloads,
                            self.PLACEHOLDER_SYMBOL,
                            content_type,
                            injected_headers=injected_headers,
                        )

                    self.ptjsonlib.add_vulnerability(
                        definition_contents.get("vulnerability"),
                        vuln_request=dump["request"],
                        vuln_response=dump["response"],
                        **extra_fields,
                    )


                    if not self.keep_testing:
                        break

        return confirmed_payloads, sent_payloads


    def print_results(self, parameter, confirmed_payloads, sent_payloads, vulnerability_name, vulnerability_description, incomplete=False):
        def print_results_for_parameter(parameter, confirmed: List[str], sent_list: List[str]):
           

            if confirmed:
                self.print_message("Vulnerable", "VULN", condition=not self.use_json, colortext=True, clear_to_eol=True, indent=8)
                self.print_message(f"Executed payloads:", "TITLE", condition=not self.use_json, colortext=True, clear_to_eol=True, indent=12)
                for c in confirmed:
                    self.print_message(c, "TEXT", condition=not self.use_json, colortext=False, indent=16)
            elif incomplete:
                self.print_message(f"Inconclusive test for {vulnerability_description} due to request errors", "WARNING", condition=not self.use_json, colortext=False, clear_to_eol=True, indent=8)
            else:
                self.print_message("Not vulnerable", "OK", condition=not self.use_json, colortext=True, clear_to_eol=True, indent=8)

        print_results_for_parameter(parameter=parameter, confirmed=confirmed_payloads, sent_list=sent_payloads)

        confirmed_payloads.clear()
        sent_payloads.clear()

    def run(self, args):
        """Main method"""

        for definition in self.LOADED_DEFINITIONS.values():
            self.is_valid_request(args, place=definition.get("place"))

        self.send_initial_request(args)
        self.prepare_initial_redirect()

        tests_by_parameter = {}

        self.progress_completed = 0
        self.progress_total = 0

        for vulnerability_name, definition_contents in self.LOADED_DEFINITIONS.items():
            for request_data in self.generate_request_data(
                args,
                redirect=definition_contents.get("redirect", True),
                place=definition_contents.get("place"),
            ):
                if not self.is_target_allowed(definition_contents, request_data):
                    continue
                key = (
                    definition_contents.get("place"),
                    request_data["parameter"],
                )        

                if key not in tests_by_parameter:
                    tests_by_parameter[key] = []

                tests_by_parameter[key].append(
                    (vulnerability_name, definition_contents, request_data)
                )

                self.progress_total += self.calculate_number_of_payloads(
                    definition_contents.get("payloads", [])
                )


        self.progress_active = (
            self.progress_total > 0 and not self.use_json
        )
        
        for key, parameter_tests in tests_by_parameter.items():
            parameter = key[1]

            if self.abort_scan:
                break

            self.print_message(
                                f"Testing parameter: <{ptprinthelper.get_colored_text(parameter, 'TITLE')}>",
                                "TITLE",
                                condition=not self.use_json,
                                colortext=False,
                                clear_to_eol=True,
                                newline_above=True,
                                indent=0
                            )
            for vulnerability_name, definition_contents, request_data in parameter_tests:

                if not definition_contents.get("payloads", False):
                    
                    vulnerability_description = definition_contents.get('description', vulnerability_name) 
                    self.print_message(
                        f"No payloads available to test for {vulnerability_description} vulnerability"
                        + bool(self.args.technology)
                        * f" with chosen technology: {', '.join(self.args.technology)}",
                        "WARNING",
                        condition=not self.use_json,
                        colortext=False,
                        clear_to_eol=True,
                    )
                    continue

                self.is_valid_request(args, place=definition_contents.get("place"))
                vulnerability_description: str = definition_contents.get('description', vulnerability_name)
                self.ptjsonlib.add_to_log(f"Testing for [{vulnerability_description}] vulnerability")
                self.print_message(
                    (vulnerability_description or vulnerability_name.upper()),
                    "TITLE",
                    colortext=True,
                    condition=not self.use_json,
                    newline_above=True,
                    indent=4
                )


           
                self.ptjsonlib.add_to_log(f"Testing [{parameter}] parameter")
                self.ptjsonlib.add_to_log("Send payloads:")

                



                confirmed_payloads = []
                sent_payloads = []
                parameter_incomplete = False

                payload_objects = definition_contents.get("payloads", [])


                self.show_progress(self.progress_completed, self.progress_total)

                
                for payload_object in payload_objects:
                    errors_before_payload = len(self.scan_errors)
                    try:
                        new_confirmed_payloads, new_sent_payloads = self.run_payload_object(payload_object, definition_contents, request_data, vulnerability_name)
                        confirmed_payloads.extend(new_confirmed_payloads)
                        sent_payloads.extend(new_sent_payloads)




                        if len(self.scan_errors) > errors_before_payload:
                            parameter_incomplete = True
                    except requests.exceptions.RequestException as error:
                        parameter_incomplete = True
                        self.record_request_error(
                            error,
                            context=f"{vulnerability_description} on parameter {parameter}",
                        )
                        if self.abort_scan:
                            break

                        continue


                    

                    if new_confirmed_payloads and not self.keep_testing:
                        break

                self.write_payload_log()
                
                self.print_results(
                    parameter=parameter,
                    confirmed_payloads=confirmed_payloads,
                    sent_payloads=sent_payloads,
                    vulnerability_name=vulnerability_name,
                    vulnerability_description=vulnerability_description,
                    incomplete=parameter_incomplete,
                )

                if self.abort_scan:
                    break
            

            if self.abort_scan:
                break


        completion_message = ""
        if self.scan_errors:
            completion_message = f"Scan completed with {len(self.scan_errors)} request error(s); results are incomplete."
            self.ptjsonlib.add_properties({"incomplete": True, "requestErrors": self.scan_errors})

        if self.progress_active:
            self.progress_active = False
            ptprinthelper.ptprint("\r\033[2K", end="", flush=True)

        self.print_message(
            completion_message or "Finished",
            "TITLE",
            condition=not self.use_json,
            clear_to_eol=True,
            newline_above=True,
        )
        if self.use_json:
            self.ptjsonlib.set_status("finished", completion_message)
            print(self.ptjsonlib.get_result_json())

        return not self.scan_errors

    def _send_payload_request(
        self, url, method, headers, data, redirects=True, timeout=None
    ):
        received_responses = []

        def remember_response(response, *args, **kwargs):
            received_responses.append(response)

        if isinstance(data, str):
            data = data.encode("utf-8", errors="surrogateescape")
        
        try: 
            return ptmisclib.load_url_from_web_or_temp(
                url,
                method=method,
                headers=headers,
                cookies=cookies_argument_for_headers(headers),
                data=data,
                proxies=self.proxy,
                timeout=self.timeout if timeout is None else timeout,
                redirects=redirects,
                verify=False,
                cache=False,
                max_retries=0,
                dump_response=True,
                hooks={"response": remember_response},
            )
        except requests.exceptions.RequestException as error:
            if isinstance(error, requests.exceptions.ReadTimeout) and timeout is not None:
                try:
                    prepared = getattr(error, "request", None)
                    if prepared is None:
                        prepared = requests.Request(
                            method, url, headers=headers, data=data
                        ).prepare()

                    request_line = (
                        f"{prepared.method} {prepared.path_url} HTTP/1.1"
                    )
                    request_headers = "\r\n".join(
                        f"{name}: {value}"
                        for name, value in prepared.headers.items()
                    )
                    body = prepared.body or ""
                    if isinstance(body, bytes):
                        body = body.decode("utf-8", errors="surrogateescape")
                    request_dump = request_line + "\r\n" + request_headers
                    request_dump += "\r\n\r\n" + body
                    error.ptinjector_request_dump = {
                        "request": request_dump,
                        "response": "",
                    }
                except (AttributeError, TypeError, ValueError):
                    error.ptinjector_request_dump = {
                        "request": "",
                        "response": "",
                    }
                raise
            if not received_responses:
                raise

            self.record_request_error(
                error, 
                context="following payload redirects",
                count_toward_abort=False   
            )

            last_response = received_responses[-1]
            last_response.history = received_responses[:-1]

            return last_response, ptmisclib.get_response_data_dump(last_response)

    def _send_payload(
        self, payload: str, rdata=None, timeout=None
    ) -> requests.models.Response:
        """Send <payload> to <url>"""
        #if self.args.verbose:
        #    ptprinthelper.ptprint(f"Sending payload: {payload}", "", condition=(not self.use_json), end=f"\n", colortext=False, clear_to_eol=True, indent=4)
        #else:
        #    ptprinthelper.ptprint(f"Sending payload: {payload[:80] + '...' if len(payload) > 100 else payload}", "", condition=(not self.use_json), end=f"\r",         colortext=False, clear_to_eol=True, indent=4)
        param, url, http_method, headers, data = rdata["parameter"], rdata["url"], rdata["method"], rdata["headers"], rdata["data"]

        attack_headers = {}

        for name, value in headers.items():
            new_name = name.replace(self.PLACEHOLDER_SYMBOL, payload)
            attack_headers[new_name] = value.replace(
                self.PLACEHOLDER_SYMBOL, payload
        )

        headers = attack_headers


        URL_PLACEHOLDER_INDEX = self.get_placeholder_from_url(url)
        if URL_PLACEHOLDER_INDEX != -1:
            # Payload marker is in <url>

            url_payload = payload.replace("#", "%23")
            url = (
                url[:URL_PLACEHOLDER_INDEX]
                + url_payload
                + url[URL_PLACEHOLDER_INDEX + len(self.PLACEHOLDER_SYMBOL):]
            )
            return self._send_payload_request(
                url, http_method, headers, data,
                redirects=rdata.get("redirect", True), timeout=timeout,
            )

        else:
            # Payload  marker is in <request data>
            body_payload = payload 

            content_type = self.request_parser.get_content_type(headers)
            content_type = (content_type or "").split(";", 1)[0].strip().lower()

            if content_type == "application/json":
                body_payload = json.dumps(payload)[1:-1]

            request_data = data.replace(self.PLACEHOLDER_SYMBOL, body_payload)

            return self._send_payload_request(
                url, http_method, headers, request_data,
                redirects=rdata.get("redirect", True),
                timeout=timeout,
            )

        # TODO: Header injection: attack_data = self.payload2dict(self.str2dict(), payload)

    def is_valid_definition(self, definition: dict):
        """Return True if <definition> is in a valid format"""
        try:
            assert definition.get("payloads")
        except AssertionError:
            sys.exit("ASSERTION ERROR")

    def payload2dict(self, dictionary, payload):
        """Find and replace * in dict for payload"""
        for k, v in dictionary.items():
            if v.find(self.PLACEHOLDER_SYMBOL) != -1:
                v = v.replace(self.PLACEHOLDER_SYMBOL, payload)
                dictionary[k] = v
                break
        return dictionary

    def str2dict(self):
        result = {}
        try:
            for i in self.request_data.split("&"):
                pair = i.split("=")
                result.update({pair[0]: pair[1]})
        except IndexError:
            self.ptjsonlib.end_error("invalid data", self.use_json)
        return result

    def get_placeholder_from_url(self, url) -> int:
        """Return the position of the injection marker in the URL."""
        parsed_url = urllib.parse.urlparse(url)

        if parsed_url.scheme not in ("http", "https"):
            self.ptjsonlib.end_error(
                f"Missing or wrong scheme, did you mean https://{url}?",
                self.use_json,
            )

        return url.find(self.PLACEHOLDER_SYMBOL)

    def check_if_placeholder_exists(self, args):
        """Check for an injection marker in request content."""
        if args.request_file:
            values = [args.request_text]
        else:
            values = [args.url or "", args.data or ""]

            for name, value in self.http_headers.items():
                values.append(name)
                values.append(value)

        placeholder_count = 0
        for value in values:
            placeholder_count += value.count(self.PLACEHOLDER_SYMBOL)

        if placeholder_count >= 1:
            return True

        return False

    def get_local_ip(self):
        try:
            # Create a UDP socket and connect to an arbitrary IP address
            # This does not require an actual network connection
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(('192.168.0.1', 1)) # Dummy IP, doesn't have to exist and internet access is not required.
                local_ip = s.getsockname()[0]
                return local_ip
        except Exception as e:
            self.ptjsonlib.end_error(f"Unable to get IP address while starting local server. ({e})", self.use_json)

    def start_local_server(self, host, port):
        """Start the callback server and wait until its TCP port is reachable."""
        path_to_app = os.path.join(__file__.rsplit("/", 1)[0], "server", "app.py")
        flask_process = subprocess.Popen(
            [sys.executable, path_to_app, '--host', host, '--port', port],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 5

        while time.monotonic() < deadline:
            if flask_process.poll() is not None:
                raise RuntimeError("Local verification server exited during startup")
            try:
                with socket.create_connection((host, int(port)), timeout=0.2):
                    self.local_server_process = flask_process
                    atexit.register(self.stop_local_server)
                    return flask_process
            except OSError:
                pass
            time.sleep(0.1)

        flask_process.terminate()
        try:
            flask_process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            flask_process.kill()
            flask_process.wait(timeout=3)
        raise RuntimeError(f"Local verification server did not start on {host}:{port}")

    def stop_local_server(self):
        """Stop the callback server subprocess owned by this scanner."""
        process = getattr(self, "local_server_process", None)
        if process is None:
            return

        self.local_server_process = None
        if process.poll() is not None:
            return

        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)

    def setup_verification_url(self, args):
        if args.start_local_server:
            local_ip = self.get_local_ip()
            port = args.start_local_server
            self.start_local_server(host=local_ip, port=port)
            verification_base_url = f"http://{local_ip}:{port}"
        elif args.verification_url:
            verification_base_url = args.verification_url.rstrip("/")
        else:
            verification_base_url = None

        args.verification_url = verification_base_url
        verification_url = (
            f"{verification_base_url}/verify/{self.RANDOM_STRING}"
            if verification_base_url else None
        )

        base64_verification_url = (
            base64.b64encode(bytes(f'<img src="{verification_url}">', "ascii"))
            if verification_url else None
        )
        return verification_url, base64_verification_url

    def process_parameters(self):
        """Process GET and POST parameters to replace the specified parameter with a placeholder symbol."""

        if self.parameter:
            parsed_url = urllib.parse.urlparse(self.url)
            get_parameters = re.find_all(r"([\w\d]+)=", urllib.parse.urlparse(self.url).query)
            post_parameters_dict = dict(urllib.parse.parse_qsl(self.request_data))

            # If <parameter> in GET params
            if self.parameter in get_parameters: # Rebuild the query string
                _get_parameters = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.url).query))
                _get_parameters[self.parameter] = self.PLACEHOLDER_SYMBOL # Replace value of specified <parameter> for <placeholder_symbol>.
                new_url = urllib.parse.urlunparse((parsed_url.scheme, parsed_url.netloc, parsed_url.path, parsed_url.params, '&'.join([f'{key}={value}' for key, value in _get_parameters.items()]), parsed_url.fragment))
                self.url = new_url

            # If <parameter> in request data
            if self.request_data:
                # TODO: Properly parse <request_data> by <content_type>
                if self.parameter in post_parameters_dict: # Check if <parameter> in dict keys
                    post_parameters_dict[self.parameter] = self.PLACEHOLDER_SYMBOL
                    self.request_data = urllib.parse.urlencode(post_parameters_dict, safe=self.PLACEHOLDER_SYMBOL)

            if self.parameter not in get_parameters and self.parameter not in post_parameters_dict:
                error_message = (
                    f"Specified parameter '{self.parameter}' was not found.\n"
                    f"    Available GET parameters: {', '.join(get_parameters) if get_parameters else None}\n"
                    f"    Available POST parameters: {', '.join(post_parameters_dict.keys()) if post_parameters_dict else None}")
                self.ptjsonlib.end_error(error_message, self.use_json)

    def load_definitions(self, args, random_string: str):
        """Load Definitions. <random_string> is for replacing placeholders inside."""
        try:
            self.DL = DefinitionsLoader(args, random_string=self.RANDOM_STRING)
            return self.DL.load_definitions()
        except Exception as exc:
            self.ptjsonlib.end_error(f"{exc}, program will exit.", self.use_json)

    def _ensure_valid_param_or_placeholder_usage(self):
        if not self.parameter and not self.PLACEHOLDER_EXISTS:
            self.ptjsonlib.end_error(f"You must specify a parameter to test or use the '{self.PLACEHOLDER_SYMBOL}' placeholder to indicate where the script should perform the test.", self.use_json)
        if self.parameter and self.PLACEHOLDER_EXISTS:
            self.ptjsonlib.end_error(f"Cannot combine --parameter and placeholder '{self.PLACEHOLDER_SYMBOL}' together", self.use_json)

    def is_valid_request(self, args, place=None) -> bool:
        """
        Validates that the request has enough information to be generated.

        Ensures that either a URL with path or query parameters, or request data,
        or an valid external request file is provided.

        :return: True if the request data is valid, otherwise ends with error.
        """




        if args.request_file:


            http_request = self.request_parser.is_valid_http_request(args.request_text)

            _req_data = self.request_parser.get_request_data(http_request)
            if (
                place not in ("Host", "URL")
                and not self.PLACEHOLDER_EXISTS
                and not _req_data
                and not self.request_parser.has_query_params(args.request_text)
            ):
                self.ptjsonlib.end_error(f"Provided request file contains no parameters to test.", self.use_json)
        else:
            parsed_url = urllib.parse.urlparse(args.url)

            if (
                place not in ("URL", "Host")
                and not self.PLACEHOLDER_EXISTS
                and not parsed_url.query
                and not args.data
            ):
                
                self.ptjsonlib.end_error(f"Provided URL contains no parameters to test.", self.use_json)



        
        if args.parameter and place not in ("URL", "Host"):
            if not args.request_file:
                http_request = self.request_parser.build_request(
                    url=args.url,
                    headers=self.http_headers.copy(),
                    request_data=args.data,
                )

            for parameter in split_parameters(args.parameter):
                self.validate_requested_parameter(
                    http_request,
                    parameter,
                )

        return True

    def generate_request_data(self, args, redirect=True, place=None):
        """
        Generates the data needed to construct HTTP requests based on input parameters.

        Processes parameters to prepare the necessary data, including the URL, request body,
        HTTP method, and headers. Inserts placeholders for specified parameters as needed.

        :param args: Input arguments with data needed to build requests.
        :yield: A dictionary with request components (URL, data, method, headers, parameter).
        """
        request_url = args.url
        if request_url:
            parsed_url = urllib.parse.urlparse(request_url)
            if not parsed_url.path:
                request_url = parsed_url._replace(path="/").geturl()
        
        def build_and_mark_request(parameter):
            """Builds a request template and marks a placeholder for the specified parameter."""            

           

            if args.request_file:

                original_http_request = args.request_text.replace(self.PLACEHOLDER_SYMBOL, "")
                http_request = self.request_parser.mark_placeholder(
                    http_request=original_http_request,
                    parameter=parameter
                )


            else:
                http_request = self.request_parser.build_request(url=request_url, headers=self.http_headers, request_data=args.data)


                original_http_request = http_request.replace(self.PLACEHOLDER_SYMBOL, "")

                http_request = self.request_parser.mark_placeholder(http_request=original_http_request, parameter=parameter)
            return http_request, original_http_request

        def parse_and_yield_request(
            parameter_name, http_request, original_http_request, parameter_selector=None
        ):
            original_value = ""
            if parameter_selector is not None:
                value = self.request_parser.get_parameter_value(
                    original_http_request, parameter_selector
                )
                restored_request = self.request_parser._update_parameter_value(
                    original_http_request, parameter_selector, str(value)
                )

                prefix, suffix = http_request.split(self.PLACEHOLDER_SYMBOL, 1)
                if (
                    not restored_request.startswith(prefix)
                    or not restored_request.endswith(suffix)
                ):
                    raise ValueError("Cannot recover original parameter value")

                end = len(restored_request) - len(suffix)
                original_value = restored_request[len(prefix):end]

            scheme = self.args.url.split("://")[0] if self.args.url else "http"
            url, method, headers, request_data = self.request_parser.parse_http_request(
                http_request=http_request, scheme=scheme
            )

            if args.url:
                target = urlsplit(args.url)
                url = urlsplit(url)._replace(netloc=target.netloc).geturl()


            content_type = self.request_parser.get_content_type(headers)
            content_type = (content_type or "").split(";", 1)[0].strip().lower()

            if (
                parameter_selector is not None
                and content_type == "application/json"
                and self.PLACEHOLDER_SYMBOL in request_data
            ):
                if isinstance(value, str):
                    original_value = value
                else:
                    original_value = json.dumps(value)


            if redirect:
                url, headers = self.apply_initial_redirect(url, headers)

            yield {
                "redirect": redirect,
                "parameter": parameter_name,
                "url": url,
                "method": method,
                "headers": headers,
                "data": request_data,
                "original_http_request": original_http_request,
                "original_value": original_value,
            }

        if place in ("URL",  "Host"):
            if args.request_file:
                original_http_request = args.request_text
            else:
                original_http_request = self.request_parser.build_request(
                    url=request_url,
                    headers=self.http_headers.copy(),
                    request_data =args.data,
                )

            if place == "URL":
                original_http_request = original_http_request.replace(
                    self.PLACEHOLDER_SYMBOL, ""
                )

            for request_data in parse_and_yield_request(
                place , original_http_request, original_http_request
            ):
                if place == "Host":
                    request_data["headers"]["Host"] = self.PLACEHOLDER_SYMBOL
                else:
                    parts = urlsplit(request_data["url"])
                    query = parts.query

                    if query and not query.endswith("&"):
                        query += "&"

                    query += self.PLACEHOLDER_SYMBOL
                    request_data["url"] = parts._replace(query=query).geturl()
                yield request_data

            return


        if self.PLACEHOLDER_EXISTS:
                

            if args.request_file:
                http_request = args.request_text
            else:
                http_request = self.request_parser.build_request(
                    url=request_url,
                    headers=self.http_headers.copy(),
                    request_data=args.data,
                )

            parts = http_request.split(self.PLACEHOLDER_SYMBOL)
            places_to_inject = []

            for i in range(len(parts) - 1):

                parts = http_request.split(self.PLACEHOLDER_SYMBOL)
                parts[i] = parts[i].replace(parts[i], parts[i] + self.PLACEHOLDER_SYMBOL)
                parts = "".join(parts)
                places_to_inject.append(parts)

            original_http_request = http_request.replace(
            self.PLACEHOLDER_SYMBOL, ""
            )

            for i, place_to_inject in enumerate(places_to_inject):                    
                yield from parse_and_yield_request(f"#{i + 1}",place_to_inject, original_http_request)

            if not args.parameter:
                return
            



        # Generování požadavků na základě přítomných parametrů
        if args.parameter:
            for parameter in split_parameters(args.parameter):
                http_request, original_http_request = build_and_mark_request(
                    parameter
                )

                yield from parse_and_yield_request(
                    parameter,
                    http_request,
                    original_http_request,
                    parameter_selector=parameter,
                )
        else:
            # Multiple parameters case
            parameter_index = 0
            while True:
                try:
                    if args.request_file:
                        original_http_request = args.request_text.replace(
                            self.PLACEHOLDER_SYMBOL,
                            "",
                        )
                    else:
                        original_http_request = self.request_parser.build_request(
                            url=request_url,
                            headers= self.http_headers.copy(),
                            request_data=args.data,
                        )
                    parameter_name = self.request_parser.get_parameter_name_by_index(original_http_request, parameter_index)
                    http_request, original_http_request = build_and_mark_request(parameter_name)
                    
                    yield from parse_and_yield_request(
                        parameter_name,
                        http_request,
                        original_http_request,
                        parameter_selector=parameter_name,
                    )
                    parameter_index += 1
                except IndexError:
                    break  # Konec při dosažení posledního parametru


def get_help():
    return [
        {"description": ["ptinjector - Injection Vulnerabilities Testing Tool"]},
        {"usage": ["ptinjector <options>"]},
        {"usage_example": [
            ["ptinjector -u https://www.example.com/?parameter1=abc&parameter2=def --parameter search -t XSS, SQLI"],
            ["ptinjector -u https://www.example.com/?parameter1=abc&parameter2=def* -t XSS, SQLI"],
            ["ptinjector -u http://192.168.0.3/admin/ping.php -d 'host=127.0.0.1*' -c 'PHPSESSID=cf0a2784f5b34228a016ec5' -H 'X-Forwarded-For:127.0.0.1' -p http://127.0.0.1:8080",]
        ]},
        {"specials": [
            f"Use '*' character to set placeholder for injections",
        ]},
        {"options": [
            ["-u",  "--url",                   "<url>",           "Test URL"],
            ["-ts", "--tests",     "<test>",                      "Specify one or more tests to perform:"],
            *DefinitionsLoader.get_definitions_help(),
            ["",    "",                       "",                 ""],
            ["-rf", "--request-file",         "<request-file>",   "Set request-file.txt"],
            ["-d",  "--data",                 "<data>",           "Set request-data"],
            ["-P",  "--parameter",            "<parameter>",      "Set one or more parameters to test, separated by commas (e.g. login or login,password)"],
            ["-H",  "--headers",              "<headers>",        "Set Header(s)"],
            ["-c",  "--cookie",               "<cookie>",         "Set Cookie(s)"],
            ["-a",  "--user-agent",           "<agent>",          "Set User-Agent"],
            ["-p",  "--proxy",                "<proxy>",          "Set Proxy"],
            ["-vu", "--verify-url",           "<verify-url>",     "Set Verification URL (used with e.g. SSRF)"],
            ["-g",  "--technology",            "<technology>",    "Set Technology"],
            ["-k",  "--keep-testing",         "",                 "Keep sending payloads after a vulnerability is found"],
            ["-l",  "--start-local-server",   "<port>",           "Start local server on <port> (default 5000)"],
            ["-T",  "--timeout",              "<seconds>",        "Set request timeout (default 90)"],
            ["-vv", "--verbose",              "",                 "Print detailed output"],
            ["-v",  "--version",              "",                 "Show script version and exit"],
            ["-h",  "--help",                 "",                 "Show this help message and exit"],
            ["-j",  "--json",                 "",                 "Output in JSON format"],
        ]
        }]

def split_parameters(value):
    if value is None:
        return []

    parameters = [
        parameter.strip()
        for parameter in value.split(",")
    ]

    if any(not parameter for parameter in parameters):
         raise ValueError(
            "Parameter list must not contain empty names."
        )

    return list(dict.fromkeys(parameters))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(add_help=True, usage=f"{SCRIPTNAME} <options>")
    exclusive = parser.add_mutually_exclusive_group(required=True)
    exclusive.add_argument("-u",  "--url",              type=str)
    exclusive.add_argument("-rf", "--request-file",     type=str)
    parser.add_argument("-ts",  "--tests",               type=str.lower,  nargs="+")
    parser.add_argument("-g",  "--technology",          type=str,  nargs="+", default=set())
    parser.add_argument("-a",  "--user-agent", "--agent", "--user_agent", dest="user_agent", type=str)
    parser.add_argument(
        "-vu", "--verify-url", "--verification-url", "--verification_url",
        dest="verification_url", type=str,
    )
    parser.add_argument("-p",  "--proxy",               type=str)
    parser.add_argument("-c",  "--cookie",              type=str, nargs="+", action="append")
    parser.add_argument("-P",  "--parameter",           type=str)
    parser.add_argument("-d",  "--data",                type=str)
    parser.add_argument("-l",  "--start-local-server",  type=str, nargs="?", const="5000")
    parser.add_argument("-H",  "--headers",             type=header_pair, nargs="+", action="append")
    parser.add_argument("-T",  "--timeout",             type=int, default=90)
    parser.add_argument("-vv",  "--verbose",            action="store_true")
    parser.add_argument("-k",  "--keep-testing",        action="store_true")
    parser.add_argument("-j",  "--json",                action="store_true")
    parser.add_argument("-v",  "--version",             action="version", version=f"{SCRIPTNAME} {__version__}")
    parser.add_argument("--placeholder",                type=str, default="*")

    args = parser.parse_args()
    try:
        split_parameters(args.parameter)
    except ValueError as error:
        parser.error(str(error))


    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    input_marker = args.placeholder

    if not input_marker:
        parser.error("--placeholder must not be emty")

    if not args.request_file:
        args.url = normalize_cli_markers(args.url, input_marker )
        args.data = normalize_cli_markers(args.data, input_marker )
        args.user_agent = normalize_cli_markers(args.user_agent, input_marker )

        if args.cookie:
            for groups in args.cookie:
                for i, group in enumerate(groups):
                    groups[i] = normalize_cli_markers(group, input_marker)

        if args.headers:
            for groups in args.headers:
                for i, group in enumerate(groups):
                    groups[i] = normalize_cli_markers(group, input_marker)

    
    
    args.placeholder = INJECTION_MARKER


    args.request_text = None

    if args.request_file is not None:
        request_path = os.path.expanduser(args.request_file)

        if os.path.isfile(request_path):
            args.request_file = os.path.abspath(request_path)

        try:
            args.request_text = read_request_input(args.request_file)
        except (OSError, ValueError) as error:
            parser.error(f"Invalid request file or Base64 input: {error}")

        if not args.request_text.strip():
            parser.error("Request input must not be empty")
        

    ptprinthelper.print_banner(SCRIPTNAME, __version__, args.json, space=0)
    return args


class DefaultVulnerability:
    @staticmethod
    def run(payload_object, definition_contents, request_data, injector: PtInjector):
        for payload_str in payload_object["payload"]:
            response, _ = injector.run_payload_str(request_data, payload_str)

            for current_response in get_response_chain(response):
                dump = ptmisclib.get_response_data_dump(current_response)

                yield [payload_str], [current_response], dump

    @staticmethod
    def check_if_vulnerable(responses, verification_list, injector: PtInjector):
        # verification_list = payload_object.get("verify")
        response = responses.pop()
        """Check if <verification_re> in <response.text>"""
        verification_re = '(' + ')|('.join(verification_list) + ')'
        verification_re = re.compile(verification_re)
        return bool(re.search(verification_re, response.text))

def main():
    global SCRIPTNAME
    SCRIPTNAME = "ptinjector"
    requests.packages.urllib3.disable_warnings()

    if len(sys.argv) == 1 or "-h" in sys.argv or "--help" in sys.argv:
        help = get_help()
        ptprinthelper.help_print(help, SCRIPTNAME, __version__)
        sys.exit(0)

    args = parse_args()
    script = None
    try:
        script = PtInjector(args)
        completed = script.run(args)
        return 0 if completed else 2
    except CookieError as error:
        message = f"Invalid Cookie header: {error}"
        report = script.ptjsonlib if script is not None else ptjsonlib.PtJsonLib()
        request_errors = list(getattr(script, "scan_errors", []))
        request_errors.append({
            "context": "preparing request cookies",
            "type": "CookieError",
            "message": str(error),
        })
        report.add_properties({
            "incomplete": True,
            "requestErrors": request_errors,
        })
        report.set_status("error", message)
        if args.json:
            print(report.get_result_json())
        else:
            ptprinthelper.ptprint(message, "ERROR", clear_to_eol=True, newline_above=True)
        return 2
    finally:
        if script is not None:
            script.stop_local_server()


if __name__ == "__main__":
    sys.exit(main())




