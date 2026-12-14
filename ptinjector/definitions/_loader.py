import re
import os
import json

from ptlibs import ptprinthelper
from ptinjector.payloadgenerator import prepare_templates
from typing import Optional, List

from ptlibs import ptprinthelper, ptmisclib, ptjsonlib, ptnethelper, ptcharsethelper
from ptlibs.parsers.http_request_parser import HttpRequestParser
from urllib.parse import urlparse

FOLDER_PATH: str = os.path.dirname(__file__)

class DefinitionsLoader:
    def __init__(self, args, random_string):
        self.use_json = args.json
        self.RANDOM_CODE: str = random_string
        self.verification_url: str = args.verification_url
        self.technologies: set = set([technology.lower() for technology in args.technology if args.technology])
        self.available_definition_files: list = self.get_definition_files(args.tests)
        if not args.request_file:
            self.TESTED_URL = urlparse(args.url).hostname
        else:
            self.ptjsonlib: object = ptjsonlib.PtJsonLib()
            request_parser: object = HttpRequestParser(ptjsonlib=ptjsonlib, use_json=False, placeholder=args.placeholder)

            raw_request = args.request_text
            url, method, headers, request_data = parse = request_parser.parse_http_request(raw_request)
            self.TESTED_URL = urlparse(url).hostname

    @staticmethod
    def get_definition_files(tests: list):

        def is_payload_name(s: str, prefixes: List[str] = ['']) -> bool:
            result: bool = s[0] != '_' and s[0] != '.' and s[-5:] == '.json'
            if prefixes:
                result = result and any(s.startswith(prefix) for prefix in prefixes)
            return result

        filenames = sorted([
                f for f in os.listdir(FOLDER_PATH)
                if is_payload_name(f, tests) and os.path.isfile(os.path.join(FOLDER_PATH, f))
        ])
        return filenames

    def load_definitions(self) -> dict:
        """
        Load and validate JSON definitions from available files.

        This method reads through the available definition files, validates their
        structure and values, replaces any placeholders within the contents, and
        loads the valid definitions into a dictionary. If no valid definitions are
        found, an exception is raised.

        Args:
            specified_tests (Optional[List[str]], optional): A list of specific tests to load.
                                                            If None, all available tests will be loaded.
                                                            Defaults to None.

        Returns:
            dict: A dictionary containing the loaded and validated definitions.

        Raises:
            Exception: If no valid definitions are available.
        """
        def gettags(d: dict) -> set:
            assert d is not None
            return set(d.get('technologies', {}))


        def make_tag_checker(tags: set):
            if tags is None:
                return set()
            return lambda x: tags == {} or gettags(x).intersection(tags)


        def take_by_tags(ds, tags):
            return list(filter(make_tag_checker(tags), ds))

        loaded_definitions: dict = {}
        skipped_tests: list = []
        for definition_filename in self.available_definition_files:
            definition_name: str = definition_filename .split(".json")[0]
            definition_contents = DefinitionsLoader.read_definition_file(definition_filename)
            if not self.validate_json_structure_and_values(definition_contents, definition_filename):
                skipped_tests.append(definition_filename)
                continue

            if "vulnerability" not in definition_contents and definition_contents.get("vuln_code"):
                definition_contents["vulnerability"] = definition_contents["vuln_code"]

            if self.technologies:
                definition_contents['payloads'] = take_by_tags(definition_contents['payloads'], self.technologies)

            # Replace placeholders and add to loaded definitions
            definition_contents = self.process_payloads_and_replace_placeholders(definition_contents)
            definition_contents['payloads'] = list(prepare_templates(definition_contents['payloads']))
            loaded_definitions.update({definition_name : definition_contents})


        if skipped_tests:
            ptprinthelper.ptprint(f"Skipped tests: {', '.join(skipped_tests)} - definitions do not contain any valid payloads.", "WARNING", condition=not self.use_json)

        if loaded_definitions:
            ptprinthelper.ptprint(f" ", "TEXT", condition=not self.use_json)
            return loaded_definitions
        else:
            raise Exception("No definitions were loaded")

    def matches_specified_test(self, definition_filename: str, specified_tests: list):
        """Returns True if <definition_filename> matches any of the <specified_tests>"""
        return True if [test for test in specified_tests if definition_filename.startswith(f'{test}_')] else False

    @staticmethod
    def read_definition_file(definition_filename: str, ) -> dict|None:
        try:
            file_path: str = os.path.join(FOLDER_PATH, definition_filename )
            with open(file_path, 'r') as file:
                return json.load(file)
        except json.JSONDecodeError:
            pass #print(f"Error decoding JSON in '{definition_file}'. Check the file structure.")
            return None

    def validate_json_structure_and_values(self, json_data: dict, definition_filename) -> bool:
        """
        Validates the structure of the provided JSON data.

        This function checks if the provided JSON data has the required keys
        ("description" and "payloads") and that these keys contain values of the
        correct type.

        Args:
            json_data (dict): The JSON data to validate.
            definition_filename (str): Filename of loaded json_data


        Returns:
            bool: True if the JSON data is valid, False otherwise.
        """
        
        

        required_top_level_keys = ["description", "payloads"]
        # Check top-level keys and their types
        if not json_data or not all(key in json_data for key in required_top_level_keys) or not isinstance(json_data["description"], str) or not isinstance(json_data["payloads"], list):
            #ptprinthelper.ptprint(f"Warning: File {definition_filename} is not of a valid structure. Please ensure that the file follows the correct structure and contains valid values.", "WARNING", condition=not self.use_json)

            return False
        else:
            hodnota = json_data.get("redirect", True)  # Načtení hodnoty s výchozí hodnotou.
            if not isinstance(hodnota, bool):       # Ověření, zda má hodnota typ bool.
                return False

            if "place" in json_data:
                if json_data["place"] not in ("Host", "URL"):
                    return False

            if "target" in json_data:

                target = json_data["target"]
                
                if not isinstance(target, dict):
                    return False

                headers = target.get("header")

                if not isinstance(headers, list) or not headers:
                    return False

                for header in headers:
                    if not isinstance(header, str) or not header.strip():
                        return False

            

            return True


    def process_payloads_and_replace_placeholders (self, json_data: dict):
        """Replaces found placeholders inside definition files. Also converts any int to str."""
        def replace_placeholder(match, callback_code=None):
            # Extract the number from the match
            if match.group().upper() == "[URL]":
                if self.verification_url:
                    code = callback_code or self.RANDOM_CODE
                    return self.verification_url + f"/save/{code}"
                else:
                    return "[URL]"
            else:
                num = int(match.group(1))  # Convert captured group to integer
                # Return my_string sliced to the length of num
                return self.RANDOM_CODE[:num]

        # Matches [RANDOM_(digits)] or [URL|url]
        placeholders_re_pattern = re.compile(r"\[RANDOM_(\d+)\]|\[(URL|url)\]", re.VERBOSE)
        required_payload_keys = ["payload", "verify", "type"]
        invalid_payloads = []

        for payload_index, payload_object in reversed(list(enumerate(json_data["payloads"]))):
            # Check each item in "payloads" for required keys and non-empty values before processing.
            is_boolean = str(payload_object.get("type", "")).upper() == "BOOLEAN"

            if (
               not all(key in payload_object for key in required_payload_keys)
               or not payload_object.get("payload")
                or not payload_object.get("type")
               or (not is_boolean and not payload_object.get("verify"))
                  or(
                   is_boolean
                  and not isinstance(payload_object.get("verify"), list)
                )
            ):
                invalid_payloads.append(payload_object)
                json_data["payloads"].pop(payload_index)
                continue

            # Convert payload and verify keys to lists if they are strings
            payload_object["payload"] = [payload_object["payload"]] if isinstance(payload_object["payload"], str) else payload_object["payload"]
            payload_object["verify"]  = [payload_object["verify"]] if isinstance(payload_object["verify"], (str, int)) else payload_object["verify"]

            # Convert verify values to strings
            payload_object["verify"] = [str(value) for value in payload_object["verify"]]

            # Check if payload should be skipped based on technology
            if self.technologies:
                if payload_object.get("technology") and payload_object["technology"].lower() not in self.technologies:
                    #print(f"Skipping payload due to unmatched technology: {payload_object}")
                    json_data["payloads"].pop(payload_index)
                    continue

            # Check if payload should be skipped based on verification URL
            if not self.verification_url and payload_object["type"].lower() == "request":
                #print(f"Skipping payload due to missing verification URL: {payload_object}")
                json_data["payloads"].pop(payload_index)
                continue

            # REPLACE PLACEHOLDERS
            payload_object["verify"] = [re.sub(placeholders_re_pattern, replace_placeholder, text) for text in payload_object["verify"]]
            payload_object["verify"] = [text.replace("[tested.domain]", self.TESTED_URL, -1) for text in payload_object["verify"]]
            if is_boolean:
                pairs = payload_object["payload"]
                valid_pairs = isinstance(pairs, list)

                if valid_pairs:
                    for pair in pairs:
                        if (
                            not isinstance(pair, list)
                            or len(pair) != 2
                            or not isinstance(pair[0], str)
                            or not isinstance(pair[1], str)
                        ):
                            valid_pairs = False
                            break

                if not valid_pairs: 
                    invalid_payloads.append(payload_object)
                    json_data["payloads"].pop(payload_index)
                    continue

                processed_pairs = []

                for pair in pairs:
                    processed_pair = []
                    for payload in pair: 
                        payload = re.sub(

                            placeholders_re_pattern,replace_placeholder, payload
                        )

                        processed_pair.append(
                            payload.replace("[tested.domain]", self.TESTED_URL)
                        )

                    processed_pairs.append(
                        processed_pair
                    )

                payload_object["payload"] = processed_pairs
                continue



            processed_payloads = []

            verification_urls = []
            is_request_payload = payload_object["type"].casefold() == "request"
            for payload_string_index, payload in enumerate(payload_object["payload"]):
                callback_code = (
                    f"{self.RANDOM_CODE}-{payload_index}-{payload_string_index}"
                    if is_request_payload else None
                )
                payload = re.sub(
                    placeholders_re_pattern,
                    lambda match: replace_placeholder(match, callback_code),
                    payload,
                )
                processed_payloads.append(payload.replace("[tested.domain]", self.TESTED_URL, -1))
                if callback_code:
                    verification_urls.append(f"{self.verification_url}/verify/{callback_code}")

            payload_object["payload"] = processed_payloads
            if verification_urls:
                payload_object["verification_urls"] = verification_urls


        if invalid_payloads and json_data["payloads"]:
            ptprinthelper.ptprint(f"Found invalid payloads, they will be skipped.", "WARNING", condition=not self.use_json)

        return json_data

    @staticmethod
    def get_definitions_help():
        """Builds and returns help rows"""
        help_rows = []
        for file_name in DefinitionsLoader.get_definition_files([]):
            try:
                row = ["", "", f' {file_name.rsplit(".json")[0].split()[0]}', f'  Test for {DefinitionsLoader.read_definition_file(file_name).get("description")}']
            except:
                row = ["", "", f' {file_name.rsplit(".json")[0].split()[0]}', f'  Test for {file_name.rsplit(".json")[0].split()[0]}']
            finally:
                help_rows.append(row)

        return sorted(help_rows, key=lambda x: x[2])
