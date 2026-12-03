
from ptlibs import ptmisclib
from ptinjector.response_utils import get_response_chain

def run(payload_object, definition_contents, request_data, injector):


    for payload_str in payload_object["payload"]:
        response, _ = injector.run_payload_str(request_data, payload_str)

        for current_response in get_response_chain(response):
            dump = ptmisclib.get_response_data_dump(current_response)

            yield [payload_str], [current_response], dump

def find_evidence(responses, verification_list, injector):
    if len(responses) != 1 or not verification_list:
        return None

    payload_response = responses[0]
    matched_headers = set()

    for expected_header in verification_list:
        expected_name, separator, expected_value = expected_header.partition(":")

        if not separator or not expected_name:
            continue

        for name, value in payload_response.headers.items():
            if (
                name.casefold() == expected_name.casefold()
                and value.strip(" \t") == expected_value.strip(" \t")
            ):
                matched_headers.add(name)

    if not matched_headers:
        return None

    return {
        "response": payload_response,
        "spans": [],
        "header_names": sorted(matched_headers),
    }


def check_if_vulnerable(responses, verification_list, injector):
    return find_evidence(responses, verification_list, injector) is not None