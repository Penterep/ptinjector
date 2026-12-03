from ptlibs import ptmisclib
from ptinjector.response_utils import get_response_chain
def run(payload_object, definition_contents, request_data, injector):


    for payload_str in payload_object["payload"]:
        response, _ = injector.run_payload_str(request_data, payload_str)

        for current_response in get_response_chain(response):
            dump = ptmisclib.get_response_data_dump(current_response)

            yield [payload_str], [
                current_response,
                payload_str,
            ], dump


def find_evidence(responses, verification_list, injector):
    if len(responses) != 2:
        return None

    payload_response, payload = responses
    payload_location = payload_response.headers.get("Location", "")

    if not 300 <= payload_response.status_code < 400:
        return None

    if not payload:
        return None

    if  payload not in payload_location:
        return None



    return {
        "response": payload_response,
        "spans": [],
        "header_names": ["Location"],
    }


def check_if_vulnerable(responses, verification_list, injector):
    return find_evidence(responses, verification_list, injector) is not None