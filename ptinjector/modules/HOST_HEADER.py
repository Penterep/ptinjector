from ptlibs import ptmisclib
from ptinjector.response_utils import get_response_chain



def run(payload_object, definition_contents, request_data, injector):

    for payload_str in payload_object["payload"]:


        response, _ = injector.run_payload_str(
            request_data, payload_str
        )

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
    content_type = (
        payload_response.headers.get("Content-Type", "")
        .split(";", 1)[0].strip().casefold()
    )

    if content_type != "text/html" or payload not in payload_response.text:
        return None


    start = payload_response.text.find(payload)
    return {
        "response": payload_response,
        "spans": [(start, start + len(payload))],
        "request_header_names": ["Host"],
    }


def check_if_vulnerable(responses, verification_list, injector):
    return find_evidence(responses, verification_list, injector) is not None
