from bs4 import BeautifulSoup as bsoup
import hashlib
import xml.etree.ElementTree as ET
import json
import re
from ptinjector._sequence_matcher import ExactSequenceMatcher as SequenceMatcher
import html
from urllib.parse import quote, quote_plus, unquote, unquote_plus


def get_md5(s: str):
    h = hashlib.new('md5', s.encode())
    return h.digest()

def split_content(text):
    return re.findall(r"\w+(?:[-:./+]\w+)*|[^\w]", text)

def find_dynamic_regions(first_text, second_text):
    first_parts = split_content(first_text)

    if first_text == second_text:
        return {
            "reference": first_parts,
            "regions": [],
        }

    second_parts = split_content(second_text)

    matcher = SequenceMatcher(
        None, first_parts, second_parts, autojunk= False
    )

    regions = []

    for operation, start, end, other_start, other_end in matcher.get_opcodes():
        if operation != "equal":
            regions.append((start, end))
    return {
        "reference": first_parts,
        "regions": regions,
    }

def remove_dynamic_content(text, models, positions=None):
    parts = split_content(text)
    ignored = set()

    for model in models:
        if not model["regions"]:
            continue

        matcher = SequenceMatcher(
            None, model["reference"], parts, autojunk=False
        )

        for operation, start, end, new_start, new_end in matcher.get_opcodes():
            for dynamic_start, dynamic_end in model["regions"]:
                if operation == "equal":
                    left = max(start, dynamic_start)
                    right = min(end, dynamic_end)
                    for index in range(left, right):
                        ignored.add(new_start + index - start)

                elif start == end:
                    if (
                        dynamic_start < start < dynamic_end
                        or dynamic_start == dynamic_end == start
                    ):
                        ignored.update(range(new_start, new_end))

                elif dynamic_start <= start and end <= dynamic_end:
                    ignored.update(range(new_start, new_end))

    clean_parts = []
    clean_positions = []
    offset = 0

    for index, part in enumerate(parts):
        end = offset + len(part)

        if index not in ignored:
            clean_parts.append(part)
            if positions is not None:
                clean_positions.extend(positions[offset:end])

        offset = end

    clean_text = "".join(clean_parts)
    if positions is not None:
        return clean_text, clean_positions

    return clean_text


def positions_to_spans(positions):
    spans = []

    for position in positions:
        if position is None:
            continue

        if spans and position == spans[-1][1]:
            start, _ = spans[-1]
            spans[-1] = (start, position + 1)
        else:
            spans.append((position, position + 1))

    return spans

def replace_reflection_with_positions(text, value, positions):
    if not value:
        return text, positions

    parts = []
    new_positions = []
    previous_end = 0

    for match in re.finditer(re.escape(value), text):
        start, end = match.span()

        parts.append(text[previous_end:start])
        new_positions.extend(positions[previous_end:start])

        parts.append("[PAYLOAD]")
        new_positions.extend([None] * len("[PAYLOAD]"))

        previous_end = end

    parts.append(text[previous_end:])
    new_positions.extend(positions[previous_end:])

    return "".join(parts), new_positions


def remove_reflected_payload(text, payload, with_positions=False):

    positions = list(range(len(text))) if with_positions else None

    if not payload:
        if with_positions:
            return text, positions
        return text

    payloads = [payload] if isinstance(payload, str) else payload
    payload_values = set()

    for value in payloads:
        if not value:
            continue

        payload_values.update({
            value,
            unquote(value),
            unquote_plus(value),
        })

        try:
            payload_values.add(json.loads('"' + value + '"'))
        except json.JSONDecodeError:
            pass

    variants = set()
    for value in payload_values:
        variants.update({
            value,
            html.escape(value),
            html.escape(value, quote=False),
            quote(value, safe=""),
            quote_plus(value, safe=""),
            json.dumps(value)[1:-1],
            json.dumps(value, ensure_ascii=False)[1:-1],
        })

    for value in list(variants):
        variants.add(value.replace("&#x27;", "&#39;"))


    for value in sorted(variants, key=len, reverse=True):
        if with_positions:
            text, positions = replace_reflection_with_positions(
                text, value, positions
            )
        else:
            text = text.replace(value, "[PAYLOAD]")

    if with_positions:
        return text, positions

    return text


def get_baseline(request_data, injector):
    if "boolean_baseline" in request_data:
        return request_data["boolean_baseline"]

    request_data["boolean_baseline"] = None
    errors_before = len(injector.scan_errors)
    invalid_value = f"ptinjector_invalid_{injector.RANDOM_STRING}"

    invalid_first, _ = injector.run_payload_str(
        request_data, invalid_value, log_payload=False
    )
    invalid_second, _ = injector.run_payload_str(
        request_data, invalid_value, log_payload=False
    )
    valid_first = injector.send_original_request(request_data)
    valid_second = injector.send_original_request(request_data)

    if len(injector.scan_errors) != errors_before:
        return None

    baseline = {
        "invalid": [invalid_first, invalid_second],
        "valid": [valid_first, valid_second],
        "dynamic_models": [
            find_dynamic_regions(invalid_first.text, invalid_second.text),
            find_dynamic_regions(valid_first.text, valid_second.text),

        ]
    }

    request_data["boolean_baseline"] = baseline
    return baseline

def run(payload_object, definition_contents, request_data, injector):
    baseline = get_baseline(request_data, injector)
    if baseline is None:
        return

    for true_payload, false_payload in payload_object["payload"]:
        true_payload = true_payload.replace("[VALUE]", request_data["original_value"])
        false_payload = false_payload.replace("[VALUE]", request_data["original_value"])
        errors_before = len(injector.scan_errors)

        true_response, true_dump = injector.run_payload_str(
            request_data, true_payload
        )
        false_response, false_dump = injector.run_payload_str(
            request_data, false_payload
        )

        if len(injector.scan_errors) != errors_before:
            continue

        comparison = {
            "baseline": baseline,
            "true_response": true_response,
            "false_response": false_response,
            "true_payload": true_payload,
            "false_payload": false_payload,
            "true_dump": true_dump,
            "false_dump": false_dump,
        }

        yield [true_payload, false_payload], comparison, true_dump


def json_to_pathtags(loaded_json):
    """"
    Creates tags for easier comparasion of json content.
    Ex:
    {
        "a": "Avalue",
        "b":{
            "c": "BCvalue"
        }
    }
    ->
    a: Avalue
    b:c: BCvalue
    """
    result = []
    keys = []

    def recurse(current):
        if type(current) in {str, int}:
            result.append(":" + ":".join(keys) + str(current))
            return
        for k in current:
            if type(current[k]) == str:
                result.append(":".join(keys) + k + ": " + current[k])
            elif type(current[k]) == list:
                keys.append(k)
                for e in current[k]:
                    recurse(e)
                keys.pop()
            elif type(current[k]) == dict:
                keys.append(k + ":")
                recurse(current[k])
                keys.pop()
    # ignoring 'pathologicaly nested' json
    try:
        recurse(loaded_json)
    except RecursionError:
        pass

    return set(result)

def tagset(response) -> set:
    content_type = response.headers.get('Content-Type', '').split(';', 1)[0].strip().casefold()

    try:
        if content_type == 'text/html':
            links = bsoup(response.text, 'html.parser').find_all('a')
            return {link.decode_contents() for link in links}

        if content_type in {"application/json", "text/x-json", "text/json"}:
            return json_to_pathtags(json.loads(response.text))

        if content_type in {"application/xml", "text/xml"}:
            elements = set()
            tree = ET.fromstring(response.text)
            for elem in tree.iter():
                elements.add((elem.tag, elem.text))
            return elements
    except (ET.ParseError, json.JSONDecodeError, TypeError):
        pass

    return {response.content}


def error_code_check(responses, verification_list):

    if len(responses) < 5:
        return False

    status_codes = [r.status_code for r in responses]

    return status_codes[1] == 200 and status_codes[2] == 200 and any(500 == round(sc, -2) for sc in status_codes)

def equivalence_check(responses, verification_list):
    """
    Used to evaluate payload objects of the form:
    "SQL always false"
    "some valid value" (like id 1)
    "second valid value" (like 5)
    "SQL expression which evaluetes to 5"
    "SQL other expression which evaluates to 5"
    "SQL yet different expression which evaluetes to 5"
    ...

    If we can retrieve the same unique content with different SQL expressions (here for example evaluating to 5) it means
    they were evaluated - hence there is an injection.
    """

    if any(r.status_code != 200 for r in responses):
        return False

    # to filter out contents returned for different payloads or for 'false' payloads (ei. and false--+ and similar)
    false_contents = tagset(responses[0])
    common_contents = tagset(responses[1])
    response_contents = list()

    for r in responses[2:]:
        contents = tagset(r)
        common_contents = common_contents.intersection(contents)
        response_contents.append(contents)

    response_contents_filtered = [c.difference(common_contents).difference(false_contents) for c in response_contents]
    total_elements = sum(len(s) for s in response_contents_filtered)
    contents_union = set()
    for s in response_contents_filtered:
        contents_union = contents_union.union(s)

    # if the contents_union has less than total_elements it means there were duplicates
    # in response_contents_filtered, so different SQL expressions returned the same contents
    # which also were not default-returned, (since we removed false_contents and there is a check for
    # nonempty contents_union in case the same content is returned.

    return (len(contents_union) < total_elements) and len(contents_union) != 0


def increasing_limit_check(responses, verification_list):
    if len(responses) < 2 or any(response.status_code != 200 for response in responses):
        return False

    differencesum = 0
    prev = set(bsoup(responses[0].text, 'html.parser').text.splitlines())
    for i in range(1, len(responses)):
        current = set(bsoup(responses[i].text, 'html.parser').text.splitlines())
        differencesum += int(1 == len(current.difference(prev)))
        prev = current

    return differencesum == len(responses) - 1

def prepare_boolean_response(comparison, variant):
    cache = comparison.setdefault("_prepared_responses", {})

    if variant not in cache:
        text, positions = remove_reflected_payload(
            comparison[f"{variant}_response"].text,
            [comparison["true_payload"], comparison["false_payload"]],
            with_positions=True,
        )

        cache[variant] = remove_dynamic_content(
            text,
            comparison["baseline"]["dynamic_models"],
            positions,
        )

    return cache[variant]

def check_if_vulnerable(comparison, verification_list, injector):
    payloads = [
        comparison["true_payload"],
        comparison["false_payload"],
    ]

    true_text = remove_reflected_payload(
        comparison["true_response"].text,
        payloads,
    )
    false_text = remove_reflected_payload(
        comparison["false_response"].text,
        payloads,
    )

    if true_text == false_text:
        return False

    true_text, _ = prepare_boolean_response(comparison, "true")
    false_text, _ = prepare_boolean_response(comparison, "false")

    return true_text != false_text

def find_boolean_evidence(comparison):
    prepared = {}
    evidence = {"true": [], "false": []}


    for variant in ("true", "false"):
        text, positions = prepare_boolean_response(comparison, variant)

        parts = split_content(text)
        offsets = [0]
        for part in parts:
            offsets.append(offsets[-1] + len(part))

        prepared[variant] = {
            "parts": parts,
            "offsets": offsets,
            "positions": positions,
        }

    matcher = SequenceMatcher(
        None, prepared["true"]["parts"], prepared["false"]["parts"],
        autojunk=False,
    )

    for operation, a, b, c, d in matcher.get_opcodes():
        if operation == "equal":
            continue

        changes = {}
        for variant, first, last in (("true", a, b), ("false", c, d)):
            item = prepared[variant]
            start = item["offsets"][first]
            end = item["offsets"][last]
            changes[variant] = positions_to_spans(item["positions"][start:end])

        if not any(changes.values()):
            continue

        for variant, first in (("true", a), ("false", c)):
            spans = changes[variant]
            if not spans:
                item = prepared[variant]
                start = item["offsets"][first]
                original = comparison[f"{variant}_response"].text
                anchor = next(
                    (p for p in item["positions"][start:] if p is not None),
                    len(original),
                )
                anchor = min(anchor, max(0, len(original) - 1))
                spans = [(anchor, anchor)]

            evidence[variant].extend(spans)

    return evidence
