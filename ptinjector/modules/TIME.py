
from decimal import Decimal, ROUND_CEILING
from time import monotonic
from types import SimpleNamespace
from requests.exceptions import ReadTimeout, RequestException
from datetime import timedelta


CONTROL_MAX_AGE_SECONDS = 30
CONTROL_MAX_USES = 10


def get_control(request_data, injector, control_id, force=False):
    cached = request_data.get("time_control")

    if (
        not force
        and cached is not None
        and cached["uses"] < CONTROL_MAX_USES
        and monotonic() - cached["measured_at"] < CONTROL_MAX_AGE_SECONDS
    ):
        return cached["response"]

    request_data.pop("time_control", None)

    errors_before = len(getattr(injector, "scan_errors", []))
    measured_at = monotonic()

    response, _ = injector.run_payload_str(
        request_data, control_id, log_payload=False
    )

    if (
        200 <= response.status_code < 400
        and len(getattr(injector, "scan_errors", [])) == errors_before
    ):
        request_data["time_control"] = {
            "response": response,
            "measured_at": measured_at,
            "uses": 0,
        }

    return response

def send_timing_payload(
    request_data, injector, payload, baseline_response, delay, log_group=None
):
    errors_before = len(getattr(injector, "scan_errors", []))
    required_delay = delay / 2 if delay is not None else None
    timeout = required_delay
    configured_timeout = getattr(injector, "timeout", None)
    threshold_reachable = (
        timeout is not None
        and (configured_timeout is None or timeout <= configured_timeout)
    )
    request_with_timeout = getattr(
        injector, "run_payload_str_with_timeout", None
    )

    try:
        if request_with_timeout is None or not threshold_reachable:
            response, dump = injector.run_payload_str(
                request_data, payload, log_group=log_group
            )
        else:
            response, dump = request_with_timeout(
                request_data,
                payload,
                timeout=(configured_timeout, timeout),
                log_group=log_group,
            )
    except ReadTimeout as error:
        if not threshold_reachable:
            request_data.pop("time_control", None)
            raise

        if hasattr(injector, "consecutive_request_errors"):
            injector.consecutive_request_errors = 0

        # A read timeout at this threshold is the timing signal. The timeout
        # closes the pending request, so represent the threshold as a response
        # and let the normal evidence/reporting path process it.
        response = SimpleNamespace(
            status_code=baseline_response.status_code,
            elapsed=timedelta(
                seconds=response_time(baseline_response) + timeout
            ),
            history=[],
            url=getattr(baseline_response, "url", ""),
            text="",
            content=b"",
            headers={},
            timing_cutoff=True,
        )
        dump = getattr(
            error,
            "ptinjector_request_dump",
            {"request": "", "response": ""},
        )
    except RequestException:
        request_data.pop("time_control", None)
        raise

    cached = request_data.get("time_control")
    if cached is not None:
        cached["uses"] += 1
        if (
            response.status_code != cached["response"].status_code
            or len(getattr(injector, "scan_errors", [])) != errors_before
        ):
            request_data.pop("time_control", None)

    return response, dump


class TimingResponses(list):
    def __init__(self, responses, progressive):
        super().__init__(responses)
        self.progressive = progressive

from ptinjector.response_utils import get_response_chain
def response_time(response):
    total = 0.0

    for part in get_response_chain(response):
        total += part.elapsed.total_seconds()

    return total


def expected_delay(verification_list):
    if len(verification_list) != 1:
        return None

    try:
        delay = float(verification_list[0])
    except (TypeError, ValueError):
        return None

    return delay if delay > 0 else None

def delay_steps(final_delay ):
    steps=[]

    for delay in (0.0001, 0.001, 0.01, 0.1, 1):
        if delay < final_delay:
            steps.append(delay)
 
    steps.append(final_delay)
    return steps 

def format_waitfor_delay(delay):
    value = Decimal(str(delay))

    if not value.is_finite() or value <= 0:
        raise ValueError("WAITFOR delay must be a positive finite number.")

    total_ms = int(
        (value * 1000).to_integral_value(rounding=ROUND_CEILING)
    )

    if total_ms >= 86_400_000:
        raise ValueError("WAITFOR delay must be less than 24 hours.")

    total_seconds, milliseconds = divmod(total_ms, 1000)
    total_minutes, seconds = divmod(total_seconds, 60)
    hours, minutes = divmod(total_minutes, 60)

    return f"{hours:02d}:{minutes:02d}:{seconds:02d}.{milliseconds:03d}"

def render_payload(payload_template, delay):
    if "PTINJECTORDELAYHOURS" in payload_template:
        hours, minutes, seconds = format_waitfor_delay(delay).split(":")
        seconds, milliseconds = seconds.split(".")

        replacements = {
            "PTINJECTORDELAYHOURS": hours,
            "PTINJECTORDELAYMINUTES": minutes,
            "PTINJECTORDELAYSECONDS": seconds,
            "PTINJECTORDELAYMILLISECONDS": milliseconds,
        }

        for marker, value in replacements.items():
            payload_template = payload_template.replace(marker, value)

    return payload_template.replace("PTINJECTORDELAY", str(delay))
    


def pair_has_expected_delay(
    baseline_response, payload_response, delay, progressive=False
):
    if (
        baseline_response.status_code != payload_response.status_code
        or not 200 <= payload_response.status_code < 400
    ):
        return False

    baseline_time = sum(
        (part.elapsed for part in get_response_chain(baseline_response)),
        timedelta(),
    )
    payload_time = sum(
        (part.elapsed for part in get_response_chain(payload_response)),
        timedelta(),
    )

    increase = payload_time - baseline_time
    required_delay = delay / 2

    return increase >= timedelta(seconds=required_delay)

def run(payload_object, definition_contents, request_data, injector):
    threshold = expected_delay(payload_object.get("verify", []))

    for payload_index, payload_template in enumerate(payload_object["payload"]):
        log_group = object()
        progressive = "PTINJECTORDELAY" in payload_template
        if progressive:
            if threshold is None:
                raise ValueError("TIME requires one positive number in verify.")
            steps = delay_steps(threshold)
        else:
            steps = [None]

        for step_index, requested_delay in enumerate(steps):
            payload_str = (
                render_payload(payload_template, requested_delay)
                if requested_delay is not None else payload_template
            )

            control_id = f"{injector.RANDOM_STRING}-control-{payload_index}"
            if requested_delay is not None:
                control_id += f"-{step_index}"

            errors_before = len(getattr(injector, "scan_errors", []))
            baseline = get_control(
                request_data, injector, f"{control_id}-1"
            )
            response, dump = send_timing_payload(
                request_data,
                injector,
                payload_str,
                baseline,
                threshold,
                log_group=log_group,
            )

            responses = TimingResponses([baseline, response], progressive)
            confirmed = False

            if (
                threshold is not None
                and len(getattr(injector, "scan_errors", [])) == errors_before
                and 200 <= response.status_code < 400
                and baseline.status_code == response.status_code
                and pair_has_expected_delay(
                    baseline, response, threshold, progressive=progressive
                )
            ):
                confirmed = check_if_vulnerable(
                    responses, [threshold], injector
                )

            yield [payload_str], responses, dump

            if confirmed:
                break



def check_if_vulnerable(responses, verification_list, injector):
    """Return True when the payload exceeds half the configured delay."""
    delay = expected_delay(verification_list)
    if delay is None:
        print(verification_list, "Invalid definition: 'verify' field must contain one positive number.")
        return False

    if len(responses) != 2:
        return False

    progressive = getattr(responses, "progressive", False)

    return pair_has_expected_delay(
        responses[0],
        responses[1],
        delay,
        progressive=progressive,
    )



def find_evidence(responses, verification_list, injector):
    if not check_if_vulnerable(responses, verification_list, injector):
        return None

    delay = expected_delay(verification_list)
    required_increase = delay / 2
    comparison = ">="

    lines = [
        "Time-based evidence (times include redirects).",
        f"Required increase over control: {comparison} {required_increase:.6f} s.",
    ]

    control_time = response_time(responses[0])
    payload_time = response_time(responses[1])
    increase = payload_time - control_time

    lines.append(
        f"Control={control_time:.6f} s, payload={payload_time:.6f} s, "
        f"increase=**{increase:.6f} s**."
    )

    if getattr(responses[1], "timing_cutoff", False):
        lines.append("The request was closed at the timing threshold.")

    return {
        "response": responses[-1],
        "spans": [],
        "poc": "\n".join(lines),
    }
