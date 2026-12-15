# Definitions

Definitions are files which define payloads and methods of checking whether the target
is vulnerable.

The only supported definition format is .json, which MUST contain:
'description', 'payloads' top level keys and optionally also 'vuln_code', 'vulnerability', 'redirect', 'place' and 'target' top level keys,
where 'payloads' must contain a payload object itself containing: 'payload', 'type', 'verify' and optionally 'tags' and 'vars' keys.

## definition.json file format

- description: self-explanatory, description of the tested vulnerability
- vuln_code: vulnerability identifier reported as `vulnCode` in JSON output (for example `PTV-WEB-INJECT-SQLU`).
- vulnerability: legacy name for the same identifier. If both keys are present, this value takes precedence.
- redirect: optional boolean controlling whether HTTP redirects are followed for this definition's test requests. Defaults to `true` when omitted. Set to `false` to inspect the direct response without following the redirect. Use JSON booleans (`true` or `false`), not strings such as `"false"`.
- place: optional injection location. Supported values are the exact strings `"Host"` and `"URL"`. `"Host"` tests the Host header; `"URL"` appends the payload to the URL query. Both modes work without existing query or body parameters and do not require `-P` or a placeholder. When omitted, the usual parameter and placeholder selection applies. Other values are rejected when loading the definition.
- payloads: list of payload objects

- payload (object): MUST contain the keys 'payload', 'type', 'verify' and optionally also 'tags', 'vars'
- payload: nonempty list of strings to send to the target. For `BOOLEAN`, use a list of two-string pairs instead; each pair is sent in order and its responses are compared. Strings can contain '[RANDOM_N]' with some positive N, which is replaced with a random N-digit string each run.
- verify: nonempty list of strings to pass to the verification module. For `BOOLEAN`, an empty list (`[]`) is supported because detection compares responses without a predefined signature.
- type: a string determining the type of verificator module to perform the checking, for module documentation see modules.md, supported types are those for which there is TYPE.py in the _modules_ directory
- tags: this is optional field used to give the tool extra information about the particular payload object. This is used for performing only subsets of tests (lets say we know the target runs PostgreSQL, then we can test only payloads specific to it instead of all of those defined.) and also for defining payload object as templated - that is one whose payloads are not directly sent to target but rather used to generate multiple payloads.
- vars: also optional field used for defining variables for templated payload objects, described below in the templates section
- target: optional restriction on selected input locations. Currently supports `{"header": ["Host"]}`, allowing the test only when placeholders occur in values of the listed headers. Header names are compared case-insensitively. Placeholders in other headers, header names, the URL, or the request body exclude the test. When `target` is omitted, no additional input restriction applies.

### definition.json minimal example

```json
{
    "description": "vulnerability",
    "vuln_code": "ID",
    "payloads": [payload1, payload2, ... payloadN]
}

```

where each paylod is

```json
{
    "payload":[
        "string1",
        "string2",
        ...
        "stringM"
    ],
    "type": "REGEX",
    "verify": ["some IOC string"],
    "tags": ["somesoftware"]
}
```

### Redirect handling

Place `redirect` at the top level of the definition, alongside `description` and `payloads`. The setting applies to all test requests for that definition, including control requests used by verification modules. Other definitions keep their own setting or the default of `true`.

With `"redirect": false`, test requests use the original endpoint without applying a redirect discovered by the shared initial request. The shared initial request itself never follows redirects, regardless of this setting.

The `openredirect` definition sets `"redirect": false`. Its `REDIRECT` module sends the defined payloads without an additional random control request. It reports a vulnerability when a response has a status in the range 300–399 and its `Location` header contains the nonempty payload. The `Location` header is highlighted as evidence; visiting the redirect destination is not required.

### CRLF injection

The `crlf` definition uses `"redirect": false` to inspect the direct response. Its 24 payloads combine:

- The destination `www.example.com` or `[tested.domain]`.
- The prefix `http://`, `https://`, or `//`.
- An optional `/` after the destination.
- An optional `?foo=` before the encoded CRLF and injected header.

Each payload ends with `%0D%0A[RANDOM_10]:[RANDOM_10]`. Both placeholders use the same ten-digit random marker, also substituted into `verify`. `[tested.domain]` is the hostname extracted from the tested URL or request file, without the scheme, port, path, or query.

The `HEADER` verifier expects entries in `name:value` format, splitting at the first colon. Header names are compared without regard to case. Values must match exactly after trimming surrounding spaces and tabs; value comparison is case-sensitive. A marker appearing only in the response body or inside another header's value is insufficient. The matching HTTP header is highlighted as evidence.

For example, one payload object in a definition with `"redirect": false` can be written as:

```json
{
  "payload": ["http://[tested.domain]%0D%0A[RANDOM_10]:[RANDOM_10]"],
  "verify": ["[RANDOM_10]:[RANDOM_10]"],
  "type": "HEADER"
}
```

`HEADER` sends only the defined payloads, with no additional random control request. The scanner still sends its shared initial request to the original target. CRLF detection does not require a redirect status code or a visit to the redirect destination.

```bash
ptinjector -u 'http://www.penterepmail.loc/redir.php?url=*' -ts crlf -vv
```

Automated tests cover matching header names and values, false positives from body reflection and partial matches, and GET/POST scans that highlight the injected header without following redirects or sending control requests.

### Host header injection

Place `"place": "Host"` at the top level of the definition, alongside `description` and `payloads`. The `hhi` definition uses this setting with a single payload, `www.example.com`. It does not require `-P` or a placeholder:

```bash
ptinjector -u 'http://www.penterepmail.loc/' -ts hhi -vv
```

The `HOST_HEADER` module sends the defined payload through the Host header without an additional random control request or changes to forwarding headers. It reports a finding when the payload appears anywhere in a response with a `text/html` content type, including a content type with a charset. The reflected text is highlighted in the response evidence, and Host is identified as the injected request header. The target application must remain accessible with the modified Host value for this test to exercise it.

To test a header explicitly with another definition, use a placeholder:

```bash
ptinjector -u 'http://www.penterepmail.loc/' -ts xss -vv -H 'Host: *'
```

For this explicit Host placeholder with a URL supplied through `-u`, the initial request uses the URL's host and port. Subsequent payloads replace the Host header value while the connection target is still taken from the supplied URL. The injected Host value is not substituted into the destination URL.

### JSONP callback

The `callback` definition tests whether an endpoint wraps its response in a function call using a supplied callback name. It appends `callback=ptinjector[RANDOM_10]` to the URL query and reports the vulnerability code `PTV-WEB-INJECT-CALLBACK` when the response body starts with that generated name immediately followed by `(`.

```bash
ptinjector -u 'http://www.penterepmail.loc/inc/contacts.json' -ts callback -vv
ptinjector -u 'http://www.penterepmail.loc/inc/contacts.json?neco=1' -ts callback -vv
```

The complete definition is:

```json
{
  "description": "JSONP Callback",
  "vuln_code": "PTV-WEB-INJECT-CALLBACK",
  "place": "URL",
  "payloads": [
    {
      "payload": ["callback=ptinjector[RANDOM_10]"],
      "verify": ["\\Aptinjector[RANDOM_10]\\("],
      "type": "REGEX"
    }
  ]
}
```

#### Appending a query parameter

Place `"place": "URL"` at the top level of a definition. In this mode, each payload supplies the complete query addition, such as `callback=foo`. The tool appends it once per payload instead of iterating over existing parameters. It inserts `?` for an empty query or `&` after an existing query, reusing a trailing `&` if present. Existing query parameters are preserved. `-P` does not select an injection point in this mode, and no `*` placeholder is needed.

For example, with the generated name `ptinjector0123456789`:

| Original request target     | Request target with payload                               |
| --------------------------- | --------------------------------------------------------- |
| `/inc/contacts.json`        | `/inc/contacts.json?callback=ptinjector0123456789`        |
| `/inc/contacts.json?neco=1` | `/inc/contacts.json?neco=1&callback=ptinjector0123456789` |

The mode also supports requests supplied through `-rf`, retaining their method, headers, and body while adding the query payload. Start with a URL without a `callback` parameter: an existing parameter is preserved, so it would produce two parameters with that name, whose handling depends on the application.

#### Detection and evidence

The loader substitutes the same ten-digit random marker into the payload and verification pattern. The `ptinjector` prefix makes the callback name a valid JavaScript identifier even when the marker starts with a digit.

The `REGEX` pattern uses `\A` to require the beginning of the response body and `\(` to match a literal opening parenthesis. A response such as `ptinjector0123456789([{"name":"Petr"}]);` matches. The same text inside HTML, a name without the opening parenthesis, or leading whitespace does not match. Detection is case-sensitive and does not parse the remaining data as JavaScript or JSON.

The matched prefix is highlighted in the response evidence. `REGEX` reuses the shared initial response as a baseline when available and sends no separate random control request. A finding is suppressed if the same verification pattern already matches that baseline. This definition uses the default redirect policy (`true`); the verifier also checks response bodies in the followed redirect chain.

A finding establishes the callback response behavior. Whether another website can use it to read private data also depends on the endpoint's authentication, browser behavior, and the data returned.

#### Validation coverage

HTTP integration tests cover a URL without parameters, preservation of an existing query parameter, and rejection of the callback name and opening parenthesis reflected inside HTML instead of at the beginning of the response.

### Function injection

The `function` definition tests whether a request parameter can select an unintended function or static method. It replaces the selected parameter with a callable name; the application supplies the argument from its existing data. The other request parameters are preserved.

Select the parameter containing the callable name with `-P` and the target technology with `-g`:

```bash
ptinjector -u 'https://app.example/index.php?action=show&id=10' \
  -ts function -P action -g php -vv
```

Replace the example URL with your test endpoint. Use a benign existing action in the starting request: the tool also sends that unmodified request to obtain a baseline. The available technology selectors are `php`, `python`, `java`, `dotnet`, and `asp`. Without `-g`, all five payloads are selected.

| Technology | Payload                                                                                                               | Recognized response evidence                                                                                                                    |
| ---------- | --------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `php`      | [var_dump](https://www.php.net/manual/en/function.var-dump.php)                                                       | Any of `bool(`, `int(`, `float(`, `string(`, `array(`, `object(`, `NULL`, or `resource(`.                                                       |
| `python`   | [type](https://docs.python.org/3/library/functions.html#type)                                                         | A raw type representation such as `<class 'str'>` or `<class 'NoneType'>`.                                                                      |
| `java`     | [java.util.Optional.ofNullable](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/Optional.html) | `Optional[` or the complete marker `Optional.empty`.                                                                                            |
| `dotnet`   | [System.Convert.GetTypeCode](https://learn.microsoft.com/en-us/dotnet/api/system.convert.gettypecode?view=net-9.0)    | A recognized TypeCode name, such as `String`, `Int32`, `Object`, or `Empty`, occupying the entire response body apart from whitespace.          |
| `asp`      | [TypeName](https://www.vbsedit.com/html/49a1baa0-24a3-427b-ad6f-4ccc0e94dae0.asp)                                     | A recognized VBScript type name, such as `String`, `Integer`, `Null`, or `Variant()`, occupying the entire response body apart from whitespace. |

Each technology has one payload and uses the existing `REGEX` verifier. A matching response span is highlighted as evidence. When a baseline response is available, a finding is suppressed if any verification pattern for that payload already matches the baseline. Reflecting the callable name alone is not sufficient for a finding.

#### Invocation and output requirements

The application must resolve the supplied name to the corresponding callable and invoke it with one argument. The Java and .NET payloads require support for the fully qualified class and method names shown above; accepting a method name within a fixed application class does not necessarily expose these methods.

PHP's `var_dump` produces output directly. Python, Java, .NET, and VBScript return a value or object, which the application must convert to the expected text and include in the HTTP response. Calling a function and discarding its result is outside these probes' detection coverage.

#### Detection limits

- Python detection expects the raw `<class '...'>` representation. HTML-escaped output and other type representations are not recognized by the current pattern.
- Java's `Optional.toString()` format is implementation-dependent. The recognized representations were checked on OpenJDK 21 and 25; the Java API does not guarantee this exact format for every implementation or version.
- .NET and ASP require a complete body match, with optional surrounding whitespace. This avoids treating words such as `String` inside an error message as evidence, but also excludes a valid result embedded in an HTML page or other surrounding content.
- `asp` targets classic ASP using VBScript. `TypeName` can return a custom object's class name; unknown class names are not covered by the fixed list of recognized type labels.

#### Validation coverage

The repository tests cover PHP sample outputs, representative signatures for the other four technologies, baseline suppression, and nonmatching responses including reflected callable names. Python additionally has HTTP integration tests for an application that renders the return value and one that discards it.

During implementation, separate temporary HTTP targets verified the Java payload on OpenJDK 21 and the .NET payload on .NET 9, including null values and omitted output. Those runtime checks are not part of the repository's automated suite. PHP and ASP signatures were checked against sample outputs; native PHP and ASP/IIS execution was not verified as part of this change.

### Wildcard injection

The `wildcard` definition tests whether wildcard characters change the results of a search. It reuses the `BOOLEAN` response comparison module and reports the vulnerability code `PTV-WEB-INJECT-WILDCARD`.

```bash
ptinjector -u 'https://app.example/search?q=Petr' -P q -ts wildcard -vv
```

Replace the example URL and parameter with your search endpoint. The definition contains six pairs:

```json
{
  "description": "Wildcard Injection",
  "vuln_code": "PTV-WEB-INJECT-WILDCARD",
  "payloads": [
    {
      "payload": [
        ["[RANDOM_10]", "%"],
        ["[RANDOM_10]", "%%%"],
        ["[RANDOM_10]", "%%%%%"],
        ["[RANDOM_10]", "*"],
        ["[RANDOM_10]", "***"],
        ["[RANDOM_10]", "******"]
      ],
      "verify": [],
      "type": "BOOLEAN"
    }
  ]
}
```

Each pair sends a random control string first, followed by the wildcard. All `[RANDOM_10]` placeholders use the same ten-digit string generated for the run, but a new control request is sent for each pair.

#### Comparison and evidence

In addition to the scanner's shared initial request, `BOOLEAN` establishes a baseline for each request template. It sends `ptinjector_invalid_` followed by the random marker twice, then sends the original parameter value twice. Comparing repeated requests identifies dynamic response regions, such as a changing timestamp or token. The baseline is reused for subsequent pairs in that template.

The control and wildcard responses are normalized using the same set of both payloads and their URL, form, HTML, and JSON representations. Learned dynamic regions are then excluded. Applying the same replacements to both responses prevents static text such as `100%` or `Required field *` from creating an artificial difference. A finding is reported when the remaining response bodies differ.

The report includes the control exchange in `vulnRequest` and `vulnResponse`, and the wildcard exchange in `vulnRequest2` and `vulnResponse2`. Differences are highlighted at their positions in the original responses. By default, the definition stops after its first positive pair for a parameter. Add `-k` to continue through all six pairs; JSON results retain one finding per vulnerability code.

#### Interpretation and limits

The percent payloads target `LIKE`-style patterns; the asterisk payloads target matching systems such as SQLite `GLOB`. Their meaning depends on the application's search syntax. Wildcard expansion can also occur in a parameterized query such as `LIKE ?`, so a wildcard finding does not establish that arbitrary SQL syntax can be injected.

Response differences are a detection heuristic. Unexpected error pages, unrecognized dynamic content, or other application behavior can also change the response. Review the paired evidence to confirm that the wildcard changes search results. Applications may deliberately support wildcard searches; the security impact depends on whether this bypasses an intended restriction or exposes data that the user should not access.

#### Validation coverage

Repository tests cover a positive SQLite `LIKE` search, rejection of a page that only reflects its input, and regression cases for static percent and asterisk characters. The shared `BOOLEAN` tests also cover dynamic content and reuse of cleaned responses for evidence.

Additional temporary HTTP checks exercised all six payloads against `LIKE`, `GLOB`, escaped `LIKE` patterns, and a page with constant results. Those pages included changing tokens, reflected inputs, and static wildcard characters. These additional checks are not part of the repository's automated suite.

### Templates

It is likely that at least some of the payloads which are to be tested share a common portion requiring us to write multiple mutations of the same
payload. Templates can define such mutations in single payload object.

### Template syntax and usage

To create a template the tag: "payload_template" is added to the "tags" key and some syntax is used in the payload strings (so all this is inline, in what reffered to above as string1, string2...)

- unquoted spaces are ignored
- literals: are substrings between single quotes, multiple literals separated by spaces get concatenated to one string
  - so ["string"] is the same as template payload: [" 'string' "] which is the same as payload: ["'str' 'ing'"].
- curly braces '{' and '}' are used to mark literal string sets which are used for generating mutliple payload strings, for example we can write template for this payload object:
- the only metacharacters are '{', '}', and ''', ','. single quote - for inserting literals, comma for separating values in sets.

```json
"payload":[
    "' OR 1=1",
    "' OR 1=1--",
    "' OR 1=1--+",
    "' OR 1=1/*",
    "\" OR 1=1",
    "\" OR 1=1--",
    "\" OR 1=1--+",
    "\" OR 1=1/*",
]
```

Like this, using variables defined in templates/default.json:

```json
"payload": [
    "{SQUOTE, DQUOTE} 'OR 1=1' {'', '--', '--+', '/*'}"
],
"tags": ["payload_template"]
```

Or defining our own variables:

```json
"payload:"[
    "MYQUOTE 'OR 1=1' MYTERMINATOR"
],
"tags": ["payload_template"],
"vars":{
    "MYQUOTE":["'", "\""],
    "MYTERMINATOR": ['', '--', '--+', '/*']
}
```

- variables: any unqoted string will be treated as a variable, first taken from `vars` if not found from defauls and it it is not there replaced with empty string, default variables are in the `default` file in templates/ directory.
- control variables: are not put into the payload template string only to the `vars` dictionary. Currently there is only `encoding` control variable whose value should be list of "quote_plus", "quote", "none", "double_encode", "sh_obfuscate_spaces". If undefined encoding is used a default encoding is used. Defining it causes all generated payloads to be encoded for given payload object.
