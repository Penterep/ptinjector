
# Definitions

Definitions are files which define payloads and methods of checking whether the target
is vulnerable.

The only supported definition format is .json, which MUST contain:
'description', 'payloads' top level keys and optionally also 'vulnerability', 'redirect' and 'place' top level keys,
where 'payloads' must contain a payload object itself containing: 'payload', 'type', 'verify' and optionally 'tags' and 'vars' keys.

## definition.json file format
- description: self-explanatory, description of the tested vulnerability
- vulnerability: its name or some other identifier (for example PTV-WEB-SANIT-SQLINJ)
- redirect: optional boolean controlling whether HTTP redirects are followed for this definition's test requests. Defaults to `true` when omitted. Set to `false` to inspect the direct response without following the redirect. Use JSON booleans (`true` or `false`), not strings such as `"false"`.
- place: optional injection location. Currently, only the exact string `"Host"` is supported. When set, the definition tests the Host header once per payload, without requiring query or body parameters. When omitted, the usual parameter and placeholder selection applies. Other values are rejected when loading the definition.
- payloads: list of payload objects

- payload (object): MUST contain the keys 'payload', 'type', 'verify' and optionally also 'tags', 'vars'
- payload: nonempty list of strings to send to target, these strings can always contain '[RANDOM_N]' with some positive N which is replaced with random N digit number each run.
- verify: nonempty list of strings to pass to verification module
- type: a string determining the type of verificator module to perform the checking, for module documentation see modules.md, supported types are those for which there is TYPE.py in the _modules_ directory
- tags: this is optional field used to give the tool extra information about the particular payload object. This is used for performing only subsets of tests (lets say we know the target runs PostgreSQL, then we can test only payloads specific to it instead of all of those defined.) and also for defining payload object as templated - that is one whose payloads are not directly sent to target but rather used to generate multiple payloads.
- vars: also optional field used for defining variables for templated payload objects, described below in the templates section

### definition.json  minimal example

```json
{
    "description": "vulnerability",
    "vulnerability": "ID",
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

### Function injection

The `function_injection` definition tests whether a request parameter can select an unintended function or static method. It replaces the selected parameter with a callable name; the application supplies the argument from its existing data. The other request parameters are preserved.

Select the parameter containing the callable name with `-P` and the target technology with `-g`:

```bash
ptinjector -u 'https://app.example/index.php?action=show&id=10' \
  -ts function_injection -P action -g php -vv
```

Replace the example URL with your test endpoint. Use a benign existing action in the starting request: the tool also sends that unmodified request to obtain a baseline. The available technology selectors are `php`, `python`, `java`, `dotnet`, and `asp`. Without `-g`, all five payloads are selected.

| Technology | Payload | Recognized response evidence |
| --- | --- | --- |
| `php` | [var_dump](https://www.php.net/manual/en/function.var-dump.php) | Any of `bool(`, `int(`, `float(`, `string(`, `array(`, `object(`, `NULL`, or `resource(`. |
| `python` | [type](https://docs.python.org/3/library/functions.html#type) | A raw type representation such as `<class 'str'>` or `<class 'NoneType'>`. |
| `java` | [java.util.Optional.ofNullable](https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/util/Optional.html) | `Optional[` or the complete marker `Optional.empty`. |
| `dotnet` | [System.Convert.GetTypeCode](https://learn.microsoft.com/en-us/dotnet/api/system.convert.gettypecode?view=net-9.0) | A recognized TypeCode name, such as `String`, `Int32`, `Object`, or `Empty`, occupying the entire response body apart from whitespace. |
| `asp` | [TypeName](https://www.vbsedit.com/html/49a1baa0-24a3-427b-ad6f-4ccc0e94dae0.asp) | A recognized VBScript type name, such as `String`, `Integer`, `Null`, or `Variant()`, occupying the entire response body apart from whitespace. |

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
