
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
