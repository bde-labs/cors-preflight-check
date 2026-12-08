# cors-preflight-check

Report whether a saved cross-origin exchange would pass Fetch CORS checks.

[![Checks](https://github.com/bde-labs/cors-preflight-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cors-preflight-check/actions/workflows/checks.yml) Python 3.9+ | zero dependencies | MIT

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/cors-preflight-check cors-preflight-check check samples/simple-get.txt
pipx install git+https://github.com/bde-labs/cors-preflight-check
python3 -B -m cors_preflight_check check samples/simple-get.txt
```

```text
needs-preflight: no
reason: none
unsafe-headers: -
readable: content-type
findings: none
```

`cors-preflight-check check samples/preflight-no-acao.txt` reports:

```text
needs-preflight: yes
reason: header
unsafe-headers: content-type
readable: content-type
findings:
error acao-missing where:preflight
```

Use `--json` before `check` for JSON. Use `--needs-header WWW-Authenticate`, `--needs-header Retry-After`, `--needs-header Mcp-Session-Id`, or `--needs-header Location` to check a required response header.

## What it checks

It reports the preflight decision, the CORS check, the allow rules, Max-Age notes, and readable names for one saved exchange. It reads a file and does not make network requests.

A `Content-Type` is safelisted when its MIME essence is `application/x-www-form-urlencoded`, `multipart/form-data`, or `text/plain`. An empty parameter or a space around `=` does not change that essence. A space before `/` or at the start of the subtype is not a MIME type. Trailing space after the subtype is ignored. A `Range: bytes=` value is safelisted from the numeric endpoints, with no 15-digit cap.

## Scope and non-goals

The rules follow the Fetch text dated 2026-12-07. Max-Age notes use the Chromium cap of 7200 seconds and Firefox cap of 86400 seconds; Safari is not stated. The MCP transport text dated 2026-07-28 contains no CORS requirement. `Mcp-Session-Id` in the sample is only an expose example from older MCP revisions.

This tool does not scan live hosts, follow redirects, or model preflight caching, cookies, CSP, Private Network Access, service workers, or TAO.

## Contributing

Issues are welcome. Fixtures are welcome. PRs are welcome.
