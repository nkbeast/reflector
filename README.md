<p align="center">
  <img src="assets/banner.png" alt="Reflector — reflected XSS scanner" width="700">
</p>

<h1 align="center">Reflector</h1>

<p align="center">
  <a href="https://github.com/nkbeast/reflector/releases/latest"><img src="https://img.shields.io/github/v/release/nkbeast/reflector?color=22d3ee&label=release" alt="Release"></a>
  <a href="https://github.com/nkbeast/reflector/actions/workflows/ci.yml"><img src="https://github.com/nkbeast/reflector/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-fbbf24" alt="Linux and Windows">
  <img src="https://img.shields.io/badge/protocols-HTTP%2F1.1%20%C2%B7%20HTTP%2F2%20%C2%B7%20HTTP%2F3-22d3ee" alt="HTTP/1.1, HTTP/2, HTTP/3">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-8b949e" alt="MIT"></a>
</p>

<p align="center">
  <code>cargo install --locked --git https://github.com/nkbeast/reflector</code><br>
  or grab a binary from the <a href="https://github.com/nkbeast/reflector/releases">releases</a> (Linux and Windows)
</p>

A fast scanner for **reflected values** — the first thing to establish when hunting
reflected XSS. Give it URLs, a list of URLs, or saved requests; it finds every
value the application echoes back, every place it echoes it, what the
application does to each character, and whether a payload would actually run
there — and it reads each page's script for **DOM-based XSS**, values that reach
a sink in the browser without the server ever seeing them. For authorised
testing only: scan what you have permission to scan.

It is the Rust rewrite of a Python tool (`reflectorv5.py`): the same CLI and the
same results format, a great deal more findings and far fewer false ones, at a
speed no interpreter reaches.

```
reflector -d 'https://example.com/search?q=test'
reflector -l urls.txt --fast --poc -o results.jsonl
reflector --request saved.txt --inject-cookies --inject-headers
cat urls.txt | reflector --json 2>/dev/null | jq .
```

## Install

**Prebuilt binaries** (Linux x86-64 and Windows x86-64) are attached to every
[release](https://github.com/nkbeast/reflector/releases/latest):

```
reflector-1.0.1-linux-x86_64.tar.gz      # any glibc >= 2.17: no runtime, nothing to install
reflector-1.0.1-windows-x86_64.zip
SHA256SUMS
```

```
tar xzf reflector-1.0.1-linux-x86_64.tar.gz && sudo install reflector-1.0.1-linux-x86_64/reflector /usr/local/bin/
sha256sum -c SHA256SUMS --ignore-missing
```

**From source** — needs Rust 1.88 or newer (built and tested with 1.99); HTTP/3
is switched on from `.cargo/config.toml`, so no environment variables:

```
cargo install --locked --git https://github.com/nkbeast/reflector
# or, from a clone:
cargo build --release          # binary: target/release/reflector
```

## What it tests

For every value of every request, in this order:

1. **Is it reflected, and where?** One request with a unique 9-digit marker.
   Every occurrence counts as a site: body (with line and column), any response
   header of the redirect chain, `Location` included.
2. **What happens to each character?** 17 probes (`" ' < > \` ; | ( ) { } \`,
   space, `/`, `=`, `&`, newline), each `nonce<char>nonce`, all in flight
   together — or, with `--fast`, all but the line break in **one** request
   (see [Fast mode](#fast-mode)). Each site reports the character as
   **unfiltered**, **html-encoded** (`&lt;`, `&#x27;`), **url-encoded**,
   **escaped** (`\'`, `\u003c`), **stripped**, **replaced**, **truncated**,
   **blocked** (the request was refused), or **not reflected**. A block page is
   never mistaken for a filter, and a busy moment (429, 502–504) never for a block.
3. **Does another request encoding get through?** When a character is filtered,
   the same character is sent `lowerhex`, `double`-, `%u`-, overlong-UTF-8 and
   entity-encoded — the classic double-decoding bypasses — and the standard form
   is re-checked first so a flaky response is never reported as a bypass.
4. **Is the value cut off?** When the reflection ends behind the marker, the
   limit is measured ("about N characters of input are reflected") and the
   characters are probed again with the value replaced, so they are still known.
5. **What is the position?** Every site is read the way a browser reads it:
   HTML text, comment, tag or attribute name, quoted/unquoted attribute value,
   `title`/`textarea`/`<iframe>`/`<noscript>` raw text, JavaScript code, string,
   template literal or comment, CSS, JSON string or structure, XML, plain text —
   plus what the position *does* with the value:
   - **event handler** (`onclick="go('…')"`): the value is JavaScript, and the
     browser decodes HTML entities before running it — an encoded `'` still breaks out;
   - **URL attribute** (`href`, `src`, `action`, `data`…) from its first character:
     a `javascript:` URL; the colon is probed only for this position;
   - **`srcdoc`**: an HTML document of its own, where encoded markup still runs;
   - **meta refresh** target: an open redirect (browsers refuse `javascript:` there);
   - **`{{ … }}`** client-side template syntax (AngularJS, Vue… are recognised);
   - **JSON-P** callback: script when another page loads the URL;
   - elements whose content is inert until closed — `<template>`, `<select>`,
     `<script>`, `<style>`… — where the payload has to close them first.
6. **What does the response allow?** A reflection is only as good as the page it
   is on. The verdict is capped, with a note, when the page is served as JSON,
   text, CSS or a download, when `Content-Security-Policy` forbids inline script
   (header or `<meta>`), or when the value lands in headers only; a JSON-P
   response with `nosniff` is capped where one without it is not. Positions that
   need fewer characters than the classic character sets — a handler's script, a
   `javascript:` URL — raise it instead.
7. **Do whole payloads pass?** Six classic payloads (`<script>alert(1)</script>`,
   `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>`,
   `<iframe src=javascript:alert(1)>`, `<<script>alert(1)//<</script>`, `alert(1)`)
   are sent whole. Each comes back **passed**, **altered** (with what the
   application turned it into — the rule it applied), **blocked**, or **dropped**.
   A filter that removes `onerror=` as a word is invisible to single characters.
8. **Is the WAF there?** Fingerprinting runs once per origin, after its last
   parameter is done (the Python tool fired its attack strings at the first
   finding, which could get the scan blocked mid-way). The saved request's
   headers are replayed.
9. **PoC** (`--poc`): the best payload the position allows, sent with the value
   replaced — the request an exploit would look like — and kept only when it
   comes back usable. The finding then carries the URL and a ready `curl` command.

Steps 7–9 are the noisy ones. They are sent only once the origin's quiet probing
is over, so a filter that wakes up to them cannot spoil the rest.

Values the application **decodes first** (`?redirect=aHR0cHM6Ly8…`) are found with
`--decoders base64,hex`: the marker is sent encoded, and every probe and PoC of
that finding is encoded the same way.

Every page is also read for what its script does with attacker-controlled
values — the [next section](#dom-sinks).

To see how one host answers before scanning it:

```
cargo run --release --example fetch -- https://example.com/      # auto, prefer, only, off
#1: HTTP 200 over HTTP/2 in 108ms        alt-svc: h3=":443"; ma=86400
#2: HTTP 200 over HTTP/3 in 281ms        (the switch a browser makes)
```

## Fast mode

Probing 17 characters one request each is what a scan is made of, and on an
honest application 16 of those 17 answers can be read off a single response.
`--fast` sends the 16 others in **one** request — `nonce<char>nonce` sixteen
times over, which is exactly what the sixteen separate probes would have sent —
and reads the answer of each probe from its own pair of nonces:

* every character that comes back **verbatim at every reflection site** is taken
  as known: 17 requests become 2, plus one for the line break, which is probed
  on its own because a line break can change what follows it;
* any character the batch shows as encoded, stripped, replaced or missing is
  **probed on its own**, exactly as without `--fast`, and the finding is built
  from that — so the result never depends on how the batch was answered;
* a filter that reacts to a value full of special characters refuses the batch:
  this costs one request, and from the second refusal on, an origin gets no
  more batches — every character is probed individually there.

| Page | Default | `--fast` |
|---|---|---|
| reflects the value as it is | 18 requests | 3 |
| HTML-encodes 5 characters | 23 requests | 12 |
| refuses the batch (a WAF) | 18 requests | 19 — at most twice per origin — then 18 |

The findings are the same in both modes. Use `--fast` for a wide list of URLs
and the default when a target is known to be picky about what it is sent.

## DOM sinks

A reflection is not the only way in. A page's script can take a value straight
from the browser — the URL fragment, `window.name`, a `postMessage`, the
referrer, a cookie — and write it where markup or code runs, and no request ever
carries it. So every page the scan touches is also **read**: its inline script
is followed from each source to each sink.

| Sources an attacker controls | Sinks that run it |
|---|---|
| `location.hash`, `location.search`, `location.href`…, `document.URL`, `document.baseURI` | `innerHTML`, `outerHTML`, `srcdoc`, `insertAdjacentHTML`, `document.write` |
| `window.name`, `document.referrer`, `document.cookie`, `history.state` | `eval`, `Function`, `setTimeout`/`setInterval` with a string, `script.src` |
| `event.data` of a `message` handler, `localStorage`/`sessionStorage` | `href`, `src`, `action`… assignments, `setAttribute`, `location = …`, `window.open` |
| `$routeParams`, `$route.params`, `$location.*` (AngularJS) | jQuery: `.html()`, `.append()`…, `$()`, `.attr()`, `$.getScript`, `$.globalEval` |
| a value read from the page: `document.getElementById("x").value`, `$("#x").val()` | React's `__html`, `angular.element`, `$sce.trustAsHtml` |

Also pointed out: bindings in the markup that write HTML without encoding it —
`v-html`, `ng-bind-html`, `[innerHTML]`, `data-bind="html: …"`, `{{{ … }}}` —
with their expression, which is not evaluated.

A value is followed through variables, concatenation, template literals,
`decodeURIComponent` and function scopes; a sanitiser on the way
(`encodeURIComponent`, `DOMPurify.sanitize`, `escapeHtml`, `createTextNode`…)
ends the flow, and so does a parameter that shadows the name inside a function.

**Result.** A page with a flow is reported on its own:

```
Potential XSS Found! (High Confidence)
URL: https://example.com/app
DOM: the value reaches a sink in the browser without the server seeing any of it
Flow: location.hash → innerHTML
↳ inline #1 line 41  document.getElementById('results').innerHTML = q;
↳ carried by  var q = location.hash.substr(1);
Flow: postMessage (event.data) → innerHTML
↳ https://example.com/assets/app.js line 5  document.getElementById('results').innerHTML = event.data;
```

**Reflected DOM.** The two halves are then put together. When a value is
reflected into an element that the page's script reads and writes to a sink, the
*parameter's* finding is raised to High and says so. The value never has to
leave its own context — which is why this holds even where the server encodes
it: the browser decodes `&lt;` when it reads the element.

```
Potential XSS Found! (High Confidence)
URL: https://example.com/search?e=test
Param: e
Line: 7
Unfiltered Chars: [nl] [sp] & ( ) / ; = \ ` { | }
↳ body 7:50  attribute value (double-quoted) value of <input>
Filtered: " &quot; (html-encoded)  ' &#x27; (html-encoded)  < &lt; (html-encoded)  > &gt; (html-encoded)
Note: the page's script writes the value of #query into innerHTML (https://example.com/assets/app.js line 3): reflected DOM XSS,
      the value does not have to leave this context to run
```

Without the page's script the same reflection is reported as Low.

**Cost.** None: pages are already fetched for the reflection tests, and each is
read once however many parameters it has (a 300 KB script takes about 15 ms). A
URL without a value to test (`https://example.com/app`) is fetched for its script
alone. The scripts a page references are fetched only with `--dom-external` —
one request per script, once per scan — and `--no-dom` switches all of it off.

**What it is.** A static read of script as written, minified or not; nothing is
executed. It does not follow what goes on inside a framework (React state, Vue
data), property names assembled at run time (`el[str] = …`), or code that is
only unpacked at run time. A `message` handler that compares `event.origin` is
Medium instead of High; `location.hash` written into an `href` is Low until the
`#` is cut off; a value read from the page counts only once something is
reflected into that element — which is the case the finding above reports.

To read a script or a saved page on its own:

```
cargo run --release --example dom -- app.js page.html
```

## Where it injects

| Input | Values tested |
|---|---|
| `-d URL`, `-l FILE`, stdin | every query parameter |
| `--inject-path` | also the last segment of the URL path |
| `--data 'a=1&b=2'` | form body fields (POST) |
| `--json-body '{"a":"1"}'` | every string value of a JSON body |
| `-r FILE` (repeatable) | a saved raw request: query, body (form or JSON), and with the flags below its cookies and headers |
| `--inject-cookies` | the value of every cookie of the request |
| `--inject-headers[=NAMES]` | header values; by default `user-agent`, `referer`, `x-forwarded-for`, `x-forwarded-host` |

Each value is sent the way its place needs: percent-encoded in a query, path or
form; escaped as JSON needs (`\u003c` being the bypass form); raw in a cookie
where the cookie syntax allows, in a header as it is.

## Output

Findings go to **stdout**; the banner, progress, diagnostics and summary go to
**stderr**. `reflector -l urls.txt 2>/dev/null` yields clean results.

```
Chance of XSS Found (Medium Confidence)
URL: https://example.com/profile?name=1
Param: name
Line: 142
Unfiltered Chars: [nl] [sp] & ( ) / ; = \ ` { | }
↳ body 142:61  attribute value (double-quoted) onclick of <div> — JavaScript string ('')
Filtered: " &quot; (html-encoded)  ' &#x27; (html-encoded)  < &lt; (html-encoded)  > &gt; (html-encoded)
Whole payloads: 1 of 6 come back intact  5 rewritten
  ✗ <img src=x onerror=alert(1)>   came back as &lt;img src=x onerror=alert(1)&gt;
Note: HTML-encoded characters are decoded again by the browser in this position (attribute value
      (double-quoted) onclick of <div> — JavaScript string ('')): encoding them protects nothing here
PoC: https://example.com/profile?name=%27-alert%281%29-%27
      payload '-alert(1)-'  (attribute value (double-quoted) onclick of <div> — JavaScript string (''))
```

`--json` prints one finding per line (JSON Lines); `-o FILE` writes the same
lines to a file while the human output still goes to stdout; `--discord URL`
posts each finding to a webhook.

The `curl` command of a PoC is quoted for a POSIX shell (bash, zsh, Git Bash
on Windows); re-quote it for PowerShell or `cmd.exe`.

### Confidence

The Python tool's sets, unchanged, so results stay comparable — then corrected
by what this tool knows that it did not:

| Level | Meaning |
|---|---|
| **High** | the full set (a quote, `<`, `>`, `(`, `)` and `;`), or a position that runs script by itself (a self-firing handler, `srcdoc`, a frame's `javascript:` URL) |
| **Medium** | the medium set, a handler that needs a click, a `javascript:` link, a JSON-P response without `nosniff`, a JavaScript file, a reflection in headers only, a CRLF that broke a header — and anything High capped by a strict CSP |
| **Low** | the low set; anything on a page served as JSON, text, CSS or a download; a JSON-P response with `nosniff` |
| **Info** | characters survive, but in no known combination (`--min-confidence info` to see these) |

Findings below `--min-confidence` (default `low`) are not reported.

### JSON

The first seven fields are the Python tool's, with its names and types (`waf`
is `null` where it wrote the string `"Not Detected"`).

| Field | Meaning |
|---|---|
| `url`, `param`, `confidence`, `unfiltered_chars`, `line_number`, `waf` | as before |
| `param_location` | `query`, `path`, `cookie`, `header`, `form`, `json` |
| `final_url`, `status`, `content_type`, `http_version` | the response that reflected |
| `reflections[]` | every site: `where` (`body`/`header`), `header`, `line`, `col`, `context` and `chars` (what became of each character *there*) |
| `context` | `kind`, `tag`, `attr`, and where they apply: `role` (`event_handler`, `url`, `srcdoc`, `meta_refresh`, `mustache`, `template`, `callback`), `script` (the JavaScript context inside a handler), `at_value_start` |
| `char_status` | each probed character's fate (the most permissive site) |
| `transforms` | how each non-raw character came back (`&lt;`, `\'`, `%3C`…) |
| `char_encoding`, `bypasses` | characters that only get through with another request encoding, and which |
| `decoder` | the value is `base64`/`hex`-decoded before it is reflected |
| `payload_checks[]` | the classic payloads: `payload`, `outcome` (`passed`, `altered`, `blocked`, `dropped`), `shown` |
| `notes` | what limits or raises the verdict, in words |
| `poc` | `payload`, `url`, `curl`, `context` — only with `--poc`, only when verified |
| `dom` | the page's script carries the value on: `element`, `sink`, `script`, `line` |

Empty fields are omitted.

A page with a DOM flow is a line of its own, marked `"type": "dom"` (a
parameter finding has no `type` field): `url`, `final_url`, `status`,
`http_version`, `confidence`, `flows[]` (`source`, `sink`, `severity`, `script`,
`line`, `snippet`, `via[]`, `element`, `origin_checked`), `bindings[]`
(`directive`, `expression`, `line`), `sources[]` and `scripts` (`inline`,
`skipped`, `external`, `unfetched`).

## Command line

Every flag of the Python tool works unchanged (`-rl` included).

| Flag | Effect |
|---|---|
| `-d URL`, `-l FILE`, `-r FILE`, stdin | what to scan (`-r`: a saved raw HTTP request, repeatable) |
| `--method VERB`, `--data DATA`, `--json-body JSON` | method and body for URLs from `-d`/`-l`/stdin |
| `--inject-path`, `--inject-cookies`, `--inject-headers[=NAMES]` | more values to test |
| `--fast` | one batched request per parameter instead of 17 ([Fast mode](#fast-mode)) |
| `--poc` | build and verify a PoC request per finding |
| `--no-payloads` | skip the whole-payload checks (6 requests per finding) |
| `--decoders base64,hex` | look for values that are decoded before they are reflected |
| `--no-dom`, `--dom-external` | do not read pages for DOM-based XSS / also fetch the scripts pages reference |
| `--http3 auto\|prefer\|only\|off` | HTTP/3 (default `auto`: for origins that advertise it, as browsers do) |
| `--http1-only` | no HTTP/2, no HTTP/3 |
| `--verify-tls`, `--ca-bundle FILE` | certificate verification (off by default, as the Python tool ran) |
| `--proxy URL`, `-H 'Name: value'`, `-b COOKIE`, `-A UA`, `--accept VALUE` | request shaping |
| `--encodings LIST` | which bypass encodings to try (default all) |
| `--classic-chars` | only the 12 characters the Python tool probed |
| `--skip-params`, `--only-params NAMES` | parameter filters |
| `--min-confidence info\|low\|medium\|high` | lowest level to report |
| `-c N`, `--fuzz-concurrency N`, `--rate-limit RPS` | 10 parameters at a time, 6 probes each, no rate limit by default |
| `-t SEC`, `--retries N` | per-request timeout (10 s), retries for transient failures (2) |
| `--max-body MB`, `--scheme SCHEME` | most response body to read (5), scheme added to input lines without one (`https`) |
| `-o FILE`, `--json`, `--discord URL` | JSON Lines to a file, to stdout, to a webhook |
| `--random-agent`, `-v`, `-q`, `--no-color`, `--no-banner`, `--no-cookies`, `--no-waf` | as they say |

Exit codes: `0` done, `1` runtime error (also when nothing could be scanned
because every input line was unusable), `2` bad option, `130` interrupted
(Ctrl-C still reports what was found). A line that is not a URL is skipped with
a note and does not fail the scan of the others.

When a target misbehaves in ways that only show in its own timing, set
`REFLECTOR_TRACE=1`: every request that fails, and each time it is sent again,
is then reported on stderr.

## Protocols and encodings

HTTP/1.1, HTTP/2 and HTTP/3 (QUIC) from one client: ALPN on TCP, `Alt-Svc`
learning per origin, HTTP/3-first with fallback to TCP (`prefer`), HTTP/3 only,
or never. An origin where QUIC keeps failing is given up for the rest of the
scan. Redirects are followed manually and every hop's headers are kept: 303 and
301/302 answers to a POST become GET, as browsers do; a loop stops after 10 hops.
Bodies are read to the end (the Python tool read one chunk, so reflections
further down a page were never seen), decompressed (gzip, brotli, zstd, deflate)
and decoded by BOM, `charset`, `<meta charset>` or a legacy 8-bit fallback. TLS
verifies nothing by default, or everything with `--verify-tls` / `--ca-bundle`.

**Credentials stay where they belong.** `Authorization`, `Cookie` and the
headers given with `-H` follow a redirect only while it stays on the same site
(same host, same scheme and port, an upgrade to `https` allowed); past that,
only harmless headers (`Accept`, `Accept-Language`, `User-Agent`…) are carried
on. Credentials typed into a URL (`https://user:pass@host/`) are sent as Basic
authentication on that site's hops, never on another site's, and never shown in
a finding.

The rate limit (`--rate-limit` / `-rl`, requests per second, `0` = unlimited,
the default) is a token bucket shared by every request of the scan. Without a
limit, speed is bounded only by `-c` × `--fuzz-concurrency` requests in flight.

## Speed

Single binary, no runtime, no interpreter. Measured in release mode on a
12-core machine, scanning 200 reflecting parameters (3,600 requests) over
loopback with the whole pipeline (probe, find, classify, judge):

| Protocol | 200 parameters | Requests per second |
|---|---|---|
| HTTP/1.1 | 0.11 s | up to ~32,000 |
| HTTP/2 | 0.20 s | up to ~18,000 |
| HTTP/3 | 0.23 s | up to ~16,000 |

Pages of 1.4 MB are analysed at about 210 MB/s. `cargo test --release --test bench
-- --ignored --nocapture` re-measures both.

What a scan costs: 18 requests per dynamic parameter (1 baseline + 17 probes),
or 3 with `--fast`; plus 5 to 6 for each filtered character (the bypass
encodings); plus 6 per finding (whole payloads) and 1 with `--poc`; plus 5 per
origin (WAF fingerprinting) — all of it concurrently. Reading pages for DOM
sinks adds no request and is linear in the size of the script.

## Differences from the Python tool, in short

* **Fast**: one binary, every request in flight at once, no rate limit unless
  asked for, and `--fast` for 17 answers out of 3 requests.
* **More findings**: every reflection site (not only where the probe string
  matched verbatim), header and redirect reflections, path, cookie, header and
  body values, values behind a decoder, positions the old tool had no notion of.
* **Fewer false ones**: a block page, a failed request or a busy moment is not a
  filter; an encoded character is not "filtered"; a bypass is confirmed against
  the standard form; JSON, text, downloads and strict CSP are capped.
* **Verdicts with reasons**: every finding says what limits or raises it.
* **Cleaner output**: results on stdout, everything else on stderr (the old tool
  interleaved all of it).
* **WAF last**: fingerprinting cannot interrupt the scan it belongs to.
* **Credentials kept safe** across redirects.
* **DOM sinks**: each page's script is read for values that reach a sink without
  passing through the server, and a reflection the script carries on is
  recognised as what it is.

## Known limits

* A reflection is judged by what comes back, not by executing it: a PoC is
  confirmed as *reflected*, the last step — opening it in a browser — is yours.
* Stored (second-order) reflections are out of scope: the tool reads responses.
* DOM sinks are read statically (see above). What a framework does inside
  itself, and code assembled at run time, is not followed; client-side templates
  are pointed out (`{{ … }}`, AngularJS/Vue, `v-html`), not evaluated.
* Bodies are read up to `--max-body` (5 MB by default); binary bodies are
  skipped. A body cut at that limit is not used to judge truncated reflections.
* Header values cannot contain a line break from the command line; use
  `--request` with a raw file for anything unusual.
* Whole-payload checks and PoCs look like attacks, because they are: expect a
  WAF to notice them (`--no-payloads`, no `--poc` to stay quiet).
* HTTP/3 cannot go through a proxy.
* The `curl` command of a PoC is quoted for a POSIX shell (see [Output](#output)).

## Tests

```
cargo test                       # 186 unit tests + 106 end-to-end tests
```

The end-to-end suites run the binary and the library against local HTTP/1.1,
HTTP/2 and HTTP/3 servers (a real QUIC server, including a deliberately
unhelpful one that resets streams early), and cover every case listed above.
[CI](https://github.com/nkbeast/reflector/actions) runs them on Linux and
Windows for every push, with clippy and a release build.

## Layout

```
src/http.rs      engine: protocols, redirects, compression, charsets, retries
src/target.rs    what to test: query, path, cookies, headers, bodies, raw requests
src/probe.rs     markers, reflection sites, what became of each character
src/context.rs   where in the page the value lands, and what that position does
src/poc.rs       the payload each position allows
src/verdict.rs   what the response itself allows
src/payloads.rs  the classic payloads, sent whole
src/dom.rs       DOM-based XSS: sources, sinks and the flows between them in a page's script
src/scanner.rs   the pipeline
src/waf.rs       WAF fingerprints
src/cli.rs, src/main.rs, src/output.rs
```

## Licence

[MIT](LICENSE). For authorised security testing only — scan what you have
permission to scan.
