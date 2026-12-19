# Changelog

## 1.0.1 — 2026-12-19

First public release: the Rust edition of Reflector.

- Every reflection site of every value: query, path, cookies, headers, form and
  JSON bodies, saved raw requests, and values behind a base64 or hex decoder.
- What becomes of each of 17 characters at each site; the position read as a
  browser reads it; the verdict capped or raised, with the reason.
- Six classic payloads sent whole; `--poc` builds and verifies an exploit request.
- DOM sinks: each page's script is read for values that reach a sink without the
  server seeing them, and a reflection the script carries on is reported as
  reflected DOM XSS.
- HTTP/1.1, HTTP/2 and HTTP/3 from one client; redirects followed by hand, with
  credentials kept on their own site.
- `--fast`: all characters but the line break probed in one request per parameter.
- Findings on stdout, everything else on stderr; JSON Lines, Discord webhook.
