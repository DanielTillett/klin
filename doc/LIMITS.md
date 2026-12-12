# Request limits

klind refuses requests that are too big, too slow or ambiguous, and each
refusal has a status code and a setting that moves the line. When a
client reports a 400, 413, 414 or 431 you didn't expect, the limit
behind it is here, and so are the worker limits that apply under prefork
and fork.

Every setting here goes in a server block of klind.conf
([klind.conf(5)](man/klind.conf.5)).

## Where each limit applies

A request passes through a series of stages, each with its own cap. The
chart follows them in order, with the setting at each step and what a
client gets for going past it. Arguments are parsed, and `max_args` and
the form-body deadline apply, only when something needs them: a `params`
block ([VALIDATE](VALIDATE.md)) that matches the request, or an active
page. A static file, or a CGI script with no matching `params` block,
skips that stage.

```mermaid
flowchart TD
    A["Connection accepted"] -->|"over max_conn_per_ip:<br/>closed, no response"| X1["closed"]
    A --> B["TLS handshake (if TLS)"]
    B --> C["First request line and header<br/>deadline: idle_timeout (10 s)"]
    C -->|"no LF in the first 8193 bytes"| R414["414"]
    C -->|"target of 4096 bytes or more"| R400t["400"]
    C -->|"max_header_fields, _line, _size"| R431["431"]
    C -->|"bad framing or field"| R400["400 or 501"]
    C -->|"Content-Length over post_maxsize"| R413["413"]
    C --> S{"Matching params block<br/>or active page?"}
    S -- "no (static file or CGI)" --> E
    S -- yes --> D["Parse query and body arguments<br/>form body deadline: post_timeout (10 min)"]
    D -->|"over max_args, or a malformed body"| R400b["400"]
    D --> E["Request served<br/>worker limits under prefork and fork"]
    E -->|"SSE or WebSocket over max_streams"| R503["503, Retry-After: 5"]
    E --> F["Response"]
    F -->|"keep-alive, up to keep_alive_max"| K["Next request line and header<br/>deadline: keep_alive_timeout (5 s)"]
    K -->|"same header checks"| R2["414, 431, 400, 501 or 413"]
    K --> S
```

A long URL gets 400, not 414. A request target (path and query) of
4,096 bytes or more is refused with 400 while the request line is
parsed; 414 is only for a request line with no end in sight. klind reads
up to 8,193 bytes looking for the end of the request line: if the LF is
among them, even as byte 8,193, the line goes on to normal parsing, and
414 comes only when 8,193 bytes arrive with no LF.

A refusal at the header stage (the 414, 431, 400 or 501 and 413 boxes)
ends the connection. A later error, such as the 400 for too many arguments
or a form body the parser cannot read, gets an error page and the
connection can stay open for the next request. A deadline that runs out
closes the connection without a response.

## The request

| Setting | Default | Minimum | Beyond it |
| --- | --- | --- | --- |
| `max_header_fields` | 100 | 8 | 431 Request Header Fields Too Large |
| `max_header_line` | 8192 | 256 (maximum 65534) | 431 (the bytes of one field line, with its CRLF) |
| `max_header_size` | 32768 | 1024 | 431 (the bytes of the whole header) |
| (the request line) | 8192 | not configurable | 414 URI Too Long when no LF arrives in 8,193 bytes; a line whose LF arrives in time but whose target is 4096 bytes or more gets 400 |
| `max_args` | 1000 | 1 | 400 (query and form arguments, multipart fields and uploads, counted together, where arguments are parsed) |
| (cookies) | 256 | not configurable | 400 (total parsed Cookie name/value pairs per request) |
| (inflate budget) | 64 MiB | not configurable | decompression fails (caps inflated output per gzip/zlib codec) |
| `post_maxsize` | 5 MB | 1024 | 413 (the body, whatever the method) |
| `idle_timeout` | 10 s | 1 s | the connection is closed |
| `post_timeout` | 10 min | 5 s | the connection is closed |
| `send_timeout` | 60 s | 0 (off) | the connection is closed |

The 5 MB of `post_maxsize` is 5,120,000 bytes (5 × 1,024,000), not 5 MiB.
The check uses the Content-Length the client sends, so an oversized body is
refused before klind reads a byte of it.

**`idle_timeout` is a deadline for the whole request line and header, not
for each read.** A client that sends one byte a second ("slowloris") is
closed when the deadline runs out, however steadily it trickles. On a
kept-alive connection the next request's line and header get
`keep_alive_timeout` (5 s) instead, and after `keep_alive_max` requests
(100) klind closes the connection.

`post_timeout` bounds the body only where klind reads it for you: when it
parses a POSTed form (URL-encoded or multipart) for a matching `params`
block or an active page, when a page calls `request_read_body()`, and when
it relays the body to a CGI script ([CGI](CGI.md)). A
POST with no Content-Type is parsed as URL-encoded; one with any other
media type is left for the page to read. A page that reads the raw request
stream (`in`) itself has no blanket deadline, so set your own if the
client is not trusted.

**`send_timeout` gives each write to the client its own deadline.** On
Linux and BSD, plain TCP writes attempt a non-blocking `send(2)` directly
and start the deadline only when the socket buffer is full; on macOS,
Windows and non-socket descriptors, the deadline starts before the write
and covers every retry. On TLS connections each write handles up to one
record, also deferring the deadline until a retry is needed. If the write
runs out of time, klind closes the connection, so a client that stops
reading cannot hold a worker. The timeout applies to every response, CGI
output included. SSE and WebSocket writes have their own 30-second
deadline as well, and the shorter of the two wins. 0 turns `send_timeout`
off.

These are the server block's settings, not a vhost's. klind reads them when
the request object is created, before the Host field has arrived, so a
vhost block cannot change them.

### Three different idle_timeouts

The name `idle_timeout` turns up in three places, with three meanings:

| Setting | Where | Default | What it does |
| --- | --- | --- | --- |
| `idle_timeout` | server block | 10 s | deadline for a request's line and header |
| `prefork.idle_timeout` | server block | 10 s | a spare worker started beyond `prefork.start_child` exits after this long without a client (0: never) |
| `idle_timeout` (or `max_age`) | `session` block | 20 min | a session not used for this long ends ([SESSIONS](SESSIONS.md)) |

## Request smuggling

A proxy in front of klind and klind itself must agree on where one request
ends and the next begins. If they don't, a client can hide a second request
inside the body of the first. I took the simple route: klind refuses
anything that two HTTP implementations might read differently.

| Request | Status |
| --- | --- |
| missing `Host` on HTTP/1.1, duplicate `Host`, or malformed `Host` authority | 400 |
| request line with tabs, multiple/leading spaces, control bytes or missing CRLF | 400 |
| Transfer-Encoding together with Content-Length | 400 |
| two Content-Length fields (even with equal values) | 400 |
| a Content-Length that is not just digits | 400 |
| any Transfer-Encoding (chunked request bodies are not implemented; unknown or repeated codings too) | 501 |
| obsolete line folding (a line starting with a space or a tab) | 400 |
| a field name that is not a token, or a blank before the colon | 400 |
| a control character other than tab in a field, a bare CR, or a NUL | 400 |
| a line over the limits above | 431 |

All of these are header-stage refusals, so the connection is closed and a
request pipelined behind the bad one is never read. klind sends the
response first, then stops writing and keeps reading for about a second
(at most 1 MB) whatever the client is still sending. Without that pause
the client's kernel could reset the connection and throw the response
away. This lingering happens on plain HTTP only.

## Connections

| Setting | Default | Beyond it |
| --- | --- | --- |
| `max_conn_per_ip` | 32 | a new connection from the same address is closed as soon as it is accepted, before TLS |
| `max_streams` | 100 | `sse_start()` and `ws_accept()` answer 503 with `Retry-After: 5` |

Both count the connections being served by all of a server's workers,
using memory the workers share. Set either to 0 to turn it off. A
connection stops counting just before klind closes it, so a client that
has seen the close can connect again at once. One the client closes
counts until its worker notices, which on a busy machine can take a
moment.

`max_streams` keeps long-lived server-sent event (SSE) and WebSocket
connections from taking every worker. With `prefork.max_child` at its
default of 150, 100 streams leave 50 of that server's workers for
ordinary requests. That is arithmetic against the server's own ceiling:
the server reaches 150 workers only if klind's global `max_child`
(default 300, shared by every server) leaves room for them.

Behind a proxy, every client has the proxy's address. Raise
`max_conn_per_ip`, or set it to 0 and limit clients at the proxy instead.

In the iterative model (`klind -d`) there is one connection at a time, and
neither cap applies.

## Workers

Each worker process (in the prefork or fork model) gets resource limits
when it starts, before it enters its sandbox:

| Setting | Default | Limit |
| --- | --- | --- |
| `worker_max_memory` | 1024 | MB of address space (`RLIMIT_AS`) |
| `worker_max_files` | 1024 | open files (`RLIMIT_NOFILE`) |
| `worker_max_procs` | the model's maximum workers + 64: `prefork.max_child` (or `fork.max_child`) + 64, so 214 by default | processes of its user (`RLIMIT_NPROC`), so the CGIs it starts are bounded too |
| `prefork.max_child` | 150 | workers at once (`fork.max_child` for the fork model) |
| `max_child` | 300 | workers for the whole of klind, from 1 to 896 on Linux |

The ceiling of 896 comes from `select()`: klind watches one channel per
worker, and the total has to stay below `FD_SETSIZE` (1024) less 128.

Under prefork, each worker holds one connection at a time (including idle
keep-alive connections) and the watchdog grows the pool at most once a
second. If a server expects steady concurrent keep-alive clients, set
`prefork.start_child` (default 2) near that concurrency so clients do not
wait for spare workers to fork.

A worker limit of 0 leaves the inherited system limit unchanged. klind
never sets a limit above the hard limit it inherited. Past a limit,
`malloc()` returns NULL, `open()` fails with EMFILE and `fork()` with
EAGAIN. The page sees the error, and if it handles it, the worker
carries on.

klind sets both the soft and the hard limit, so a worker running as an
ordinary user (with `uid` and `gid` set, see [SYSTEMD](SYSTEMD.md)) cannot
raise them. One running as root could. `RLIMIT_NPROC` counts every process
of the user, not just klind's, so give klind a user of its own.

A few exceptions: sanitiser builds set no memory limit, because
AddressSanitizer reserves terabytes of address space. klind itself and the
key manager keep their own limits. The iterative model (`-d`) has no
workers at all.

On macOS, `worker_max_memory` cannot be applied: the system refuses an
`RLIMIT_AS` limit (I saw this on macOS 15.8.1, Apple silicon, on 22 Nov
2026). klind does not try. It logs `worker_max_memory cannot be applied
on macOS` once per server at startup, and the workers run without a
memory limit. Set `worker_max_memory 0` there to silence the warning.

## In-memory sessions

The memory session store has its own caps (`memory.limit`, default 16 MiB,
and `memory.max_count`, default 10,000; 0 for unbounded) and, under fork
and prefork, a per-session size limit set by the size of one message to the
parent; [SESSIONS](SESSIONS.md) gives both.

## How the limits are tested

`test/run_server_tests.py` checks each of these. It sends every request
refused at the header stage with a valid request pipelined behind it, and
checks both the status and that the second request is never answered. It
sends valid requests sitting exactly at each limit. It trickles a header
in 6-byte lines every 250 ms and checks that klind closes it within the
deadline. In the prefork model it opens a fourth connection against
`max_conn_per_ip 3` and a third stream against `max_streams 2`; with
either cap set to 0 those checks fail, as they should.

For the worker limits, a page reports the limits it runs under (the
defaults, and 256 MB / 64 files on a second server). It finds that 20 files
can be opened and 200 cannot, that 16 MB can be allocated and 512 MB
cannot, and that the worker still serves afterwards.

See also: [SANDBOX](SANDBOX.md) for what a worker may do once running,
[HARDENING](HARDENING.md) for the build side, and [SYSTEMD](SYSTEMD.md)
for running klind as a service.
