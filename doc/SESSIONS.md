# Sessions

A .kl1 page keeps per-user state in its `session` variable. Before you put
a login on a device, decide where that state lives, how long it lasts, and
how you will stop session fixation and cross-site request forgery (CSRF).

A session is kept on the server (type `file` or `memory`) or in the
client's cookies (type `client`). You choose in the server's `session`
block, described in [klind.conf(5)](man/klind.conf.5). The default is
`file`.

## Choosing a store

On a device without writable storage, `memory` is usually the right
choice. I would only reach for `client` when the server must keep no
session state at all.

| | `memory` | `file` | `client` |
|---|---|---|---|
| Where the data lives | In klind's memory (the parent process under prefork) | One file per session in `file.path` (default a private `0700` per-UID directory under `$TMPDIR`/`/tmp` on Unix, or the system temporary path on Windows) | In the browser's cookies |
| Size limit | `memory.limit` bytes in total (default 16 MiB) and `memory.max_count` sessions (default 10,000; 0 for unbounded); under prefork each session must also fit one PPC message, 7,928 bytes serialised | None set by Klin | The sealed data travels hex-encoded in one cookie of at most 4,096 bytes, so roughly 2 KB serialised |
| Encryption | Optional (`encrypt yes`: AES-256-GCM, key drawn at startup) | Optional, as for memory | Always: AES-256-GCM, which also authenticates the data |
| Survives a restart | No | Yes, unless `encrypt` is on (the key is new each start) | No (the keys are drawn when klind starts) |
| Works across prefork workers | Yes, through the parent | Yes, through the file system | Yes |
| Needs | Nothing extra | A writable directory | A build with OpenSSL |

When `memory.limit` or `memory.max_count` would be exceeded, the oldest
session is discarded to make room. A single save larger than
`memory.limit`, or too large for a PPC message, is refused with a warning
in the log.

### Memory sessions under prefork

A prefork worker does not keep memory sessions itself. It sends each
request for one to the parent as a PPC message (a message to the parent
over its IPC channel, at most 8,192 bytes) and sends the new copy back
once the page has run:

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as Worker
    participant P as klind (parent)
    B->>W: request with klin_sid cookie
    W->>P: MSES_GET (session name)
    P-->>W: RESPONSE_OK (time, data)<br/>or RESPONSE_ERROR if unknown
    Note over W: the page runs, its output is buffered
    opt output reaches 4,096 bytes, or the response streams
        Note over W: the headers commit now<br/>(an id is drawn if there is none)
        W->>B: headers (Set-Cookie with a new id)<br/>and the output so far
    end
    Note over W: page done, then the session<br/>is freed and saved
    W->>P: MSES_SAVE (time, name, data)
    Note over P: stores it, discarding the<br/>oldest if over a limit
    W->>B: the rest of the response, headers first<br/>if they have not gone out (Set-Cookie only with a new id)
```

The save comes after the page has finished, as the session is freed. The
id cookie goes out with the headers, whenever they commit. For a small
response that is after the save, but a page whose output reaches the
4,096-byte buffer, or that streams (an SSE page, say), commits its headers
while it is still running. If the session has no id yet, one is drawn
then, and its cookie is sent before MSES_SAVE. Changes the page makes
after that are still saved, as only the id travels in a cookie. A
session with no variables of the page's own is not saved: its stored copy
is removed instead (MSES_REMOVE). File sessions work the same way. Client
sessions do not: see [Client sessions](#client-sessions).

The size limit is the one to watch. The session's name and time take 264
of a message's 8,192 bytes on 64-bit Linux, so a serialised session over
7,928 bytes (about 7.9 KB) cannot be stored or fetched. Keep memory
sessions small: an id and a few short strings, not a shopping cart.

Under the fork model the worker also sends each save to the parent, and
the next connection's child inherits the parent's copy when it is forked.
The iterative model keeps the sessions in its single process.

### File sessions

Each session is stored under `file.path` (by default a private `0700`
per-UID directory `$TMPDIR/klin-sess-<uid>` or `/tmp/klin-sess-<uid>` on
Unix, checked for ownership and permissions) in a `0600` file named using
the SHA-256 hash of the session id (so directory listings never expose
bearer session ids), written via an exclusive temporary file and atomic
rename, and opened with `O_NOFOLLOW` and regular-file/owner verification.
An expired file is removed when its session is next presented. Klin does
not sweep the directory, so files of sessions that are never seen again
stay until something else cleans `file.path`. On a small tmpfs, keep that
in mind.

## Cookies

The session id cookie (`klin_sid`, or the name set by `sid_name`) and the
cookies of client sessions are sent with `Path=/`, `HttpOnly` and
`SameSite=Lax`, plus `Secure` when the connection is TLS. Ids are 128
random bits. The id cookie is sent when a new id is drawn and cleared when
a session ends; client sessions send their data cookies with every save.

## Session fixation

An id the client sends is accepted only if it names a stored session that
holds something. For client sessions, the cookies carrying the session
must be genuine. Otherwise the id is dropped and a new one drawn when the
page stores something. Klin rejects ids it did not issue, so a planted id
is not adopted; regenerate the id at login anyway. File sessions do not
create a file for an unknown id.

At login, and at any change of privilege, give the session a new id, and
grant nothing if that fails:

```html
<%
    const char *user = request_get_arg(request, "user");
    const char *pw = request_get_arg(request, "password");

    if(user && pw && check_password(user, pw))  /* your own function */
    {
        if(session_regenerate_id(session))      /* before any output */
        {
            response_set_status(response, 500);
            return;
        }
        session_set(session, "user", user);
    }
%>
```

`check_password()` stands for your own check, declared in a `<%! %>`
block. `session_regenerate_id()` returns 0 on success. The data is kept,
`KLIN_CSRF_TOKEN` is rotated, and for file and memory sessions Klin
attempts to remove the copy stored under the old id. The result of that
removal is discarded, so a failed removal does not make the call fail and
the old copy can survive until it expires. Call it before the page prints
anything, because the new id goes out in a cookie.

Client sessions have nothing stored on the server to remove. An old set of
cookies stays valid until its timeouts, as with any session kept by the
client.

## Timeouts

```conf
session
{
    type            memory
    idle_timeout    20      # minutes unused (also max_age); "90s": seconds
    absolute_timeout 480    # minutes from creation or login; 0: none
}
```

A session ends when it has not been used for `idle_timeout` (default 20
minutes), or `absolute_timeout` after it was created or given a new id,
however much it is used (default 480 minutes, 8 hours). The absolute
timeout is new in 4.0. Set it to 0 for the old behaviour.

```mermaid
stateDiagram-v2
    [*] --> Active: page stores a variable<br/>(new id, clock starts)
    Active --> Active: used within idle_timeout
    Active --> Active: session_regenerate_id()<br/>(new id, clock restarts)
    Active --> Ended: unused for idle_timeout
    Active --> Ended: absolute_timeout since<br/>creation or new id
    Active --> Ended: page removes every variable
    Ended --> [*]
```

The creation time is kept in the session as the internal variable
`KLIN_SESSION_CREATED`, in whole seconds. Internal `KLIN_*` session keys
(`KLIN_SESSION_CREATED`, `KLIN_CSRF_TOKEN`, `KLIN_CIPHER_KEY`, and legacy
`KLONE_CIPHER_KEY`) are reserved and rejected by `session_set()` and
`session_del()`. A session saved before 4.0 starts counting when it is
first loaded. When a session ends, its stored copy and cookie go, and the
same request may start a new session. Memory sessions past the idle
timeout are also swept from the store on writes, at most once a minute.

## Client sessions

The data is sealed with AES-256-GCM (klin/crypto.h, `kc_aead_seal` and
`kc_aead_open`), with a random 96-bit nonce for each save. The tag also
covers the session id and the time of the save (the `KL1_CLISES_MTIME`
cookie), so none of the three can be changed or moved to another session.
`KL1_CLISES_DATA` holds the nonce, ciphertext and tag in hex.

A client session travels in Set-Cookie fields, so it must be saved before
the headers go out. For a small response that is when the page has run.
A page whose output reaches the 4,096-byte buffer, or that streams,
commits its headers while it is still running, and the session is saved
at that moment with whatever it holds then. A change the page makes after
that cannot reach the browser: klind logs a warning and the change is
lost. On a large page, set the session first and print afterwards.

The limit applies to the whole data cookie, including its name and
attributes, after sealing and hex encoding. A save that fails logs a
save warning and leaves the browser's existing session cookies in place.
A newly drawn or rotated id goes out only with the data sealed for it.
Call `session_remove()` before the headers go out. If klind cannot prepare
the deletion cookies, the call returns an error and the browser keeps
its existing session cookies.

Only the AES-256-GCM format is accepted; the legacy pre-4.0 CBC/HMAC
client session cookies (`KL1_CLISES_HMAC`, `KL1_CLISES_IV`) are no longer
accepted and are cleared on save.

## CSRF

A form, or a script that changes something, carries the session's token.
The token is kept in the session, and a session is saved only when it
holds at least one variable of your own. A token in an otherwise empty
session is thrown away at the end of the request, and the check on the
next one fails. A logged-in user's session already holds something; on a
form shown before login, set a variable first:

```html
<%
    if(session_get(session, "user") == NULL)    /* not logged in */
        session_set(session, "form", "1");      /* so the token is kept */
%>
<form method="post" action="/change.kl1">
  <input type="hidden" name="csrf_token"
         value="<%= session_csrf_token(session) %>">
  ...
```

It can also send the token in an `X-CSRF-Token` header field. Query-string
parameters (`?csrf_token=...`) are not accepted: only the `X-CSRF-Token`
header or a POST form body field is checked. The page that acts on the
request checks it first. `session_csrf_check()` returns 0 when the request
may go ahead:

```html
<%
    if(session_csrf_check(session, request))
    {
        response_set_status(response, 403);
        return;
    }
%>
```

GET and HEAD requests pass the check, because they must not change
anything. The token is 256 random bits kept in the session
(`KLIN_CSRF_TOKEN`) and compared in constant time. `SameSite=Lax` cookies
already stop most cross-site posts in current browsers; the token covers
older browsers and same-site attackers.

## How sessions are tested

test/run_server_tests.py runs these checks on memory, file and client
sessions (test/site/www/sessec.kl1):

- a planted id is not kept (and, for file sessions, creates no file);
- `session_regenerate_id()` changes the id and keeps the data, and for
  memory and file sessions the old id no longer loads the session;
- GET passes the CSRF check, and POST passes only with the token (header
  or form value);
- a client session with a changed data, time or id cookie is refused;
- a change made before a page has printed more than 4,096 bytes is kept,
  for a new session and an old one; one made after is kept by memory and
  file sessions, and for a client session it is lost with a warning in
  the log.

On a memory store with a 2-second idle and 4-second absolute timeout (the
`limits` fixture), a session left unused ends, and one used every second
ends at its absolute timeout.

With the fixation check removed, the planted-id check fails. test/unit
checks AES-256-GCM against the GCM specification's test cases, and that
forgeries are refused.

See also: [AUTH](AUTH.md) for HTTP logins, [LIMITS](LIMITS.md) for
request and worker limits, [CRYPTO](CRYPTO.md) for the AEAD functions.
