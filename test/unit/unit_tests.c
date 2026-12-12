/*
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject
 * to the license stated in the LICENSE file which you have received as part
 * of this distribution.
 */

/* Unit tests linked against the real Klin libraries (CTest: "unit"). Unlike
 * test/regressions.c, nothing is stubbed: header parsing runs on the real
 * buffered io, the translator on real parser input, the timer. */

#include "klin_conf.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <u/libu.h>
#include <klin/conntab.h>
#include <klin/emb.h>
#include <klin/field.h>
#include <klin/cgi.h>
#include <klin/ws.h>
#include "../../src/libpage/field_internal.h"
#include <klin/header.h>
#include <klin/http.h>
#include <klin/dypage.h>
#include <klin/io.h>
#include <klin/ioprv.h>
#include <klin/rsfilter.h>
#include <klin/timer.h>
#include <klin/translat.h>
#include <klin/json.h>
#include <klin/utils.h>
#include <math.h>
#include <klin/crypto.h>
#include <klin/klog.h>
#include <klin/klogprv.h>
#include <klin/ppc_cmd.h>
#include <klin/sandbox.h>
#include <klin/context.h>
#include <klin/vhost.h>
#include "../../src/libhttp/http_s.h"
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/mman.h>
#ifdef __linux__
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif
#include <sys/wait.h>
#include "../../src/klind/server_s.h"
#include <klin/server_ppc_cmd.h>
#include <klin/auth.h>
#include <klin/acl.h>
#ifdef SSL_OPENSSL
#include <klin/keyproxy.h>
#include <klin/tlsprv.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#endif
#ifdef HAVE_LIBZ
#include <klin/cgzip.h>
#include <zlib.h>
#endif

/* the syslog facility LibU logs with: the program defines it */
int facility = LOG_LOCAL0;
static context_t test_context;
context_t *ctx = &test_context;

static int checks, failures;

#define CHECK(expr) do {                                                    \
        ++checks;                                                           \
        if(!(expr)) {                                                       \
            ++failures;                                                     \
            fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__,         \
                    __LINE__, #expr);                                       \
        }                                                                   \
    } while(0)

/* Fill the read buffer while leaving raw input for the next refill. */
static ssize_t expand_byte(codec_t *codec, char *dst, size_t *dcount,
        const char *src, size_t sz)
{
    (void) codec;
    (void) sz;
    memset(dst, *src, *dcount);
    return 1;
}

static void test_io_read_codecs(void)
{
    char data[8192], out[4096];
    io_t *io = NULL, *dup = NULL;
    codec_t *codec = u_zalloc(sizeof *codec);

    memset(data, 'a', 4096);
    memset(data + 4096, 'b', 4096);
    data[4096] = 'c';
    CHECK(codec && io_mem_create(data, sizeof data, 0, &io) == 0);
    if(!codec || !io)
        goto done;

    CHECK(io_read(io, out, 1) == 1 && out[0] == 'a' && io->ubuf == NULL);
    CHECK(io_dup(io, &dup) == 0 && dup == io);
    codec->transform = expand_byte;
    CHECK(io_codec_add_tail(dup, codec) == 0);
    if(!io_has_codecs(io))
        goto done;
    codec = NULL;

    CHECK(io_read(dup, out, 4095) == 4095 &&
            memcmp(out, data + 1, 4095) == 0 && io->ubuf == NULL);
    CHECK(io_read(dup, out, sizeof out) == sizeof out && out[4095] == 'c' &&
            io->ubuf != NULL && io->ucount == 4095);
    CHECK(io_codecs_discard(io) == 0);
    CHECK(io_read(dup, out, sizeof out) == 4095 &&
            memcmp(out, data + 4097, 4095) == 0 && io->ucount == 0);

done:
    codec_free(codec);
    if(dup)
        io_free(dup);
    if(io)
        io_free(io);
}

#ifdef HAVE_LIBZ
static void test_deflate_windows(void)
{
    char data[32768], decoded[sizeof data + 1];
    unsigned char encoded[sizeof data + 128];
    uint32_t random = 1;
    size_t i;
    int j;

    /* The second half can only match the first using a distance over 8 KB. */
    for(i = 0; i < sizeof data / 2; ++i)
    {
        random = random * UINT32_C(1664525) + UINT32_C(1013904223);
        data[i] = (char) (random >> 24);
        data[i + sizeof data / 2] = data[i];
    }

    for(j = 0; j < 2; ++j)
    {
        z_stream z = {0};
        codec_t *codec = NULL;
        size_t n = sizeof decoded;
        int rc;

        rc = deflateInit2(&z, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                j ? MAX_WBITS : -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
        CHECK(rc == Z_OK);
        if(rc != Z_OK)
            continue;
        z.next_in = (Bytef *)data;
        z.avail_in = sizeof data;
        z.next_out = encoded;
        z.avail_out = sizeof encoded;
        CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END && z.total_out < 18000);
        CHECK(codec_gzip_create(j ? ZLIB_UNCOMPRESS : GZIP_UNCOMPRESS, &codec) == 0);
        if(codec)
        {
            CHECK(codec->transform(codec, decoded, &n, (char *)encoded,
                        z.total_out) == (ssize_t) z.total_out &&
                    n == sizeof data && memcmp(decoded, data, n) == 0);
            codec_free(codec);
        }
        deflateEnd(&z);
    }
}
#endif

/* load 'text' into a new header with header_load_ex(); return its result */
static int load(const char *text, size_t len, header_t **ph)
{
    io_t *io = NULL;
    int rc;

    if(io_mem_create((char *) text, len, 0, &io) || header_create(ph))
        return ~0;
    rc = header_load_ex(*ph, io, HLM_ADD);
    io_free(io);
    return rc;
}

static void test_mime_map(void)
{
    const mime_map_t *mm;
    char name[64];

    CHECK(!strcmp(u_guess_mime_type("page.kl1"), "text/html"));
    CHECK(!strcmp(u_guess_mime_type("page.klin"), "text/html"));
    CHECK(!strcmp(u_guess_mime_type("page.klone"), "text/html"));
    CHECK(!strcmp(u_guess_mime_type("index.html"), "text/html"));
    CHECK(!strcmp(u_guess_mime_type("style.css"), "text/css"));
    CHECK(!strcmp(u_guess_mime_type("app.min.js"), "application/x-javascript"));
    CHECK(!strcmp(u_guess_mime_type("img.png"), "image/png"));
    CHECK(!strcmp(u_guess_mime_type("img.PNG"), "image/png"));
    CHECK(!strcmp(u_guess_mime_type("page.KlIn"), "text/html"));
    CHECK(!strcmp(u_guess_mime_type("file.unknown"), "application/octet-stream"));
    CHECK(u_get_mime_map(NULL) == mime_map);
    CHECK(u_get_mime_map("file") == mime_map);
    CHECK(u_get_mime_map("file.") == mime_map);
    CHECK(u_get_mime_map("file.zzz") == mime_map);

    /* The lookup must return the original entry, including its compression flag. */
    for(mm = mime_map + 1; mm->ext; ++mm)
    {
        if(mm > mime_map + 1)
            CHECK(strcasecmp(mm[-1].ext, mm->ext) < 0);
        snprintf(name, sizeof name, "test.%s", mm->ext);
        CHECK(u_get_mime_map(name) == mm);
    }
}

static void test_conntab_fork(void)
{
    int cls = conntab_class(1, 0), status;
    pid_t pid;

    CHECK(cls >= 0);
    CHECK(conntab_enter(cls, "peer") == 0);  /* prime the parent's pid */
    conntab_leave();
    pid = fork();
    if(pid == 0)
        _exit(conntab_enter(cls, "peer") != 0);  /* leave the slot occupied */
    CHECK(pid > 0);
    if(pid < 0)
        return;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
            WEXITSTATUS(status) == 0);
    CHECK(conntab_enter(cls, "peer") != 0);
    conntab_reap(pid);
    CHECK(conntab_enter(cls, "peer") == 0);
    conntab_leave();
}

static void test_header_fields(void)
{
    static const char text[] = "Host: x\r\nCookie: a=1\r\nConnection: "
        "keep-alive, Close\r\nCookie: b=2\r\n\r\n";
    header_t *h = NULL;
    field_t *f;
    int n = 0;

    CHECK(load(text, strlen(text), &h) == 0);
    CHECK(header_field_count(h) == 4);
    CHECK(header_count_field(h, "cookie") == 2);
    CHECK(header_count_field(h, "missing") == 0);

    /* header_next_field: by name, in order; all fields with NULL */
    f = header_next_field(h, "COOKIE", NULL);
    CHECK(f && !strcmp(field_get_value(f), "a=1"));
    f = header_next_field(h, "cookie", f);
    CHECK(f && !strcmp(field_get_value(f), "b=2"));
    CHECK(header_next_field(h, "cookie", f) == NULL);
    for(f = NULL; (f = header_next_field(h, NULL, f)) != NULL; )
        ++n;
    CHECK(n == 4);

    /* header_get_fieldn resumes from its cursor, also backwards */
    CHECK(!strcmp(field_get_name(header_get_fieldn(h, 3)), "Cookie"));
    CHECK(!strcmp(field_get_name(header_get_fieldn(h, 0)), "Host"));
    CHECK(header_get_fieldn(h, 4) == NULL);

    CHECK(header_has_token(h, "connection", "close"));
    CHECK(!header_has_token(h, "connection", "upgrade"));
    header_free(h);
}

/* "X: aaa...\r\n" lines of 'len' bytes (with the CRLF), 'n' of them, then
   the empty line */
static char *make_lines(size_t len, size_t n, size_t *plen)
{
    size_t i, total = len * n + 2;
    char *buf = malloc(total), *p = buf;

    for(i = 0; i < n; ++i, p += len)
    {
        memset(p, 'a', len);
        memcpy(p, "X: ", 3);
        memcpy(p + len - 2, "\r\n", 2);
    }
    memcpy(p, "\r\n", 2);
    *plen = total;
    return buf;
}

static void test_header_limits(void)
{
    header_t *h;
    size_t len;
    char *buf;

    /* lines longer than the io buffer (4 KB), read across refills: 8192
       bytes with the LF is the longest accepted */
    buf = make_lines(8192, 1, &len);
    h = NULL;
    CHECK(load(buf, len, &h) == 0 && header_field_count(h) == 1 &&
            strlen(field_get_value(header_get_fieldn(h, 0))) == 8192 - 5);
    header_free(h);
    free(buf);

    buf = make_lines(8193, 1, &len);
    h = NULL;
    CHECK(load(buf, len, &h) != 0);
    header_free(h);
    free(buf);

    /* at most 256 fields */
    buf = make_lines(10, 256, &len);
    h = NULL;
    CHECK(load(buf, len, &h) == 0 && header_field_count(h) == 256);
    header_free(h);
    free(buf);

    buf = make_lines(10, 257, &len);
    h = NULL;
    CHECK(load(buf, len, &h) != 0);
    header_free(h);
    free(buf);

    /* at most 64 KB in all */
    buf = make_lines(8000, 9, &len);
    h = NULL;
    CHECK(load(buf, len, &h) != 0);
    header_free(h);
    free(buf);

    /* a header cut short (no empty line) is an error */
    h = NULL;
    CHECK(load("X: 1\r\n", 6, &h) != 0);
    header_free(h);
}

static void check_request_header(header_t *h, const char *text, size_t len,
        size_t max_line, int expected)
{
    io_t *io = NULL;
    int status = -1, rc;

    header_clear(h);
    CHECK(io_mem_create((char *) text, len, 0, &io) == 0);
    rc = header_load_request(h, io, 256, max_line, 65536, &status);
    CHECK((rc == 0) == (expected == 0) && status == expected);
    io_free(io);
}

static void test_request_headers(void)
{
    static const char valid[] = "X:\t  a:b\t\x80 \r\nx: \t\n\n";
    static const char nul[] = "X: a\0b\r\n\r\n";
    static const char *bad[] = {
        ": v", "Name", " X: v", "X : v", "X: a\rb", "X: \x1f", "X: \x7f"
    };
    static const char tokens[] = "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~";
    header_t *h = NULL, *other;
    field_t *f = NULL;
    char line[] = "X?: v\r\n\r\n", name[] = "?", buf[32], *long_line;
    size_t i, len;

    CHECK(header_create(&h) == 0);
    CHECK(field_create(NULL, NULL, &f) == 0);
    for(i = 0; i < 256; ++i)
    {
        int token = i != 0 && strchr(tokens, (int) i) != NULL;

        name[0] = line[1] = (char) i;
        CHECK((field_set(f, name, "v") == 0) == token);
        /* A colon here ends the name and starts a value of ": v". */
        check_request_header(h, line, sizeof line - 1, 8192,
                token || i == ':' ? 0 : HTTP_STATUS_BAD_REQUEST);
    }
    for(i = 0; i < sizeof bad / sizeof bad[0]; ++i)
    {
        CHECK(field_set_from_line(f, bad[i]) != 0);
        snprintf(buf, sizeof buf, "%s\r\n\r\n", bad[i]);
        other = NULL;
        CHECK(load(buf, strlen(buf), &other) != 0);
        header_free(other);
        check_request_header(h, buf, strlen(buf), 8192, HTTP_STATUS_BAD_REQUEST);
    }
    field_free(f);
    check_request_header(h, nul, sizeof nul - 1, 8192, HTTP_STATUS_BAD_REQUEST);
    check_request_header(h, valid, sizeof valid - 1, 8192, 0);
    CHECK(header_count_field(h, "X") == 2);
    CHECK(!strcmp(field_get_value(header_get_fieldn(h, 0)), "a:b\t\x80 "));
    CHECK(!strcmp(field_get_value(header_get_fieldn(h, 1)), ""));

    /* Exact limit and one byte over, on both stack and heap. */
    for(i = 8192; i <= 8193; ++i)
    {
        long_line = make_lines(i, 1, &len);
        check_request_header(h, long_line, len, i, 0);
        CHECK(header_field_count(h) == 1 &&
                strlen(header_get_field_value(h, "X")) == i - 5);
        free(long_line);
        long_line = make_lines(i + 1, 1, &len);
        check_request_header(h, long_line, len, i, HTTP_STATUS_HEADER_TOO_LARGE);
        free(long_line);
    }
    header_free(h);
}

static void test_rfc822_dates(void)
{
    static const struct {
        time_t ts;
        const char *date;
    } dates[] = {
        { 0, "Thu, 01 Jan 1970 00:00:00 GMT" },
        { 784111777, "Sun, 06 Nov 1994 08:49:37 GMT" },
        { 946684800, "Sat, 01 Jan 2000 00:00:00 GMT" }
    };
    /* Fill both slots, alternate hits, then evict and revisit each date. */
    static const unsigned order[] = { 0, 1, 0, 1, 2, 2, 1, 0, 2 };
    char buf[RFC822_DATE_BUFSZ];
    size_t i;

    for(i = 0; i < sizeof order / sizeof order[0]; ++i)
    {
        unsigned n = order[i];
        memset(buf, 'x', sizeof buf);
        CHECK(u_tt_to_rfc822(buf, dates[n].ts) == 0 &&
                !memcmp(buf, dates[n].date, strlen(dates[n].date) + 1));
    }
    CHECK(u_tt_to_rfc822(NULL, 0) != 0);
}

static void test_field_reuse(void)
{
    char longer[300];
    field_t *f = NULL, *g = NULL;

    CHECK(field_create("Name", "short", &f) == 0);

    /* new values taken from the field's own buffer */
    CHECK(field_set(f, field_get_name(f), field_get_name(f)) == 0);
    CHECK(!strcmp(field_get_name(f), "Name") &&
            !strcmp(field_get_value(f), "Name"));

    /* a value that does not fit the buffer */
    memset(longer, 'v', sizeof longer - 1);
    longer[sizeof longer - 1] = '\0';
    CHECK(field_set(f, "Name", longer) == 0);
    CHECK(!strcmp(field_get_value(f), longer));
    CHECK(field_set(f, "Other", field_get_value(f) + 290) == 0);
    CHECK(!strcmp(field_get_name(f), "Other") &&
            !strcmp(field_get_value(f), "vvvvvvvvv"));
    field_free(f);

    /* freed fields are reused: the next one must start clean */
    CHECK(field_create("A", "1", &f) == 0);
    field_free(f);
    CHECK(field_create(NULL, NULL, &g) == 0);
    CHECK(field_get_name(g) == NULL && field_get_value(g) == NULL);
    field_free(g);
}

static int fired;

static int on_alarm(talarm_t *al, void *arg)
{
    (void) al;
    fired = *(int *) arg;
    return 0;
}

/* an alarm that closes the descriptor being waited for (as a timeout does) */
static int on_close(talarm_t *al, void *arg)
{
    int *pfd = arg;

    (void) al;
    close(*pfd);
    *pfd = -1;
    return 0;
}

static void test_timer(void)
{
    talarm_t *a = NULL, *b = NULL, *c = NULL;
    int one = 1, two = 2, p[2];
    time_t t0, dt;

    /* alarms run while waiting: a deleted one never, the others in order,
       the last closing the descriptor, which ends the wait */
    fired = 0;
    CHECK(timerm_add(1, on_alarm, &one, &a) == 0);
    CHECK(timerm_add(2, on_alarm, &two, &b) == 0);
    CHECK(timerm_armed());
    CHECK(timerm_del(a) == 0);      /* the earliest one */
    CHECK(pipe(p) == 0);
    CHECK(timerm_add(3, on_close, &p[0], &c) == 0);
    t0 = time(NULL);
    CHECK(timerm_wait(&p[0], TIMERM_WAIT_READ) != 0);
    dt = time(NULL) - t0;
    CHECK(p[0] == -1 && fired == 2);
    CHECK(dt >= 2 && dt <= 5);
    CHECK(!timerm_armed());
    CHECK(timerm_del(b) == 0);      /* fired: off the list, still freed here */
    CHECK(timerm_del(c) == 0);
    close(p[1]);

    /* a ready descriptor does not wait for the alarm, which stays set */
    fired = 0;
    CHECK(pipe(p) == 0);
    CHECK(write(p[1], "x", 1) == 1);
    CHECK(timerm_add(5, on_alarm, &one, &a) == 0);
    t0 = time(NULL);
    CHECK(timerm_wait(&p[0], TIMERM_WAIT_READ) == 0);
    CHECK(time(NULL) - t0 <= 1 && fired == 0);
    CHECK(timerm_armed());
    CHECK(timerm_del(a) == 0);
    CHECK(!timerm_armed() && timerm_run() == -1);
    close(p[0]);
    close(p[1]);
}

static int on_io_close(talarm_t *al, void *arg)
{
    (void) al;
    return io_close(arg);
}

/* A ready socket must not bypass an alarm that has already expired. */
static void test_expired_fd_alarm(void)
{
    int fd[2], writing;
    io_t *io = NULL;
    talarm_t *a = NULL;
    char byte;

    for(writing = 0; writing <= 1; ++writing)
    {
        if(socketpair(AF_UNIX, SOCK_STREAM, 0, fd))
        {
            CHECK(!"create ready socket");
            return;
        }
        if(io_fd_create(fd[0], IO_FD_CLOSE | IO_FD_EOF_ON_CLOSE, &io))
        {
            CHECK(!"wrap ready socket");
            close(fd[0]);
            close(fd[1]);
            return;
        }
        CHECK(write(fd[1], "x", 1) == 1);
        CHECK(timerm_add(0, on_io_close, io, &a) == 0);
        if(writing)
        {
            io_set_write_timeout(io, 1);
            CHECK(io->write(io, "y", 1) == -1);
        }
        else
            CHECK(io->read(io, &byte, 1) == 0);
        CHECK(io_fd_get_d(io) == -1 && !timerm_armed());
        CHECK(timerm_del(a) == 0);
        io_free(io);
        close(fd[1]);
    }
}

static void test_timed_pipe(void)
{
    io_t *in = NULL, *out = NULL;
    talarm_t *a = NULL;
    int fd[2], i;
    char byte;

    if(pipe(fd))
    {
        CHECK(!"create timed pipe");
        return;
    }
    if(io_fd_create(fd[0], IO_FD_CLOSE, &in) ||
            io_fd_create(fd[1], IO_FD_CLOSE, &out))
    {
        CHECK(!"wrap timed pipe");
        if(in)
            io_free(in);
        else
            close(fd[0]);
        close(fd[1]);
        return;
    }
    CHECK(timerm_add(5, on_io_close, in, &a) == 0);
    for(i = 0; i < 2; ++i)
    {
        CHECK(out->write(out, "p", 1) == 1);
        CHECK(!(fcntl(fd[1], F_GETFL) & O_NONBLOCK));
        CHECK(in->read(in, &byte, 1) == 1 && byte == 'p');
    }
    CHECK(timerm_armed());
    CHECK(timerm_del(a) == 0);
    io_free(in);
    io_free(out);
}

static void test_timed_fd_write(void)
{
    int fd[2], flags;
    io_t *out = NULL;
    char got = 0;

    if(socketpair(AF_UNIX, SOCK_STREAM, 0, fd))
    {
        CHECK(!"create timed socket pair");
        return;
    }
    if(io_fd_create(fd[0], IO_FD_CLOSE, &out))
    {
        CHECK(!"create timed socket");
        close(fd[0]);
        close(fd[1]);
        return;
    }
    flags = fcntl(fd[0], F_GETFL);
    CHECK(flags >= 0 && !(flags & O_NONBLOCK));
    io_set_write_timeout(out, 1);
    CHECK(io_write(out, "x", 1) == 1 && io_flush(out) == 0);
    /* the blocking mode is restored (compare that bit only: after a write
       macOS also reports a kernel flag, FWASWRITTEN, in F_GETFL) */
    CHECK((fcntl(fd[0], F_GETFL) & O_NONBLOCK) == (flags & O_NONBLOCK));
    io_free(out);
    CHECK(read(fd[1], &got, 1) == 1 && got == 'x');
    close(fd[1]);
}

#ifdef __linux__
/* A buffered header must precede the file. Stop at the advertised length
   on the first send, then report the shortfall at EOF on the second. */
static void test_fd_sendfile(void)
{
    char path[] = "/tmp/klin-sendfile-XXXXXX", got[5];
    int fd = mkstemp(path), pair[2] = { -1, -1 };
    io_t *out = NULL;
    off_t left = 2;

    CHECK(fd >= 0);
    if(fd < 0)
        return;
    unlink(path);
    CHECK(write(fd, "abc", 3) == 3 && lseek(fd, 0, SEEK_SET) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0 &&
            io_fd_create(pair[0], IO_FD_CLOSE, &out) == 0);
    if(out)
    {
        io_set_write_timeout(out, 1);
        CHECK(io_write(out, "H", 1) == 1);
        CHECK(io_fd_sendfile(out, fd, &left) == 0 && left == 0);
        CHECK(lseek(fd, 0, SEEK_CUR) == 2);
        CHECK((fcntl(pair[0], F_GETFL) & O_NONBLOCK) == 0);
        left = 2;
        CHECK(io_fd_sendfile(out, fd, &left) == 0 && left == 1);
        io_free(out);
        CHECK(recv(pair[1], got, sizeof got, MSG_WAITALL) == 4 &&
                !memcmp(got, "Habc", 4));
    } else if(pair[0] >= 0)
        close(pair[0]);
    if(pair[1] >= 0)
        close(pair[1]);
    close(fd);
}
#endif

/* an armed alarm (a CGI's timeout) still runs while a write with no
   deadline of its own waits for a peer that stopped reading: here it
   closes the peer, and the write fails instead of blocking for ever */
static void test_alarm_during_write(void)
{
    enum { BIG = 8 * 1024 * 1024 };
    talarm_t *a = NULL;
    io_t *out = NULL;
    char *big = NULL;
    int fd[2];
    time_t t0;
    void (*old)(int);

    if(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) ||
            io_fd_create(fd[0], IO_FD_CLOSE, &out) ||
            (big = u_zalloc(BIG)) == NULL)
    {
        CHECK(!"set up the write");
        return;
    }
    old = signal(SIGPIPE, SIG_IGN);
    CHECK(timerm_add(1, on_close, &fd[1], &a) == 0);
    t0 = time(NULL);
    CHECK(io_write(out, big, BIG) < BIG || io_flush(out) != 0);
    CHECK(fd[1] == -1 && time(NULL) - t0 <= 5);
    CHECK(timerm_del(a) == 0);
    io_free(out);       /* flushes what is left: still EPIPE, not SIGPIPE */
    (void) signal(SIGPIPE, old);
    u_free(big);
}

/* LibU's configuration parser, as patched by cmake/LibU.cmake: a last
   line without a newline is kept, long lines keep every character, a key
   with no value stops the load, and an optional include is skipped when
   missing but stops the load when it does not parse */
static int load_conf(const char *text, u_config_t **pc)
{
    char buf[8192];
    size_t len = strlen(text);

    *pc = NULL;
    if(len >= sizeof buf)
        return ~0;
    memcpy(buf, text, len + 1);
    return u_config_load_from_buf(buf, len, pc);
}

static int write_file(const char *path, const char *text)
{
    int fd;
    FILE *f;

    if(!path || strstr(path, ".."))
        return ~0;
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    f = fd < 0 ? NULL : fdopen(fd, "w");

    if(f == NULL)
    {
        if(fd >= 0)
            close(fd);
        return ~0;
    }
    fputs(text, f);
    return fclose(f) ? ~0 : 0;
}

static void test_config_parser(void)
{
    char longv[1501], text[3200], dir[] = "/tmp/klin-unit-XXXXXX", path[256],
         conf[256];
    u_config_t *c = NULL;
    const char *v;

    CHECK(load_conf("a 1\nb 2", &c) == 0 &&
            (v = u_config_get_subkey_value(c, "b")) && !strcmp(v, "2"));
    u_config_free(c);

    memset(longv, 'x', sizeof longv - 1);
    longv[sizeof longv - 1] = '\0';
    (void) snprintf(text, sizeof text, "k %s\nz 1\n", longv);
    CHECK(load_conf(text, &c) == 0 &&
            (v = u_config_get_subkey_value(c, "k")) && !strcmp(v, longv));
    u_config_free(c);

    CHECK(load_conf("a 1\nbare\nb 2\n", &c) != 0);
    u_config_free(c);
    CHECK(load_conf("g\n{\nbare\n}\n", &c) != 0);
    u_config_free(c);
    CHECK(load_conf("a 1\nbare", &c) != 0);
    u_config_free(c);
    CHECK(load_conf("g\n{\nk 1\n}\n", &c) == 0 &&
            (v = u_config_get_subkey_value(c, "g.k")) && !strcmp(v, "1"));
    u_config_free(c);

    if(mkdtemp(dir) == NULL)
    {
        CHECK(!"make a directory for the include files");
        return;
    }
    (void) snprintf(path, sizeof path, "%s/bad.conf", dir);
    CHECK(write_file(path, "x 1\nbare\n") == 0);
    /* includes need a file driver: load the conf file from the disk too */
    (void) snprintf(conf, sizeof conf, "%s/conf.conf", dir);
    (void) snprintf(text, sizeof text, "a 1\n-include %s/missing.conf\nb 2\n", dir);
    c = NULL;
    CHECK(write_file(conf, text) == 0 && u_config_load_from_file(conf, &c) == 0 &&
            (v = u_config_get_subkey_value(c, "b")) && !strcmp(v, "2"));
    u_config_free(c);
    (void) snprintf(text, sizeof text, "a 1\n-include %s\nb 2\n", path);
    c = NULL;
    CHECK(write_file(conf, text) == 0 && u_config_load_from_file(conf, &c) != 0);
    u_config_free(c);
    (void) unlink(conf);
    (void) unlink(path);
    (void) rmdir(dir);
}

/* translate 'page' as 'uri'; return the generated C (to free) or NULL */
static char *translate_page(const char *page, const char *uri)
{
    char path[] = "/tmp/klin-unit-XXXXXX", *c = NULL;
    trans_info_t ti;
    io_t *in = NULL, *out = NULL;
    FILE *fp;
    long sz;
    int fd;

    memset(&ti, 0, sizeof ti);
    (void) u_strlcpy(ti.uri, uri, sizeof ti.uri);
    (void) u_strlcpy(ti.file_in, "page.kl1", sizeof ti.file_in);

    if((fd = mkstemp(path)) < 0)
        return NULL;
    if(io_mem_create((char *) page, strlen(page), 0, &in) ||
            io_fd_create(fd, IO_FD_CLOSE, &out) ||
            translate_script_to_c(in, out, &ti))
        goto end;
    io_free(out);
    out = NULL;

    if((fp = fopen(path, "rb")) != NULL)
    {
        fseek(fp, 0, SEEK_END);
        sz = ftell(fp);
        rewind(fp);
        if(sz > 0 && (c = calloc(1, (size_t) sz + 1)) != NULL &&
                fread(c, 1, (size_t) sz, fp) != (size_t) sz)
        {
            free(c);
            c = NULL;
        }
        fclose(fp);
    }
end:
    if(in)
        io_free(in);
    if(out)
        io_free(out);
    unlink(path);
    return c;
}

static void test_translate(void)
{
    char *c;

    c = translate_page("<b><%= \"x\" %></b><% int i = 1; (void) i; %>"
            "<%! static int helper; %>\n", "/dir/page.kl1");
    CHECK(c != NULL);
    if(c)
    {
        CHECK(strstr(c, "SCRIPT_NAME = \"page.kl1\";") != NULL);
        /* <%= expr %> prints the expression (spacing is the parser's) */
        CHECK(strstr(c, "io_printf(out, \"%s\",") != NULL &&
                strstr(strstr(c, "io_printf(out, \"%s\","), "\"x\"") != NULL);
        CHECK(strstr(c, "int i = 1; (void) i;") != NULL);
        CHECK(strstr(c, "static int helper;") != NULL);
        CHECK(strstr(c, "e.res.filename = \"/dir/page.kl1\";") != NULL);
        free(c);
    }

    /* a URI is written as an escaped C string literal ("?\?=": a trigraph
       in this source otherwise) */
    c = translate_page("<p>", "/a\"b\\c?\?=\001.kl1");
    CHECK(c != NULL);
    if(c)
    {
        CHECK(strstr(c, "SCRIPT_NAME = \"a\\\"b\\\\c\\?\\?=\\001.kl1\";")
                != NULL);
        free(c);
    }
}

#ifdef SSL_OPENSSL
/* HTTP authentication hashes: the RFC 7616 3.9.1 examples, and PBKDF2
   password hashes */
static void test_auth(void)
{
    static const char nonce[] = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
        cnonce[] = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
    char ha1[AUTH_HEX_SZ], r[AUTH_HEX_SZ], stored[AUTH_PASSWORD_SZ],
         other[AUTH_PASSWORD_SZ];

    CHECK(auth_digest_ha1(AUTH_ALG_SHA256, "Mufasa", "http-auth@example.org",
                "Circle of Life", ha1) == 0);
    CHECK(!strcmp(ha1, "7987c64c30e25f1b74be53f966b49b90"
                "f2808aa92faf9a00262392d7b4794232"));
    CHECK(auth_digest_response(AUTH_ALG_SHA256, ha1, nonce, "00000001",
                cnonce, "GET", "/dir/index.html", r) == 0);
    CHECK(!strcmp(r, "753927fa0e85d155564e2e272a28d180"
                "2ca10daf4496794697cf8db5856cb6c1"));

    CHECK(auth_digest_ha1(AUTH_ALG_MD5, "Mufasa", "http-auth@example.org",
                "Circle of Life", ha1) == 0);
    CHECK(auth_digest_response(AUTH_ALG_MD5, ha1, nonce, "00000001",
                cnonce, "GET", "/dir/index.html", r) == 0);
    CHECK(!strcmp(r, "8ca523f5e9506fed4657c9700eebdbec"));

    CHECK(auth_alg_from_name("sha-256") == AUTH_ALG_SHA256);
    CHECK(auth_alg_from_name("MD5") == AUTH_ALG_MD5);
    CHECK(auth_alg_from_name("SHA-512-256") == 0);
    CHECK(auth_alg_from_name(NULL) == 0);

    /* salted: the same password hashes differently, both verify */
    CHECK(auth_password_hash("s3cret pw", 10000, stored, sizeof stored) == 0);
    CHECK(auth_password_hash("s3cret pw", 10000, other, sizeof other) == 0);
    CHECK(!strncmp(stored, "pbkdf2-sha256$10000$", 20));
    CHECK(strcmp(stored, other) != 0);
    CHECK(auth_password_verify("s3cret pw", stored) == 0);
    CHECK(auth_password_verify("s3cret pw", other) == 0);
    CHECK(auth_password_verify("s3cret pX", stored) != 0);
    CHECK(auth_password_verify("", stored) != 0);

    /* malformed stored values never verify (and plaintext is not a hash) */
    CHECK(auth_password_verify("s3cret pw", "s3cret pw") != 0);
    CHECK(auth_password_verify("x", "pbkdf2-sha256$0$AAAA$AAAA") != 0);
    CHECK(auth_password_verify("x", "pbkdf2-sha256$10$AAAA") != 0);
    CHECK(auth_password_verify("x", "pbkdf2-sha256$x$$") != 0);
    stored[strlen(stored) - 3] ^= 1;    /* a changed hash */
    CHECK(auth_password_verify("s3cret pw", stored) != 0);

    /* a hash that does not fit the buffer is an error */
    CHECK(auth_password_hash("pw", 10000, stored, 20) != 0);
}
#endif

/* parse 'text': 0 if valid (then *pj is set), ~0 if refused */
static int parse(const char *text, json_t **pj)
{
    char err[128];

    return json_parse(text, strlen(text), pj, err, sizeof err);
}

static int refused(const char *text)
{
    json_t *j = NULL;
    int rc = parse(text, &j);

    json_free(j);
    return rc != 0;
}

static void test_json_parse(void)
{
    static const char doc[] = " {\"name\": \"Klin\", \"n\": -12, \"pi\": 3.25e0,"
        " \"big\": 123456789012345678901, \"ok\": true, \"no\": false,"
        " \"none\": null, \"list\": [1, [2, {}], \"x\"],"
        " \"esc\": \"a\\\"b\\\\c\\/d\\n\\u00e9\\u2603\\ud83d\\ude00\" } ";
    json_t *j = NULL, *list;
    char err[128];
    int64_t v;

    CHECK(parse(doc, &j) == 0);
    CHECK(json_type(j) == JSON_OBJECT && json_count(j) == 9);
    CHECK(!strcmp(json_string(json_get(j, "name")), "Klin"));
    CHECK(json_int64(json_get(j, "n"), &v) == 0 && v == -12);
    CHECK(json_number(json_get(j, "pi")) == 3.25);
    CHECK(json_int64(json_get(j, "pi"), &v) != 0);      /* not an integer */
    CHECK(json_int64(json_get(j, "big"), &v) != 0);     /* out of range */
    CHECK(json_number(json_get(j, "big")) > 1e20);
    CHECK(json_bool(json_get(j, "ok")) && !json_bool(json_get(j, "no")));
    CHECK(json_type(json_get(j, "none")) == JSON_NULL &&
            json_get(j, "none") != NULL && json_get(j, "missing") == NULL);
    list = json_get(j, "list");
    CHECK(json_count(list) == 3 && json_count(json_at(list, 1)) == 2);
    CHECK(json_type(json_at(json_at(list, 1), 1)) == JSON_OBJECT);
    CHECK(json_at(list, 3) == NULL && json_string(json_at(list, 0)) == NULL);
    CHECK(!strcmp(json_string(json_get(j, "esc")),
                "a\"b\\c/d\n\xc3\xa9\xe2\x98\x83\xf0\x9f\x98\x80"));
    CHECK(!strcmp(json_key_at(j, 0), "name"));
    /* lookups through missing values are safe */
    CHECK(json_string(json_get(json_get(j, "nope"), "deeper")) == NULL);
    json_free(j);

    /* -0 keeps its sign: a double, not the integer 0 (found by fuzzing:
       -0.0 was written "-0", which read back as 0) */
    CHECK(parse("-0", &j) == 0 && json_int64(j, &v) != 0 &&
            json_number(j) == 0 && signbit(json_number(j)));
    json_free(j);
    CHECK(parse("0", &j) == 0 && json_int64(j, &v) == 0 && v == 0);
    json_free(j);

    CHECK(parse("\"a\\u0000b\"", &j) == 0 && json_string_len(j) == 3);
    json_free(j);
    CHECK(parse("0", &j) == 0 && json_int64(j, &v) == 0 && v == 0);
    json_free(j);
    CHECK(parse("-9223372036854775808", &j) == 0 && json_int64(j, &v) == 0 &&
            v == INT64_MIN);
    json_free(j);

    /* refused */
    CHECK(refused(""));
    CHECK(refused("   "));
    CHECK(refused("[1,]"));
    CHECK(refused("{\"a\":1,}"));
    CHECK(refused("[1 2]"));
    CHECK(refused("{'a':1}"));
    CHECK(refused("{a:1}"));
    CHECK(refused("[1] // comment"));
    CHECK(refused("[1] x"));
    CHECK(refused("01"));
    CHECK(refused("1."));
    CHECK(refused(".5"));
    CHECK(refused("+1"));
    CHECK(refused("1e"));
    CHECK(refused("NaN"));
    CHECK(refused("Infinity"));
    CHECK(refused("1e999"));
    CHECK(refused("tru"));
    CHECK(refused("nul"));
    CHECK(refused("\"tab\there\""));         /* raw control character */
    CHECK(refused("\"\\x41\""));
    CHECK(refused("\"\\u12\""));
    CHECK(refused("\"\\ud83d\""));          /* lone high surrogate */
    CHECK(refused("\"\\ude00\""));          /* lone low surrogate */
    CHECK(refused("\"\\ud83d\\u0041\""));
    CHECK(refused("\"\xc3\x28\""));         /* invalid UTF-8 */
    CHECK(refused("\"\xc0\xaf\""));         /* overlong */
    CHECK(refused("\"\xed\xa0\x80\""));     /* encoded surrogate */
    CHECK(refused("\"open"));
    CHECK(refused("{\"a\":1,\"a\":2}"));    /* duplicate key */
    CHECK(json_parse("[1]", 2, &j, err, sizeof err) != 0);  /* cut short */

    /* depth: JSON_MAX_DEPTH levels are fine, one more is not */
    {
        char deep[2 * JSON_MAX_DEPTH + 3];
        int i;

        for(i = 0; i < JSON_MAX_DEPTH; ++i)
        {
            deep[i] = '[';
            deep[JSON_MAX_DEPTH + i] = ']';
        }
        deep[2 * JSON_MAX_DEPTH] = '\0';
        CHECK(parse(deep, &j) == 0);
        json_free(j);
        memmove(deep + 1, deep, 2 * JSON_MAX_DEPTH + 1);
        deep[0] = '[';
        strcat(deep, "]");
        CHECK(refused(deep));
    }

    /* the error says what and where */
    CHECK(json_parse("[1,]", 4, &j, err, sizeof err) != 0 &&
            strstr(err, "offset 3") != NULL);
}

/* run 'fn' with a writer on a memory buffer: what it wrote, and whether
   the writer called it a complete document */
static char json_out[4096];

static int written(int (*fn)(json_writer_t *))
{
    json_writer_t *w = NULL;
    io_t *io = NULL;
    int rc;

    memset(json_out, 0, sizeof json_out);
    if(io_mem_create(json_out, sizeof json_out - 1, 0, &io) ||
            json_writer_create(io, &w))
        return -1;
    (void) fn(w);
    rc = json_writer_free(w);
    io_flush(io);
    io_free(io);
    return rc;
}

static int write_doc(json_writer_t *w)
{
    json_begin_object(w);
    json_key(w, "id");      json_int(w, -42);
    json_key(w, "name");    json_str(w, "<script>\"x\"&\\\n\xe2\x80\xa8");
    json_key(w, "bad");     json_strn(w, "a\xff" "b", 3);
    json_key(w, "list");    json_begin_array(w);
    json_double(w, 0.5);    json_boolean(w, 1);   json_null(w);
    json_begin_object(w);   json_end_object(w);
    json_end_array(w);
    json_key(w, "ctl");     json_str(w, "\x01");
    return json_end_object(w);
}

static int write_no_key(json_writer_t *w)
{
    json_begin_object(w);
    json_int(w, 1);         /* a value without a key */
    return json_end_object(w);
}

static int write_two(json_writer_t *w)
{
    json_int(w, 1);
    return json_int(w, 2);  /* a second top-level value */
}

static int write_open(json_writer_t *w)
{
    return json_begin_array(w);     /* never closed */
}

static int write_mismatch(json_writer_t *w)
{
    json_begin_array(w);
    return json_end_object(w);
}

static int write_nan(json_writer_t *w)
{
    return json_double(w, 0.0 / 0.0);
}

static int write_roundtrip(json_writer_t *w)
{
    json_t *j = NULL;
    int rc;

    if(parse("{\"a\":[1,2.5,\"s\\u00e9\",{\"b\":null}],\"c\":true}", &j))
        return ~0;
    rc = json_value(w, j);
    json_free(j);
    return rc;
}

static int write_nul_key(json_writer_t *w)
{
    json_t *j = NULL;
    int rc;

    /* keys that differ after a NUL stay apart */
    if(parse("{\"a\\u0000b\":1,\"a\":2}", &j))
        return ~0;
    rc = json_value(w, j);
    json_free(j);
    return rc;
}

static void test_json_write(void)
{
    CHECK(written(write_doc) == 0);
    CHECK(!strcmp(json_out, "{\"id\":-42,"
                "\"name\":\"\\u003cscript\\u003e\\\"x\\\"\\u0026\\\\\\n\\u2028\","
                "\"bad\":\"a\\ufffdb\","
                "\"list\":[0.5,true,null,{}],"
                "\"ctl\":\"\\u0001\"}"));
    CHECK(written(write_no_key) != 0);
    CHECK(written(write_two) != 0);
    CHECK(written(write_open) != 0);
    CHECK(written(write_mismatch) != 0);
    CHECK(written(write_nan) != 0);
    CHECK(written(write_roundtrip) == 0);
    CHECK(!strcmp(json_out,
                "{\"a\":[1,2.5,\"s\xc3\xa9\",{\"b\":null}],\"c\":true}"));
    CHECK(written(write_nul_key) == 0);
    CHECK(!strcmp(json_out, "{\"a\\u0000b\":1,\"a\":2}"));
}

#ifdef SSL_OPENSSL
/* the crypto interface (klin/crypto.h) against published vectors: SHA-256
   (FIPS 180-2 "abc"), HMAC-SHA256 (RFC 4231 case 2), PBKDF2-HMAC-SHA256
   (RFC 7914 section 11), AES-256-CBC (NIST SP 800-38A F.2.5) */
static int hex_is(const unsigned char *b, size_t n, const char *hex)
{
    char buf[2 * KC_MD_MAX + 1];
    size_t i;

    if(n * 2 >= sizeof buf || strlen(hex) != n * 2)
        return 0;
    for(i = 0; i < n; ++i)
        sprintf(buf + 2 * i, "%02x", b[i]);
    return !strcmp(buf, hex);
}

static void test_crypto(void)
{
    static const unsigned char key[32] = {
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
        0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
        0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4 };
    static const unsigned char iv[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        11, 12, 13, 14, 15 };
    static const unsigned char pt[16] = { 0x6b, 0xc1, 0xbe, 0xe2, 0x2e,
        0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a };
    unsigned char out[KC_MD_MAX], ct[64], back[64];
    size_t n, n2, total;
    kc_hmac_t *h = NULL;
    kc_cipher_t *c = NULL;
    char wiped[8] = "secret!";

    CHECK(kc_digest(KC_SHA256, "abc", 3, out, &n) == 0 && hex_is(out, n,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(kc_md_size(KC_SHA256) == 32 && kc_md_size(KC_SHA1) == 20 &&
            kc_md_size(KC_MD5) == 16);
    CHECK(kc_md_from_name("SHA256") == KC_SHA256 &&
            kc_md_from_name("ripemd160") == KC_RIPEMD160 &&
            kc_md_from_name("sha512") == 0 && kc_md_from_name(NULL) == 0);

    CHECK(kc_hmac(KC_SHA256, "Jefe", 4, "what do ya want for nothing?", 28,
                out, &n) == 0 && hex_is(out, n,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    /* a reused context: the same MAC for the message in parts, twice */
    CHECK(kc_hmac_new(KC_SHA256, "Jefe", 4, &h) == 0);
    if(h)
    {
        for(n2 = 0; n2 < 2; ++n2)
        {
            CHECK(kc_hmac_init(h) == 0 &&
                    kc_hmac_update(h, "what do ya ", 11) == 0 &&
                    kc_hmac_update(h, "want for nothing?", 17) == 0 &&
                    kc_hmac_final(h, out, &n) == 0 && hex_is(out, n,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
        }
        kc_hmac_free(h);
    }

    CHECK(kc_pbkdf2_sha256("passwd", 6, (const unsigned char *) "salt", 4, 1,
                out, 32) == 0 && hex_is(out, 32,
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"));

    /* AES-256-CBC: the NIST block, then the PKCS #7 padding block */
    CHECK(kc_cipher_key_len(KC_AES_256_CBC) == 32 &&
            kc_cipher_iv_len(KC_AES_256_CBC) == 16 &&
            kc_cipher_block_size(KC_AES_256_CBC) == 16);
    CHECK(kc_cipher_new(KC_AES_256_CBC, 1, key, iv, &c) == 0);
    total = 0;
    if(c)
    {
        CHECK(kc_cipher_update(c, ct, &n, pt, sizeof pt) == 0);
        total = n;
        CHECK(kc_cipher_final(c, ct + total, &n) == 0);
        total += n;
        kc_cipher_free(c);
        c = NULL;
    }
    CHECK(total == 32 && hex_is(ct, 16, "f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    CHECK(kc_cipher_new(KC_AES_256_CBC, 0, key, iv, &c) == 0);
    if(c)
    {
        CHECK(kc_cipher_update(c, back, &n, ct, total) == 0);
        CHECK(kc_cipher_final(c, back + n, &n2) == 0);
        CHECK(n + n2 == sizeof pt && !memcmp(back, pt, sizeof pt));
        kc_cipher_free(c);
        c = NULL;
    }
    /* a wrong key: the padding check fails */
    back[0] = 0;
    CHECK(kc_cipher_new(KC_AES_256_CBC, 0, iv, key, &c) == 0);
    if(c)
    {
        (void) kc_cipher_update(c, back, &n, ct, total);
        CHECK(kc_cipher_final(c, back + n, &n2) != 0 ||
                memcmp(back, pt, sizeof pt));
        kc_cipher_free(c);
    }

    CHECK(kc_memeq("abc", "abc", 3) && !kc_memeq("abc", "abd", 3));
    CHECK(kc_random(out, sizeof out) == 0);
    kc_cleanse(wiped, sizeof wiped);
    CHECK(!memcmp(wiped, "\0\0\0\0\0\0\0\0", 8));

    /* AES-256-GCM: the GCM specification's test cases 13 and 14 (zero key
       and nonce; no plaintext, then one zero block), then forgeries */
    {
        unsigned char k[KC_AEAD_KEY] = { 0 }, nonce[KC_AEAD_NONCE] = { 0 },
                      zero[16] = { 0 }, sealed[16], tag[KC_AEAD_TAG],
                      back[16];

        CHECK(kc_aead_seal(k, nonce, NULL, 0, NULL, 0, NULL, tag) == 0 &&
                hex_is(tag, sizeof tag, "530f8afbc74536b9a963b4f1c4cb738b"));
        CHECK(kc_aead_seal(k, nonce, NULL, 0, zero, 16, sealed, tag) == 0 &&
                hex_is(sealed, 16, "cea7403d4d606b6e074ec5d3baf39d18") &&
                hex_is(tag, sizeof tag, "d0d1c8a799996bf0265b98b5d48ab919"));
        CHECK(kc_aead_open(k, nonce, NULL, 0, sealed, 16, tag, back) == 0 &&
                !memcmp(back, zero, 16));
        /* with additional data: it must match too */
        CHECK(kc_aead_seal(k, nonce, "sid|1", 5, zero, 16, sealed, tag) == 0);
        CHECK(kc_aead_open(k, nonce, "sid|1", 5, sealed, 16, tag, back) == 0);
        CHECK(kc_aead_open(k, nonce, "sid|2", 5, sealed, 16, tag, back) != 0);
        sealed[3] ^= 1;
        CHECK(kc_aead_open(k, nonce, "sid|1", 5, sealed, 16, tag, back) != 0);
        sealed[3] ^= 1;
        tag[0] ^= 0x80;
        CHECK(kc_aead_open(k, nonce, "sid|1", 5, sealed, 16, tag, back) != 0);
        tag[0] ^= 0x80;
        k[0] = 1;
        CHECK(kc_aead_open(k, nonce, "sid|1", 5, sealed, 16, tag, back) != 0);
    }

    /* base64 from a client: only the alphabet, '=' only at the end (a byte
       over 0x7f made LibU read out of its table: found by fuzzing) */
    {
        unsigned char raw[16];
        size_t rlen;

        rlen = sizeof raw;
        CHECK(klin_b64_decode("aGk=", 4, raw, &rlen) == 0 && rlen == 2 &&
                !memcmp(raw, "hi", 2));
        rlen = sizeof raw;
        CHECK(klin_b64_decode("aG\xc6k", 4, raw, &rlen) != 0);
        rlen = sizeof raw;
        CHECK(klin_b64_decode("a=Gk", 4, raw, &rlen) != 0);
        rlen = sizeof raw;
        CHECK(klin_b64_decode("aG===", 5, raw, &rlen) != 0);
        rlen = sizeof raw;
        CHECK(klin_b64_decode("aG k", 4, raw, &rlen) != 0);
        rlen = sizeof raw;
        CHECK(klin_b64_decode("aGk", 3, raw, &rlen) != 0);  /* unpadded */
        /* an exact fit, and one byte short (LibU wrote 3 bytes here) */
        memset(raw, 0x55, sizeof raw);
        rlen = 2;
        CHECK(klin_b64_decode("aGk=", 4, raw, &rlen) == 0 && rlen == 2 &&
                raw[2] == 0x55);
        rlen = 1;
        CHECK(klin_b64_decode("aGk=", 4, raw, &rlen) != 0);
    }

    /* u_cipher_encrypt/decrypt: *dcount is the size of dst, and data that
       may not fit is refused before anything is written (a session's
       KLIN_CIPHER_KEY longer than the key buffer overflowed it on the
       stack, inside OpenSSL: found by ClusterFuzzLite) */
    {
        unsigned char key[32], iv[16];
        char plain[48], sealed[64 + 16], out[16 + 32];
        size_t n, i;
        int clean = 1;

        memset(key, 0x4b, sizeof key);
        memset(iv, 0x49, sizeof iv);
        memset(plain, 'p', sizeof plain);
        n = sizeof sealed;
        CHECK(u_cipher_encrypt(KC_AES_256_CBC, key, iv, sealed, &n, plain,
                    sizeof plain) == 0 && n == 64);
        /* 64 bytes into a 16-byte buffer, followed by a guard area */
        memset(out, 0x55, sizeof out);
        n = 16;
        CHECK(u_cipher_decrypt(KC_AES_256_CBC, key, iv, out, &n, sealed, 64)
                != 0);
        for(i = 16; i < sizeof out; ++i)
            if(out[i] != 0x55)
                clean = 0;
        CHECK(clean);
        /* too small to encrypt into: refused too */
        n = 32;
        CHECK(u_cipher_encrypt(KC_AES_256_CBC, key, iv, sealed, &n, plain,
                    sizeof plain) != 0);
        /* enough room (the data and a block): decrypted */
        {
            char back[64 + 16];

            n = sizeof back;
            CHECK(u_cipher_decrypt(KC_AES_256_CBC, key, iv, back, &n, sealed,
                        64) == 0 && n == sizeof plain &&
                    !memcmp(back, plain, sizeof plain));
        }
    }
}
#endif

/* ctime(t) without its newline, the reference for klog_timestamp() */
static void ctime_ref(time_t t, char ref[KLOG_TS_SZ])
{
    char buf[26];
    const char *ct = ctime_r(&t, buf);

    snprintf(ref, KLOG_TS_SZ, "%.24s", ct ? ct : "?");
}

/* klog lines: their timestamps match ctime(3); log files are created mode
   0640 whatever the umask allows */
static void test_klog(void)
{
    static const time_t times[] = { 0, 86399, 1000000000, 1700000000 };
    char dir[] = "/tmp/klin-unit-XXXXXX", base[64], fn[80];
    char ts[KLOG_TS_SZ], ref[KLOG_TS_SZ], want[KLOG_LN_SZ + 1];
    char ln[KLOG_LN_SZ + 1], ref2[KLOG_TS_SZ];
    const char *sfx[] = { "0", "1", "head" };
    klog_t *kl = NULL;
    struct stat st;
    mode_t old;
    time_t now;
    FILE *fp;
    size_t i;

    for(i = 0; i < sizeof times / sizeof times[0]; ++i)
    {
        klog_timestamp(times[i], ts);
        ctime_ref(times[i], ref);
        CHECK(strcmp(ts, ref) == 0);
    }

    /* the memory log formats its lines with the same timestamp */
    CHECK(klog_new(KLOG_TYPE_MEM, KLOG_DEBUG, "unit", &kl) == 0);
    CHECK(kl && klog_open_mem(kl, 4) == 0);
    if(kl)
    {
        now = time(NULL);
        CHECK(klog(kl, KLOG_INFO, "hello %d", 1) == 0);
        CHECK(klog_getln(kl, 1, ln) == 0);
        ctime_ref(now, ref);
        ctime_ref(now + 1, ref2);
        snprintf(want, sizeof want, "[INF] %s <unit>: hello 1", ref);
        if(strcmp(ln, want) != 0)
            snprintf(want, sizeof want, "[INF] %s <unit>: hello 1", ref2);
        CHECK(strcmp(ln, want) == 0);
        klog_close(kl);
        kl = NULL;
    }

    /* the file log: three lines over two-line pages make page 1 too */
    CHECK(mkdtemp(dir) != NULL);
    snprintf(base, sizeof base, "%s/log", dir);
    old = umask(022);
    CHECK(klog_new(KLOG_TYPE_FILE, KLOG_DEBUG, "unit", &kl) == 0);
    CHECK(kl && klog_open_file(kl, base, 2, 2) == 0);
    if(kl)
    {
        for(i = 0; i < 3; ++i)
            CHECK(klog(kl, KLOG_INFO, "line %u", (unsigned) i) == 0);
        klog_close(kl);     /* writes log.head */
    }
    (void) umask(old);

    for(i = 0; i < sizeof sfx / sizeof sfx[0]; ++i)
    {
        snprintf(fn, sizeof fn, "%s.%s", base, sfx[i]);
        CHECK(stat(fn, &st) == 0 && (st.st_mode & 0777) == 0640);
    }

    snprintf(fn, sizeof fn, "%s.0", base);
    if((fp = fopen(fn, "r")) != NULL)
    {
        CHECK(fgets(ln, sizeof ln, fp) != NULL &&
                strncmp(ln, "[INF] ", 6) == 0 &&
                strlen(ln) > 6 + 24 && ln[6 + 24] == ' ' &&
                strcmp(ln + 6 + 24, " <unit>: line 0\n") == 0);
        fclose(fp);
    }
    else
        CHECK(!"log.0 opened");

    for(i = 0; i < sizeof sfx / sizeof sfx[0]; ++i)
    {
        snprintf(fn, sizeof fn, "%s.%s", base, sfx[i]);
        (void) unlink(fn);
    }
    (void) rmdir(dir);
}

struct vars_visit
{
    size_t count;
    size_t stop;
};

static int visit_var(var_t *v, void *arg)
{
    struct vars_visit *visit = arg;

    CHECK(var_get_name(v)[0] == (visit->count % 2 ? 'b' : 'a'));
    return ++visit->count == visit->stop;
}

static void test_large_vars(void)
{
    enum { N = 10000 };
    vars_t *vars = NULL;
    struct vars_visit visit = { 0, N + 1 };
    size_t i;
    char arg[32];
    const char *value;

    CHECK(vars_create(&vars) == 0);
    if(!vars)
        return;

    for(i = 0; i < N; ++i)
    {
        snprintf(arg, sizeof arg, "%c=%u", i % 2 ? 'b' : 'a', (unsigned)i);
        CHECK(vars_add_urlvar(vars, arg, NULL) == 0);
    }

    CHECK(vars_count(vars) == N);
    CHECK(vars_countn(vars, "A") == N / 2);
    value = vars_geti_value(vars, "A", N / 2 - 1);
    CHECK(value && !strcmp(value, "9998"));
    CHECK(vars_geti(vars, "a", N / 2) == NULL);
    vars_foreach(vars, visit_var, &visit);
    CHECK(visit.count == N);

    visit.count = 0;
    visit.stop = 7;
    vars_foreach(vars, visit_var, &visit);
    CHECK(visit.count == 7);
    vars_free(vars);
}

static int test_http_init(http_t *http, const char *max_args)
{
    vhost_t *vhost = NULL;

    if(u_config_create(&http->config) ||
            (max_args && u_config_add_key(http->config, "max_args", max_args)) ||
            vhost_list_create(&http->vhosts) || vhost_create(&vhost))
        return ~0;

    vhost->host = "localhost";
    vhost->config = http->config;
    return vhost_list_add(http->vhosts, vhost);
}

static void test_http_term(http_t *http)
{
    if(http->vhosts)
        vhost_list_free(http->vhosts);
    if(http->config)
        u_config_free(http->config);
}

static void test_request_response_reuse(void)
{
    char post[] = "POST /first?old=1 HTTP/1.1\r\nHost: localhost\r\n"
        "Cookie: sid=private\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 3\r\n\r\nx=2";
    char get[] = "GET /second?new=3 HTTP/1.1\r\nHost: localhost\r\n\r\n";
    char out[64];
    http_t http = { 0 };
    request_t *rq = NULL, *first_rq;
    response_t *rs = NULL, *first_rs;
    header_t *in_header, *out_header;
    io_t *io = NULL;

    if(test_http_init(&http, NULL) || request_create(&http, &rq) ||
            response_create(&http, &rs) ||
            io_mem_create(post, sizeof post - 1, 0, &io))
        goto fail;
    request_bind(rq, io);
    if(io_mem_create(out, sizeof out, 0, &io))
        goto fail;
    response_bind(rs, io);
    first_rq = rq;
    first_rs = rs;
    in_header = request_get_header(rq);
    out_header = response_get_header(rs);

    CHECK(request_parse_header(rq, NULL, NULL) == 0);
    CHECK(request_parse_data(rq) == 0);
    CHECK(request_get_cookie(rq, "sid") && request_get_arg(rq, "x"));
    CHECK(request_set_addr(rq, "127.0.0.1") == 0);
    CHECK(request_set_peer_addr(rq, "127.0.0.2") == 0);
    request_set_auth(rq, "user", &http, 1);
    CHECK(request_add_route_param(rq, "id", "42", 2) == 0);
    CHECK(header_get_fieldn(in_header, 1) != NULL);
    CHECK(response_set_status(rs, 201) == 0);
    response_set_method(rs, HM_POST);
    response_set_keep_alive(rs, 1, 1);
    CHECK(response_set_field(rs, "Set-Cookie", "sid=private") == 0);
    CHECK(response_set_streaming(rs) == 0);
    CHECK(response_set_body_framing(rs, -1, 1) == 0);
    response_set_header_sent(rs);
    CHECK(response_is_chunked(rs) && response_get_keep_alive(rs));
    CHECK(header_get_fieldn(out_header, 1) != NULL);
    request_free(rq);
    response_free(rs);
    rq = NULL;
    rs = NULL;

    if(request_create(&http, &rq) || response_create(&http, &rs))
        goto fail;
    CHECK(rq == first_rq && request_get_header(rq) == in_header);
    CHECK(rs == first_rs && response_get_header(rs) == out_header);
    CHECK(header_field_count(request_get_header(rq)) == 0);
    CHECK(header_field_count(response_get_header(rs)) == 0);
    CHECK(!request_io(rq) && !response_io(rs));
    CHECK(!*request_get_addr(rq) && !*request_get_peer_addr(rq));
    CHECK(!request_get_auth_user(rq) && !request_get_auth_realm(rq) &&
            !request_get_auth_stale(rq));
    CHECK(!request_get_route_param(rq, "id") && !request_get_cookie(rq, "sid"));
    CHECK(!request_get_uri(rq) && !request_get_protocol(rq) &&
            !request_get_client_request(rq) && !request_get_query_string(rq));
    CHECK(request_get_method(rq) == HM_UNKNOWN && request_get_content_length(rq) == 0);
    CHECK(response_get_status(rs) == 0 && response_get_method(rs) == HM_UNKNOWN);
    CHECK(!response_header_sent(rs) && !response_is_streaming(rs) &&
            !response_get_keep_alive(rs) && !response_is_chunked(rs));

    if(io_mem_create(get, sizeof get - 1, 0, &io))
        goto fail;
    request_bind(rq, io);
    CHECK(request_parse_header(rq, NULL, NULL) == 0);
    CHECK(request_parse_data(rq) == 0);
    CHECK(request_get_arg(rq, "new") && !request_get_arg(rq, "old") &&
            !request_get_arg(rq, "x"));
    CHECK(response_set_body_framing(rs, 0, 1) == 0);
    CHECK(response_get_field(rs, "Content-Length") != NULL);
    goto end;
fail:
    CHECK(!"create request/response reuse fixture");
end:
    if(rq)
        request_free(rq);
    if(rs)
        response_free(rs);
    test_http_term(&http);
}

static void check_request_args(http_t *http, const char *method,
        const char *query, const char *type, const char *body,
        int status, size_t get, size_t post, size_t uploads)
{
    request_t *rq = NULL;
    io_t *io = NULL;
    char headers[8192];
    int length;

    if(body)
        length = snprintf(headers, sizeof headers,
                "%s /?%s HTTP/1.1\r\nHost: localhost\r\nContent-Type: %s\r\n"
                "Content-Length: %zu\r\n\r\n%s", method, query, type,
                strlen(body), body);
    else
        length = snprintf(headers, sizeof headers,
                "%s /?%s HTTP/1.1\r\nHost: localhost\r\n\r\n", method, query);

    if(length < 0 || (size_t)length >= sizeof headers ||
            request_create(http, &rq) ||
            io_mem_create(headers, length, 0, &io))
    {
        CHECK(!"create request fixture");
        goto end;
    }
    request_bind(rq, io);
    if(request_parse_header(rq, NULL, NULL))
    {
        CHECK(!"parse request header");
        goto end;
    }
    CHECK(request_parse_data(rq) == status);
    CHECK(request_parse_data(rq) == status);
    CHECK(vars_count(request_get_args(rq)) == get + post);
    CHECK(vars_count(request_get_getargs(rq)) == get);
    CHECK(vars_count(request_get_postargs(rq)) == post);
    CHECK(vars_count(request_get_uploads(rq)) == uploads);
    CHECK(!timerm_armed());

end:
    if(rq)
        request_free(rq);
}

static void test_request_arg_limit(void)
{
    static const char urlencoded[] = "application/x-www-form-urlencoded";
    static const char multipart[] = "multipart/form-data; boundary=X";
    static const char form[] =
        "--X\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nvalue\r\n"
        "--X\r\nContent-Disposition: form-data; name=\"u\"; filename=\"test.txt\"\r\n"
        "Content-Type: text/plain\r\n\r\nfile\r\n--X--\r\n";
    char many[3 * 1001 + 1];
    http_t http = { 0 }, limited = { 0 };
    size_t i;

    if(test_http_init(&http, NULL) || test_http_init(&limited, "2"))
    {
        CHECK(!"initialize request fixtures");
        goto end;
    }
    for(i = 0; i < 1001; ++i)
        memcpy(many + 3 * i, "a=&", 3);
    many[3 * 1001] = '\0';
    check_request_args(&http, "GET", many, NULL, NULL,
            HTTP_STATUS_BAD_REQUEST, 1000, 0, 0);
    check_request_args(&http, "POST", "", urlencoded, many,
            HTTP_STATUS_BAD_REQUEST, 0, 1000, 0);
    many[3 * 1000] = '\0';
    check_request_args(&http, "GET", many, NULL, NULL, 0, 1000, 0, 0);
    check_request_args(&http, "POST", "", urlencoded, many, 0, 0, 1000, 0);

    check_request_args(&limited, "POST", "a=1", urlencoded, "a=2",
            0, 1, 1, 0);
    check_request_args(&limited, "POST", "a=1", urlencoded, "a=2&a=3",
            HTTP_STATUS_BAD_REQUEST, 1, 1, 0);
    check_request_args(&limited, "POST", "", multipart, form, 0, 0, 1, 1);
    check_request_args(&limited, "POST", "a=1", multipart, form,
            HTTP_STATUS_BAD_REQUEST, 1, 1, 0);

end:
    test_http_term(&http);
    test_http_term(&limited);
}

static void check_large_form(http_t *http, const char *type,
    const char *body, size_t body_len, const char *value, size_t value_len)
{
    static const char query[] = "f=from+URI";
    char wire[20000];
    request_t *rq = NULL;
    io_t *io = NULL;
    vars_t *args, *post;
    var_t *v;
    const char *get;
    int n;

    n = snprintf(wire, sizeof wire, "POST /?%s HTTP/1.1\r\nHost: localhost\r\n"
            "Content-Type: %s\r\nContent-Length: %zu\r\n\r\n", query, type,
            body_len);
    if(n < 0 || (size_t)n >= sizeof wire || body_len > sizeof wire - n ||
            request_create(http, &rq) ||
            io_mem_create(wire, n + body_len, 0, &io))
    {
        CHECK(!"create large form request");
        goto end;
    }
    memcpy(wire + n, body, body_len);
    request_bind(rq, io);
    if(request_parse_header(rq, NULL, NULL) || request_parse_data(rq))
    {
        CHECK(!"parse large form request");
        goto end;
    }
    CHECK(request_parse_data(rq) == 0);
    CHECK(request_get_query_string(rq) &&
            !strcmp(request_get_query_string(rq), query));
    get = vars_geti_value(request_get_getargs(rq), "f", 0);
    CHECK(get && !strcmp(get, "from URI"));

    args = request_get_args(rq);
    post = request_get_postargs(rq);
    CHECK(vars_count(args) == 2 && vars_count(post) == 1);
    v = vars_get(post, "f");
    CHECK(v && vars_geti(args, "f", 1) == v);
    CHECK(v && var_get_value_size(v) == value_len &&
            !memcmp(var_get_value(v), value, value_len) &&
            var_get_value(v)[value_len] == '\0');

end:
    if(rq)
        request_free(rq);
}

static void test_large_forms(void)
{
    static const char mp_head[] =
        "--xyz\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n";
    static const char mp_tail[] = "\r\n--xyz--\r\n";
    enum { N = 9500 };
    char value[N], encoded[4 + N + 3], multipart[sizeof mp_head +
        N + sizeof mp_tail];
    http_t http = { 0 };

    if(test_http_init(&http, NULL))
    {
        CHECK(!"initialize large form fixture");
        goto end;
    }

    memset(value, 'x', sizeof value);
    value[0] = ' ';
    value[N - 1] = '&';
    memcpy(encoded, "%66=+", 5);
    memcpy(encoded + 5, value + 1, N - 2);
    memcpy(encoded + N + 3, "%26&", 4);
    check_large_form(&http, "application/x-www-form-urlencoded", encoded,
        sizeof encoded, value, sizeof value);

    /* The field spans several parser buffers and includes a binary NUL. */
    value[4096] = '\0';
    memcpy(multipart, mp_head, sizeof mp_head - 1);
    memcpy(multipart + sizeof mp_head - 1, value, sizeof value);
    memcpy(multipart + sizeof mp_head - 1 + sizeof value,
        mp_tail, sizeof mp_tail - 1);
    check_large_form(&http, "multipart/form-data; boundary=xyz", multipart,
        sizeof multipart - 2, value, sizeof value);

end:
    test_http_term(&http);
}

static void small_page(dypage_args_t *args)
{
    CHECK(io_write(response_io(args->rs), "x", 1) == 1);
}

static void replace_page_filter(dypage_args_t *args)
{
    codec_t *spare = NULL, *replacement = NULL;
    io_t *out = response_io(args->rs);

    /* Fill the spare slot so discarding the original filter frees it. */
    CHECK(response_filter_create(args->rq, args->rs, NULL, &spare) == 0);
    if(spare == NULL)
        return;
    codec_free(spare);
    CHECK(io_codecs_discard(out) == 0);

    CHECK(response_filter_create(args->rq, args->rs, args->ss,
                &replacement) == 0);
    if(replacement == NULL)
        return;
    CHECK(io_codec_add_tail(out, replacement) == 0);
    small_page(args);
}

static void test_output_after_dynamic_page(int replace)
{
    http_t http = { 0 };
    session_opt_t so = { .type = SESSION_TYPE_MEMORY, .name = "klin_sid" };
    dypage_args_t args = { .fun = replace ? replace_page_filter : small_page };
    io_t *out = NULL;
    char body[RFBUFSZ], wire[RFBUFSZ + 1024];
    ssize_t len;

    http.sess_opt = &so;
    if(test_http_init(&http, NULL) || request_create(&http, &args.rq) ||
            response_create(&http, &args.rs) ||
            io_mem_create(wire, sizeof wire, 0, &out))
    {
        CHECK(!"create dynamic page fixture");
        goto end;
    }
    response_bind(args.rs, out);
    CHECK(dypage_serve(&args) == 0 && args.ss == NULL);
    CHECK(io_has_codecs(out) && !response_header_sent(args.rs));

    /* This is where the request hook writes in http_serve_request(). */
    memset(body, 'y', sizeof body);
    CHECK(io_write(out, body, sizeof body) == sizeof body);
    CHECK(response_header_sent(args.rs));
    CHECK(io_flush(out) == 0);
    len = io_tell(out);
    CHECK(len > (ssize_t) sizeof body &&
            !memcmp(wire + len - sizeof body, body, sizeof body));

end:
    if(args.rq)
        request_free(args.rq);
    if(args.rs)
        response_free(args.rs);
    test_http_term(&http);
}

#ifdef SSL_OPENSSL
static void test_client_cookie_staging(void)
{
    http_t http = { 0 };
    session_opt_t so = { .type = SESSION_TYPE_CLIENT, .name = "invalid sid" };
    request_t *rq = NULL;
    response_t *rs = NULL;
    session_t *ss = NULL;
    header_t *h;
    char input[1], key[CIPHER_KEY_LEN] = { 0 }, out[CIPHER_KEY_LEN + 1];
    size_t size = sizeof out;
    io_t *in = NULL;

    if(test_http_init(&http, NULL) || request_create(&http, &rq) ||
            response_create(&http, &rs) ||
            io_mem_create(input, sizeof input, 0, &in))
    {
        CHECK(!"create client session fixture");
        goto end;
    }
    request_bind(rq, in);
    if(session_client_create(&so, rq, rs, &ss))
    {
        CHECK(!"create client session");
        goto end;
    }
    h = response_get_header(rs);
    CHECK(session_set_cipher_key(ss, key, sizeof key) == 0);
    CHECK(session_set(ss, "v", "a") == 0);
    /* The id field fails after the data and mtime have been prepared. */
    CHECK(session_save(ss) != 0 && header_count_field(h, "Set-Cookie") == 0);
    CHECK(session_get_cipher_key(ss, out, &size) == 0 &&
            size == sizeof key && !memcmp(out, key, size));
    CHECK(session_remove(ss) != 0 && !ss->removed);
    CHECK(header_count_field(h, "Set-Cookie") == 0);
    strcpy(so.name, "klin_sid");
    /* Commit must neither report success nor save in place of removal. */
    CHECK(session_prv_commit(ss) == 0 && ss->committed && ss->sent == 0);
    CHECK(header_count_field(h, "Set-Cookie") == 0);
    CHECK(session_save(ss) == 0 && header_count_field(h, "Set-Cookie") == 3);

end:
    if(ss)
    {
        ss->removed = 1;
        session_free(ss);
    }
    if(rq)
        request_free(rq);
    if(rs)
        response_free(rs);
    test_http_term(&http);
}
#endif

static int save_test_session(session_t *ss, const char *id, const char *value)
{
    strcpy(ss->filename, id);
    if(session_set(ss, "v", value))
        return ~0;
    return ss->save(ss);
}

static void test_memory_session_eviction(void)
{
    http_t http = { 0 };
    session_opt_t so = { 0 };
    request_t *rq = NULL;
    response_t *rs = NULL;
    session_t *ss = NULL;
    atom_t *atom;
    size_t small;

    if(test_http_init(&http, NULL) || request_create(&http, &rq) ||
            response_create(&http, &rs) || atoms_create(&so.atoms) ||
            session_mem_create(&so, rq, rs, &ss))
    {
        CHECK(!"initialize memory session fixture");
        goto end;
    }
    so.max_count = 2;
    CHECK(save_test_session(ss, "a", "x") == 0);
    if(atoms_get(so.atoms, "a", &atom))
    {
        CHECK(!"find first saved session");
        goto end;
    }
    atom->arg = (void *)1;
    small = atom->size;
    CHECK(small > 0);
    CHECK(save_test_session(ss, "b", "x") == 0);

    /* Replacing the oldest at the count limit keeps the other session. */
    CHECK(save_test_session(ss, "a", "y") == 0);
    CHECK(atoms_count(so.atoms) == 2 && atoms_size(so.atoms) == 2 * small);
    CHECK(atoms_get(so.atoms, "b", &atom) == 0);
    if(atoms_get(so.atoms, "a", &atom))
    {
        CHECK(!"find replaced session");
        goto end;
    }
    atom->arg = (void *)1;
    CHECK(save_test_session(ss, "c", "x") == 0);
    CHECK(atoms_get(so.atoms, "a", &atom) != 0);
    CHECK(atoms_get(so.atoms, "c", &atom) == 0);
    CHECK(atoms_count(so.atoms) == 2 && atoms_size(so.atoms) == 2 * small);

    so.max_count = 0;
    so.mem_limit = 2 * small;
    if(atoms_get(so.atoms, "b", &atom))
    {
        CHECK(!"find session to enlarge at the memory limit");
        goto end;
    }
    atom->arg = (void *)1;
    CHECK(save_test_session(ss, "b", "xxx") == 0);
    CHECK(atoms_get(so.atoms, "c", &atom) != 0);
    CHECK(atoms_get(so.atoms, "b", &atom) == 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == small + 2);

    CHECK(save_test_session(ss, "d", "x") == 0);
    CHECK(atoms_get(so.atoms, "b", &atom) != 0);
    CHECK(atoms_get(so.atoms, "d", &atom) == 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == small);
    CHECK(save_test_session(ss, "d", "too-large-for-the-session-store") != 0);
    CHECK(atoms_get(so.atoms, "d", &atom) == 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == small);

    /* Idle sessions that are never requested again are swept on a save. */
    so.mem_limit = 0;
    so.max_age = 120;
    if(atoms_get(so.atoms, "d", &atom))
    {
        CHECK(!"find session to age");
        goto end;
    }
    atom->arg = (void *)(time(NULL) - 121);
    CHECK(save_test_session(ss, "live", "x") == 0);
    CHECK(atoms_get(so.atoms, "d", &atom) != 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == small);
    CHECK(save_test_session(ss, "new", "x") == 0);
    CHECK(atoms_get(so.atoms, "live", &atom) == 0);
    CHECK(atoms_count(so.atoms) == 2 && atoms_size(so.atoms) == 2 * small);

end:
    if(ss)
    {
        ss->removed = 1;
        session_free(ss);
    }
    if(so.atoms)
        atoms_free(so.atoms);
    if(rq)
        request_free(rq);
    if(rs)
        response_free(rs);
    test_http_term(&http);
}

/* Run the store end of a worker's PPC connection in a separate process. */
static int serve_test_session_ppc(ppc_t *ppc, int fd)
{
    char data[PPC_MAX_DATA_SIZE];
    unsigned char cmd;
    ssize_t n;

    while((n = ppc_read(ppc, fd, &cmd, data, sizeof data)) > 0)
    {
        if(ppc_dispatch(ppc, fd, cmd, data, n))
            return EXIT_FAILURE;
    }
    return n == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

static void test_memory_session_ppc(void)
{
    http_t http = { 0 };
    server_t server = { 0 };
    backend_t backend = { 0 };
    session_opt_t so = { 0 };
    request_t *rq = NULL;
    response_t *rs = NULL;
    session_t *ss = NULL;
    int pair[2] = { -1, -1 }, status;
    pid_t pid = -1;
    const char *loaded;
    char large[6400], oversized[PPC_MAX_DATA_SIZE + 1];
    size_t stale_size;

    ctx->server = &server;
    if(test_http_init(&http, NULL) || request_create(&http, &rq) ||
            response_create(&http, &rs) || ppc_create(&server.ppc) ||
            session_mem_module_init(NULL, &so) ||
            session_mem_create(&so, rq, rs, &ss) ||
            save_test_session(ss, "id", "inherited") ||
            socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
    {
        CHECK(!"initialize memory session PPC fixture");
        goto end;
    }

    if((pid = fork()) < 0)
    {
        CHECK(!"fork memory session PPC peer");
        goto end;
    }
    if(pid == 0)
    {
        close(pair[0]);
        _exit(serve_test_session_ppc(server.ppc, pair[1]));
    }
    close(pair[1]);
    pair[1] = -1;
    ctx->pipc = pair[0];
    ctx->backend = &backend;
    backend.model = SERVER_MODEL_PREFORK;
    stale_size = atoms_size(so.atoms);

    memset(large, 'x', sizeof large - 1);
    large[sizeof large - 1] = '\0';
    CHECK(save_test_session(ss, "id", large) == 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == stale_size);

    /* An oversized save leaves the previous record and PPC stream intact. */
    memset(oversized, 'y', sizeof oversized - 1);
    oversized[sizeof oversized - 1] = '\0';
    CHECK(save_test_session(ss, "id", oversized) != 0);
    CHECK(session_clean(ss) == 0);
    CHECK(ss->load(ss) == 0);
    loaded = session_get(ss, "v");
    CHECK(loaded && !strcmp(loaded, large));
    CHECK(ss->remove(ss) == 0);
    CHECK(atoms_count(so.atoms) == 1 && atoms_size(so.atoms) == stale_size);
    CHECK(session_clean(ss) == 0);
    CHECK(ss->load(ss) != 0);

    /* Fork workers still read and mutate their local copy. */
    backend.model = SERVER_MODEL_FORK;
    CHECK(save_test_session(ss, "id", "fork value") == 0);
    CHECK(session_clean(ss) == 0);
    CHECK(ss->load(ss) == 0);
    loaded = session_get(ss, "v");
    CHECK(loaded && !strcmp(loaded, "fork value"));
    CHECK(ss->remove(ss) == 0);
    CHECK(atoms_count(so.atoms) == 0);

end:
    ctx->pipc = 0;
    ctx->backend = NULL;
    ctx->server = NULL;
    if(pair[0] >= 0)
        close(pair[0]);
    if(pair[1] >= 0)
        close(pair[1]);
    if(pid > 0)
        CHECK(waitpid(pid, &status, 0) == pid &&
                WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    if(ss)
    {
        ss->removed = 1;
        session_free(ss);
    }
    if(so.atoms)
        atoms_free(so.atoms);
    if(server.ppc)
        ppc_free(server.ppc);
    if(rq)
        request_free(rq);
    if(rs)
        response_free(rs);
    test_http_term(&http);
}

static void test_phase1_pwd(void);
#ifdef SSL_OPENSSL
static void test_phase1_ca(void);
#endif

static void test_embedded_resources(void)
{
    enum { PAGES = 64 };
    embres_t pages[PAGES] = {0}, *res = NULL;
    char names[PAGES][16];
    int seen[PAGES] = {0};
    char **list = NULL;
    u_buf_t *buf = NULL;
    io_t *io = NULL;
    unsigned char contents[4096] = "embedded test";
    embfile_t file = {
        .res = { .filename = "/file", .type = ET_FILE },
        .size = sizeof(contents), .data = contents, .file_size = sizeof(contents)
    };
    int i, index;
#ifdef HAVE_LIBZ
    unsigned char compressed[sizeof(contents) + 128];
    unsigned long compressed_size = sizeof(compressed);
#endif

    CHECK(emb_init() == 0);
    CHECK(emb_list(&list) != 0 && list == NULL);
    test_phase1_pwd();
#ifdef SSL_OPENSSL
    test_phase1_ca();
#endif
    for(i = 0; i < PAGES; i++)
    {
        snprintf(names[i], sizeof(names[i]), "/page%d", i);
        pages[i].filename = names[i];
        pages[i].type = ET_PAGE;
        CHECK(emb_register(&pages[i]) == 0);
    }
    CHECK(emb_register(&pages[0]) != 0);
    for(i = 0; i < PAGES; i++)
        CHECK(emb_lookup(names[i], &res) == 0 && res == &pages[i]);
    CHECK(emb_open(names[0], &io) != 0 && io == NULL);
    CHECK(emb_list(&list) == 0 && list != NULL);
    if(list)
    {
        for(i = 0; i < PAGES && list[i]; i++)
        {
            index = -1;
            CHECK(sscanf(list[i], "/page%d", &index) == 1);
            CHECK(index >= 0 && index < PAGES);
            if(index >= 0 && index < PAGES)
            {
                CHECK(seen[index]++ == 0);
                CHECK(list[i] != names[index] && !strcmp(list[i], names[index]));
            }
        }
        CHECK(i == PAGES && list[i] == NULL);
        emb_list_free(list);
    }
    for(i = 0; i < PAGES; i++)
        CHECK(emb_unregister(&pages[i]) == 0);
    CHECK(emb_lookup(names[0], &res) != 0);
    CHECK(emb_unregister(&pages[0]) != 0);

    CHECK(emb_register(&file.res) == 0);
    CHECK(emb_to_ubuf(file.res.filename, &buf) == 0 && buf != NULL);
    if(buf)
    {
        CHECK(u_buf_size(buf) == sizeof(contents));
        CHECK(u_buf_len(buf) == sizeof(contents)
                && !memcmp(u_buf_ptr(buf), contents, sizeof(contents)));
        u_buf_free(buf);
        buf = NULL;
    }
#ifdef HAVE_LIBZ
    CHECK(compress(compressed, &compressed_size, contents, sizeof(contents)) == Z_OK);
    file.comp = EMB_COMP_ZLIB;
    file.size = compressed_size;
    file.data = compressed;
    CHECK(emb_to_ubuf(file.res.filename, &buf) == 0 && buf != NULL);
    if(buf)
    {
        CHECK(u_buf_size(buf) == sizeof(contents));
        CHECK(u_buf_len(buf) == sizeof(contents)
                && !memcmp(u_buf_ptr(buf), contents, sizeof(contents)));
        u_buf_free(buf);
    }
#endif
    CHECK(emb_unregister(&file.res) == 0);
    CHECK(emb_term() == 0);
}

/* "0" parses whatever errno an earlier call left (LibU tested errno after
   strtol(3) without clearing it: a setting of 0 kept its default) */
static void test_atoi_zero(void)
{
    struct { const char *s; int v; } ok[] = { { "0", 0 }, { "214", 214 },
        { "-1", -1 } };
    size_t i;
    int v;

    for(i = 0; i < sizeof ok / sizeof ok[0]; ++i)
    {
        errno = EINVAL;
        v = 12345;
        CHECK(u_atoi(ok[i].s, &v) == 0 && v == ok[i].v);
    }
    errno = EINVAL;
    CHECK(u_atoi("x", &v) != 0);
}

/* Phase 4: exercise the LibU sources selected and patched by cmake/LibU.cmake. */

#include <wchar.h>

static void test_libu_base64(void)
{
    uint8_t one[1], two[2], out[4];
    char encoded[5];
    size_t n = sizeof one;

    CHECK(u_b64_decode("Zg==", 4, one, &n) == 0 && n == 1 && one[0] == 'f');
    n = sizeof two;
    CHECK(u_b64_decode("Zm8=", 4, two, &n) == 0 && n == 2 && !memcmp(two, "fo", 2));
    n = sizeof out;
    CHECK(u_b64_decode("Zm9vYg==", 8, out, &n) == 0 && n == 4 && !memcmp(out, "foob", 4));
    CHECK(u_b64_decode("AAAA", 4, out, NULL) != 0);
    CHECK(u_b64_decode("\x80" "AAA", 4, out, &n) != 0);
    CHECK(u_b64_decode("AAA\xff", 4, out, &n) != 0);
    CHECK(u_b64_decode("A===", 4, out, &n) != 0);
    CHECK(u_b64_decode("A=AA", 4, out, &n) != 0);
    CHECK(u_b64_decode("Zg==Zg==", 8, out, &n) != 0);
    CHECK(u_b64_decode("Zg=", 3, out, &n) != 0);
    n = 1;
    CHECK(u_b64_decode("Zm8=", 4, one, &n) != 0);
    CHECK(u_b64_encode((const uint8_t *) "f", 1, encoded, 4) != 0);
    CHECK(u_b64_encode((const uint8_t *) "f", 1, encoded, sizeof encoded) == 0 &&
            !memcmp(encoded, "Zg==", sizeof encoded));
}

static void test_libu_buffers(void)
{
    char text[514];
    const ssize_t length = 2 + sizeof text - 1;
    u_buf_t *buf = NULL;
    u_string_t *s = NULL;

    memset(text, 'x', sizeof text - 1);
    text[sizeof text - 1] = '\0';
    CHECK(u_buf_create(&buf) == 0);
    if(buf)
    {
        CHECK(u_buf_printf(buf, "%s", "") == 0 && u_buf_len(buf) == 0);
        CHECK(u_buf_printf(buf, "%s", "ab") == 0);
        CHECK(u_buf_printf(buf, "%s", text) == 0);
        CHECK(u_buf_len(buf) == length && !memcmp(u_buf_ptr(buf), "ab", 2) &&
                !memcmp((char *) u_buf_ptr(buf) + 2, text, sizeof text));
        CHECK(u_buf_reserve(buf, SIZE_MAX) != 0);
        CHECK(u_buf_append(buf, text, SIZE_MAX / 2 + 1) != 0);
        CHECK(u_buf_len(buf) == length && u_buf_printf(buf, "%d", 7) == 0);
    }
    CHECK(u_string_create(NULL, 0, &s) == 0);
    if(s)
    {
        CHECK(u_string_append(s, text, strlen(text)) == 0);
        CHECK(u_string_reserve(s, SIZE_MAX) != 0);
        CHECK(u_string_append(s, text, SIZE_MAX) != 0);
        CHECK(u_string_len(s) == strlen(text) && !strcmp(u_string_c(s), text));
        CHECK(u_string_aprintf(s, "%s", text) == 0 &&
                u_string_len(s) == 2 * strlen(text) &&
                !strcmp(u_string_c(s) + strlen(text), text));
    }
    /* Exercise negative vsnprintf results where the C library rejects
     * an unrepresentable wide character in the current locale. */
    if(buf && s && snprintf(NULL, 0, "%lc", (wint_t) 0xd800) < 0)
    {
        CHECK(u_buf_printf(buf, "%lc", (wint_t) 0xd800) != 0 &&
                u_buf_len(buf) == length + 1);
        CHECK(u_string_aprintf(s, "%lc", (wint_t) 0xd800) != 0 &&
                u_string_len(s) == 2 * strlen(text));
        CHECK(u_log_write(facility, LOG_INFO, 0, 0, "%lc", (wint_t) 0xd800) != 0);
    }
    if(buf)
        u_buf_free(buf);
    u_string_free(s);
}

static int libu_log_length(void *arg, int level, const char *msg)
{
    (void) level;
    *(size_t *) arg = strlen(msg);
    return 0;
}

static void test_libu_logging(void)
{
    u_log_hook_t previous;
    void *arg;
    size_t length = 0;
    int room;

    CHECK(u_log_set_hook(libu_log_length, &length, &previous, &arg) == 0);
    CHECK(u_log_write(facility, LOG_INFO, 0, 0, "%s", "") == 0 && length > 0);
    /* Include the process-dependent log prefix in the hook's boundary. */
    room = U_MAX_LOG_LENGTH - (int) length;
    CHECK(u_log_write(facility, LOG_INFO, 0, 0, "%*s", room - 1, "") == 0 &&
            length == U_MAX_LOG_LENGTH - 1);
    length = 0;
    (void) u_log_write(facility, LOG_INFO, 0, 0, "%*s", room, "");
    CHECK(length == 0);
    CHECK(u_log_write(facility, LOG_INFO, 0, 0, "%*s", U_MAX_LOG_LENGTH, "") != 0);
    CHECK(u_log_set_hook(previous, arg, NULL, NULL) == 0);
}

static void test_libu_uri(void)
{
    char token[U_TOKEN_SZ + 1], input[sizeof token + 32];
    const char *formats[] = { "%s://host", "http://%s/", "http://host/?%s",
        "http://host/#%s" };
    u_uri_t *uri = NULL;
    u_lexer_t *lexer = NULL;
    size_t i;

    memset(token, 'a', sizeof token - 1);
    token[sizeof token - 1] = '\0';
    for(i = 0; i < sizeof formats / sizeof formats[0]; ++i)
    {
        snprintf(input, sizeof input, formats[i], token);
        CHECK(u_uri_crumble(input, U_URI_OPT_NONE, &uri) != 0 && uri == NULL);
        u_uri_free(uri);
        uri = NULL;
    }
    CHECK(u_uri_crumble("\x80://host", U_URI_OPT_NONE, &uri) != 0 && uri == NULL);
    CHECK(u_uri_crumble("h\xfe://host", U_URI_OPT_NONE, &uri) != 0 && uri == NULL);
    CHECK(u_uri_crumble("http://[::1]/?", U_URI_OPT_NONE, &uri) == 0);
    if(uri)
    {
        CHECK(!strcmp(u_uri_get_host(uri), "::1") && !strcmp(u_uri_get_query(uri), ""));
        u_uri_free(uri);
    }
    CHECK(u_lexer_new(" \x80", &lexer) == 0);
    if(lexer)
    {
        CHECK(u_lexer_eat_ws(lexer) == 0 && (unsigned char) u_lexer_peek(lexer) == 0x80);
        u_lexer_free(lexer);
    }
}

static void test_libu_policy(u_hmap_pcy_type_t policy)
{
    u_hmap_opts_t *opts = NULL;
    u_hmap_t *map = NULL;

    CHECK(u_hmap_opts_new(&opts) == 0);
    if(!opts)
        return;
    CHECK(u_hmap_opts_set_policy(opts, policy) == 0);
    CHECK(u_hmap_opts_set_max(opts, 2) == 0);
    CHECK(u_hmap_opts_set_val_type(opts, U_HMAP_OPTS_DATATYPE_STRING) == 0);
    CHECK(u_hmap_easy_new(opts, &map) == 0);
    u_hmap_opts_free(opts);
    if(!map)
        return;

    CHECK(u_hmap_easy_put(map, "a", "one") == 0);
    CHECK(u_hmap_easy_put(map, "b", "two") == 0);
    CHECK(u_hmap_del(map, "a", NULL) == 0 && u_hmap_count(map) == 1);
    CHECK(u_hmap_easy_put(map, "c", "three") == 0);
    CHECK(u_hmap_easy_get(map, "b") != NULL);
    /* Eviction calls u_hmap_del() too. Only FIFO ignores the read of b. */
    CHECK(u_hmap_easy_put(map, "d", "four") == 0 && u_hmap_count(map) == 2);
    CHECK(u_hmap_easy_get(map, policy == U_HMAP_PCY_FIFO ? "b" : "c") == NULL);
    CHECK(u_hmap_easy_get(map, policy == U_HMAP_PCY_FIFO ? "c" : "b") != NULL);
    u_hmap_clear(map);
    CHECK(u_hmap_count(map) == 0);
    CHECK(u_hmap_easy_put(map, "e", "five") == 0 && u_hmap_count(map) == 1);
    u_hmap_easy_free(map);
}

static void test_libu_containers(void)
{
    u_hmap_opts_t *opts = NULL;
    u_hmap_t *map = NULL;
    char key[16];
    u_list_t *list = NULL;
    int i, value = 1;
    void *item = NULL;

    CHECK(u_hmap_opts_new(NULL) != 0);
    test_libu_policy(U_HMAP_PCY_FIFO);
    test_libu_policy(U_HMAP_PCY_LRU);
    test_libu_policy(U_HMAP_PCY_LFU);

    /* Only maps without a discard policy resize. Start with 13 buckets. */
    CHECK(u_hmap_opts_new(&opts) == 0);
    if(opts)
    {
        CHECK(u_hmap_opts_set_size(opts, 13) == 0);
        CHECK(u_hmap_opts_set_val_type(opts, U_HMAP_OPTS_DATATYPE_STRING) == 0);
        CHECK(u_hmap_easy_new(opts, &map) == 0);
        u_hmap_opts_free(opts);
    }
    if(map)
    {
        for(i = 0; i < 16; ++i)
        {
            snprintf(key, sizeof key, "key%d", i);
            CHECK(u_hmap_easy_put(map, key, key) == 0);
        }
        CHECK(u_hmap_count(map) == 16 && u_hmap_easy_get(map, "key0") != NULL);
        u_hmap_clear(map);
        CHECK(u_hmap_count(map) == 0);
        u_hmap_easy_free(map);
    }

    CHECK(u_list_create(&list) == 0);
    if(list)
    {
        CHECK(u_list_add(list, &value) == 0);
        CHECK(u_list_clear(list) == 0 && u_list_count(list) == 0);
        CHECK(u_list_del_n(list, 0, &item) != 0 && item == NULL);
        CHECK(u_list_insert(list, &value, 1) != 0);
        CHECK(u_list_insert(list, &value, 0) == 0 && u_list_count(list) == 1);
        CHECK(u_list_del_n(list, 0, &item) == 0 && item == &value);
        u_list_free(list);
    }
}

/* Exercise the fallback even where LibU selects the system fnmatch.
 * Supply LibU's extension bits if the system header hides them. */
#ifndef FNM_CASEFOLD
#define FNM_CASEFOLD 0x08
#endif
#ifndef FNM_LEADING_DIR
#define FNM_LEADING_DIR 0x10
#endif
#define fnmatch libu_test_fnmatch
#include "../../cmake/libu_fnmatch.c"
#undef fnmatch

static void test_libu_fnmatch(void)
{
    char text[201];
    clock_t start, elapsed;
    int rc;

    memset(text, 'a', sizeof text - 1);
    text[sizeof text - 1] = '\0';
    start = clock();
    rc = libu_test_fnmatch("*a*a*a*a*a*b", text, 0);
    elapsed = clock() - start;
    CHECK(rc == FNM_NOMATCH);
    CHECK(elapsed >= 0 && elapsed < CLOCKS_PER_SEC / 20);
    CHECK(libu_test_fnmatch("*a*b?c", "aabbaac", 0) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("*a*b?c", "aabbac", 0) == 0);
    CHECK(libu_test_fnmatch("**", "", 0) == 0);
    CHECK(libu_test_fnmatch("[a-z][!0-9][^A-Z]", "xA1", 0) == 0);
    CHECK(libu_test_fnmatch("[!0-9]", "1", 0) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("[[:digit:]][]-]", "3]", 0) == 0);
    CHECK(libu_test_fnmatch("[\x7f-\xff]", "\x80", 0) == 0);
    CHECK(libu_test_fnmatch("[a-z]BC", "Abc", FNM_CASEFOLD) == 0);
    CHECK(libu_test_fnmatch("\\*", "*", 0) == 0);
    CHECK(libu_test_fnmatch("a\\", "a\\", 0) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("\\*", "*", FNM_NOESCAPE) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("\\*", "\\name", FNM_NOESCAPE) == 0);
    CHECK(libu_test_fnmatch("a[b", "a[b", 0) == 0);
    CHECK(libu_test_fnmatch("*", "a/b", FNM_PATHNAME) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("a?b", "a/b", FNM_PATHNAME) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("a[/]b", "a/b", FNM_PATHNAME) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("*/?", "a/b", FNM_PATHNAME) == 0);
    CHECK(libu_test_fnmatch("*", ".name", FNM_PERIOD) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("[.]name", ".name", FNM_PERIOD) == FNM_NOMATCH);
    /* Without FNM_PATHNAME, only a dot at the start of the string is special. */
    CHECK(libu_test_fnmatch("*?[!x]", "/.", FNM_PERIOD) == 0);
    CHECK(libu_test_fnmatch("*/?", "a/.", FNM_PATHNAME | FNM_PERIOD) == FNM_NOMATCH);
    CHECK(libu_test_fnmatch("*/.*", "a/.x", FNM_PATHNAME | FNM_PERIOD) == 0);
    CHECK(libu_test_fnmatch("dir", "dir/file", FNM_LEADING_DIR) == 0);
}

/* Phase 1: authentication, sessions, cryptography and TLS. */
static void test_phase1_access(void)
{
    http_t h = { 0 };
    request_t *rq = NULL;
    vhost_t vh = { 0 };
    char path[64];

    if(test_http_init(&h, NULL) || request_create(&h, &rq) ||
            load_conf("access\n{\nrule\n{\ndeny fe80::/10\n}\n}\n", &vh.config))
    {
        CHECK(!"access fixture");
        goto end;
    }
    CHECK(vhost_list_get(h.vhosts, "LocalHOST") == vhost_list_get_n(h.vhosts, 0));
    CHECK(!acl_load(&vh));
    CHECK(acl_check_conn(&vh, "[fe80::1%eth0]:122") != 0);
    CHECK(acl_check_conn(&vh, "[fe80::1%2]:122") != 0);
    CHECK(acl_check_conn(&vh, "[2001:db8::1]:122") == 0);
    CHECK(!request_set_filename(rq, "/index.kl1"));
    CHECK(!request_set_path_info(rq, "/account/edit"));
    CHECK(!auth_request_path(rq, path, sizeof path) &&
            !strcmp(path, "/index.kl1/account/edit"));
    CHECK(auth_request_path(rq, path, 8) != 0);
    vhost_list_free(h.vhosts);
    h.vhosts = NULL;
    CHECK(!vhost_list_create(&h.vhosts));
    CHECK(auth_check(&h, rq) == HTTP_STATUS_FORBIDDEN);
    CHECK(acl_check(&h, rq) == HTTP_STATUS_FORBIDDEN);
end:
    acl_free(&vh);
    if(vh.config)
        u_config_free(vh.config);
    if(rq)
        request_free(rq);
    test_http_term(&h);
}

static void test_phase1_pwd(void)
{
    unsigned char text[] = "fixture:value\n";
    embfile_t file = {
        .res = { .filename = "/accounts", .type = ET_FILE },
        .size = sizeof text - 1, .data = text, .file_size = sizeof text - 1
    };
    u_pwd_t *pwd = NULL;

    CHECK(!emb_register(&file.res));
    CHECK(u_pwd_init_agnostic("/accounts", 1, 0, &pwd) != 0 && !pwd);
    CHECK(!u_pwd_init_agnostic("/accounts", 0, 0, &pwd));
    if(pwd)
    {
        CHECK(!u_pwd_auth_user(pwd, "fixture", "value"));
        u_pwd_term(pwd);
    }
    CHECK(!emb_unregister(&file.res));
}

static void test_phase1_limits(void)
{
    server_t server = { 0 };
    session_opt_t so = { 0 };
    u_config_t *config = NULL;
    time_t t;
    int i;
    static const char *bad[] = { "", "-1", "+1", "0", " 12", "2x", "0x10",
        "9223372036854775808" };

    for(i = 0; i < (int) (sizeof bad / sizeof *bad); ++i)
        CHECK(session_prv_parse_time(bad[i], &t) != 0);
    CHECK(!session_prv_parse_time("0123", &t) && t == 123);
    if(sizeof(time_t) > 4)
        CHECK(!session_prv_parse_time("2147483648", &t) && t == 2147483648LL);

    ctx->server = &server;
    for(i = 0; i < 2; ++i)
    {
        if(i)
            CHECK(!load_conf("memory\n{\nmax_count 0\nlimit 0\n}\n", &config));
        CHECK(!ppc_create(&server.ppc));
        CHECK(!session_mem_module_init(config, &so));
        CHECK(so.max_count == (i ? 0 : 10000));
        CHECK(so.mem_limit == (i ? 0 : 16 * 1024 * 1024));
        atoms_free(so.atoms);
        ppc_free(server.ppc);
    }
    ctx->server = NULL;
    u_config_free(config);
}

static ssize_t session_test_read_error(io_t *io, char *buf, size_t n)
{
    if(io_get_read_count(io))
        return -1;
    if(n < 4)
        return -1;
    memcpy(buf, "a=b\n", 4);
    return 4;
}

static void test_phase1_serialization(void)
{
    session_opt_t so = { 0 };
    session_t ss = { .so = &so, .id = "0123456789abcdef0123456789abcdef" };
    char *buf = u_malloc(65537);
    char partial[] = "x=y\na=b", malformed[] = "x=y\na=\0b\n";
    char stale[] = "KLIN_CIPHER_KEY=invalid\n";
    io_t *io = NULL;
    size_t i;
    static const char *names[] = { "KLIN_SESSION_CREATED", "klin_csrf_token",
        "KLIN_CIPHER_KEY", "KLONE_CIPHER_KEY", "KL1_CIPHER_KEY" };

    if(!buf || vars_create(&ss.vars))
    {
        CHECK(!"serialization fixture");
        U_FREE(buf);
        return;
    }
    for(i = 0; i < sizeof names / sizeof *names; ++i)
    {
        CHECK(session_set(&ss, names[i], "ignored") != 0);
        var_t *v = NULL;
        CHECK(!var_create(names[i], "internal", &v) && !vars_add(ss.vars, v));
        CHECK(session_del(&ss, names[i]) != 0);
        CHECK(!session_clean(&ss));
    }
    CHECK(session_prv_load_from_buf(&ss, partial, sizeof partial - 1) != 0 &&
            !vars_count(ss.vars));
    CHECK(session_prv_load_from_buf(&ss, malformed, sizeof malformed - 1) != 0 &&
            !vars_count(ss.vars));
    CHECK(session_prv_load_from_buf(&ss, stale, sizeof stale - 1) != 0 &&
            !vars_count(ss.vars));
    if(!io_mem_create(buf, 0, 0, &io))
    {
        io->read = session_test_read_error;
        CHECK(session_prv_load_from_io(&ss, io) != 0 && !vars_count(ss.vars));
        io_free(io);
    }
    memset(buf, 'x', 65537);
    buf[1] = '=';
    buf[65535] = '\n';
    CHECK(!session_prv_load_from_buf(&ss, buf, 65536));
    buf[65535] = 'x';
    buf[65536] = '\n';
    CHECK(session_prv_load_from_buf(&ss, buf, 65537) != 0 && !vars_count(ss.vars));
    for(i = 0; i < 1025; ++i)
        memcpy(buf + i * 4, "x=y\n", 4);
    CHECK(!session_prv_load_from_buf(&ss, buf, 4096) && vars_count(ss.vars) == 1024);
    CHECK(session_prv_load_from_buf(&ss, buf, 4100) != 0 && !vars_count(ss.vars));
#ifdef HAVE_LIBZ
    {
        char *z = NULL;
        size_t n;
        so.compress = 1;
        CHECK(!session_set(&ss, "test", "value"));
        CHECK(!session_prv_save_to_buf(&ss, &z, &n));
        if(z)
        {
            CHECK(!session_prv_load_from_buf(&ss, z, n));
            CHECK(session_prv_load_from_buf(&ss, z, n - 1) != 0 && !vars_count(ss.vars));
            u_free(z);
        }
    }
#endif
    vars_free(ss.vars);
    u_free(buf);
}

static void test_phase1_file_sessions(void)
{
    char root[] = "/tmp/klin-session-test-XXXXXX", path[512], line[128];
    char *previous = getenv("TMPDIR") ? strdup(getenv("TMPDIR")) : NULL;
    char input[] = "GET / HTTP/1.1\r\nHost: localhost\r\n"
        "Cookie: klone_sid=0123456789abcdef0123456789abcdef\r\n\r\n";
    http_t h = { 0 };
    request_t *rq = NULL;
    response_t *rs = NULL;
    io_t *io = NULL;
    session_opt_t *so = NULL;
    session_t *ss = NULL;
    struct stat st;
    struct timespec future[2] = { { 0, 0 }, { 0, 0 } };
    int i;

    if(!mkdtemp(root) || setenv("TMPDIR", root, 1))
    {
        CHECK(!"temporary session root");
        free(previous);
        return;
    }
    snprintf(path, sizeof path, "%s/klin-sess-%lu", root, (unsigned long) geteuid());
    if(test_http_init(&h, NULL) || request_create(&h, &rq) ||
            response_create(&h, &rs) || io_mem_create(input, sizeof input - 1, 0, &io))
    {
        CHECK(!"file session fixture");
        goto end;
    }
    request_bind(rq, io);
    CHECK(!request_parse_header(rq, NULL, NULL) && !request_parse_data(rq));
    CHECK(!symlink(root, path));
    CHECK(session_module_init(h.config, &so) != 0 && !so);
    {
        mode_t prev_mask = umask(0);
        CHECK(!unlink(path) && !mkdir(path, 0755));
        umask(prev_mask);
    }
    CHECK(session_module_init(h.config, &so) != 0 && !so);
    CHECK(!rmdir(path));
    CHECK(!session_module_init(h.config, &so));
    if(!so)
        goto end;
    CHECK(!strcmp(so->path, path) && !lstat(path, &st) &&
            S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700 && st.st_uid == geteuid());
    CHECK(!session_file_create(so, rq, rs, &ss));
    if(!ss)
        goto end;
    CHECK(*ss->id && *ss->filename);
#ifdef SSL_OPENSSL
    CHECK(!strstr(ss->filename, ss->id));
#endif
    CHECK(!mkfifo(ss->filename, 0600));
    CHECK(ss->load(ss) != 0);
    CHECK(!unlink(ss->filename));
    /* A failed rewrite must leave the previous file and no temporary. */
    {
        char *long_value = u_zalloc(65538);
        CHECK(!session_set(ss, "v", "original") && !session_save(ss));
        if(long_value)
        {
            memset(long_value, 'x', 65537);
            CHECK(!session_set(ss, "v", long_value));
            CHECK(session_save(ss) != 0);
            CHECK(!session_load(ss) && session_get(ss, "v") &&
                    !strcmp(session_get(ss, "v"), "original"));
            u_free(long_value);
        }
        CHECK(!unlink(ss->filename));
    }
    so->max_life = 0;
    for(i = 0; i < 4; ++i)
    {
        CHECK(!session_prv_set_id(ss, "0123456789abcdef0123456789abcdef"));
        snprintf(line, sizeof line, "v=1\nKLIN_SESSION_CREATED=%lld\n",
                (long long) time(NULL) + (i == 2 ? 3600 : 0));
        CHECK(!write_file(ss->filename, i == 0 ? "v=1\n" :
                    i == 1 ? "v=1\nKLIN_SESSION_CREATED=1x\n" : line));
        if(i == 3)
        {
            future[0].tv_sec = future[1].tv_sec = time(NULL) + 3600;
            CHECK(!utimensat(AT_FDCWD, ss->filename, future, 0));
        }
        CHECK(session_load(ss) != 0 && !*ss->id && !vars_count(ss->vars));
        CHECK(header_count_field(response_get_header(rs), "Set-Cookie") == 2);
        header_clear(response_get_header(rs));
    }
end:
    if(ss)
        session_free(ss);
    session_module_term(so);
    if(rq)
        request_free(rq);
    if(rs)
        response_free(rs);
    test_http_term(&h);
    CHECK(!rmdir(path));
    CHECK(!rmdir(root));
    if(previous)
        setenv("TMPDIR", previous, 1);
    else
        unsetenv("TMPDIR");
    free(previous);
}

#ifdef SSL_OPENSSL
static void test_phase1_crypto(void)
{
    unsigned char zeros[KC_MD_MAX] = { 0 }, tag[KC_AEAD_TAG], buf[80];
    size_t huge = (size_t) INT_MAX + 1, n;
    kc_cipher_t *cipher = NULL;
    char stored[AUTH_PASSWORD_SZ];

    CHECK(AUTH_PBKDF2_ITERATIONS == 600000);
    CHECK(!auth_password_hash("fixture", 9999, stored, sizeof stored));
    CHECK(auth_password_verify("fixture", stored) != 0);
    CHECK(kc_pbkdf2_sha256("", huge, zeros, 1, 1, buf, 1) != 0);
    CHECK(kc_pbkdf2_sha256("", 0, zeros, huge, 1, buf, 1) != 0);
    CHECK(kc_pbkdf2_sha256("", 0, zeros, 1, (unsigned) huge, buf, 1) != 0);
    CHECK(kc_pbkdf2_sha256("", 0, zeros, 1, 1, buf, huge) != 0);
    CHECK(kc_random(buf, huge) != 0);
    CHECK(!kc_cipher_new(KC_AES_256_CBC, 1, zeros, zeros, &cipher));
    CHECK(kc_cipher_update(cipher, buf, &n, zeros, huge) != 0);
    kc_cipher_free(cipher);
    CHECK(!kc_aead_seal(zeros, zeros, "id", 2, NULL, 0, NULL, tag));
    CHECK(!kc_aead_open(zeros, zeros, "id", 2, NULL, 0, tag, NULL));
    CHECK(kc_aead_open(zeros, zeros, "no", 2, NULL, 0, tag, NULL) != 0);
}

static void test_phase1_envelopes(void)
{
    session_opt_t *so = NULL, *other = NULL;
    u_config_t *config = NULL;
    session_t ss = { .id = "0123456789abcdef0123456789abcdef" };
    unsigned char zeros[KC_KEY_MAX] = { 0 };
    char key[CIPHER_KEY_LEN] = { 0 }, out[CIPHER_KEY_LEN];
    char *a = NULL, *b = NULL;
    size_t n, m, size;
    int encrypted;

    if(u_config_create(&config) || session_module_init(config, &so) ||
            session_module_init(config, &other) || vars_create(&ss.vars))
    {
        CHECK(!"default session fixture");
        goto end;
    }
    ss.so = so;
    CHECK(memcmp(zeros, so->session_key, KC_AEAD_KEY) &&
            memcmp(zeros, so->cipher_key, KC_AEAD_KEY) &&
            memcmp(zeros, so->aead_key, KC_AEAD_KEY));
    CHECK(memcmp(zeros, so->session_iv, CIPHER_IV_LEN) &&
            memcmp(zeros, so->cipher_iv, CIPHER_IV_LEN));
    CHECK(memcmp(other->session_key, so->session_key, KC_AEAD_KEY) &&
            memcmp(other->cipher_key, so->cipher_key, KC_AEAD_KEY) &&
            memcmp(so->session_key, so->cipher_key, KC_AEAD_KEY));

    /* A zero byte in the binary envelope must not truncate the input. */
    {
        static const char data[] = "v=value\n";
        unsigned char wire[KC_AEAD_NONCE + sizeof data - 1 + KC_AEAD_TAG] = { 0 };
        so->encrypt = 1;
        CHECK(!kc_aead_seal(so->cipher_key, wire, ss.id, strlen(ss.id),
                    data, sizeof data - 1, wire + KC_AEAD_NONCE,
                    wire + sizeof wire - KC_AEAD_TAG));
        CHECK(!session_prv_load_from_buf(&ss, (char *) wire, sizeof wire));
    }
    for(encrypted = 0; encrypted <= 1; ++encrypted)
    {
        so->encrypt = encrypted;
#ifdef HAVE_LIBZ
        so->compress = encrypted;
#endif
        CHECK(!session_set(&ss, "v", "value"));
        CHECK(!session_set_cipher_key(&ss, key, sizeof key));
        key[3]++;
        CHECK(!session_set_cipher_key(&ss, key, sizeof key));
        if(session_prv_save_to_buf(&ss, &a, &n) ||
                session_prv_save_to_buf(&ss, &b, &m))
        {
            CHECK(!"serialize a sealed session");
            goto end;
        }
        CHECK(n != m || memcmp(a, b, n));
        if(!encrypted)
        {
            const char *p = u_strnstr(a, SESSION_KEY_VAR "=", n);
            CHECK(p && (size_t) (a + n - p) >= sizeof SESSION_KEY_VAR +
                    2 * (KC_AEAD_NONCE + CIPHER_KEY_LEN + KC_AEAD_TAG) + 1);
        }
        CHECK(!session_prv_load_from_buf(&ss, a, n));
        size = sizeof out;
        CHECK(!session_get_cipher_key(&ss, out, &size) && size == sizeof key &&
                !memcmp(out, key, size));
        CHECK(session_get(&ss, "v") && !strcmp(session_get(&ss, "v"), "value"));
        ss.id[0] = 'f';
        CHECK(session_prv_load_from_buf(&ss, a, n) != 0 && !vars_count(ss.vars));
        ss.id[0] = '0';
        a[n - 2] = a[n - 2] == '0' ? '1' : '0';
        CHECK(session_prv_load_from_buf(&ss, a, n) != 0 && !vars_count(ss.vars));
        U_FREE(a);
        U_FREE(b);
    }
end:
    U_FREE(a);
    U_FREE(b);
    if(ss.vars)
        vars_free(ss.vars);
    session_module_term(other);
    session_module_term(so);
    if(config)
        u_config_free(config);
}

static void test_phase1_ca(void)
{
    static const char broken[] =
        "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n";
    embfile_t ca = { .res = { .filename = "/ca.pem", .type = ET_FILE } };
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
    SSL_CTX *c = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *mismatch = NULL;
    tls_ctx_args_t args = { .minver = TLS1_3_VERSION };
    X509 *cert = X509_new();
    BIO *bio = BIO_new(BIO_s_mem());
    STACK_OF(X509_NAME) *names;
    char *data;
    long n;

    if(!key || !c || !cert || !bio ||
            !X509_set_pubkey(cert, key) ||
            !X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN",
                MBSTRING_ASC, (const unsigned char *) "Test CA", -1, -1, 0) ||
            !X509_set_issuer_name(cert, X509_get_subject_name(cert)) ||
            !X509_gmtime_adj(X509_getm_notBefore(cert), 0) ||
            !X509_gmtime_adj(X509_getm_notAfter(cert), 3600) ||
            !X509_sign(cert, key, EVP_sha256()) ||
            !PEM_write_bio_X509(bio, cert) || !PEM_write_bio_X509(bio, cert))
    {
        CHECK(!"embedded CA fixture");
        goto end;
    }
    /* A certificate/key mismatch fails after the manager starts. The
       installer must reap that child before returning the error. */
    mismatch = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
    CHECK(mismatch && SSL_CTX_use_certificate(c, cert) == 1);
    if(mismatch)
    {
        int status;
        CHECK(tls_keyproxy_use_key(c, mismatch, &args) != 0);
        CHECK(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD);
        ERR_clear_error();
    }
    n = BIO_get_mem_data(bio, &data);
    ca.data = (unsigned char *) data;
    ca.file_size = ca.size = (size_t) n;
    CHECK(!emb_register(&ca.res));
    ERR_raise(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    names = tls_load_client_CA_file(ca.res.filename);
    CHECK(names && sk_X509_NAME_num(names) == 1 && !ERR_peek_error());
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    ERR_raise(ERR_LIB_PEM, PEM_R_BAD_BASE64_DECODE);
    CHECK(tls_use_certificate_chain(c, ca.res.filename, 1, NULL) == 1);
    CHECK(!ERR_peek_error());

    CHECK(BIO_puts(bio, broken) > 0);
    n = BIO_get_mem_data(bio, &data);
    ca.data = (unsigned char *) data;
    ca.file_size = ca.size = (size_t) n;
    names = tls_load_client_CA_file(ca.res.filename);
    CHECK(!names && !ERR_peek_error());
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    CHECK(tls_use_certificate_chain(c, ca.res.filename, 1, NULL) < 0);
    ca.file_size = ca.size = 1;
    names = tls_load_client_CA_file(ca.res.filename);
    CHECK(!names && !ERR_peek_error());
    sk_X509_NAME_pop_free(names, X509_NAME_free);
    CHECK(!emb_unregister(&ca.res));
end:
    BIO_free(bio);
    X509_free(cert);
    EVP_PKEY_free(mismatch);
    EVP_PKEY_free(key);
    SSL_CTX_free(c);
}

/* Use the real OpenSSL provider on ephemeral keys. No server or test page
   is needed to exercise the per-backend signing policy. */
static int phase1_sign(SSL_CTX *c, const char *digest, const char *salt,
        const char *mgf)
{
    EVP_PKEY *key = SSL_CTX_get0_privatekey(c);
    EVP_PKEY_CTX *pc;
    OSSL_PARAM params[5], *p = params;
    unsigned char hash[64] = { 0 }, sig[512];
    size_t n = sizeof sig;
    int ok;

    if(!key || !(pc = EVP_PKEY_CTX_new_from_pkey(NULL, key,
                    "provider=klin-keyproxy")))
        return 0;
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST,
            KLIN_UNCONST(digest), 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE,
            salt ? "pss" : "pkcs1", 0);
    if(salt)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN,
                KLIN_UNCONST(salt), 0);
    if(mgf)
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST,
                KLIN_UNCONST(mgf), 0);
    *p = OSSL_PARAM_construct_end();
    ok = EVP_PKEY_sign_init(pc) == 1 && EVP_PKEY_CTX_set_params(pc, params) == 1 &&
        EVP_PKEY_sign(pc, sig, &n, hash,
                EVP_MD_get_size(EVP_get_digestbyname(digest))) == 1;
    EVP_PKEY_CTX_free(pc);
    ERR_clear_error();
    return ok;
}

static void test_phase1_keyproxy(void)
{
    tls_ctx_args_t a = { .minver = TLS1_2_VERSION }, b = { .minver = TLS1_3_VERSION };
    SSL_CTX *first = SSL_CTX_new(TLS_server_method());
    SSL_CTX *second = SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t) 2048);
    int status, managers = 0, high = -1, fds[2] = { -1, -1 };
    pid_t pid;
    char ch;

    /* EOF proves that neither manager inherited the high descriptor. */
    if(!pipe(fds))
    {
        high = fcntl(fds[1], F_DUPFD, 1200);
        close(fds[1]);
    }
    a.owner = &a;
    b.owner = &b;
    CHECK(tls_no_passphrase_cb(NULL, 0, 0, NULL) == -1);
    if(!first || !second || !key || tls_keyproxy_use_key(first, key, &a) ||
            tls_keyproxy_use_key(second, key, &b))
    {
        CHECK(!"key manager fixture");
        goto end;
    }
    if(high >= 0)
    {
        close(high);
        high = -1;
        CHECK(!fcntl(fds[0], F_SETFL, O_NONBLOCK) && !read(fds[0], &ch, 1));
    }
    CHECK(phase1_sign(first, "SHA256", NULL, NULL));
    CHECK(!phase1_sign(second, "SHA256", NULL, NULL));
    CHECK(!phase1_sign(second, "SHA1", "digest", NULL));
    CHECK(!phase1_sign(second, "SHA224", "digest", NULL));
    CHECK(!phase1_sign(second, "SHA256", "0", NULL));
    CHECK(!phase1_sign(second, "SHA256", "auto", NULL));
    CHECK(!phase1_sign(second, "SHA256", "31", NULL));
    CHECK(!phase1_sign(second, "SHA256", "digest", "SHA384"));
    CHECK(phase1_sign(second, "SHA256", "32", "SHA2-256"));
    CHECK(phase1_sign(second, "SHA384", "digest", NULL));
    tls_keyproxy_keep(&b);
    CHECK(!phase1_sign(first, "SHA256", NULL, NULL));
    CHECK(phase1_sign(second, "SHA256", "digest", NULL));
    tls_keyproxy_keep(NULL);
    CHECK(!phase1_sign(second, "SHA256", "digest", NULL));
end:
    if(fds[0] >= 0)
        close(fds[0]);
    if(high >= 0)
        close(high);
    tls_keyproxy_stop();
    while((pid = waitpid(-1, &status, 0)) > 0)
    {
        CHECK(tls_keyproxy_is_manager(pid));
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ++managers;
    }
    CHECK(managers == 2);
    SSL_CTX_free(first);
    SSL_CTX_free(second);
    EVP_PKEY_free(key);
}
#endif

/* Phase 2 defensive hardening regressions. */
static void test_phase2_request(void)
{
    static const char type[] = "multipart/form-data; boundary=xyz";
    static const char quoted[] = "multipart/form-data; xboundary=no; "
        "note=\"ignore; boundary=no\"; boundary \t= \"xyz\"";
    static const char head[] =
        "--xyz\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n";
    static const char tail[] = "\r\n--xyz--\r\n";
    char wire[] = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n";
    char body[8192], value[4100];
    http_t http = { 0 };
    request_t *rq = NULL;
    io_t *io = NULL;
    size_t n;

    CHECK(cgi_set_request(NULL) != 0);
    CHECK(test_http_init(&http, NULL) == 0);
    check_request_args(&http, "POST", "", type, "preamble\r\n--xyz--\r\nepilogue",
            0, 0, 0, 0);
    check_request_args(&http, "POST", "", type, "--xyz--", 0, 0, 0, 0);
    check_request_args(&http, "POST", "", "multipart/form-data; xboundary=xyz",
            "--xyz--\r\n", HTTP_STATUS_BAD_REQUEST, 0, 0, 0);
    check_request_args(&http, "POST", "", "multipart/form-data; boundary=\"\"",
            "----\r\n", HTTP_STATUS_BAD_REQUEST, 0, 0, 0);
    check_request_args(&http, "POST", "", "multipart/form-data; boundary=\"xyz",
            "--xyz--\r\n", HTTP_STATUS_BAD_REQUEST, 0, 0, 0);
    snprintf(body, sizeof body, "%svalue\r\n--xyz-", head);
    check_request_args(&http, "POST", "", type, body, HTTP_STATUS_BAD_REQUEST,
            0, 1, 0);

    /* A false prefix followed by a real delimiter, across the 4 KiB seam. */
    memset(value, 'x', sizeof value);
    for(n = 4090; n < sizeof value; ++n)
    {
        memcpy(value + n - 2, "\r\n", 2);
        memcpy(body, head, sizeof head - 1);
        memcpy(body + sizeof head - 1, value, n);
        memcpy(body + sizeof head - 1 + n, tail, sizeof tail);
        check_large_form(&http, quoted, body, strlen(body), value, n);
    }

    CHECK(request_create(&http, &rq) == 0);
    CHECK(io_mem_create(wire, sizeof wire - 1, 0, &io) == 0);
    request_bind(rq, io);
    io->rtot = (SIZE_MAX >> 1) - (sizeof wire - 1) - 3;
    CHECK(request_parse_header(rq, NULL, NULL) != 0 &&
            request_parse_status(rq) == HTTP_STATUS_BAD_REQUEST && !io->rlimited);
    request_free(rq);
    test_http_term(&http);
}

static void test_phase2_response(void)
{
    static const char *bad[] = { "", "-1", "+2", " 3", "1,1", "1x", "1" };
    http_t http = { 0 };
    response_t *rs = NULL;
    field_t *field;
    size_t i;

    CHECK(test_http_init(&http, NULL) == 0);
    for(i = 0; i < sizeof bad / sizeof bad[0]; ++i)
    {
        CHECK(response_create(&http, &rs) == 0);
        response_set_keep_alive(rs, 1, 1);
        CHECK(response_set_field(rs, "Content-Length", bad[i]) == 0);
        if(!strcmp(bad[i], "1"))
        {
            CHECK(field_create("content-length", "1", &field) == 0);
            CHECK(header_add_field(response_get_header(rs), field) == 0);
        }
        CHECK(response_set_body_framing(rs, -1, 1) == 0);
        response_set_header_sent(rs);
        CHECK(!response_get_keep_alive(rs) && !response_get_field(rs, "Content-Length"));
        response_free(rs);
    }

    CHECK(response_create(&http, &rs) == 0);
    CHECK(response_redirect(rs, NULL) != 0 && !response_get_field(rs, "Location"));
    CHECK(!response_redirect(rs, "/one") && !response_redirect(rs, "/two"));
    CHECK(header_count_field(response_get_header(rs), "Location") == 1 &&
            !strcmp(response_get_field_value(rs, "Location"), "/two"));
#if SIZE_MAX > UINT32_MAX
    CHECK(!response_set_content_length(rs, UINT64_C(4294967297)));
    CHECK(!strcmp(response_get_field_value(rs, "Content-Length"), "4294967297"));
    CHECK(!response_set_body_framing(rs, INT64_C(4294967298), 0));
    CHECK(!strcmp(response_get_field_value(rs, "Content-Length"), "4294967298"));
#endif
    response_free(rs);
    test_http_term(&http);
}

/* Inject one allocation failure and let error reporting allocate normally. */
static void *fail_malloc_once(size_t size)
{
    (void)size;
    u_memory_set_malloc(malloc);
    return NULL;
}

static void *fail_calloc_once(size_t n, size_t size)
{
    (void)n;
    (void)size;
    u_memory_set_calloc(calloc);
    return NULL;
}

static int wiped;
static void check_decoded_free(void *p)
{
    if(p)
        wiped = !memcmp(p, "\0\0\0", 3);
    free(p);
}

static void test_phase2_storage(void)
{
    static const char *names[] = { "authorization", "PROXY-Authorization",
        "Cookie", "sEt-Cookie" };
    field_t *f = NULL, *again = NULL;
    var_t *v = NULL;
    size_t i, j;
    unsigned char decoded[4];
    size_t n = sizeof decoded;

    for(i = 0; i < sizeof names / sizeof names[0]; ++i)
    {
        CHECK(!field_create(names[i], "test value", &f));
        CHECK(field_store(f, "X", SIZE_MAX, "y", 1) != 0);
        CHECK(field_store(f, "X", 1, "y", SIZE_MAX - 2) != 0);
        field_free(f);
        CHECK(!field_create(NULL, NULL, &again) && again == f);
        for(j = 0; j < again->bufsz && !again->buf[j]; ++j)
            continue;
        CHECK(again->bufsz && j == again->bufsz);
        field_free(again);
    }
    CHECK(!var_bin_create("n", (const unsigned char *)"old", 3, &v));
    CHECK(var_set_bin_value(v, (const unsigned char *)"x", SIZE_MAX) != 0);
    u_memory_set_malloc(fail_malloc_once);
    CHECK(var_set_bin_value(v, (const unsigned char *)"new value", 9) != 0);
    u_memory_set_malloc(malloc);
    CHECK(var_get_value_size(v) == 3 && !strcmp(var_get_value(v), "old"));
    CHECK(!var_set_bin_value(v, (const unsigned char *)var_get_value(v) + 1, 2));
    CHECK(!strcmp(var_get_value(v), "ld"));
    var_free(v);

    CHECK(klin_b64_decode("Zh==", 4, decoded, &n) != 0);
    CHECK(klin_b64_decode("Zm9=", 4, decoded, &n) != 0);
    u_memory_set_free(check_decoded_free);
    CHECK(!klin_b64_decode("Zm8=", 4, decoded, &n) && n == 2 && !memcmp(decoded, "fo", 2));
    u_memory_set_free(free);
    CHECK(wiped);
    CHECK(!klin_b64_decode("Zg==", 4, decoded, &n) && n == 1 && decoded[0] == 'f');
}

static void test_phase2_json_date(void)
{
    enum { N = 20000, CAP = N * 20 };
    static const time_t dates[] = { 0, 784111777, 951782400, 1609459199, 2147483647 };
    static const char *bad[] = {
        "Thu, 00 Jan 1970 00:00:00 GMT", "Thu, 01 Jan 0000 00:00:00 GMT",
        "Thu, 29 Feb 1900 00:00:00 GMT", "Thu, 31 Apr 2020 00:00:00 GMT",
        "Thu, 01 Jan 1970 24:00:00 GMT", "Thu, 01 Jan 1970 00:60:00 GMT",
        "Thu, 01 Jan 1970 00:00:60 GMT", "Sun Foo  6 08:49:37 1994"
    };
    char *text = malloc(CAP), date[RFC822_DATE_BUFSZ];
    size_t i, pos = 1;
    json_t *j = NULL;
    time_t ts;

    CHECK(text != NULL);
    if(!text)
        return;
    text[0] = '{';
    for(i = 0; i < N; ++i)
    {
        int n = snprintf(text + pos, CAP - pos, "\"k%zu\":%zu,", i, i);
        if(n < 0 || (size_t) n >= CAP - pos)
        {
            CHECK(!"json test buffer");
            free(text);
            return;
        }
        pos += (size_t) n;
    }
    text[pos - 1] = '}';
    CHECK(!parse(text, &j) && json_count(j) == N);
    CHECK(j && !strcmp(json_key_at(j, 0), "k0") &&
            !strcmp(json_key_at(j, N - 1), "k19999") &&
            json_number(json_get(j, "k16384")) == 16384);
    json_free(j);
    strcpy(text + pos - 1, ",\"k\\u0030\":1}");
    CHECK(refused(text));
    strcpy(text + pos - 1, ",\"a\\u0000b\":1,\"a\\u0000c\":2,\"a\\u0000b\":3}");
    CHECK(refused(text));
    free(text);

    for(i = 0; i < sizeof dates / sizeof dates[0]; ++i)
        CHECK(!u_tt_to_rfc822(date, dates[i]) && !u_httpdate_to_tt(date, &ts) &&
                ts == dates[i]);
    CHECK(!u_httpdate_to_tt("Sunday, 06-Nov-94 08:49:37 GMT", &ts) && ts == 784111777);
    CHECK(!u_httpdate_to_tt("Sun Nov  6 08:49:37 1994", &ts) && ts == 784111777);
    for(i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        CHECK(u_httpdate_to_tt(bad[i], &ts) != 0);
}

static int count_dir_item(struct dirent *de, const char *path, void *arg)
{
    (void)de;
    (void)path;
    ++*(int *)arg;
    return 0;
}

static void test_phase2_tempfiles(void)
{
    char dir[] = "/tmp/klin-temp-XXXXXX", path[2][U_FILENAME_MAX];
    char bad[U_FILENAME_MAX], link[U_FILENAME_MAX];
    io_t *io = NULL;
    int i, count = 0;
    struct stat st;

    CHECK(mkdtemp(dir) != NULL);
    snprintf(bad, sizeof bad, "%s/missing", dir);
    CHECK(u_tmpfile_open(bad, &io) != 0 && !io);
    /* io_fd_create and io_name_set fail after the exclusive create. */
    u_memory_set_calloc(fail_calloc_once);
    CHECK(u_tmpfile_open(dir, &io) != 0 && !io);
    u_memory_set_calloc(calloc);
    u_memory_set_malloc(fail_malloc_once);
    CHECK(u_tmpfile_open(dir, &io) != 0 && !io);
    u_memory_set_malloc(malloc);
    CHECK(!u_foreach_dir_item(dir, S_IFREG, count_dir_item, &count) && !count);
    for(i = 0; i < 2; ++i)
    {
        const char *suffix;
        CHECK(!u_tmpfile_open(dir, &io));
        if(!io)
            break;
        CHECK(!io_name_get(io, path[i], sizeof path[i]));
        suffix = strrchr(path[i], '_');
        CHECK(!strncmp(path[i], dir, strlen(dir)) && suffix &&
                strlen(++suffix) == 32 && strspn(suffix, "0123456789abcdefABCDEF") == 32);
        CHECK(!fstat(io_fd_get_d(io), &st) && (st.st_mode & 0777) == 0600);
        CHECK((fcntl(io_fd_get_d(io), F_GETFD) & FD_CLOEXEC) != 0);
        io_free(io);
        io = NULL;
    }
    CHECK(i == 2 && strcmp(path[0], path[1]));
    CHECK(!u_foreach_dir_item(dir, S_IFREG, count_dir_item, &count) && count == 2);
    while(i)
        unlink(path[--i]);
    /* stat of a dangling link fails after opendir. The descriptor must
       be available again on return, even on the error path. */
    snprintf(link, sizeof link, "%s/link", dir);
    CHECK(!symlink(bad, link));
    i = open(dir, O_RDONLY);
    CHECK(i >= 0);
    close(i);
    CHECK(u_foreach_dir_item(dir, S_IFREG, count_dir_item, &count) != 0);
    CHECK(fcntl(i, F_GETFD) == -1 && errno == EBADF);
    unlink(link);
    rmdir(dir);
}

static ssize_t phase2_write_error(io_t *io, const char *buf, size_t n)
{
    (void)io;
    (void)buf;
    (void)n;
    return -1;
}

static void test_phase2_io(void)
{
    char data[8192], line[4097];
    io_t *io = NULL;
    memset(data, 'a', sizeof data);
    CHECK(!io_mem_create(data, sizeof data, 0, &io));
    io_set_read_limit(io, 4096);
    CHECK(io_gets(io, line, sizeof line) == 4096 && line[4096] == 0);
    CHECK(io_tell(io) == 4096 && io->rcount == 0);
    io_free(io);

    CHECK(!io_mem_create(data, sizeof data, 0, &io));
    CHECK(!io_printf(io, "%04096d", 1) && !io_flush(io));
    CHECK(io_tell(io) == 4096 && data[4095] == '1' && data[4096] == 'a');
    io->write = phase2_write_error;
    CHECK(io_printf(io, "%05000d", 1) < 0);   /* heap buffer freed on failure */
    io_free(io);

#ifdef SSL_OPENSSL
    {
        SSL_CTX *ssl = SSL_CTX_new(TLS_method());
        io = NULL;
        CHECK(ssl && io_ssl_create(-1, 0, 1, (struct tls_ctx_s *)ssl, &io) != 0);
        CHECK(!io);
        SSL_CTX_free(ssl);
    }
#endif

#ifdef __linux__
    {
        int pair[2], fd;
        off_t left = 1;
        talarm_t *al = NULL;
        FILE *file = tmpfile();
        CHECK(file != NULL);
        if(!file)
            return;
        fd = fileno(file);
        CHECK(write(fd, "a", 1) == 1 && lseek(fd, 0, SEEK_SET) == 0);
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        CHECK(!io_fd_create(pair[0], IO_FD_CLOSE, &io));
        CHECK(!timerm_add(0, on_io_close, io, &al));
        CHECK(io_fd_sendfile(io, fd, &left) < 0 && left == 1 && io_fd_get_d(io) < 0);
        CHECK(!timerm_del(al));
        io_free(io);
        close(pair[1]);
        fclose(file);
    }
#endif
}

#ifdef SSL_OPENSSL
static void test_phase2_ws_deadline(void)
{
    static const char handshake[] = "GET / HTTP/1.1\r\nHost: localhost\r\n"
        "Connection: upgrade\r\nUpgrade: websocket\r\nOrigin: HTTP://localhost\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    http_t http = { 0 };
    request_t *rq = NULL;
    response_t *rs = NULL;
    ws_t *ws = NULL;
    io_t *io = NULL;
    int pair[2], type, left;
    size_t len;
    const char *data;

    CHECK(!test_http_init(&http, NULL));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    CHECK(!request_create(&http, &rq) && !response_create(&http, &rs));
    CHECK(!io_fd_create(pair[0], IO_FD_CLOSE, &io));
    request_bind(rq, io);
    CHECK(write(pair[1], handshake, sizeof handshake - 1) == sizeof handshake - 1);
    CHECK(!request_parse_header(rq, NULL, NULL));
    CHECK(!ws_accept(rq, rs, NULL, 0, &ws));
    CHECK(write(pair[1], "\x01\x80\0\0\0\0", 6) == 6);
    CHECK(ws_recv(ws, &type, &data, &len) == WS_AGAIN && timerm_armed());
    left = timerm_run();
    usleep(50000);
    CHECK(write(pair[1], "\x00\x80\0\0\0\0", 6) == 6);
    CHECK(ws_recv(ws, &type, &data, &len) == WS_AGAIN);
    CHECK(timerm_armed() && timerm_run() < left);
    CHECK(write(pair[1], "\x80\x80\0\0\0\0", 6) == 6);
    CHECK(!ws_recv(ws, &type, &data, &len) && !timerm_armed());
    ws_free(ws);
    request_free(rq);
    response_free(rs);
    close(pair[1]);
    test_http_term(&http);
}
#endif

#ifdef HAVE_LIBZ
static void test_phase2_gzip(void)
{
    static unsigned char zeros[65536], packed[131072];
    static char out[65536];
    codec_t *codec = NULL;
    z_stream z = { 0 };
    size_t n = sizeof out, used, total;
    ssize_t rc = 0;
    int i;

    /* Aborting an unfinished deflater makes deflateEnd report an error. */
    CHECK(!codec_gzip_create(GZIP_COMPRESS, &codec));
    CHECK(codec->transform(codec, out, &n, "data", 4) == 4);
    CHECK(codec->free(codec) != 0);   /* LeakSanitizer checks ownership */

    /* Exercise both sides of the cap without a 64 MiB allocation. */
    CHECK(deflateInit(&z, Z_DEFAULT_COMPRESSION) == Z_OK);
    z.next_out = packed;
    z.avail_out = sizeof packed;
    for(i = 0; i < 1024; ++i)
    {
        z.next_in = zeros;
        z.avail_in = sizeof zeros;
        if(deflate(&z, Z_NO_FLUSH) != Z_OK || z.avail_in)
            break;
    }
    CHECK(i == 1024);
    z.next_in = zeros;
    z.avail_in = 1;
    CHECK(deflate(&z, Z_FINISH) == Z_STREAM_END);
    CHECK(!codec_gzip_create(ZLIB_UNCOMPRESS, &codec));
    used = total = 0;
    while(used < z.total_out)
    {
        n = sizeof out;
        rc = codec->transform(codec, out, &n, (char *)packed + used, z.total_out - used);
        if(rc < 0 || (!rc && !n))
            break;
        used += rc;
        total += n;
    }
    CHECK(total == 64 * 1024 * 1024 && rc < 0 && n == 0);
    codec_free(codec);
    deflateEnd(&z);
}
#endif

/* Phase 3: IPC, sandbox, shared connection caps, logs and templates. */
static void test_ppc_framing(void)
{
    struct { unsigned char cmd; size_t size; } header = { PPC_CMD_NOP, 2 };
    ppc_t *ppc = NULL;
    int pair[2];
    unsigned char cmd;
    char data[8];

    CHECK(ppc_create(&ppc) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    CHECK(write(pair[0], &header, 1) == 1);
    errno = 0;
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == -1 && errno == ETIMEDOUT);
    CHECK(write(pair[0], &header, sizeof header) == sizeof header);
    CHECK(write(pair[0], "x", 1) == 1);
    errno = 0;
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == -1 && errno == ETIMEDOUT);

    /* A complete empty frame is invalid. Only a clean EOF returns zero. */
    CHECK(ppc_write(ppc, pair[0], PPC_CMD_NOP, "", 0) == -1);
    header.size = 0;
    CHECK(write(pair[0], &header, sizeof header) == sizeof header);
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == -1);
    header.size = PPC_MAX_DATA_SIZE + 1;
    CHECK(write(pair[0], &header, sizeof header) == sizeof header);
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == -1);
    close(pair[0]);
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == 0);
    close(pair[1]);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    header.size = 1;
    CHECK(write(pair[0], &header, sizeof header) == sizeof header);
    close(pair[0]);
    CHECK(ppc_read(ppc, pair[1], &cmd, data, sizeof data) == -1);
    close(pair[1]);
    ppc_free(ppc);
}

static int partial_getln(klog_t *kl, size_t n, char *line)
{
    u_unused_args(kl, n);
    strcpy(line, "partial");
    return ~0;
}

static void test_ppc_callbacks(void)
{
    /* The wire layouts are private to the individual commands. */
    struct { int bid, value; char log[U_MAX_LOG_LENGTH]; } msg;
    struct { int bid; ssize_t i; char line[KLOG_LN_SZ + 1]; } get;
    struct { ppc_cb_t cb; unsigned char cmd; size_t size; } commands[] = {
        { server_ppc_cb_access_log, PPC_CMD_ACCESS_LOG, sizeof msg },
        { server_ppc_cb_log_add, PPC_CMD_LOG_ADD, sizeof msg },
        { server_ppc_cb_log_get, PPC_CMD_LOG_GET, sizeof get },
        { server_ppc_cb_fork_child, PPC_CMD_FORK_CHILD, sizeof(int) }
    };
    server_t s = { 0 };
    backend_t be = { 0 }, other = { 0 };
    http_t http = { 0 };
    vhost_list_t hosts;
    vhost_t host = { 0 };
    int pair[2], fd;
    unsigned char cmd;
    char buf[PPC_MAX_DATA_SIZE] = { 0 }, empty[sizeof get.line] = { 0 };
    size_t i;

    CHECK(ppc_create(&s.ppc) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    fd = pair[0];
    be.id = 7;
    other.id = 8;
    be.arg = &http;
    be.proto = "https";
    http.vhosts = &hosts;
    LIST_INIT(&hosts);
    LIST_INSERT_HEAD(&hosts, &host, np);
    LIST_INIT(&s.bes);
    LIST_INSERT_HEAD(&s.bes, &be, np);
    LIST_INSERT_HEAD(&s.bes, &other, np);
    s.ppc_backend[fd] = &be;
    CHECK(klog_new(KLOG_TYPE_MEM, KLOG_DEBUG, "unit", &be.klog) == 0);
    CHECK(klog_open_mem(be.klog, 5) == 0);
    host.klog = be.klog;

    for(i = 0; i < sizeof commands / sizeof commands[0]; ++i)
    {
        ppc_cb_t cb = commands[i].cb;
        size_t size = commands[i].size;
        cmd = commands[i].cmd;
        memcpy(buf, &be.id, sizeof be.id);
        CHECK(cb(s.ppc, fd, cmd, buf, size - 1, &s) != 0);
        CHECK(cb(s.ppc, fd, cmd, buf, size + 1, &s) != 0);
        CHECK(cb(s.ppc, pair[1], cmd, buf, size, &s) != 0);
        memcpy(buf, &other.id, sizeof other.id);
        CHECK(cb(s.ppc, fd, cmd, buf, size, &s) != 0);
    }
    CHECK(!be.fork_child && !other.fork_child && klog_countln(be.klog) == 0);
    CHECK(recv(pair[1], buf, sizeof buf, MSG_DONTWAIT) == -1 &&
            (errno == EAGAIN || errno == EWOULDBLOCK));

    /* Neither fixed-width log string contains a terminator. */
    memset(&msg, 'x', sizeof msg);
    msg.bid = be.id;
    msg.value = LOG_INFO;
    CHECK(server_ppc_cb_log_add(s.ppc, fd, PPC_CMD_LOG_ADD, (char *)&msg,
                sizeof msg, &s) == 0);
    msg.value = 0;
    CHECK(server_ppc_cb_access_log(s.ppc, fd, PPC_CMD_ACCESS_LOG, (char *)&msg,
                sizeof msg, &s) == 0);
    CHECK(klog_countln(be.klog) == 2);
    CHECK(klog(be.klog, KLOG_INFO, "short") == 0);

    for(i = 0; i < 2; ++i)
    {
        memset(&get, 'x', sizeof get);
        get.bid = be.id;
        get.i = 1;
        if(i)
            be.klog->cb_getln = partial_getln;
        CHECK(server_ppc_cb_log_get(s.ppc, fd, PPC_CMD_LOG_GET, (char *)&get,
                    sizeof get, &s) == 0);
        CHECK(ppc_read(s.ppc, pair[1], &cmd, (char *)&get, sizeof get) == sizeof get
                && cmd == PPC_CMD_LOG_GET);
        if(i)
            CHECK(get.i == -1 && !memcmp(get.line, empty, sizeof empty));
        else
        {
            size_t n = strnlen(get.line, sizeof get.line);
            CHECK(get.i == 1 && n < sizeof get.line && strstr(get.line, "short"));
            CHECK(!memcmp(get.line + n, empty, sizeof get.line - n));
        }
    }
    close(pair[0]);
    close(pair[1]);
    klog_close(be.klog);
    ppc_free(s.ppc);
}

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
#if defined(__SANITIZE_ADDRESS__)
#define TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TEST_ASAN 1
#endif
#endif

/* Run the real filter in a disposable child. Resource-limit probes only
   read limits, including in the explicit override case. */
static int check_worker_filter(int cgi, int override)
{
    struct rlimit rl;
    void *mem, *rx;
    int rc;
    const char *allow = override ? "prlimit64,prctl,mprotect,mmap" : NULL;

    if(sandbox_worker(cgi, allow))
        return 1;
    if(syscall(SYS_prlimit64, 0, RLIMIT_CORE, NULL, &rl) ||
            prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 2;
    rc = syscall(SYS_prlimit64, getppid(), RLIMIT_CORE, NULL, &rl);
    if(override ? rc != 0 : (rc != -1 || errno != EPERM))
        return 3;

    rc = prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
#ifdef TEST_ASAN
    if(rc)
#else
    if(override ? rc != 0 : (rc != -1 || errno != EPERM))
#endif
        return 4;

    mem = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if(mem == MAP_FAILED)
        return 5;
    rc = mprotect(mem, 4096, PROT_READ | PROT_EXEC);
    if((cgi || override) ? rc != 0 : (rc != -1 || errno != EPERM))
        return 6;
    if(!override && (mprotect(mem, 4096, PROT_WRITE | PROT_EXEC) != -1 || errno != EPERM))
        return 7;
    munmap(mem, 4096);
    rx = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if((cgi || override) ? rx == MAP_FAILED : (rx != MAP_FAILED || errno != EPERM))
        return 8;
    if(rx != MAP_FAILED)
        munmap(rx, 4096);
    return 0;
}

static void test_worker_filter(void)
{
    static const long rings[] = {
#ifdef SYS_io_uring_setup
        SYS_io_uring_setup,
#endif
#ifdef SYS_io_uring_enter
        SYS_io_uring_enter,
#endif
#ifdef SYS_io_uring_register
        SYS_io_uring_register,
#endif
        -1
    };
    int i, status;
    pid_t pid;

    CHECK(sandbox_check_allow("prctl prlimit64") == 0);
    CHECK(sandbox_check_allow("io_uring_setup") != 0);
    for(i = 0; i < 3; ++i)
    {
        pid = fork();
        if(pid == 0)
            _exit(check_worker_filter(i == 1, i == 2));
        CHECK(pid > 0 && waitpid(pid, &status, 0) == pid &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    for(i = 0; rings[i] >= 0; ++i)
    {
        pid = fork();
        if(pid == 0)
        {
            if(sandbox_worker(0, NULL))
                _exit(1);
            (void)syscall(rings[i], -1, 0, 0, 0, 0, 0);
            _exit(2);
        }
        CHECK(pid > 0 && waitpid(pid, &status, 0) == pid &&
                WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    }
}
#else
static void test_worker_filter(void) { }
#endif

static void test_private_caps(void)
{
    int cls = conntab_class(1, 1), status, i, start[2];
    pid_t pid, children[4];
    int *active;

    CHECK(cls >= 0 && conntab_enter(cls, "held") == 0 && conntab_stream() == 0);
    pid = fork();
    if(pid == 0)
    {
        conntab_after_fork();
        conntab_leave();
        if(conntab_class(0, 0) != cls + 1 || !conntab_enter(cls, "held") ||
                conntab_enter(cls, "other") || !conntab_stream())
            _exit(1);
        conntab_leave();
        _exit(0);
    }
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status)
            && WEXITSTATUS(status) == 0);
    CHECK(conntab_class(1, 1) == cls + 1);  /* child's class stayed private */
    conntab_leave();

    /* Independently count simultaneous admissions while workers repeatedly
       contend for one connection, then for one long-lived response. Each
       child sets the same new class's caps after the fork. */
    CHECK(pipe(start) == 0);
    active = mmap(NULL, 2 * sizeof *active, PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(active != MAP_FAILED);
    if(active == MAP_FAILED)
        return;
    for(i = 0; i < 4; ++i)
    {
        children[i] = fork();
        if(children[i] == 0)
        {
            int j;
            char go, peer[2] = { (char)('a' + i), 0 };
            conntab_after_fork();
            close(start[1]);
            if(read(start[0], &go, 1) != 1 || conntab_class(1, 1) != cls + 2)
                _exit(2);
            close(start[0]);
            for(j = 0; j < 500; ++j)
            {
                if(!conntab_enter(cls + 2, j & 1 ? peer : "shared"))
                {
                    int stream = j & 1;
                    if(!stream || !conntab_stream())
                    {
                        if(__atomic_fetch_add(&active[stream], 1, __ATOMIC_SEQ_CST))
                            _exit(1);
                        if(j < 10)
                            usleep(100);
                        __atomic_fetch_sub(&active[stream], 1, __ATOMIC_SEQ_CST);
                    }
                    conntab_leave();
                }
            }
            /* Leave a slot for the parent to check its own unlimited cap. */
            if(i == 0 && conntab_enter(cls + 2, "private"))
                _exit(3);
            _exit(0);
        }
    }
    /* Reserve the same class number privately, without limits. */
    CHECK(conntab_class(0, 0) == cls + 2);
    CHECK(write(start[1], "go!!", 4) == 4);
    close(start[0]);
    close(start[1]);
    for(i = 0; i < 4; ++i)
        CHECK(children[i] > 0 && waitpid(children[i], &status, 0) == children[i]
                && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    munmap(active, 2 * sizeof *active);
    CHECK(conntab_enter(cls + 2, "private") == 0);
    conntab_leave();
    conntab_reap(children[0]);
    CHECK(conntab_enter(cls, "shared") == 0 && conntab_stream() == 0);
    conntab_leave();
}

static void test_log_limits(void)
{
    const char *settings[] = {
        "type memory\nmemory.limit 0\n", "type memory\nmemory.limit -1\n",
        "type file\nfile.basename test\nfile.limit 0\n",
        "type file\nfile.basename test\nfile.limit -1\n",
        "type file\nfile.basename test\nfile.splits 0\n",
        "type file\nfile.basename test\nfile.splits -1\n",
        "type memory\n", "type file\nfile.basename test\n"
    };
    size_t i;

    for(i = 0; i < sizeof settings / sizeof settings[0]; ++i)
    {
        u_config_t *config = NULL;
        klog_args_t *ka = NULL;

        CHECK(load_conf(settings[i], &config) == 0);
        CHECK((klog_args(config, &ka) == 0) == (i >= 6));
        if(ka)
            klog_args_free(ka);
        u_config_free(config);
    }
}

static void test_log_files(void)
{
    char dir[] = "/tmp/klin-logs-XXXXXX", base[64], head[80], page[80], target[80];
    char ln[KLOG_LN_SZ + 1];
    klog_file_t state = { 0 };
    klog_t *kl = NULL;
    FILE *fp;
    int i;

    CHECK(mkdtemp(dir) != NULL);
    snprintf(base, sizeof base, "%s/log", dir);
    snprintf(page, sizeof page, "%s.0", base);
    snprintf(head, sizeof head, "%s.head", base);
    snprintf(target, sizeof target, "%s/target", dir);
    CHECK(write_file(target, "intact\n") == 0);
    CHECK(klog_new(KLOG_TYPE_FILE, KLOG_DEBUG, "unit", &kl) == 0);
    CHECK(symlink(target, page) == 0);
    CHECK(klog_open_file(kl, base, 2, 2) != 0);
    unlink(page);
    CHECK(mkfifo(page, 0600) == 0);
    CHECK(klog_open_file(kl, base, 2, 2) != 0);
    unlink(page);
    CHECK(symlink(target, head) == 0);
    CHECK(klog_open_file(kl, base, 2, 2) == 0);
    CHECK(kl->u.f && (fcntl(fileno(kl->u.f->wfp), F_GETFD) & FD_CLOEXEC));
    CHECK(klog_getln(kl, 1, ln) != 0);
    CHECK(klog(kl, KLOG_INFO, "one\r\ntwo\t\001\177") == 0);
    klog_close(kl);
    unlink(head);

    fp = fopen(target, "r");
    CHECK(fp && fgets(ln, sizeof ln, fp) && !strcmp(ln, "intact\n"));
    if(fp)
        fclose(fp);
    fp = fopen(page, "r");
    CHECK(fp && fgets(ln, sizeof ln, fp) &&
            strstr(ln, "one\\x0D\\x0Atwo\\x09\\x01\\x7F\n") && fgetc(fp) == EOF);
    if(fp)
        fclose(fp);

    /* A bad page, a bad offset, changed geometry, and a valid full page. */
    for(i = 0; i < 4; ++i)
    {
        state.npages = 2;
        state.nlines = i == 2 ? 3 : 2;
        state.wpageid = i == 0 ? 2 : 1;
        state.offset = i == 1 ? 3 : 2;
        {
            int fd = open(head, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            fp = fd < 0 ? NULL : fdopen(fd, "wb");
            if(!fp && fd >= 0)
                close(fd);
        }
        CHECK(fp && fwrite(&state, sizeof state, 1, fp) == 1);
        if(fp)
            fclose(fp);
        kl = NULL;
        CHECK(klog_new(KLOG_TYPE_FILE, KLOG_DEBUG, "unit", &kl) == 0);
        CHECK(klog_open_file(kl, base, 2, 2) == 0);
        CHECK(kl->u.f && kl->u.f->wpageid == (i == 3 ? 1u : 0u) &&
                kl->u.f->offset == (i == 3 ? 2u : 0u));
        klog_close(kl);
    }
    unlink(head);
    unlink(page);
    snprintf(page, sizeof page, "%s.1", base);
    unlink(page);
    unlink(target);
    CHECK(rmdir(dir) == 0);
}

static void test_template_directives(void)
{
    char dir[] = "/tmp/klin-templates-XXXXXX", path[128], buf[8192];
    char *tmpdir = getenv("TMPDIR") ? strdup(getenv("TMPDIR")) : NULL;
    trans_info_t ti = { 0 };
    FILE *fp;
    int i;

    CHECK(mkdtemp(dir) != NULL);
    CHECK(setenv("TMPDIR", dir, 1) == 0);
    strcpy(ti.uri, "/page.kl1");
    snprintf(ti.file_in, sizeof ti.file_in, "%s/in\"\\\n.kl1", dir);
    snprintf(ti.file_out, sizeof ti.file_out, "%s/out\"\\\n.c", dir);
    snprintf(path, sizeof path, "%s/sub\\page", dir);
    CHECK(write_file(path, "<% int j; %>") == 0);
    CHECK(write_file(ti.file_in, "<%@ include \"sub\\page\" %>"
                "<%! static int i; %><%= \"text\" %>") == 0);
    CHECK(translate(&ti) == 0);
    fp = fopen(ti.file_out, "r");
    CHECK(fp != NULL);
    if(fp)
    {
        buf[fread(buf, 1, sizeof buf - 1, fp)] = '\0';
        CHECK(strstr(buf, "#line ") != NULL && strstr(buf, "sub\\\\page\""));
        CHECK(strstr(buf, "in\\\"\\\\\\012.kl1\"") != NULL);
        CHECK(strstr(buf, "out\\\"\\\\\\012.c\"") != NULL);
        CHECK(strstr(buf, "static int i;") && strstr(buf, "int j;"));
        fclose(fp);
    }
    unlink(path);
    CHECK(write_file(ti.file_in, "\n<%@ extends \"missing\" %>") == 0);
    CHECK(translate(&ti) != 0);

    /* Exactly 16 nested inputs work. The seventeenth and cycles fail. */
    for(i = 0; i <= 16; ++i)
    {
        snprintf(path, sizeof path, "%s/%d.kl1", dir, i);
        snprintf(buf, sizeof buf, "<%%@ include \"%d.kl1\" %%>", i + 1);
        CHECK(write_file(path, i == 16 ? "leaf" : buf) == 0);
    }
    CHECK(write_file(ti.file_in, "<%@ include \"1.kl1\" %>") == 0);
    CHECK(translate(&ti) == 0);
    CHECK(write_file(ti.file_in, "<%@ include \"0.kl1\" %>") == 0);
    CHECK(translate(&ti) != 0);
    CHECK(write_file(path, "<%@ extends \"16.kl1\" %>") == 0);
    CHECK(write_file(ti.file_in, "<%@ extends \"16.kl1\" %>") == 0);
    CHECK(translate(&ti) != 0);
    for(i = 0; i <= 16; ++i)
    {
        snprintf(path, sizeof path, "%s/%d.kl1", dir, i);
        unlink(path);
    }
    unlink(ti.file_in);
    unlink(ti.file_out);
    CHECK(rmdir(dir) == 0);  /* rejected templates leave no scratch files */
    if(tmpdir)
    {
        setenv("TMPDIR", tmpdir, 1);
        free(tmpdir);
    } else
        unsetenv("TMPDIR");
}

int main(void)
{
    test_phase1_access();
    test_phase1_limits();
    test_phase1_serialization();
    test_phase1_file_sessions();
#ifdef SSL_OPENSSL
    test_phase1_crypto();
    test_phase1_envelopes();
    test_phase1_keyproxy();
#endif
    test_phase2_request();
    test_phase2_response();
    test_phase2_storage();
    test_phase2_json_date();
    test_phase2_tempfiles();
    test_phase2_io();
#ifdef SSL_OPENSSL
    test_phase2_ws_deadline();
#endif
#ifdef HAVE_LIBZ
    test_phase2_gzip();
#endif
    test_io_read_codecs();
    test_mime_map();
    test_conntab_fork();
    test_atoi_zero();
    test_libu_base64();
    test_libu_buffers();
    test_libu_logging();
    test_libu_uri();
    test_libu_containers();
    test_libu_fnmatch();
    test_config_parser();
#ifdef HAVE_LIBZ
    test_deflate_windows();
#endif
    test_header_fields();
    test_header_limits();
    test_request_headers();
    test_rfc822_dates();
    test_large_vars();
    test_request_response_reuse();
    test_request_arg_limit();
    test_large_forms();
    test_output_after_dynamic_page(0);
    test_output_after_dynamic_page(1);
#ifdef SSL_OPENSSL
    test_client_cookie_staging();
#endif
    test_memory_session_eviction();
    test_memory_session_ppc();
    test_field_reuse();
    test_timer();
    test_expired_fd_alarm();
    test_timed_pipe();
    test_timed_fd_write();
#ifdef __linux__
    test_fd_sendfile();
#endif
    test_alarm_during_write();
    test_embedded_resources();
    test_translate();
    test_json_parse();
#ifdef SSL_OPENSSL
    test_crypto();
#endif
    test_json_write();
    test_klog();
    test_ppc_framing();
    test_ppc_callbacks();
    test_worker_filter();
    test_private_caps();
    test_log_limits();
    test_log_files();
    test_template_directives();
#ifdef SSL_OPENSSL
    test_auth();
#endif

    printf("%d unit checks, %d failures\n", checks, failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
