/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <ctype.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <signal.h>
#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <klin/http.h>
#include <klin/supplier.h>
#include <klin/io.h>
#include <klin/utils.h>
#include <klin/rsfilter.h>
#include <klin/timer.h>
#include <klin/vhost.h>
#include "http_s.h"

/* holds environment variables passed to the cgi */
typedef struct cgi_env_s
{
    char **env;
    int size, count;
} cgi_env_t;

/* limits of a cgi run (doc/CGI.md): seconds of wall-clock time and of CPU
 * time, MB of address space; 0 sets none */
enum { CGI_TIMEOUT = 60, CGI_MAX_CPU = 30, CGI_MAX_MEMORY = 512 };

/* seconds a client has, after a cgi's timeout, to take what was relayed */
enum { CGI_GRACE = 2 };

typedef struct cgi_limits_s
{
    int timeout, max_cpu, max_memory;
} cgi_limits_t;

/* the running cgi, for the timeout alarm */
typedef struct cgi_run_s
{
    pid_t child;
    io_t *out;          /* the worker's read end of the CGI stdout pipe */
    int in_fd;          /* the worker's write end of the CGI stdin pipe */
    io_t *client;       /* the connection, while output is relayed to it */
    talarm_t *grace;    /* closes it if the relay is still stuck */
    int timed_out;
} cgi_run_t;

/* request fields not passed to cgis unless "pass_headers" lists them:
 * credentials, which are for the server (doc/AUTH.md), not for every script */
static const char *cgi_private_fields[] = {
    "Authorization", "Proxy-Authorization", NULL
};

static int cgi_get_config(http_t *h, request_t *rq, u_config_t **pc)
{
    vhost_t *vhost;

    dbg_err_if(h == NULL);
    dbg_err_if(rq == NULL);

    dbg_err_if((vhost = http_get_vhost(h, rq)) == NULL);

    *pc = vhost->config;

    return 0;
err:
    return ~0;
}


/* the vhost's "cgi" block, or NULL */
static u_config_t *cgi_block(http_t *h, request_t *rq)
{
    u_config_t *base, *config;

    if(cgi_get_config(h, rq, &base) || u_config_get_subkey(base, "cgi", &config))
        return NULL;

    return config;
}

static int cgi_script(http_t *h, request_t *rq, const char *fqn)
{
    u_config_t *config, *sub, *base;
    const char *dir;
    size_t dlen;
    int i, t;

    if(fqn == NULL)
        return 0;

    /* get cgi. config subtree */
    dbg_err_if(cgi_get_config(h, rq, &base));

    /* get cgi. config subtree */
    nop_err_if(u_config_get_subkey(base, "cgi", &config));

    /* for each script_di config item */
    for(i = 0; !u_config_get_subkey_nth(config, "script_alias", i, &sub); ++i)
    {
        if((dir = u_config_get_value(sub)) == NULL)
            continue; /* empty key */

        /* find the dir part of the "alias dir" value */
        for(t = strlen(dir) - 1; t > 0; --t)
            if(dir[t] == ' ' || dir[t] == '\t')
                break;

        if(t == 0)
            continue; /* malformed value */

        /* skip the blank */
        dir += ++t;

        /* the first part of fqn must be equal to p and the file must be +x */
        dlen = strlen(dir);
        if(dlen && !strncmp(fqn, dir, dlen) &&
                (dir[dlen - 1] == '/' || fqn[dlen] == '/') && !access(fqn, X_OK))
            return 1; /* ok, fqn in in the dir_alias dir or in a subdir */
    }

err:
    return 0;
}

/* returns 1 if the file extension in one of those handled by cgi programs */
static int cgi_ext(http_t *h, request_t *rq, const char *fqn, 
        const char **phandler)
{
    u_config_t *config, *base;
    char buf[U_FILENAME_MAX];
    const char *handler, *ext = NULL;

    if(fqn == NULL)
        return 0;

    for(ext = NULL; *fqn; ++fqn) 
        if(*fqn == '.')
            ext = fqn;

    if(ext == NULL)
        return 0; /* file with no extension */

    ext++; /* skip '.' */

    /* get cgi. config subtree */
    dbg_err_if(cgi_get_config(h, rq, &base));

    /* get cgi. config subtree */
    nop_err_if(u_config_get_subkey(base, "cgi", &config));

    dbg_err_if(u_snprintf(buf, sizeof(buf), "%s.handler", ext));

    /* check for cgi extension handler */
    handler = u_config_get_subkey_value(config, buf);

    if(handler)
    {
        if(phandler)
            *phandler = handler;
        return 1;
    }

err:
    return 0;
}

static int cgi_setenv(cgi_env_t *env, const char *name, const char *value)
{
    enum { CHUNK = 32 };
    char *keyval = NULL, **nenv = NULL;
    int i, nl, vl;

    dbg_return_if(!env || !name || !value, ~0);

    if((nl = strlen(name)) == 0)
        return ~0;

    vl = strlen(value);

    /* alloc or realloc the array */
    if(env->size == 0 || env->size == env->count)
    {
        env->size += CHUNK;
        if(env->env == NULL)
            nenv = u_zalloc(env->size * sizeof(char*));
        else {
            nenv = u_realloc(env->env, env->size * sizeof(char*));
        }
        dbg_err_if(nenv == NULL);
        /* zero-out new elems */
        for(i = env->count; i < env->size; ++i)
            nenv[i] = NULL;
        env->env = nenv;
    }

    keyval = u_malloc(nl + vl + 2);
    dbg_err_if(keyval == NULL);

    sprintf(keyval, "%s=%s", name, value);

    env->env[env->count++] = keyval;

    return 0;
err:
    U_FREE(keyval);
    U_FREE(nenv);
    return ~0;
}

static int cgi_is_valid_uri(http_t *h, request_t *rq, const char *uri,
        size_t len, void **handle, time_t *mtime)
{
    struct stat st;
    char fqn[U_FILENAME_MAX];
    vhost_t *vhost;
    int fd, rc;

    dbg_return_if (uri == NULL, 0);
    dbg_return_if (mtime == NULL, 0);
    dbg_return_if (len + 1 > U_FILENAME_MAX, 0);

    memcpy(fqn, uri, len);
    fqn[len] = '\0';

    /* fqn must be already normalized */
    if(strstr(fqn, ".."))
        return 0;

    /* run_cgi no */
    if((vhost = http_get_vhost(h, rq)) == NULL || !vhost->run_cgi)
        return 0;

    /* the vhost's symlink policy (doc/FILES.md); the script needs no read
       permission (a binary may be execute-only) */
#ifdef O_PATH
    fd = http_open_file(h, rq, fqn, O_PATH);
#else
    fd = http_open_file(h, rq, fqn, O_RDONLY | O_NONBLOCK);
#endif
    if(fd < 0)
        return 0;
    rc = fstat(fd, &st);
    close(fd);

    if(rc == 0 && S_ISREG(st.st_mode))
    {
        /* if it's not a cgi given its extension of uri then exit */
        if(!cgi_ext(h, rq, fqn, NULL) && !cgi_script(h, rq, fqn))
            return 0;

        *mtime = st.st_mtime;
        *handle = NULL;
        return 1;
    } else
        return 0;
}

static int cgi_setenv_addr(cgi_env_t *env, const char *addr, 
        const char *label_addr, const char *label_port)
{
    char buf[128];
    
    if (u_addr_get_ip(addr, buf, sizeof buf) != NULL)
        dbg_err_if (cgi_setenv(env, label_addr, buf));

    if (u_addr_get_port(addr, buf, sizeof buf) != NULL)
        dbg_err_if (cgi_setenv(env, label_port, buf));

    return 0;
err:
    return ~0;
}

static int cgi_setenv_ctype(cgi_env_t *env, request_t *rq)
{
    const char *ct;

    if((ct = request_get_field_value(rq, "Content-type")) != NULL)
        dbg_err_if(cgi_setenv(env, "CONTENT_TYPE", ct));

    return 0;
err:
    return ~0;
}

static int cgi_setenv_clen(cgi_env_t *env, request_t *rq)
{
    char buf[32];
    ssize_t len;

    if((len = request_get_content_length(rq)) > 0)
    {
        dbg_err_if(u_snprintf(buf, sizeof(buf), "%ld", (long int) len));
        dbg_err_if(cgi_setenv(env, "CONTENT_LENGTH", buf));
    }

    return 0;
err:
    return ~0;
}

static int cgi_set_blocking(int fd)
{
    int flags;

    warn_err_sif((flags = fcntl(fd, F_GETFL)) < 0);

    nop_err_if(fcntl(fd, F_SETFL, flags & (~O_NONBLOCK)) < 0);

    return 0;
err:
    return ~0;
}

/* the variables of klind's own environment that "pass_env" lists */
static int cgi_pass_env(cgi_env_t *env, u_config_t *config)
{
    char list[1024], *name, *pp = NULL;
    const char *v, *value;

    if(config == NULL || (v = u_config_get_subkey_value(config, "pass_env"))
            == NULL)
        return 0;

    dbg_err_if(u_strlcpy(list, v, sizeof list));

    for(name = strtok_r(list, " \t", &pp); name; name = strtok_r(NULL, " \t", &pp))
        if((value = getenv(name)) != NULL)
            dbg_err_if(cgi_setenv(env, name, value));

    return 0;
err:
    return ~0;
}

/* whether a request field is passed to the cgi as HTTP_<name>: never
 * "Proxy" (HTTP_PROXY would be read as a proxy setting, "httpoxy") nor a
 * name with other than letters, digits and '-' (X-A and X_A would both be
 * HTTP_X_A); then those "pass_headers" lists, or "all", or by default all
 * but the credentials */
static int cgi_pass_field(u_config_t *config, const char *name)
{
    char list[1024], *tok, *pp = NULL;
    const char *v, **f;
    const unsigned char *p;

    if(!strcasecmp(name, "Proxy"))
        return 0;
    for(p = (const unsigned char *) name; *p; ++p)
        if(!isalnum(*p) && *p != '-')
            return 0;

    v = config ? u_config_get_subkey_value(config, "pass_headers") : NULL;

    if(v == NULL || !strcasecmp(v, "default"))
    {
        for(f = cgi_private_fields; *f; ++f)
            if(!strcasecmp(name, *f))
                return 0;
        return 1;
    }

    if(!strcasecmp(v, "all"))
        return 1;

    if(u_strlcpy(list, v, sizeof list))
        return 0;
    for(tok = strtok_r(list, " \t", &pp); tok; tok = strtok_r(NULL, " \t", &pp))
        if(!strcasecmp(tok, name))
            return 1;

    return 0;
}

static int cgi_makeenv(request_t *rq, response_t *rs, cgi_env_t *env)
{
    const char *addr, *cstr;
    header_t *h;
    field_t *field;
    u_config_t *config;
    char *p, buf[1024];

    u_unused_args(rs);

    config = cgi_block(request_get_http(rq), rq);
    dbg_err_if(cgi_pass_env(env, config));

    dbg_err_if(cgi_setenv(env, "SERVER_SOFTWARE", "klin/" KLIN_VERSION));
    dbg_err_if(cgi_setenv(env, "SERVER_PROTOCOL", "HTTP/1.0"));
    dbg_err_if(cgi_setenv(env, "GATEWAY_INTERFACE", "CGI/1.1"));
    dbg_err_if(cgi_setenv(env, "REDIRECT_STATUS", "200"));

    /* klin server address */
    if ((addr = request_get_addr(rq)) != NULL)
    {
        dbg_err_if(cgi_setenv_addr(env, addr, "SERVER_ADDR", "SERVER_PORT"));

        if ((u_addr_get_ip(addr, buf, sizeof(buf))) != NULL)
            dbg_err_if(cgi_setenv(env, "SERVER_NAME", buf));
    }

    /* client address */
    if ((addr = request_get_peer_addr(rq)) != NULL)
        dbg_err_if(cgi_setenv_addr(env, addr, "REMOTE_ADDR", "REMOTE_PORT"));

    /* method */
    dbg_err_if(cgi_setenv(env, "REQUEST_METHOD", request_get_method_name(rq)));

    /* the user of an authentication realm (doc/AUTH.md) */
    if((cstr = request_get_auth_user(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "REMOTE_USER", cstr));

    if(io_is_secure(request_io(rq)))
        dbg_err_if(cgi_setenv(env, "HTTPS", "on"));

    if((cstr = request_get_path_info(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "PATH_INFO", cstr));

    if((cstr = request_get_resolved_path_info(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "PATH_TRANSLATED", cstr));

    if((cstr = request_get_query_string(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "QUERY_STRING", cstr));

    /* content length */
    dbg_err_if(cgi_setenv_clen(env, rq));

    /* content type*/
    dbg_err_if(cgi_setenv_ctype(env, rq));

    if((cstr = request_get_filename(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "SCRIPT_NAME", cstr));

    if((cstr = request_get_uri(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "REQUEST_URI", cstr));

    if((cstr = request_get_resolved_filename(rq)) != NULL)
        dbg_err_if(cgi_setenv(env, "SCRIPT_FILENAME", cstr));

    if((cstr = getenv("SYSTEMROOT")) != NULL)
        dbg_err_if(cgi_setenv(env, "SYSTEMROOT", cstr));

    dbg_err_if((h = request_get_header(rq)) == NULL);

    /* export the client request headers prefixing them with HTTP_ */
    for(field = NULL; (field = header_next_field(h, NULL, field)) != NULL; )
    {
        if(!cgi_pass_field(config, field_get_name(field)))
            continue;

        dbg_err_if(u_snprintf(buf, sizeof(buf), "HTTP_%s", 
                    field_get_name(field)));

        /* convert the field name to uppercase and '-' to '_' */
        for(p = buf; *p && *p != ':'; ++p)
        {
            if(*p == '-')
                *p = '_';
            else
                *p = (char) toupper((unsigned char) *p);
        }

        if(field_get_value(field))
            dbg_err_if(cgi_setenv(env, buf, field_get_value(field)));
        else
            dbg_err_if(cgi_setenv(env, buf, ""));
    }

    return 0;
err:
    return ~0;
}

#define close_pipe(fd)                      \
    do {                                    \
        if(fd[0] != -1) close(fd[0]);       \
        if(fd[1] != -1) close(fd[1]);       \
    } while(0); 

/* close every descriptor from 'first' on, so that the script inherits none
   of the worker's: close_range(2) where there is one, or every number up
   to 65536 (not just to the open file limit: descriptors opened before a
   lower limit was set stay open above it) */
static void cgi_close_from(int first)
{
    struct rlimit rl;
    int fd, last = 65536;

#ifdef SYS_close_range
    if(syscall(SYS_close_range, (unsigned int) first, ~0U, 0) == 0)
        return;
#endif
    if(getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_max != RLIM_INFINITY &&
            rl.rlim_max > 65536)
        last = rl.rlim_max > 1048576 ? 1048576 : (int) rl.rlim_max;
    for(fd = first; fd < last; ++fd)
        (void) close(fd);
}

/* set a resource limit of the cgi (soft and hard: it cannot raise it). A
 * failure is not logged here, in the child: its log channel to klind is
 * closed by now. cgi_check_limit() warns, in the worker, instead */
static void cgi_rlimit(int resource, rlim_t value)
{
    struct rlimit rl;

    rl.rlim_cur = rl.rlim_max = value;
    (void) setrlimit(resource, &rl);
}

/* warn (once per worker and setting) when the cgi's limit 'name' cannot
 * be set to 'value': above the worker's hard limit (the cgi inherits it,
 * and only root may raise it), or RLIMIT_AS on macOS, which refuses it.
 * The cgi then keeps the limit it inherits */
static void cgi_check_limit(const char *name, int resource, rlim_t value,
        int *warned)
{
    struct rlimit rl;

    if(*warned)
        return;
#ifdef __APPLE__
    if(resource == RLIMIT_AS)
    {
        *warned = 1;
        warn("cgi %s cannot be applied on macOS", name);
        return;
    }
#endif
    if(getrlimit(resource, &rl) || rl.rlim_max == RLIM_INFINITY ||
            value <= rl.rlim_max || geteuid() == 0)
        return;
    *warned = 1;
    warn("cgi %s is above the worker's hard limit (%llu): not applied",
            name, (unsigned long long) rl.rlim_max);
}

static void cgi_load_limits(http_t *h, request_t *rq, cgi_limits_t *lim)
{
    u_config_t *config = cgi_block(h, rq);

    lim->timeout = CGI_TIMEOUT;
    lim->max_cpu = CGI_MAX_CPU;
    lim->max_memory = CGI_MAX_MEMORY;

    if(config == NULL)
        return;

    (void) u_config_get_subkey_value_i(config, "timeout", CGI_TIMEOUT,
            &lim->timeout);
    (void) u_config_get_subkey_value_i(config, "max_cpu", CGI_MAX_CPU,
            &lim->max_cpu);
    (void) u_config_get_subkey_value_i(config, "max_memory", CGI_MAX_MEMORY,
            &lim->max_memory);
}

/* tell about the limits the cgi will not get (cgi_rlimit() cannot) */
static void cgi_check_limits(const cgi_limits_t *lim)
{
    static int warned_cpu, warned_memory;

    if(lim->max_cpu > 0)
        cgi_check_limit("max_cpu", RLIMIT_CPU, (rlim_t) lim->max_cpu + 1,
                &warned_cpu);
    if(lim->max_memory > 0)
        cgi_check_limit("max_memory", RLIMIT_AS,
                (rlim_t) lim->max_memory * 1024 * 1024, &warned_memory);
}

static int cgi_exec(request_t *rq, response_t *rs, const cgi_limits_t *lim,
        pid_t *pchild, int *pcgi_stdin, int *pcgi_stdout)
{
    enum { RD_END /* read end point */, WR_END /* write end point */};
    int cgi_stdin[2] = { -1, -1 };
    int cgi_stdout[2] = { -1, -1 };
    cgi_env_t cgi_env = { NULL, 0, 0 };
    http_t *h;
    const char *argv[] = { NULL, NULL, NULL };
    const char *cgi_file, *handler;
    char *p, *cgi_path = NULL;
    pid_t child = -1;   /* not forked yet: an error before is the parent's */
    int fd;

    dbg_err_if((h = request_get_http(rq)) == NULL);

    /* create a pair of parent<->child IPC channels */
    dbg_err_if(pipe(cgi_stdin) < 0);
    dbg_err_if(pipe(cgi_stdout) < 0);

    crit_err_if((child = fork()) < 0);

    if(child == 0)
    {   /* child */

        /* a process group of its own, which the timeout kills whole */
        (void) setpgid(0, 0);

        /* close one end of both channels */
        close(cgi_stdin[WR_END]);
        close(cgi_stdout[RD_END]);

        /* setup cgi stdout to point to the write end of the cgi_stdout pipe */
        close(STDOUT_FILENO);
        crit_err_if(dup2(cgi_stdout[WR_END], STDOUT_FILENO) < 0);
        close(cgi_stdout[WR_END]);

        /* setup cgi stdin to point to the read end of the cgi_stdin pipe */
        close(STDIN_FILENO);
        crit_err_if(dup2(cgi_stdin[RD_END], STDIN_FILENO) < 0);
        close(cgi_stdin[RD_END]);

        /* ignore cgi stderr */
        fd = open("/dev/null", O_WRONLY);
        dbg_err_if(fd < 0);
        crit_err_if(dup2(fd, STDERR_FILENO) < 0);
        close(fd);

        /* all standard descriptor must be blocking */
        cgi_set_blocking(STDOUT_FILENO);
        cgi_set_blocking(STDIN_FILENO);
        cgi_set_blocking(STDERR_FILENO);

        /* close any other open fd (a worker may have more than 255) */
        cgi_close_from(3);

        /* extract path name from cgi_file */
        dbg_err_if((cgi_file = request_get_resolved_filename(rq)) == NULL);

        cgi_path = u_strdup(cgi_file);
        dbg_err_if(cgi_path == NULL);

        /* cut out filename part */
        dbg_err_if((p = strrchr(cgi_path, '/')) == NULL);
        ++p; *p = 0;

        crit_err_sifm(chdir(cgi_path) < 0, "unable to chdir to %s", cgi_path);

        U_FREE(cgi_path);

        /* make the CGI environment vars array */
        crit_err_sif(cgi_makeenv(rq, rs, &cgi_env));

        /* the handler may be the path of the handler or "exec" that means that
         * the script must be run as is */
        if(!cgi_ext(h, rq, cgi_file, &handler) || !strcasecmp(handler, "exec"))
        {
            /* setup cgi argv (ISINDEX command line handling is not impl) */
            argv[0] = cgi_file;

        } else {
            /* run the handler of this file extension */
            argv[0] = handler;
            argv[1] = cgi_file;
        }

        /* its limits (doc/CGI.md), set last: the memory one would also bind
           this process (a sanitizer build maps far more than a script) */
        if(lim->max_cpu > 0)
        {
            /* SIGXCPU, then SIGKILL a second later */
            struct rlimit rl;

            rl.rlim_cur = (rlim_t) lim->max_cpu;
            rl.rlim_max = (rlim_t) lim->max_cpu + 1;
            (void) setrlimit(RLIMIT_CPU, &rl);
        }
#ifndef __APPLE__
        /* (macOS refuses it: cgi_check_limit() has said so) */
        if(lim->max_memory > 0)
            cgi_rlimit(RLIMIT_AS, (rlim_t) lim->max_memory * 1024 * 1024);
#endif
        cgi_rlimit(RLIMIT_CORE, 0);

        /* run the cgi (never returns); execve() does not modify argv, its
         * prototype is just not const-qualified */
        crit_err_sif(execve(argv[0], KLIN_UNCONST(argv), cgi_env.env));

        /* never reached */

    } else if(child > 0) {
        /* parent */

        /* (both set it: either may run first) */
        (void) setpgid(child, child);

        /* close one end of both channels */
        close(cgi_stdin[RD_END]);
        close(cgi_stdout[WR_END]);

        /* return cgi read/write descriptors to the parent */
        *pcgi_stdin = cgi_stdin[WR_END];
        *pcgi_stdout = cgi_stdout[RD_END];
        *pchild = child;

        return 0;

    } else {
        warn_err("fork error");
    }

err:
    if(child == 0)
        _exit(1); /* children exit here on error */
    close_pipe(cgi_stdin);
    close_pipe(cgi_stdout);
    return ~0;
}

/* the POST relay, for its deadline */
typedef struct cgi_post_s
{
    io_t *client;       /* the connection the body comes from */
    int *pfd;           /* the cgi's stdin (the worker's end of the pipe) */
    int timed_out;
} cgi_post_t;

/* the POSTed body was not passed on within post_timeout: the relay may be
 * waiting on the client or on a cgi that does not read, so both are cut */
static int cgi_cb_post_timeout(talarm_t *al, void *arg)
{
    cgi_post_t *post = (cgi_post_t *) arg;

    u_unused_args(al);

    warn("request body not passed to the cgi in time, connection closed");
    post->timed_out = 1;
    io_close(post->client);
    if(*post->pfd != -1)
    {
        close(*post->pfd);
        *post->pfd = -1;
    }

    return 0;
}

/* write 'n' bytes to the cgi's stdin, which is nonblocking: wait for room
 * with the alarms running (the deadline closes '*pfd', which ends it) */
static int cgi_write_post(int *pfd, const char *buf, size_t n)
{
    ssize_t c;

    while(n > 0)
    {
        nop_err_if(timerm_wait(pfd, TIMERM_WAIT_WRITE));

        c = write(*pfd, buf, n);
        if(c < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            continue;
        nop_err_if(c < 0);  /* EPIPE: the script exited without reading */

        buf += c;
        n -= (size_t) c;
    }

    return 0;
err:
    return ~0;
}

/* send the POSTed data (Content-Length bytes) to the cgi's stdin, within
 * the request's post_timeout. The script may not read it, so a broken pipe
 * or a pipe closed by the CGI deadline ends the copy. When post_timeout
 * runs out, the connection and '*pcgi_stdin' are closed and this fails:
 * the caller kills the cgi */
static int cgi_send_post(request_t *rq, int *pcgi_stdin)
{
    cgi_post_t post = { NULL, NULL, 0 };
    talarm_t *al = NULL;
    char buf[4096];
    ssize_t clen, c;
    int fl;

    if(request_get_method(rq) != HM_POST ||
            (clen = request_get_content_length(rq)) <= 0)
        return 0;

    post.client = request_io(rq);
    post.pfd = pcgi_stdin;

    /* a blocking write could not be cut short */
    warn_err_sif((fl = fcntl(*pcgi_stdin, F_GETFL)) < 0 ||
            fcntl(*pcgi_stdin, F_SETFL, fl | O_NONBLOCK) < 0);

    dbg_err_if(timerm_add(request_get_post_timeout(rq), cgi_cb_post_timeout,
                &post, &al));

    for(; clen > 0; clen -= c)
    {
        c = io_read(post.client, buf,
                (size_t) U_MIN((ssize_t) sizeof(buf), clen));
        if(c <= 0 || cgi_write_post(pcgi_stdin, buf, (size_t) c))
            break;
    }
    if(clen > 0 && !post.timed_out)
        u_info("cgi: POST body not copied whole");

    timerm_del(al);
    al = NULL;

    nop_err_if(post.timed_out);

    return 0;
err:
    if(al)
        timerm_del(al);
    return ~0;
}

/* read the cgi's header (its first lines) into the response: "Status" sets
 * the status, a "Location" alone means 302. The response filter prints the
 * merged header before the body */
static int cgi_merge_header(request_t *rq, response_t *rs, io_t *cgi_in)
{
    header_t staged = { 0 }, *head;
    field_t *field, *old;
    codec_t *filter = NULL;
    const char *status;
    int code = 0;

    TAILQ_INIT(&staged.fields);
    dbg_err_if((head = response_get_header(rs)) == NULL);

    dbg_err_if(response_filter_create(rq, rs, NULL, &filter));
    dbg_err_if(io_codec_add_tail(response_io(rs), filter));
    filter = NULL; /* io_t owns it */

    /* Publish the script's fields only after the terminating blank line. */
    crit_err_if(header_load(&staged, cgi_in));
    if((field = header_get_field(&staged, "Status")) != NULL)
    {
        status = field_get_value(field);
        nop_err_if(header_count_field(&staged, "Status") != 1 || !status ||
                status[0] < '1' || status[0] > '5' ||
                status[1] < '0' || status[1] > '9' ||
                status[2] < '0' || status[2] > '9' ||
                (status[3] && status[3] != ' '));
        code = (status[0] - '0') * 100 + (status[1] - '0') * 10 + status[2] - '0';
        header_del_field(&staged, field);
        field_free(field);
    }
    while((field = TAILQ_FIRST(&staged.fields)) != NULL)
    {
        const char *name = field_get_name(field);
        header_del_field(&staged, field);
        if(!strcasecmp(name, "Transfer-Encoding"))
        {
            field_free(field);
            continue;
        }
        if(strcasecmp(name, "Set-Cookie") &&
                (old = header_get_field(head, name)) != NULL)
        {
            header_del_field(head, old);
            field_free(old);
        }
        header_add_field(head, field);
    }

    if(code)
        response_set_status(rs, code);
    else if(header_get_field(head, "Location"))
        response_set_status(rs, HTTP_STATUS_MOVED_TEMPORARILY);
    else
        response_set_status(rs, HTTP_STATUS_OK);

    return 0;
err:
    header_clear(&staged);
    if(filter)
        codec_free(filter);
    return ~0;
}

/* copy the rest of the cgi's output to the client (if nothing is left the
 * filter prints the header and an empty body when the codecs are flushed) */
static void cgi_relay(io_t *cgi_in, io_t *out)
{
    char buf[4096];
    ssize_t n;

    while((n = io_read(cgi_in, buf, sizeof(buf))) > 0)
    {
        if(io_write(out, buf, n) < 0)
            break;
    }
}

/* kill the cgi and what it started */
static void cgi_kill(pid_t child)
{
    (void) kill(-child, SIGKILL);
    (void) kill(child, SIGKILL);
}

/* a write to a client that stopped reading is still waited for (with
   send_timeout 0 nothing else ends it) after the cgi's timeout: close the
   connection, as it would be after the cut anyway */
static int cgi_cb_grace(talarm_t *al, void *arg)
{
    cgi_run_t *run = (cgi_run_t *) arg;

    u_unused_args(al);

    if(run->client)
        (void) io_close(run->client);

    return 0;
}

/* stop waiting on either pipe even if another process still holds it */
static int cgi_cb_timeout(talarm_t *al, void *arg)
{
    cgi_run_t *run = (cgi_run_t *) arg;

    u_unused_args(al);

    run->timed_out = 1;
    if(run->out)
        io_close(run->out);
    if(run->in_fd != -1)
    {
        close(run->in_fd);
        run->in_fd = -1;
    }
    /* output already relayed or buffered still goes to a client that reads
       it; one that does not is cut CGI_GRACE seconds later */
    if(run->client && run->grace == NULL)
        (void) timerm_add(CGI_GRACE, cgi_cb_grace, run, &run->grace);
    cgi_kill(run->child);
    warn("cgi killed after its timeout (pid %d)", (int) run->child);

    return 0;
}

/* reap the cgi once its output has ended. It may carry on running (with
 * its standard output closed), so the timeout alarm still runs meanwhile,
 * and kills it: wait in steps of up to 100 ms, starting with 1 ms, as a
 * script usually exits just after its output ends */
static void cgi_reap(cgi_run_t *run)
{
    int status, ms, step = 1;
    pid_t rc;

    while((rc = waitpid(run->child, &status, WNOHANG)) == 0 ||
            (rc < 0 && errno == EINTR))
    {
        ms = timerm_run();      /* cgi_cb_timeout() when it is due */
        if(ms < 0 || ms > step)
            ms = step;
        (void) poll(NULL, 0, ms);
        step = U_MIN(step * 2, 100);
    }

    if(rc == run->child && !run->timed_out && WIFEXITED(status) &&
            WEXITSTATUS(status))
        warn("cgi exited with [%d]", WEXITSTATUS(status));
}

/* reap the cgi; after an error it is killed first, as nobody reads its
 * output any more */
static void cgi_wait(pid_t child, int failed)
{
    int status;
    pid_t rc;

    if(failed)
        cgi_kill(child);

    while((rc = waitpid(child, &status, 0)) < 0 && errno == EINTR)
        ;

    if(rc == child && !failed &&
            WIFEXITED(status) && WEXITSTATUS(status))
        warn("cgi exited with [%d]", WEXITSTATUS(status));
}

static int cgi_serve(request_t *rq, response_t *rs)
{
    const char *fqn, *filename;
    io_t *cgi_in = NULL;
    int cgi_stdout = -1;
    pid_t child = -1;
    cgi_limits_t lim;
    cgi_run_t run = { -1, NULL, -1, NULL, NULL, 0 };
    talarm_t *al = NULL;

    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);
    dbg_err_if (response_io(rs) == NULL);

    /* if something goes wrong return a "bad request" */
    response_set_status(rs, HTTP_STATUS_BAD_REQUEST);

    /* script file name */
    fqn = request_get_resolved_filename(rq);
    crit_err_if(fqn == NULL || (filename = strrchr(fqn, '/')) == NULL);
    filename++;

    /* run the CGI and return its stdin and stdout descriptor */
    cgi_load_limits(request_get_http(rq), rq, &lim);
    cgi_check_limits(&lim);
    crit_err_if(cgi_exec(rq, rs, &lim, &child, &run.in_fd, &cgi_stdout));

    /* closing the pipe ends its read wait and preserves buffered output */
    crit_err_sif(io_fd_create(cgi_stdout, IO_FD_CLOSE | IO_FD_EOF_ON_CLOSE,
                &cgi_in));
    cgi_stdout = -1;

    /* killed when it runs too long (the alarm fires while its output or
       stdin is waited for) */
    run.child = child;
    run.out = cgi_in;
    if(lim.timeout > 0)
        dbg_err_if(timerm_add(lim.timeout, cgi_cb_timeout, &run, &al));

    /* by default disable caching */
    response_disable_caching(rs);

    /* the POSTed data, then EOF on the cgi's stdin (a relay cut short by
       post_timeout has closed it, and the client, already) */
    nop_err_if(cgi_send_post(rq, &run.in_fd));
    if(run.in_fd != -1)
        close(run.in_fd);
    run.in_fd = -1;

    /* header of cgis whose name start with nph- must not be parsed */
    if(!strncmp(filename, "nph-", 4))
    {
        response_set_status(rs, HTTP_STATUS_OK);
        response_close_connection(rs);
        response_set_header_sent(rs);
        run.client = response_io(rs);
        cgi_relay(cgi_in, run.client);
    } else if(cgi_merge_header(rq, rs, cgi_in)) {
        /* Do not relay a body after an invalid or incomplete CGI header. */
        response_set_status(rs, run.timed_out ? HTTP_STATUS_GATEWAY_TIMEOUT :
                HTTP_STATUS_BAD_GATEWAY);
    } else {
        run.client = response_io(rs);
        cgi_relay(cgi_in, run.client);
    }
    run.client = NULL;
    if(run.grace)
    {
        timerm_del(run.grace);
        run.grace = NULL;
    }

    io_free(cgi_in);
    run.out = NULL;

    /* the timeout still holds while the script runs on */
    if(al)
    {
        cgi_reap(&run);
        timerm_del(al);
    } else
        cgi_wait(child, 0);

    /* killed in the middle of its output, or after it while it ran on: the
       client must not take it for the whole of it (checked after the reap,
       which runs the alarm too) */
    if(run.timed_out)
    {
        /* and what is left to flush, after this returns, is bounded too
           (with send_timeout 0 a stalled client would hold the worker) */
        response_close_connection(rs);
        io_set_write_timeout(response_io(rs), CGI_GRACE);
    }

    return 0;
err:
    if(run.grace)
        timerm_del(run.grace);
    if(al)
        timerm_del(al);
    if(cgi_in)
        io_free(cgi_in);
    if(run.in_fd != -1)
        close(run.in_fd);
    if(cgi_stdout != -1)
        close(cgi_stdout);
    if(child > 0)
        cgi_wait(child, 1);
    return ~0;
}

static int cgi_init(void)
{
    return 0;
}

static void cgi_term(void)
{
    return;
}

supplier_t sup_cgi = {
    "cgi supplier",
    cgi_init,
    cgi_term,
    cgi_is_valid_uri,
    cgi_serve
};

