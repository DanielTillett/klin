# Copyright (c) 2026 Daniel Tillett. Part of Klin; see the LICENSE file.
# Build LibU (https://github.com/koanlogic/libu) from the pinned checkout as
# the static library target 'libu', replacing LibU's MaKL configure/make.
#
# Inputs:  LIBU_SOURCE_DIR (checkout root), LIBU_ENABLE_SCTP (option)
# Outputs: target 'libu', with the generated u/libu_conf.h on its include path

include(CheckCSourceCompiles)
include(CheckIncludeFiles)
include(CheckStructHasMember)
include(CheckSymbolExists)

if(NOT EXISTS "${LIBU_SOURCE_DIR}/srcs/toolbox/memory.c")
    message(FATAL_ERROR
        "LibU sources not found in '${LIBU_SOURCE_DIR}'. Run "
        "'python3 build/build.py' once to fetch the pinned dependencies, or "
        "set -DLIBU_SOURCE_DIR=<path to a LibU checkout>.")
endif()

file(READ "${LIBU_SOURCE_DIR}/VERSION" LIBU_VERSION)
string(STRIP "${LIBU_VERSION}" LIBU_VERSION)
string(REGEX MATCH "^([0-9]+)\\.([0-9]+)\\.([0-9]+)" _ "${LIBU_VERSION}")
set(LIBU_VERSION_MAJOR ${CMAKE_MATCH_1})
set(LIBU_VERSION_MINOR ${CMAKE_MATCH_2})
set(LIBU_VERSION_TEENY ${CMAKE_MATCH_3})

# platform
if(WIN32)
    set(OS_WIN 1)
    set(LIBU_PATH_SEPARATOR 0x5c)
    set(RB_INHIBIT_MMAP 1)
else()
    set(OS_UNIX 1)
    set(LIBU_PATH_SEPARATOR "'/'")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(OS_LINUX 1)
elseif(APPLE)
    set(OS_DARWIN 1)
endif()

# Checks run with the same feature macros LibU is compiled with.
set(_libu_defs "")
if(OS_LINUX)
    list(APPEND _libu_defs -D_GNU_SOURCE)
endif()
set(CMAKE_REQUIRED_DEFINITIONS ${_libu_defs})
set(CMAKE_REQUIRED_QUIET ON)

# libu_check_type(<var> <type> [headers...]): <var> is set if <type> exists.
function(libu_check_type var type)
    set(_src "")
    foreach(_h IN LISTS ARGN)
        string(APPEND _src "#include <${_h}>\n")
    endforeach()
    string(APPEND _src "int main(void) { ${type} *v = 0; (void) v; return (int) sizeof(${type}); }\n")
    check_c_source_compiles("${_src}" ${var})
endfunction()

libu_check_type(HAVE_LONG_DOUBLE "long double")
libu_check_type(HAVE_LONG_LONG "long long")
libu_check_type(HAVE_INTMAX_T "intmax_t" stdint.h)
libu_check_type(HAVE__BOOL "_Bool" stdbool.h)
libu_check_type(HAVE_FLOAT__COMPLEX "float _Complex" complex.h)
libu_check_type(HAVE_DOUBLE__COMPLEX "double _Complex" complex.h)
libu_check_type(HAVE_LONG_DOUBLE__COMPLEX "long double _Complex" complex.h)
libu_check_type(HAVE_PID_T "pid_t" sys/types.h)
libu_check_type(HAVE_SSIZE_T "ssize_t" sys/types.h)
libu_check_type(HAVE_SOCKLEN_T "socklen_t" sys/types.h sys/socket.h)
libu_check_type(HAVE_IN_ADDR_T "in_addr_t" sys/types.h netinet/in.h)
libu_check_type(HAVE_STRUCT_RUSAGE "struct rusage" sys/types.h sys/resource.h)

check_symbol_exists(TCP_NODELAY "sys/types.h;netinet/tcp.h" HAVE_TCP_NODELAY)
check_symbol_exists(INET_ADDRSTRLEN "netinet/in.h" HAVE_INET_ADDRSTRLEN)
check_symbol_exists(SO_BROADCAST "sys/socket.h" HAVE_SO_BROADCAST)
check_symbol_exists(MAP_FIXED "sys/mman.h" HAVE_MAP_FIXED)

foreach(_f
        "daemon|stdlib.h;unistd.h"
        "setsockopt|sys/types.h;sys/socket.h"
        "getsockopt|sys/types.h;sys/socket.h"
        "getpid|unistd.h"
        "link|unistd.h"
        "unlink|unistd.h"
        "sleep|unistd.h"
        "mkstemps|stdlib.h;unistd.h"
        "setenv|stdlib.h"
        "mmap|sys/types.h;sys/mman.h"
        "fcntl|fcntl.h"
        "sysconf|unistd.h"
        "getpagesize|unistd.h"
        "fnmatch|fnmatch.h"
        "strtok_r|string.h"
        "strsep|string.h"
        "strlcpy|string.h"
        "strlcat|string.h"
        "strtod|stdlib.h"
        "gettimeofday|sys/time.h"
        "timegm|time.h"
        "syslog|syslog.h"
        "vsyslog|syslog.h"
        "strtoumax|inttypes.h"
        "getaddrinfo|sys/types.h;sys/socket.h;netdb.h"
        "uname|sys/utsname.h"
        "fork|unistd.h"
        "wait3|sys/types.h;sys/time.h;sys/resource.h;sys/wait.h"
        "wait|sys/wait.h"
        "sigaction|signal.h"
        "setitimer|sys/time.h"
        "isfinite|math.h")
    string(REPLACE "|" ";" _parts "${_f}")
    list(POP_FRONT _parts _name)
    string(TOUPPER "HAVE_${_name}" _var)
    check_symbol_exists(${_name} "${_parts}" ${_var})
endforeach()

check_include_files("complex.h" HAVE_COMPLEX)
check_include_files("unistd.h" HAVE_UNISTD)
check_include_files("stdlib.h" HAVE_STDLIB)
check_include_files("paths.h" HAVE_PATHS)
check_include_files("sys/types.h;sys/uio.h" HAVE_SYSUIO)
check_include_files("strings.h" HAVE_STRINGS)
check_include_files("sys/types.h;sys/socket.h" HAVE_SYS_SOCKET)
check_include_files("sys/types.h;netinet/in.h" HAVE_NETINET_IN)
check_include_files("sys/types.h;netinet/tcp.h" HAVE_NETINET_TCP)

check_struct_has_member("struct tm" tm_zone "time.h" HAVE_TMZONE)
check_c_source_compiles("#include <unistd.h>\nint main(void) { return optarg != 0; }" HAVE_OPTARG)
check_c_source_compiles("#include <unistd.h>\nint main(void) { return optind; }" HAVE_OPTIND)
check_c_source_compiles("static inline int f(void) { return 0; }\nint main(void) { return f(); }" HAVE_INLINE)

# networking
if(NOT OS_WIN)
    libu_check_type(HAVE_STRUCT_SOCKADDR_IN "struct sockaddr_in"
        sys/types.h sys/socket.h netinet/in.h)
    if(NOT HAVE_STRUCT_SOCKADDR_IN)
        message(FATAL_ERROR "LibU requires struct sockaddr_in")
    endif()
endif()
libu_check_type(HAVE_STRUCT_SOCKADDR_IN6 "struct sockaddr_in6"
    sys/types.h sys/socket.h netinet/in.h)
if(NOT HAVE_STRUCT_SOCKADDR_IN6)
    set(NO_IPV6 1)
endif()
libu_check_type(HAVE_STRUCT_SOCKADDR_UN "struct sockaddr_un"
    sys/types.h sys/socket.h netinet/in.h sys/un.h)
if(NOT HAVE_STRUCT_SOCKADDR_UN)
    set(NO_UNIXSOCK 1)
endif()
# SCTP is off unless requested: it also needs the SCTP library at link time.
if(LIBU_ENABLE_SCTP)
    check_include_files("sys/types.h;netinet/sctp.h" HAVE_NETINET_SCTP)
endif()
if(NOT HAVE_NETINET_SCTP)
    set(NO_SCTP 1)
endif()

unset(CMAKE_REQUIRED_DEFINITIONS)
unset(CMAKE_REQUIRED_QUIET)

set(LIBU_GENERATED_INCLUDE_DIR "${CMAKE_BINARY_DIR}/libu/include")
configure_file("${CMAKE_CURRENT_LIST_DIR}/libu_conf.h.in"
    "${LIBU_GENERATED_INCLUDE_DIR}/u/libu_conf.h")

# LibU's makefiles symlink include/u/{toolbox,missing} inside the checkout.
# Copy the headers into that layout in the build tree instead, which leaves
# the checkout untouched and works where symlinks are unavailable.
file(GLOB_RECURSE _libu_headers CONFIGURE_DEPENDS
    RELATIVE "${LIBU_SOURCE_DIR}/include" "${LIBU_SOURCE_DIR}/include/*.h")
foreach(_h IN LISTS _libu_headers)
    if(_h STREQUAL "u/libu_conf.h")
        continue()  # stale output of a legacy in-place configure
    endif()
    set(_dests "${_h}")
    if(_h MATCHES "^(toolbox|missing)/")
        list(APPEND _dests "u/${_h}")
    endif()
    foreach(_d IN LISTS _dests)
        configure_file("${LIBU_SOURCE_DIR}/include/${_h}"
            "${LIBU_GENERATED_INCLUDE_DIR}/${_d}" COPYONLY)
    endforeach()
endforeach()

# Modules used by Klin and their LibU dependencies (uri.c uses lexer.c).
set(_libu_srcs
    toolbox/memory.c toolbox/misc.c toolbox/str.c toolbox/buf.c
    toolbox/log.c toolbox/lexer.c toolbox/hmap.c
    toolbox/config.c toolbox/config_fs.c toolbox/net.c
    toolbox/uri.c toolbox/fs.c toolbox/b64.c toolbox/pwd.c toolbox/list.c)
# replacements for functions the platform lacks
foreach(_m vsyslog syslog strtok_r unlink getpid strsep
        strlcpy strlcat gettimeofday daemon setenv)
    string(TOUPPER "HAVE_${_m}" _var)
    # Windows has no fork(2): nothing calls daemon(3) there, and LibU's
    # stand-in does not compile (it misses its own headers)
    if(OS_WIN AND _m STREQUAL "daemon")
        continue()
    endif()
    if(NOT ${_var})
        list(APPEND _libu_srcs missing/${_m}.c)
    endif()
endforeach()
list(TRANSFORM _libu_srcs PREPEND "${LIBU_SOURCE_DIR}/srcs/")

if(NOT HAVE_FNMATCH)
    list(APPEND _libu_srcs "${CMAKE_CURRENT_LIST_DIR}/libu_fnmatch.c")
endif()

# Count literal, non-overlapping matches exactly as string(REPLACE) does.
# C fragments can contain semicolons, brackets and regex metacharacters.
function(libu_patch_exact var expected_count from to desc)
    string(LENGTH "${from}" width)
    if(width EQUAL 0)
        message(FATAL_ERROR "Empty LibU patch anchor: ${desc}")
    endif()
    string(LENGTH "${${var}}" before)
    string(REPLACE "${from}" "" stripped "${${var}}")
    string(LENGTH "${stripped}" after)
    math(EXPR count "(${before} - ${after}) / ${width}")
    if(NOT count EQUAL expected_count)
        message(FATAL_ERROR "LibU ${_libu_input}: ${desc} expected ${expected_count} "
            "match(es), found ${count}. Review cmake/LibU.cmake for upstream changes.")
    endif()
    string(REPLACE "${from}" "${to}" patched "${${var}}")
    set(${var} "${patched}" PARENT_SCOPE)
endfunction()

# Patch only the build-tree copies. Track the originals for reconfiguration
# and preserve each output's timestamp when the patched content is unchanged.
function(libu_patch_begin path)
    set(input "${LIBU_SOURCE_DIR}/srcs/${path}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
    file(READ "${input}" code)
    set(_libu_input "${input}" PARENT_SCOPE)
    set(_code "${code}" PARENT_SCOPE)
endfunction()

function(libu_patch_end)
    get_filename_component(name "${_libu_input}" NAME)
    set(output "${CMAKE_BINARY_DIR}/libu/${name}")
    list(FIND _libu_srcs "${_libu_input}" index)
    if(index EQUAL -1)
        message(FATAL_ERROR "LibU patch target missing from source list: ${_libu_input}")
    endif()
    file(WRITE "${output}.new" "${_code}")
    configure_file("${output}.new" "${output}" COPYONLY)
    list(REMOVE_AT _libu_srcs ${index})
    list(INSERT _libu_srcs ${index} "${output}")
    set(_libu_srcs "${_libu_srcs}" PARENT_SCOPE)
endfunction()

# A stale EINVAL made u_atol() and u_atoumax() reject "0" (e.g. macOS
# worker_max_procs 0 silently kept its default).
libu_patch_begin(toolbox/misc.c)
foreach(_call "tmp = strtol(nptr, &endptr, 10);"
        "tmp = strtoumax(nptr, (char **) NULL, 10);")
    libu_patch_exact(_code 1 "\n    ${_call}" "\n    errno = 0;\n    ${_call}"
        "clear errno before ${_call}")
endforeach()
libu_patch_end()

# Reject a key with no value unless a group opens on the next line.
libu_patch_begin(toolbox/config.c)
# strchr on a const string also returns const with newer C libraries.
libu_patch_exact(_code 1 "char *first_key = NULL, *p;" "char *first_key = NULL;\n    const char *p;"
    "preserve the subkey's const qualifier")
libu_patch_exact(_code 1 "char *p, *child_key;" "const char *p;\n    char *child_key;"
    "preserve the key's const qualifier")
set(_libu_dangling "if(u_string_len(lastkey))\n            crit_err(\"config error \
[line %d]: '%s' has no value (nor a { on the next line)\", lineno, \
u_string_c(lastkey));\n")
libu_patch_exact(_code 1 "\n        /* find the end of the key string */"
    "\n        ${_libu_dangling}\n        /* find the end of the key string */"
    "reject a missing value before the next key")
set(_cleanup "\n    u_string_free(lastkey);\n    u_string_free(value);\n    u_string_free(key);")
libu_patch_exact(_code 1 "${_cleanup}" "\n    ${_libu_dangling}${_cleanup}"
    "reject a missing value at end of group or file")

# Preserve a final line without a newline and every byte of long lines.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_LIST_DIR}/libu_cs_getline.c")
file(READ "${CMAKE_CURRENT_LIST_DIR}/libu_cs_getline.c" _libu_getline)
libu_patch_exact(_code 1 [=[
static int cs_getline (u_config_gets_t cb, void *arg, u_string_t *ln)
{
    enum { BUFSZ = 1024 };
    char buf[BUFSZ], *p = NULL;
    ssize_t len;

    u_string_clear(ln);

    while((p = cb(arg, buf, BUFSZ)) != NULL)
    {
        len = strlen(buf);
        if(len == 0)
            break; /* empty line */
        dbg_err_if(u_string_append(ln, buf, --len));
        if(!u_isnl(buf[len]))
            continue; /* line's longer the bufsz (or eof);get next line chunk */
        else
            break;
    }

    nop_err_if(p == NULL); /* eof */

    return 0;
err:
    return ~0;
}

]=] "${_libu_getline}" "replace cs_getline()")

# The driver knows whether an optional include can be opened. An include
# that opens but fails to parse must still stop the load.
libu_patch_exact(_code 1 [=[
    crit_err_ifm (drv->open(p, &arg),
        "unable to access input file: %s", p);]=] [=[
    if(drv->open(p, &arg))
    {
        u_warn("unable to access input file: %s", p);
        return 1;
    }]=] "distinguish a missing include from a parse error")
libu_patch_exact(_code 1
    "dbg_if(u_config_include(c, drv, subkey, overwrite));"
    "dbg_err_if(u_config_include(c, drv, subkey, overwrite) == ~0);"
    "propagate optional include parse errors")
libu_patch_end()

libu_patch_begin(toolbox/str.c)
libu_patch_exact(_code 1 "#include <stdlib.h>" "#include <stdlib.h>\n#include <stdint.h>"
    "include SIZE_MAX")
libu_patch_exact(_code 1 "    size_t shift_cnt;   /* (internal) used by the realloc algorithm */\n"
    "" "remove obsolete string shift counter")
libu_patch_exact(_code 1 "    s->shift_cnt = 0;\n" "" "remove shift counter initialization")
libu_patch_exact(_code 1 "    nop_return_if (size <= s->data_sz, 0);"
    "    dbg_return_if (size == SIZE_MAX, ~0);\n    nop_return_if (size <= s->data_sz, 0);"
    "leave room for the string terminator")
libu_patch_exact(_code 1 "    if (s->data_len + len + 1 > s->data_sz)"
    "    dbg_err_if (len >= SIZE_MAX - s->data_len);\n    if (s->data_len + len + 1 > s->data_sz)"
    "bound the appended string length")
libu_patch_exact(_code 1 [=[
        nsz = s->data_sz;
        while (nsz <= min)
            nsz += (BLOCK_SIZE << s->shift_cnt++);]=] [=[
        nsz = U_MAX((size_t) BLOCK_SIZE, s->data_sz);
        while (nsz < min)
            nsz = nsz > SIZE_MAX / 2 ? min : nsz * 2;]=] "double string capacity safely")
libu_patch_exact(_code 1 "    sz = vsnprintf(s->data + s->data_len, avail, fmt, apcpy);"
    "    int rc = vsnprintf(s->data + s->data_len, avail, fmt, apcpy);"
    "retain signed string formatting result")
libu_patch_exact(_code 1 "    va_end(apcpy);" [=[
    va_end(apcpy);
    dbg_err_if (rc < 0);
    sz = (size_t) rc;]=] "reject string formatting errors")
libu_patch_exact(_code 1 "        dbg_err_if (u_string_reserve(s, s->data_sz + s->data_len + 2 * sz + 1));" [=[
        dbg_err_if (s->data_sz >= SIZE_MAX - s->data_len ||
                sz > (SIZE_MAX - s->data_sz - s->data_len - 1) / 2);
        dbg_err_if (u_string_reserve(s, s->data_sz + s->data_len + 2 * sz + 1));]=]
    "bound formatted string growth")
libu_patch_end()

libu_patch_begin(toolbox/buf.c)
libu_patch_exact(_code 1 "#include <stdio.h>" "#include <stdio.h>\n#include <stdint.h>"
    "include SIZE_MAX")
libu_patch_exact(_code 1 "    nop_return_if (size <= ubuf->size, 0);"
    "    dbg_err_if (size == SIZE_MAX);\n    nop_return_if (size <= ubuf->size, 0);"
    "leave room for the buffer terminator")
libu_patch_exact(_code 1 "        /* buffer too small, resize generously */" [=[
        dbg_err_if (ubuf->size > SIZE_MAX - ubuf->len ||
                size > (SIZE_MAX - ubuf->size - ubuf->len) / 2);]=] "bound buffer growth")
# A new buffer has no allocation, so avoid even adding zero to its NULL data.
libu_patch_exact(_code 1 "    dbg_err_if ((sz = vsnprintf(ubuf->data + ubuf->len, avail, fmt, ap)) <= 0);" [=[
    int rc = vsnprintf(avail ? ubuf->data + ubuf->len : NULL, avail, fmt, ap);
    dbg_err_if (rc < 0);
    sz = (size_t) rc;]=] "reject buffer formatting errors")
libu_patch_exact(_code 1 "        dbg_err_if (u_buf_reserve(ubuf, ubuf->len + U_MIN(128, sz + 1)));" [=[
        dbg_err_if (sz == SIZE_MAX);
        size_t extra = U_MAX((size_t) 128, sz + 1);
        dbg_err_if (extra > SIZE_MAX - ubuf->len);
        dbg_err_if (u_buf_reserve(ubuf, ubuf->len + extra));]=]
    "reserve the entire formatted result before retrying")
libu_patch_exact(_code 1 [=[
    dbg_err_sif (stat(filename, &st) == -1);

    /* clear the current data */
    dbg_err_if (u_buf_clear(ubuf));

    /* be sure to have a big enough buffer */
    dbg_err_if (u_buf_reserve(ubuf, st.st_size));

    dbg_err_sifm ((fp = fopen(filename, "r")) == NULL, "%s", filename);

    /* fill the buffer with the whole file content */
    dbg_err_if (fread(ubuf->data, st.st_size, 1, fp) != 1);
    ubuf->len = st.st_size;]=] [=[
    dbg_err_sifm ((fp = fopen(filename, "rb")) == NULL, "%s", filename);
    dbg_err_sif (fstat(fileno(fp), &st) == -1);
    dbg_err_if (!S_ISREG(st.st_mode) || st.st_size < 0);

    /* clear the current data */
    dbg_err_if (u_buf_clear(ubuf));

    /* be sure to have a big enough buffer */
    dbg_err_if (u_buf_reserve(ubuf, (size_t) st.st_size));

    /* fill the buffer with the whole file content */
    if (st.st_size > 0)
        dbg_err_if (fread(ubuf->data, (size_t) st.st_size, 1, fp) != 1);
    ubuf->len = (size_t) st.st_size;]=] "avoid stat/fopen TOCTOU in u_buf_load")
libu_patch_end()

libu_patch_begin(toolbox/log.c)
libu_patch_exact(_code 1 "        if(vsnprintf(buf, U_MAX_LOG_LENGTH, fmt, ap) > U_MAX_LOG_LENGTH)" [=[
        buf[0] = '\0';
        int rc = vsnprintf(buf, U_MAX_LOG_LENGTH, fmt, ap);
        if(rc < 0 || rc >= U_MAX_LOG_LENGTH)]=] "reject failed or truncated hook messages")
libu_patch_exact(_code 1 "    rc = vsnprintf(msg, U_MAX_LOG_LENGTH, fmt, ap);" [=[
    msg[0] = '\0';
    rc = vsnprintf(msg, U_MAX_LOG_LENGTH, fmt, ap);]=] "initialize the log message")
libu_patch_exact(_code 1 "if(rc >= U_MAX_LOG_LENGTH)" "if(rc < 0 || rc >= U_MAX_LOG_LENGTH)"
    "reject failed or truncated log messages")
libu_patch_end()

if(OS_WIN AND NOT HAVE_VSYSLOG)
    libu_patch_begin(missing/vsyslog.c)
    # A partial open must leave the next call free to retry both files.
    libu_patch_exact(_code 1 "            exit(1);" [=[
        {
            if(df) fclose(df);
            if(lock) fclose(lock);
            df = lock = NULL;
            return;
        }]=] "continue after a log file open failure")
    libu_patch_exact(_code 1 "    vsnprintf(buf, BUFSZ, fmt, ap);" [=[
    if(vsnprintf(buf, BUFSZ, fmt, ap) < 0)
        return;]=] "discard a failed log format")
    libu_patch_exact(_code 1 [=[
        _locking(fileno(lock), _LK_NBLCK, 1) == EACCES && i < 10; ++i)
        Sleep(100);]=] [=[
        i < 10 && _locking(fileno(lock), _LK_NBLCK, 1) == -1; ++i)
    {
        if(errno != EACCES)
            return;
        Sleep(100);
    }]=] "retry only lock contention and never write without the lock")
    libu_patch_end()
endif()

libu_patch_begin(toolbox/b64.c)
libu_patch_exact(_code 1 "if (out_sz >= 4)" "if (out_sz > 4)"
    "reserve the encoded string terminator")
libu_patch_exact(_code 1 [=[
    /* Possibly NUL-terminate out string. */
    if (out_sz)
        *pout = '\0';]=] [=[    *pout = '\0';]=] "terminate every successful encoding")
libu_patch_exact(_code 1 "size_t i, len, pad, tot_sz = *out_sz;" "size_t i, len, pad, tot_sz;"
    "defer reading the decoded size")
libu_patch_exact(_code 1 "    dbg_return_if (out_sz == NULL, ~0);"
    "    dbg_return_if (out_sz == NULL, ~0);\n    tot_sz = *out_sz;"
    "read the decoded size only after validation")
libu_patch_exact(_code 1 "return D[c];"
    "return (unsigned char) c < 128 && D[(unsigned char) c];" "reject non-ASCII base64")
libu_patch_exact(_code 1 "return (D[c] - 1);"
    "return c == '=' ? 0 : D[(unsigned char) c] - 1;" "zero padded sextets")
libu_patch_exact(_code 1 "else if (!is_base64(buf[i]))" "else if (pad || !is_base64(buf[i]))"
    "reject data after padding")
libu_patch_exact(_code 1 "            size_t nlen = 3 - pad;" [=[
            uint8_t tmp[3];
            if (len != 4 || pad > 2 || (pad && in_sz))
                return ~0;
            size_t nlen = 3 - pad;]=] "require complete quanta and valid final padding")
libu_patch_exact(_code 1 "                chunk_decode(buf, pout);" [=[
                chunk_decode(buf, tmp);
                memcpy(pout, tmp, nlen);]=] "write only the decoded bytes")
libu_patch_end()

libu_patch_begin(toolbox/uri.c)
libu_patch_exact(_code 1 "    (void) u_lexer_get_match(l, u->scheme);" [=[
    dbg_err_if (u_lexer_get_match(l, u->scheme) == NULL || !u->scheme[0]);]=]
    "require a nonempty scheme before trimming")
libu_patch_exact(_code 1 "    (void) u_lexer_get_match(l, match);"
    "    dbg_return_if (u_lexer_get_match(l, match) == NULL, ~0);"
    "reject an oversized URI component")
# The pinned source already checks mlen before match[mlen - 1] after
# trimming the delimiter. Guard the first decrement as well.
libu_patch_exact(_code 1 "    if (!u_lexer_eot(l))\n        --mlen;"
    "    if (mlen > 0 && !u_lexer_eot(l))\n        --mlen;" "avoid trimming an empty match")
foreach(_field port host userinfo user pwd query)
    libu_patch_exact(_code 1 "(void) u_uri_adjust_greedy_match(l, u->${_field});"
        "dbg_err_if (u_uri_adjust_greedy_match(l, u->${_field}));"
        "propagate a failed ${_field} match")
endforeach()
libu_patch_exact(_code 2 "(void) u_uri_adjust_greedy_match(l, u->path);"
    "dbg_err_if (u_uri_adjust_greedy_match(l, u->path));" "propagate a failed path match")
libu_patch_exact(_code 1 "(void) u_lexer_get_match(l, u->fragment);"
    "dbg_err_if (u_lexer_get_match(l, u->fragment) == NULL);" "reject an oversized fragment")
libu_patch_exact(_code 1 "isalpha((int) c)" "isalpha((unsigned char) c)" "scheme byte")
libu_patch_exact(_code 3 "isalnum((int) c)" "isalnum((unsigned char) c)" "alphanumeric URI bytes")
libu_patch_exact(_code 1 "isdigit(u_lexer_peek(l))" "isdigit((unsigned char) u_lexer_peek(l))"
    "first IPv4 byte")
libu_patch_exact(_code 1 "isdigit(c)" "isdigit((unsigned char) c)" "IPv4 byte")
libu_patch_exact(_code 1 "if (u_lexer_peek(l) != '%')" "if ((c = u_lexer_peek(l)) != '%')"
    "initialize the byte reported on a percent-encoding error")
libu_patch_exact(_code 1 "isxdigit((int) c)" "isxdigit((unsigned char) c)" "percent-encoded byte")
libu_patch_end()

libu_patch_begin(toolbox/lexer.c)
libu_patch_exact(_code 1 "isspace((int) l->s[l->pos])" "isspace((unsigned char) l->s[l->pos])"
    "whitespace byte")
libu_patch_end()

libu_patch_begin(toolbox/hmap.c)
foreach(_member key val)
    libu_patch_exact(_code 2 "memcpy(&obj->${_member}, &${_member}, sizeof(void **));"
        "memcpy(&obj->${_member}, &${_member}, sizeof(obj->${_member}));"
        "copy the actual size of the ${_member} pointer")
endforeach()
libu_patch_exact(_code 2 "u_dbg(u_string_c(s));" [=[u_dbg("%s", u_string_c(s));]=]
    "log map contents as data")
libu_patch_exact(_code 1 "    dbg_err_if (o == NULL);\n    LIST_REMOVE(o, next);" [=[
    dbg_err_if (o == NULL);
    if (o->pqe != NULL)
        dbg_err_if (__queue_del(hmap, o));
    LIST_REMOVE(o, next);]=] "unlink a deleted entry from its policy queue")
# Both eviction paths call u_hmap_del(), which now owns queue removal.
foreach(_end first last)
    libu_patch_exact(_code 1
        "    TAILQ_REMOVE(&hmap->pcy.queue, ${_end}, next);\n    __q_o_free(${_end});\n"
        "" "avoid removing the ${_end} queue entry twice")
endforeach()
libu_patch_exact(_code 1 "    /* free the policy queue */"
    "    hmap->sz = 0;\n\n    /* free the policy queue */" "reset the cleared map size")
# Only maps without a policy resize. The empty queue's tail points into
# its own head, so rebase it after copying and before freeing newmap.
libu_patch_exact(_code 1 "    memcpy(hmap, newmap, sizeof(u_hmap_t));"
    "    memcpy(hmap, newmap, sizeof(u_hmap_t));\n    TAILQ_INIT(&hmap->pcy.queue);"
    "rebase the empty policy queue after resize")
libu_patch_exact(_code 1 "err:\n    *opts = NULL;" "err:\n    if (opts) *opts = NULL;"
    "handle a NULL map options output")
libu_patch_exact(_code 2 [=[
        enum { MAX_INT = 20 };
        char h[MAX_INT];

        u_snprintf(h, MAX_INT, "%u", hash);]=] [=[
        enum { MAX_INT = 32 };
        char h[MAX_INT];

        u_snprintf(h, MAX_INT, "%zu", hash);]=] "format size_t hash with %zu")
libu_patch_end()

libu_patch_begin(toolbox/list.c)
libu_patch_exact(_code 1 "        u_free(item);\n    }\n\n    return 0;"
    "        u_free(item);\n    }\n    list->count = 0;\n\n    return 0;"
    "reset the cleared list count")
libu_patch_exact(_code 1 [=[
    item = *it;

    if(it && item)
        *it = TAILQ_NEXT(item, np);
    else if(it)
        *it = NULL;

    if(item)
        return item->ptr;

    return NULL;]=] [=[
    item = *it;
    *it = TAILQ_NEXT(item, np);

    return item->ptr;]=] "remove redundant NULL checks in u_list_next")
libu_patch_end()

add_library(libu STATIC ${_libu_srcs})
set_target_properties(libu PROPERTIES OUTPUT_NAME u)
target_include_directories(libu PUBLIC "${LIBU_GENERATED_INCLUDE_DIR}")
target_compile_definitions(libu PUBLIC HAVE_CONF_H)
target_compile_definitions(libu PRIVATE ${_libu_defs})
# LibU's u/missing.h leaves out the setenv(3) stand-in it compiles where the
# system has none (MinGW): declare it for LibU's own sources
if(OS_WIN AND NOT HAVE_SETENV AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(libu PRIVATE "SHELL:-include u/missing/setenv.h")
endif()
if(LIBU_DEBUG)
    target_compile_definitions(libu PRIVATE DEBUG)
endif()
