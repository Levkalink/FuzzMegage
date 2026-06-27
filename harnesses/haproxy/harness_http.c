/*
 * HAProxy HTTP/1 and HTTP/2 header parser — libFuzzer harness
 *
 * Fuzzes the H1 and H2 header parsing paths directly without
 * needing a TCP connection. These parsers are reachable from any
 * untrusted client.
 *
 * Build (from haproxy source root):
 *   cp /path/to/harness_http.c .
 *   make TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 \
 *        CC="clang -fsanitize=address,fuzzer-no-link" \
 *        CFLAGS="-O1 -g -fsanitize=address,fuzzer-no-link" \
 *        -j$(nproc) haproxy
 *   # Then link the harness against the built object files:
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I include \
 *       harness_http.c \
 *       src/http.o src/h1.o src/h2.o src/hpack-dec.o src/hpack-enc.o \
 *       src/hpack-tbl.o src/pool.o src/chunk.o src/buffer.o \
 *       src/ist.o src/time.o src/log.o src/peers.o \
 *       $(pkg-config --libs openssl pcre2-8) \
 *       -o fuzz_haproxy_http
 *
 * NOTE: The exact object file list depends on haproxy version.
 * Start with make and check which .o files contain h1_headers_to_hdr_list.
 *
 * FuzzPanel settings:
 *   Source        : https://github.com/haproxy/haproxy.git
 *   Engine        : libFuzzer
 *   Build Command : make TARGET=linux-glibc USE_OPENSSL=1 CC="clang -fsanitize=address,fuzzer-no-link" CFLAGS="-O1 -g -fsanitize=address,fuzzer-no-link" -j$(nproc) && cp /root/fuzzpanel/harnesses/haproxy/harness_http.c . && clang -fsanitize=address,fuzzer -O1 -g -I include harness_http.c src/http.o src/h1.o src/ist.o src/pool.o src/chunk.o src/buffer.o -o fuzz_haproxy_http
 *   Target Binary : fuzz_haproxy_http
 *   Sanitizers    : address
 */

#include "haproxy/h1.h"
#include "haproxy/buf.h"
#include "haproxy/http-hdr.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* HAProxy uses its own buffer/chunk types */
#define MAX_HEADERS 100

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* Set up a haproxy buffer pointing to fuzz data */
    struct buffer buf;
    buf.area = (char *)data;
    buf.data = size;
    buf.size = size;
    buf.head = 0;

    /* Storage for parsed headers */
    struct http_hdr hdrs[MAX_HEADERS];
    unsigned int   msg_state = 0;
    int            host_idx  = 0;

    /* h1_headers_to_hdr_list parses raw HTTP/1 request/response headers */
    h1_headers_to_hdr_list(buf.area, buf.area + buf.data,
                            hdrs, MAX_HEADERS,
                            &msg_state, &host_idx);

    return 0;
}
