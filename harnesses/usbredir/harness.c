/*
 * usbredir protocol parser — libFuzzer harness
 *
 * Fuzzes usbredirparser by feeding arbitrary bytes as protocol messages.
 * The parser is the core of SPICE USB redirection — any crash here means
 * a potentially exploitable bug reachable from a guest VM.
 *
 * Build (from usbredir source root):
 *   cp /path/to/this/harness.c .
 *   autoreconf -i && ./configure --disable-shared
 *   make -j$(nproc)
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I usbredirparser \
 *       harness.c \
 *       usbredirparser/.libs/libusbredirparser-0.5.a \
 *       -o fuzz_usbredir
 *
 * FuzzPanel settings:
 *   Source        : https://gitlab.freedesktop.org/spice/usbredir.git
 *   Engine        : libFuzzer
 *   Build Command : autoreconf -i && ./configure --disable-shared && make -j$(nproc) && cp /root/fuzzpanel/harnesses/usbredir/harness.c . && clang -fsanitize=address,fuzzer -O1 -g -I usbredirparser harness.c usbredirparser/.libs/libusbredirparser-0.5.a -o fuzz_usbredir
 *   Target Binary : fuzz_usbredir
 *   Sanitizers    : address
 */

#include "usbredirparser.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ---------- fuzz data source wired to the read callback ---------- */
static const uint8_t *g_data;
static size_t         g_size;
static size_t         g_pos;

static int fuzz_read(void *priv, uint8_t *buf, int count) {
    if (g_pos >= g_size) return 0;
    size_t n = (size_t)count;
    if (n > g_size - g_pos) n = g_size - g_pos;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

/* Write callback must succeed so the parser can send replies */
static int fuzz_write(void *priv, uint8_t *buf, int count) {
    return count;
}

/* Log callback — suppress noise */
static void fuzz_log(void *priv, int level, const char *msg) {}

/* All protocol message callbacks are no-ops */
static void noop_reset(void *priv) {}
static void noop_connect(void *priv,
    struct usb_redir_connect_header *h) {}
static void noop_disconnect(void *priv,
    struct usb_redir_disconnect_header *h) {}
static void noop_interface_info(void *priv,
    struct usb_redir_interface_info_header *h) {}
static void noop_ep_info(void *priv,
    struct usb_redir_ep_info_header *h) {}
static void noop_control_packet(void *priv, uint64_t id,
    struct usb_redir_control_packet_header *h,
    uint8_t *data, int len) {}
static void noop_bulk_packet(void *priv, uint64_t id,
    struct usb_redir_bulk_packet_header *h,
    uint8_t *data, int len) {}
static void noop_iso_packet(void *priv, uint64_t id,
    struct usb_redir_iso_packet_header *h,
    uint8_t *data, int len) {}
static void noop_interrupt_packet(void *priv, uint64_t id,
    struct usb_redir_interrupt_packet_header *h,
    uint8_t *data, int len) {}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;   /* minimum header size */

    g_data = data;
    g_size = size;
    g_pos  = 0;

    uint32_t caps[USB_REDIR_CAPS_SIZE] = {0};
    caps[0] |= (1 << usb_redir_cap_connect_device_version)
             | (1 << usb_redir_cap_bulk_receiving)
             | (1 << usb_redir_cap_bulk_streams);

    struct usbredirparser *p = usbredirparser_create();
    if (!p) return 0;

    usbredirparser_init(p, USBREDIR_VERSION, caps, USB_REDIR_CAPS_SIZE,
        fuzz_log, fuzz_read, fuzz_write,
        NULL,                   /* hello         */
        noop_connect,
        noop_disconnect,
        noop_interface_info,
        noop_ep_info,
        noop_reset,
        NULL, NULL,             /* set_conf / get_conf */
        NULL,                   /* set_alt       */
        noop_iso_packet,
        noop_interrupt_packet,
        noop_control_packet,
        noop_bulk_packet,
        NULL, NULL, NULL,       /* iso/interrupt cancel */
        NULL,                   /* filter_reject  */
        NULL, NULL, NULL,       /* bulk receiving */
        usbredirparser_fl_usb_host);

    /* Pump the parser until it runs out of data */
    int r;
    do {
        r = usbredirparser_do_read(p);
    } while (r == usbredirparser_read_more && g_pos < g_size);

    usbredirparser_destroy(p);
    return 0;
}
