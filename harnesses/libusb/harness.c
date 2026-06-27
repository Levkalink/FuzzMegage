/*
 * libusb USB descriptor parser — libFuzzer harness
 *
 * Targets:
 *   - BOS (Binary device Object Store) descriptor parsing
 *   - SuperSpeed endpoint companion descriptor
 *   - USB 2.0 extension descriptor
 *   - Container ID descriptor
 *
 * Build (from libusb source root):
 *   cp /path/to/this/harness.c .
 *   ./autogen.sh && ./configure --disable-udev --disable-shared
 *   make -j$(nproc)
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I libusb \
 *       harness.c \
 *       libusb/.libs/libusb-1.0.a \
 *       -lpthread \
 *       -o fuzz_libusb_desc
 *
 * FuzzPanel settings:
 *   Source        : https://github.com/libusb/libusb.git
 *   Engine        : libFuzzer
 *   Build Command : ./autogen.sh && ./configure --disable-udev --disable-shared && make -j$(nproc) && cp /root/fuzzpanel/harnesses/libusb/harness.c . && clang -fsanitize=address,fuzzer -O1 -g -I libusb harness.c libusb/.libs/libusb-1.0.a -lpthread -o fuzz_libusb_desc
 *   Target Binary : fuzz_libusb_desc
 *   Sanitizers    : address
 */

#include "libusb.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    /* 1. SuperSpeed endpoint companion descriptor */
    {
        struct libusb_ss_endpoint_companion_descriptor *ep = NULL;
        libusb_parse_ss_endpoint_companion_descriptor(
            NULL, (const unsigned char *)data, (int)size, &ep);
        if (ep) libusb_free_ss_endpoint_companion_descriptor(ep);
    }

    /* 2. BOS descriptor (wraps SuperSpeed / USB2 extension / Container ID caps) */
    {
        struct libusb_bos_descriptor *bos = NULL;
        libusb_parse_bos_descriptor(
            NULL, (const unsigned char *)data, (int)size, &bos);
        if (bos) libusb_free_bos_descriptor(bos);
    }

    return 0;
}
