/*
 * llhttp HTTP parser — libFuzzer harness
 *
 * Build (run from repo root after cloning llhttp):
 *   cp /path/to/this/harness.c .
 *   npm install && npm run build          # generates src/llhttp/*.c
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I build/c/include \
 *       harness.c \
 *       build/c/llhttp.c \
 *       -o fuzz_llhttp
 *
 * FuzzPanel settings:
 *   Engine        : libFuzzer
 *   Build Command : npm install && npm run build && clang -fsanitize=address,fuzzer -O1 -g -I build/c/include harness.c build/c/llhttp.c -o fuzz_llhttp
 *   Target Binary : fuzz_llhttp
 *   Sanitizers    : address
 *
 * Alternatively with pre-built system llhttp:
 *   clang -fsanitize=address,fuzzer -O1 -g harness.c -lllhttp -o fuzz_llhttp
 */

#include "llhttp.h"
#include <stdint.h>
#include <stddef.h>

/* All callbacks are no-ops — we only care about crashes */
static int noop_cb(llhttp_t *p) { return 0; }
static int noop_data_cb(llhttp_t *p, const char *at, size_t len) { return 0; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    llhttp_t parser;
    llhttp_settings_t settings;

    llhttp_settings_init(&settings);
    settings.on_url              = noop_data_cb;
    settings.on_status           = noop_data_cb;
    settings.on_method           = noop_data_cb;
    settings.on_header_field     = noop_data_cb;
    settings.on_header_value     = noop_data_cb;
    settings.on_body             = noop_data_cb;
    settings.on_message_begin    = noop_cb;
    settings.on_message_complete = noop_cb;
    settings.on_headers_complete = noop_cb;

    /* Fuzz both request and response parsing */
    llhttp_init(&parser, HTTP_BOTH, &settings);
    llhttp_execute(&parser, (const char *)data, size);

    return 0;
}
