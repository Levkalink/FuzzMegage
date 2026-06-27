/*
 * OpenLDAP BER/DER parser — libFuzzer harness
 *
 * LDAP protocol uses ASN.1 Basic Encoding Rules (BER).
 * This harness feeds arbitrary bytes into the BER decoder — any crash
 * means potential remote exploitation via crafted LDAP messages.
 *
 * Targets:
 *   - ber_get_next()     — reads a complete BER PDU (tag + length + value)
 *   - ber_skip_tag()     — skips type-length, reads raw value
 *   - ber_scanf()        — structured BER read (like sscanf for BER)
 *   - ber_peek_tag()     — lookahead without consuming
 *
 * Build:
 *   Source: https://github.com/openldap/openldap.git
 *   ./configure --disable-slapd --disable-shared
 *   make -j$(nproc)
 *   cp /path/to/harness_ber.c .
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I include \
 *       harness_ber.c \
 *       libraries/liblber/.libs/liblber.a \
 *       -o fuzz_openldap_ber
 *
 * FuzzPanel settings:
 *   Source        : https://github.com/openldap/openldap.git
 *   Engine        : libFuzzer
 *   Build Command : ./configure --disable-slapd --disable-shared && make -j$(nproc) && cp /root/fuzzpanel/harnesses/openldap/harness_ber.c . && clang -fsanitize=address,fuzzer -O1 -g -I include harness_ber.c libraries/liblber/.libs/liblber.a -o fuzz_openldap_ber
 *   Target Binary : fuzz_openldap_ber
 *   Sanitizers    : address
 */

#include <lber.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* Wrap raw bytes in a BerValue so ber_init() can use them */
    struct berval bv;
    bv.bv_val = (char *)data;
    bv.bv_len = size;

    BerElement *ber = ber_init(&bv);
    if (!ber) return 0;

    /* 1. Peek at the outermost tag and length */
    ber_len_t  len = 0;
    ber_tag_t  tag = ber_peek_tag(ber, &len);

    if (tag != LBER_ERROR) {
        /* 2. Try structured read — scanf-like format string covering
         *    common LDAP PDU shapes: sequence of ints, strings, OIDs */
        ber_int_t    ival;
        char        *str = NULL;
        struct berval bvstr = {0, NULL};

        ber_scanf(ber, "{is}", &ival, &str);
        free(str); str = NULL;

        /* reset to start */
        ber_reset(ber, 1);
        ber_scanf(ber, "{io}", &ival, &bvstr);
        if (bvstr.bv_val) free(bvstr.bv_val);

        /* 3. Raw bytes value */
        ber_reset(ber, 1);
        {
            ber_tag_t t2 = ber_skip_tag(ber, &len);
            if (t2 != LBER_ERROR && len > 0) {
                char *buf = malloc(len + 1);
                if (buf) {
                    ber_get_stringa(ber, &buf);
                    free(buf);
                }
            }
        }
    }

    ber_free(ber, 1);
    return 0;
}
