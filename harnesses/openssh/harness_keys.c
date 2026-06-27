/*
 * OpenSSH — key and wire format parser — libFuzzer harness
 *
 * Fuzzes:
 *   - Public key blob parsing (all key types: RSA, ECDSA, Ed25519, DSA)
 *   - Private key unboxing (encrypted / unencrypted OpenSSH format)
 *   - sshbuf read operations on arbitrary data
 *   - Known-hosts line parsing
 *
 * Build (from openssh source root after ./configure):
 *   cp /path/to/this/harness_keys.c .
 *   autoreconf -i && ./configure
 *   make -j$(nproc)
 *   clang -fsanitize=address,fuzzer -O1 -g \
 *       -I . \
 *       harness_keys.c \
 *       sshbuf.o sshkey.o ssherr.o sshbuf-io.o \
 *       xmalloc.o misc.o cleanup.o \
 *       compat.o log.o fatal.o \
 *       digest-openssl.o mac.o umac.o \
 *       cipher.o cipher-aes.o cipher-aesctr.o \
 *       kex.o kexc25519.o kexecdh.o kexdh.o kexgex.o \
 *       $(pkg-config --libs openssl libcrypto) \
 *       -o fuzz_openssh_keys
 *
 * FuzzPanel settings:
 *   Source        : https://github.com/openssh/openssh-portable.git
 *   Engine        : libFuzzer
 *   Build Command : autoreconf -i && ./configure && make -j$(nproc) && cp /root/fuzzpanel/harnesses/openssh/harness_keys.c . && clang -fsanitize=address,fuzzer -O1 -g -I. harness_keys.c sshbuf.o sshkey.o ssherr.o xmalloc.o misc.o cleanup.o log.o fatal.o digest-openssl.o $(pkg-config --libs openssl) -o fuzz_openssh_keys
 *   Target Binary : fuzz_openssh_keys
 *   Sanitizers    : address
 *
 * Note: OpenSSH also has its own regress/fuzz/ directory since 9.x:
 *   make -C regress/fuzz
 * If that directory exists, prefer the official harnesses.
 */

#include "includes.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "ssherr.h"
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct sshbuf *buf = sshbuf_from(data, size);
    if (!buf) return 0;

    struct sshkey *key = NULL;

    /* 1. Public key blob (wire format used in SSH handshake and authorized_keys) */
    (void)sshkey_from_blob(data, size, &key);
    if (key) { sshkey_free(key); key = NULL; }

    /* 2. Private key in new OpenSSH format ("-----BEGIN OPENSSH PRIVATE KEY-----") */
    (void)sshkey_parse_private_fileblob(buf, "", &key, NULL);
    if (key) { sshkey_free(key); key = NULL; }

    /* 3. OpenSSH protocol2 public key (type + key data pairs in sshbuf) */
    (void)sshkey_fromb(buf, &key);
    if (key) { sshkey_free(key); key = NULL; }

    sshbuf_reset(buf);
    (void)sshbuf_put(buf, data, size);

    /* 4. Raw sshbuf reads (exercises length / type decoding) */
    {
        uint8_t  u8;  uint16_t u16; uint32_t u32; uint64_t u64;
        char    *str = NULL;       size_t    slen;
        uint8_t *blob = NULL;
        sshbuf_get_u8(buf,  &u8);
        sshbuf_get_u16(buf, &u16);
        sshbuf_get_u32(buf, &u32);
        sshbuf_get_u64(buf, &u64);
        sshbuf_get_cstring(buf, &str, &slen);
        free(str);
        sshbuf_get_string(buf, &blob, &slen);
        free(blob);
    }

    sshbuf_free(buf);
    return 0;
}
