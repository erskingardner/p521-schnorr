#include "p521_schnorr.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static p521_ctx_t *ctx = NULL;
    if (!ctx) {
        ctx = p521_ctx_create();
        if (!ctx) return 0;
    }

    /* 1. Point & key verification */
    if (size >= P521_PUBKEY_SIZE) {
        (void)p521_pubkey_verify(ctx, data);
        uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
        int parity = 0;
        (void)p521_xonly_pubkey_from_pubkey(ctx, xpk, &parity, data);
    }
    if (size >= P521_XONLY_PUBKEY_SIZE) {
        (void)p521_xonly_pubkey_verify(ctx, data);
        (void)p521_seckey_verify(ctx, data);
    }

    /* 2. Single and batch Schnorr verification consistency */
    if (size >= P521_SIG_SIZE + P521_XONLY_PUBKEY_SIZE) {
        const uint8_t *sig = data;
        const uint8_t *pk  = data + P521_SIG_SIZE;
        const uint8_t *msg = data + P521_SIG_SIZE + P521_XONLY_PUBKEY_SIZE;
        size_t msg_len     = size - (P521_SIG_SIZE + P521_XONLY_PUBKEY_SIZE);

        p521_status_t s1 = p521_schnorr_verify(ctx, sig, msg, msg_len, pk);
        const uint8_t *sigs[2] = { sig, sig };
        const uint8_t *msgs[2] = { msg, msg };
        size_t lens[2]         = { msg_len, msg_len };
        const uint8_t *pks[2]  = { pk, pk };
        p521_status_t sb = p521_schnorr_batch_verify(ctx, 2, sigs, msgs, lens, pks);
        /*
         * For 2 identical (sig, msg, pk) tuples, batch weight (1 + a_1) is in
         * [2, 2^256] != 0 (mod n), so single verify and batch verify MUST agree
         * in BOTH directions (no false rejection AND no false acceptance).
         */
        if ((s1 == P521_OK) != (sb == P521_OK)) {
            __builtin_trap();
        }
    }

    /* 3. BIP32 path parser on arbitrary NUL-terminated strings */
    if (size > 0 && size <= 128) {
        char path_buf[129];
        memcpy(path_buf, data, size);
        path_buf[size] = '\0';

        uint8_t seed[32];
        memset(seed, 0xA5, sizeof(seed));
        p521_bip32_xprv_t master, out;
        if (p521_bip32_master_from_seed(ctx, &master, seed, sizeof(seed)) == P521_OK) {
            (void)p521_bip32_derive_path(ctx, &out, &master, path_buf);
            p521_memzero(&master, sizeof(master));
            p521_memzero(&out, sizeof(out));
        }
    }

    return 0;
}
