#include "backend.h"

#include <ctype.h>
#include <string.h>

static p521_status_t compute_fingerprint(uint8_t fp_out[4],
                                         const uint8_t pubkey[P521_PUBKEY_SIZE]) {
    return p521_tagged_hash("P521Schnorr/BIP32/fingerprint", pubkey, P521_PUBKEY_SIZE, fp_out, 4);
}

p521_status_t p521_bip32_master_from_seed(p521_ctx_t *ctx,
                                          p521_bip32_xprv_t *master_out,
                                          const uint8_t *seed, size_t seed_len) {
    if (!ctx || !master_out || !seed || seed_len < 16) {
        return P521_ERR_INVALID_ARG;
    }

    uint8_t cc[P521_BIP32_CHAINCODE_SIZE];
    p521_scalar_t k;
    memset(&k, 0, sizeof(k));

    p521_tagged_wide_ctx_t hk;
    p521_tagged_ctx_t hcc;
    p521_tagged_wide_init(&hk, "P521Schnorr/BIP32/master");
    p521_tagged_wide_update(&hk, seed, seed_len);
    p521_tagged_init(&hcc, "P521Schnorr/BIP32/master");
    p521_tagged_update_u8(&hcc, 0x02U);
    p521_tagged_update(&hcc, seed, seed_len);

    p521_status_t st = p521_tagged_wide_final_scalar(ctx, &hk, &k);
    p521_tagged_final(&hcc, cc);
    if (st != P521_OK || p521_scalar_is_zero(&k)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    memset(master_out, 0, sizeof(*master_out));
    st = p521_scalar_to_bytes(ctx, master_out->seckey, &k);
    if (st != P521_OK) goto cleanup;

    memcpy(master_out->chain_code, cc, P521_BIP32_CHAINCODE_SIZE);
    master_out->depth = 0;
    master_out->child_index = 0;
    st = P521_OK;

cleanup:
    p521_backend_memzero(cc, sizeof(cc));
    p521_scalar_clear(&k);
    return st;
}

p521_status_t p521_bip32_xpub_from_xprv(p521_ctx_t *ctx,
                                        p521_bip32_xpub_t *xpub_out,
                                        const p521_bip32_xprv_t *xprv) {
    if (!ctx || !xpub_out || !xprv) return P521_ERR_INVALID_ARG;

    memset(xpub_out, 0, sizeof(*xpub_out));
    p521_status_t st = p521_pubkey_create(ctx, xpub_out->pubkey, xprv->seckey);
    if (st != P521_OK) return st;

    memcpy(xpub_out->chain_code, xprv->chain_code, P521_BIP32_CHAINCODE_SIZE);
    xpub_out->depth = xprv->depth;
    xpub_out->child_index = xprv->child_index;
    memcpy(xpub_out->parent_fingerprint, xprv->parent_fingerprint, 4);
    return P521_OK;
}

static p521_status_t bip32_derive_xprv_ex(p521_ctx_t *ctx,
                                          p521_bip32_xprv_t *child_out,
                                          const p521_bip32_xprv_t *parent,
                                          uint32_t index,
                                          int need_fingerprint) {
    if (!ctx || !child_out || !parent) return P521_ERR_INVALID_ARG;
    if (parent->depth == 255) return P521_ERR_INVALID_PATH;

    uint8_t parent_pk[P521_PUBKEY_SIZE];
    uint8_t cc[P521_BIP32_CHAINCODE_SIZE];
    uint8_t tweak_bytes[P521_SCALAR_SIZE];
    p521_bip32_xprv_t tmp_out;
    p521_scalar_t tweak;
    memset(&tweak, 0, sizeof(tweak));
    p521_status_t st = P521_ERR_BACKEND;

    int is_hardened = (index & P521_BIP32_HARDENED_BIT) != 0U;
    if (!is_hardened || need_fingerprint) {
        st = p521_pubkey_create(ctx, parent_pk, parent->seckey);
        if (st != P521_OK) goto cleanup;
    } else {
        st = p521_seckey_verify(ctx, parent->seckey);
        if (st != P521_OK) goto cleanup;
    }

    {
        p521_tagged_wide_ctx_t hk;
        p521_tagged_ctx_t hcc;
        p521_tagged_wide_init(&hk, "P521Schnorr/BIP32/child");
        p521_tagged_init(&hcc, "P521Schnorr/BIP32/child");
        p521_tagged_update_u8(&hcc, 0x02U);

        p521_tagged_wide_update(&hk, parent->chain_code, P521_BIP32_CHAINCODE_SIZE);
        p521_tagged_update(&hcc, parent->chain_code, P521_BIP32_CHAINCODE_SIZE);
        if (is_hardened) {
            p521_tagged_wide_update_u8(&hk, 0x00U);
            p521_tagged_wide_update(&hk, parent->seckey, P521_SCALAR_SIZE);
            p521_tagged_update_u8(&hcc, 0x00U);
            p521_tagged_update(&hcc, parent->seckey, P521_SCALAR_SIZE);
        } else {
            p521_tagged_wide_update(&hk, parent_pk, P521_PUBKEY_SIZE);
            p521_tagged_update(&hcc, parent_pk, P521_PUBKEY_SIZE);
        }
        p521_tagged_wide_update_u32_be(&hk, index);
        p521_tagged_update_u32_be(&hcc, index);

        st = p521_tagged_wide_final_scalar(ctx, &hk, &tweak);
        p521_tagged_final(&hcc, cc);
        if (st != P521_OK) goto cleanup;
    }

    st = p521_scalar_to_bytes(ctx, tweak_bytes, &tweak);
    if (st != P521_OK) goto cleanup;

    memset(&tmp_out, 0, sizeof(tmp_out));
    st = p521_seckey_tweak_add(ctx, tmp_out.seckey, parent->seckey, tweak_bytes);
    if (st != P521_OK) goto cleanup;

    memcpy(tmp_out.chain_code, cc, P521_BIP32_CHAINCODE_SIZE);
    tmp_out.depth = (uint8_t)(parent->depth + 1);
    tmp_out.child_index = index;
    if (need_fingerprint) {
        st = compute_fingerprint(tmp_out.parent_fingerprint, parent_pk);
        if (st != P521_OK) goto cleanup;
    }

    memcpy(child_out, &tmp_out, sizeof(tmp_out));
    st = P521_OK;

cleanup:
    p521_scalar_clear(&tweak);
    p521_backend_memzero(cc, sizeof(cc));
    p521_backend_memzero(tweak_bytes, sizeof(tweak_bytes));
    p521_backend_memzero(&tmp_out, sizeof(tmp_out));
    return st;
}

p521_status_t p521_bip32_derive_xprv(p521_ctx_t *ctx,
                                     p521_bip32_xprv_t *child_out,
                                     const p521_bip32_xprv_t *parent,
                                     uint32_t index) {
    return bip32_derive_xprv_ex(ctx, child_out, parent, index, 1);
}

p521_status_t p521_bip32_derive_xpub(p521_ctx_t *ctx,
                                     p521_bip32_xpub_t *child_out,
                                     const p521_bip32_xpub_t *parent,
                                     uint32_t index) {
    if (!ctx || !child_out || !parent) return P521_ERR_INVALID_ARG;
    if (index & P521_BIP32_HARDENED_BIT) return P521_ERR_INVALID_ARG;
    if (parent->depth == 255) return P521_ERR_INVALID_PATH;

    uint8_t cc[P521_BIP32_CHAINCODE_SIZE];
    p521_bip32_xpub_t tmp_out;
    p521_scalar_t tweak;
    memset(&tweak, 0, sizeof(tweak));
    p521_point_t *P = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Q = p521_point_new(ctx);
    p521_status_t st = P521_ERR_ALLOC;

    if (!P || !T || !Q) goto cleanup;

    /* Decompress parent->pubkey once and reuse it for Q = P + tweak * G */
    st = p521_point_from_compressed(ctx, P, parent->pubkey);
    if (st != P521_OK) goto cleanup;

    {
        p521_tagged_wide_ctx_t hk;
        p521_tagged_ctx_t hcc;
        p521_tagged_wide_init(&hk, "P521Schnorr/BIP32/child");
        p521_tagged_init(&hcc, "P521Schnorr/BIP32/child");
        p521_tagged_update_u8(&hcc, 0x02U);

        p521_tagged_wide_update(&hk, parent->chain_code, P521_BIP32_CHAINCODE_SIZE);
        p521_tagged_wide_update(&hk, parent->pubkey, P521_PUBKEY_SIZE);
        p521_tagged_wide_update_u32_be(&hk, index);

        p521_tagged_update(&hcc, parent->chain_code, P521_BIP32_CHAINCODE_SIZE);
        p521_tagged_update(&hcc, parent->pubkey, P521_PUBKEY_SIZE);
        p521_tagged_update_u32_be(&hcc, index);

        st = p521_tagged_wide_final_scalar(ctx, &hk, &tweak);
        p521_tagged_final(&hcc, cc);
        if (st != P521_OK) goto cleanup;
    }

    memset(&tmp_out, 0, sizeof(tmp_out));
    if ((st = p521_point_mul_gen(ctx, T, &tweak)) != P521_OK ||
        (st = p521_point_add(ctx, Q, P, T)) != P521_OK) {
        goto cleanup;
    }
    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }
    st = p521_point_to_compressed(ctx, tmp_out.pubkey, Q);
    if (st != P521_OK) goto cleanup;

    memcpy(tmp_out.chain_code, cc, P521_BIP32_CHAINCODE_SIZE);
    tmp_out.depth = (uint8_t)(parent->depth + 1);
    tmp_out.child_index = index;
    st = compute_fingerprint(tmp_out.parent_fingerprint, parent->pubkey);
    if (st != P521_OK) goto cleanup;

    memcpy(child_out, &tmp_out, sizeof(tmp_out));
    st = P521_OK;

cleanup:
    p521_scalar_clear(&tweak);
    p521_point_free(P);
    p521_point_free(T);
    p521_point_free(Q);
    p521_backend_memzero(cc, sizeof(cc));
    return st;
}

p521_status_t p521_bip32_derive_path(p521_ctx_t *ctx,
                                     p521_bip32_xprv_t *out,
                                     const p521_bip32_xprv_t *master,
                                     const char *path) {
    if (!ctx || !out || !master || !path) return P521_ERR_INVALID_ARG;
    if (path[0] != 'm' && path[0] != 'M') return P521_ERR_INVALID_PATH;
    if (master->depth != 0) return P521_ERR_INVALID_PATH;
    if (p521_seckey_verify(ctx, master->seckey) != P521_OK) return P521_ERR_INVALID_KEY;

    p521_bip32_xprv_t cur = *master;
    const char *p = path + 1;

    if (*p == '\0') {
        *out = cur;
        p521_backend_memzero(&cur, sizeof(cur));
        return P521_OK;
    }

    while (*p != '\0') {
        if (*p != '/') {
            p521_backend_memzero(&cur, sizeof(cur));
            return P521_ERR_INVALID_PATH;
        }
        ++p;
        if (!isdigit((unsigned char)*p)) {
            p521_backend_memzero(&cur, sizeof(cur));
            return P521_ERR_INVALID_PATH;
        }

        uint64_t val = 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10 + (uint64_t)(*p - '0');
            if (val >= P521_BIP32_HARDENED_BIT) {
                p521_backend_memzero(&cur, sizeof(cur));
                return P521_ERR_INVALID_PATH;
            }
            ++p;
        }

        uint32_t idx = (uint32_t)val;
        if (*p == '\'' || *p == 'h' || *p == 'H') {
            idx |= P521_BIP32_HARDENED_BIT;
            ++p;
        }

        int is_last_hop = (*p == '\0') ? 1 : 0;
        p521_bip32_xprv_t next;
        p521_status_t st = bip32_derive_xprv_ex(ctx, &next, &cur, idx, is_last_hop);
        p521_backend_memzero(&cur, sizeof(cur));
        if (st != P521_OK) {
            p521_backend_memzero(&next, sizeof(next));
            return st;
        }
        cur = next;
        p521_backend_memzero(&next, sizeof(next));
    }

    *out = cur;
    p521_backend_memzero(&cur, sizeof(cur));
    return P521_OK;
}
