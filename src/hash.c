#include "backend.h"

#include <stdlib.h>
#include <string.h>

struct p521_tagged_ctx {
    p521_shake_ctx_t *shake;
};

p521_tagged_ctx_t *p521_tagged_new(const char *tag) {
    if (!tag) return NULL;

    uint8_t tag_hash[P521_HASH_SIZE];
    p521_shake_ctx_t *th = p521_backend_shake256_new();
    if (!th) return NULL;

    size_t tag_len = strlen(tag);
    if (p521_backend_shake256_update(th, (const uint8_t *)tag, tag_len) != P521_OK ||
        p521_backend_shake256_final(th, tag_hash, sizeof(tag_hash)) != P521_OK) {
        p521_backend_shake256_free(th);
        return NULL;
    }
    p521_backend_shake256_free(th);

    p521_tagged_ctx_t *t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    t->shake = p521_backend_shake256_new();
    if (!t->shake) {
        free(t);
        return NULL;
    }

    if (p521_backend_shake256_update(t->shake, tag_hash, sizeof(tag_hash)) != P521_OK ||
        p521_backend_shake256_update(t->shake, tag_hash, sizeof(tag_hash)) != P521_OK) {
        p521_tagged_free(t);
        return NULL;
    }
    return t;
}

void p521_tagged_free(p521_tagged_ctx_t *t) {
    if (!t) return;
    p521_backend_shake256_free(t->shake);
    free(t);
}

p521_status_t p521_tagged_update(p521_tagged_ctx_t *t, const uint8_t *data, size_t len) {
    if (!t) return P521_ERR_INVALID_ARG;
    return p521_backend_shake256_update(t->shake, data, len);
}

p521_status_t p521_tagged_update_u32_be(p521_tagged_ctx_t *t, uint32_t v) {
    uint8_t buf[4];
    buf[0] = (uint8_t)(v >> 24);
    buf[1] = (uint8_t)(v >> 16);
    buf[2] = (uint8_t)(v >> 8);
    buf[3] = (uint8_t)(v);
    return p521_tagged_update(t, buf, sizeof(buf));
}

p521_status_t p521_tagged_update_u64_be(p521_tagged_ctx_t *t, uint64_t v) {
    uint8_t buf[8];
    buf[0] = (uint8_t)(v >> 56);
    buf[1] = (uint8_t)(v >> 48);
    buf[2] = (uint8_t)(v >> 40);
    buf[3] = (uint8_t)(v >> 32);
    buf[4] = (uint8_t)(v >> 24);
    buf[5] = (uint8_t)(v >> 16);
    buf[6] = (uint8_t)(v >> 8);
    buf[7] = (uint8_t)(v);
    return p521_tagged_update(t, buf, sizeof(buf));
}

p521_status_t p521_tagged_final(p521_tagged_ctx_t *t, uint8_t *out, size_t out_len) {
    if (!t) return P521_ERR_INVALID_ARG;
    return p521_backend_shake256_final(t->shake, out, out_len);
}

p521_status_t p521_tagged_final_scalar(p521_ctx_t *ctx, p521_tagged_ctx_t *t,
                                       p521_scalar_t *out) {
    if (!ctx || !t || !out) return P521_ERR_INVALID_ARG;
    uint8_t wide[P521_WIDE_SCALAR_SIZE];
    p521_status_t st = p521_tagged_final(t, wide, sizeof(wide));
    if (st == P521_OK) {
        st = p521_scalar_from_wide_bytes(ctx, out, wide, sizeof(wide));
    }
    p521_backend_memzero(wide, sizeof(wide));
    return st;
}

p521_status_t p521_tagged_hash(const char *tag,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t *out, size_t out_len) {
    if (!tag || (!msg && msg_len > 0) || (!out && out_len > 0)) {
        return P521_ERR_INVALID_ARG;
    }
    p521_tagged_ctx_t *t = p521_tagged_new(tag);
    if (!t) return P521_ERR_BACKEND;
    p521_status_t st = p521_tagged_update(t, msg, msg_len);
    if (st == P521_OK) {
        st = p521_tagged_final(t, out, out_len);
    }
    p521_tagged_free(t);
    return st;
}
