#include "backend.h"

#include <string.h>

/* ============================================================================
 * Pure C11 FIPS 180-4 SHA-512 (Zero External Dependencies, Stack-Allocated)
 * ============================================================================ */

static const uint64_t SHA512_IV[8] = {
    0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL,
    0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
    0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL,
    0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL
};

static const uint64_t SHA512_K[80] = {
    0x428A2F98D728AE22ULL, 0x7137449123EF65CDULL, 0xB5C0FBCFEC4D3B2FULL, 0xE9B5DBA58189DBBCULL,
    0x3956C25BF348B538ULL, 0x59F111F1B605D019ULL, 0x923F82A4AF194F9BULL, 0xAB1C5ED5DA6D8118ULL,
    0xD807AA98A3030242ULL, 0x12835B0145706FBEULL, 0x243185BE4EE4B28CULL, 0x550C7DC3D5FFB4E2ULL,
    0x72BE5D74F27B896FULL, 0x80DEB1FE3B1696B1ULL, 0x9BDC06A725C71235ULL, 0xC19BF174CF692694ULL,
    0xE49B69C19EF14AD2ULL, 0xEFBE4786384F25E3ULL, 0x0FC19DC68B8CD5B5ULL, 0x240CA1CC77AC9C65ULL,
    0x2DE92C6F592B0275ULL, 0x4A7484AA6EA6E483ULL, 0x5CB0A9DCBD41FBD4ULL, 0x76F988DA831153B5ULL,
    0x983E5152EE66DFABULL, 0xA831C66D2DB43210ULL, 0xB00327C898FB213FULL, 0xBF597FC7BEEF0EE4ULL,
    0xC6E00BF33DA88FC2ULL, 0xD5A79147930AA725ULL, 0x06CA6351E003826FULL, 0x142929670A0E6E70ULL,
    0x27B70A8546D22FFCULL, 0x2E1B21385C26C926ULL, 0x4D2C6DFC5AC42AEDULL, 0x53380D139D95B3DFULL,
    0x650A73548BAF63DEULL, 0x766A0ABB3C77B2A8ULL, 0x81C2C92E47EDAEE6ULL, 0x92722C851482353BULL,
    0xA2BFE8A14CF10364ULL, 0xA81A664BBC423001ULL, 0xC24B8B70D0F89791ULL, 0xC76C51A30654BE30ULL,
    0xD192E819D6EF5218ULL, 0xD69906245565A910ULL, 0xF40E35855771202AULL, 0x106AA07032BBD1B8ULL,
    0x19A4C116B8D2D0C8ULL, 0x1E376C085141AB53ULL, 0x2748774CDF8EEB99ULL, 0x34B0BCB5E19B48A8ULL,
    0x391C0CB3C5C95A63ULL, 0x4ED8AA4AE3418ACBULL, 0x5B9CCA4F7763E373ULL, 0x682E6FF3D6B2B8A3ULL,
    0x748F82EE5DEFB2FCULL, 0x78A5636F43172F60ULL, 0x84C87814A1F0AB72ULL, 0x8CC702081A6439ECULL,
    0x90BEFFFA23631E28ULL, 0xA4506CEBDE82BDE9ULL, 0xBEF9A3F7B2C67915ULL, 0xC67178F2E372532BULL,
    0xCA273ECEEA26619CULL, 0xD186B8C721C0C207ULL, 0xEADA7DD6CDE0EB1EULL, 0xF57D4F7FEE6ED178ULL,
    0x06F067AA72176FBAULL, 0x0A637DC5A2C898A6ULL, 0x113F9804BEF90DAEULL, 0x1B710B35131C471BULL,
    0x28DB77F523047D84ULL, 0x32CAAB7B40C72493ULL, 0x3C9EBE0A15C9BEBCULL, 0x431D67C49C100D4CULL,
    0x4CC5D4BECB3E42B6ULL, 0x597F299CFC657E2AULL, 0x5FCB6FAB3AD6FAECULL, 0x6C44198C4A475817ULL
};

static inline uint64_t rotr64(uint64_t x, unsigned int n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint64_t load_be64(const uint8_t p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) | ((uint64_t)p[7]);
}

static inline void store_be64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8);
    p[7] = (uint8_t)(v);
}

#define SHA512_CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define SHA512_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA512_EP0(x)       (rotr64((x), 28U) ^ rotr64((x), 34U) ^ rotr64((x), 39U))
#define SHA512_EP1(x)       (rotr64((x), 14U) ^ rotr64((x), 18U) ^ rotr64((x), 41U))
#define SHA512_SIG0(x)      (rotr64((x),  1U) ^ rotr64((x),  8U) ^ ((x) >> 7))
#define SHA512_SIG1(x)      (rotr64((x), 19U) ^ rotr64((x), 61U) ^ ((x) >> 6))

#define SHA512_ROUND(a, b, c, d, e, f, g, h, k, wi) do {                  \
    uint64_t t1_ = (h) + SHA512_EP1(e) + SHA512_CH((e), (f), (g)) + (k) + (wi); \
    uint64_t t2_ = SHA512_EP0(a) + SHA512_MAJ((a), (b), (c));             \
    (d) += t1_;                                                           \
    (h) = t1_ + t2_;                                                      \
} while (0)

static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[16];
    for (size_t i = 0; i < 16U; ++i) {
        w[i] = load_be64(block + i * 8U);
    }

    uint64_t a = state[0];
    uint64_t b = state[1];
    uint64_t c = state[2];
    uint64_t d = state[3];
    uint64_t e = state[4];
    uint64_t f = state[5];
    uint64_t g = state[6];
    uint64_t h = state[7];

    for (size_t r = 0; r < 16U; r += 8U) {
        SHA512_ROUND(a, b, c, d, e, f, g, h, SHA512_K[r + 0U], w[r + 0U]);
        SHA512_ROUND(h, a, b, c, d, e, f, g, SHA512_K[r + 1U], w[r + 1U]);
        SHA512_ROUND(g, h, a, b, c, d, e, f, SHA512_K[r + 2U], w[r + 2U]);
        SHA512_ROUND(f, g, h, a, b, c, d, e, SHA512_K[r + 3U], w[r + 3U]);
        SHA512_ROUND(e, f, g, h, a, b, c, d, SHA512_K[r + 4U], w[r + 4U]);
        SHA512_ROUND(d, e, f, g, h, a, b, c, SHA512_K[r + 5U], w[r + 5U]);
        SHA512_ROUND(c, d, e, f, g, h, a, b, SHA512_K[r + 6U], w[r + 6U]);
        SHA512_ROUND(b, c, d, e, f, g, h, a, SHA512_K[r + 7U], w[r + 7U]);
    }

    for (size_t r = 16U; r < 80U; r += 8U) {
        for (size_t j = 0; j < 8U; ++j) {
            size_t idx = (r + j) & 15U;
            w[idx] += SHA512_SIG1(w[(idx + 14U) & 15U]) +
                      w[(idx + 9U) & 15U] +
                      SHA512_SIG0(w[(idx + 1U) & 15U]);
        }
        size_t base = r & 15U;
        SHA512_ROUND(a, b, c, d, e, f, g, h, SHA512_K[r + 0U], w[base + 0U]);
        SHA512_ROUND(h, a, b, c, d, e, f, g, SHA512_K[r + 1U], w[base + 1U]);
        SHA512_ROUND(g, h, a, b, c, d, e, f, SHA512_K[r + 2U], w[base + 2U]);
        SHA512_ROUND(f, g, h, a, b, c, d, e, SHA512_K[r + 3U], w[base + 3U]);
        SHA512_ROUND(e, f, g, h, a, b, c, d, SHA512_K[r + 4U], w[base + 4U]);
        SHA512_ROUND(d, e, f, g, h, a, b, c, SHA512_K[r + 5U], w[base + 5U]);
        SHA512_ROUND(c, d, e, f, g, h, a, b, SHA512_K[r + 6U], w[base + 6U]);
        SHA512_ROUND(b, c, d, e, f, g, h, a, SHA512_K[r + 7U], w[base + 7U]);
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    p521_backend_memzero(w, sizeof(w));
}

void p521_sha512_init(p521_sha512_ctx_t *s) {
    memcpy(s->state, SHA512_IV, sizeof(SHA512_IV));
    s->total_lo = 0ULL;
    s->total_hi = 0ULL;
    s->buf_len = 0U;
}

void p521_sha512_update(p521_sha512_ctx_t *s, const uint8_t *data, size_t len) {
    if (len == 0U) return;

    uint64_t add = (uint64_t)len;
    s->total_lo += add;
    if (s->total_lo < add) {
        s->total_hi += 1ULL;
    }

    if (s->buf_len > 0U) {
        size_t take = 128U - s->buf_len;
        if (len < take) {
            memcpy(s->buf + s->buf_len, data, len);
            s->buf_len += len;
            return;
        }
        memcpy(s->buf + s->buf_len, data, take);
        sha512_compress(s->state, s->buf);
        data += take;
        len -= take;
        s->buf_len = 0U;
    }

    while (len >= 128U) {
        sha512_compress(s->state, data);
        data += 128U;
        len -= 128U;
    }

    if (len > 0U) {
        memcpy(s->buf, data, len);
        s->buf_len = len;
    }
}

void p521_sha512_final(p521_sha512_ctx_t *s, uint8_t out[P521_HASH_SIZE]) {
    uint64_t bits_lo = s->total_lo << 3;
    uint64_t bits_hi = (s->total_hi << 3) | (s->total_lo >> 61);

    s->buf[s->buf_len++] = 0x80U;
    if (s->buf_len > 112U) {
        memset(s->buf + s->buf_len, 0, 128U - s->buf_len);
        sha512_compress(s->state, s->buf);
        s->buf_len = 0U;
    }
    memset(s->buf + s->buf_len, 0, 112U - s->buf_len);
    store_be64(s->buf + 112U, bits_hi);
    store_be64(s->buf + 120U, bits_lo);
    sha512_compress(s->state, s->buf);

    for (size_t i = 0; i < 8U; ++i) {
        store_be64(out + i * 8U, s->state[i]);
    }
    p521_backend_memzero(s, sizeof(*s));
}

void p521_sha512_hash(const uint8_t *data, size_t len, uint8_t out[P521_HASH_SIZE]) {
    p521_sha512_ctx_t s;
    p521_sha512_init(&s);
    p521_sha512_update(&s, data, len);
    p521_sha512_final(&s, out);
}

p521_status_t p521_sha512_expand(const uint8_t *seed, size_t seed_len,
                                 uint8_t *out, size_t out_len) {
    if ((!seed && seed_len > 0U) || (!out && out_len > 0U)) {
        return P521_ERR_INVALID_ARG;
    }
    if (out_len == 0U) return P521_OK;
    if ((uint64_t)(out_len - 1U) / (uint64_t)P521_HASH_SIZE > (uint64_t)UINT32_MAX) {
        return P521_ERR_INVALID_ARG;
    }

    p521_sha512_ctx_t base;
    p521_sha512_init(&base);
    p521_sha512_update(&base, seed, seed_len);

    uint32_t ctr = 0U;
    size_t offset = 0U;
    uint8_t block[P521_HASH_SIZE];
    while (offset < out_len) {
        uint8_t ctr_be[4];
        ctr_be[0] = (uint8_t)(ctr >> 24);
        ctr_be[1] = (uint8_t)(ctr >> 16);
        ctr_be[2] = (uint8_t)(ctr >> 8);
        ctr_be[3] = (uint8_t)(ctr);

        p521_sha512_ctx_t blk = base;
        p521_sha512_update(&blk, ctr_be, sizeof(ctr_be));
        p521_sha512_final(&blk, block);

        size_t take = out_len - offset;
        if (take > P521_HASH_SIZE) take = P521_HASH_SIZE;
        memcpy(out + offset, block, take);
        offset += take;
        ++ctr;
    }

    p521_backend_memzero(block, sizeof(block));
    p521_backend_memzero(&base, sizeof(base));
    return P521_OK;
}

/* ============================================================================
 * BIP340-Style Tagged SHA-512 with Precomputed 128-Byte Midstates
 *
 * Because SHA-512 has a 64-byte digest and a 128-byte block size,
 *   SHA512(tag) || SHA512(tag)
 * is exactly one full 128-byte SHA-512 compression block. Precomputing the
 * 8-word chaining state after that block eliminates both heap allocation and
 * the prefix compression for all 15 built-in domain tags.
 * ============================================================================ */

typedef struct {
    const char *tag;
    uint64_t midstate[8];
} p521_precomp_midstate_t;

static const p521_precomp_midstate_t P521_PRECOMP_MIDSTATES[] = {
    { "P521Schnorr/aux", {
        0x617AF5153AB8407DULL, 0x84832455017EA882ULL, 0x0D049CE2F7E7892DULL, 0xB8624E17233FD81EULL,
        0x2FC744E51671A5ADULL, 0xF2BCB4387A9C1606ULL, 0xC3EB09211D2DE374ULL, 0x05B724968CEEAD6FULL
    } },
    { "P521Schnorr/nonce", {
        0x5FA277267B9505CFULL, 0x5CC079F6270F10C3ULL, 0x0C080F4D4422225CULL, 0xED7E5052E47C7A53ULL,
        0x1EC1E26C8006456BULL, 0x1BBAFFFAE055D258ULL, 0xD53183073272E8D8ULL, 0x3C6235F9AF147D4AULL
    } },
    { "P521Schnorr/challenge", {
        0x54A33871B159D87FULL, 0x83182F5802CA15B2ULL, 0x9CDD4514893931A6ULL, 0x880D72FE40FB3EC0ULL,
        0xA3B45F04826F83BAULL, 0xE8274A4DF1299321ULL, 0x7A0A954724FE9BC9ULL, 0x03261EDDEB7A2699ULL
    } },
    { "P521Schnorr/KeyAgg list", {
        0x5CD1AA910BC88705ULL, 0xB9BFD82CE65E7DF7ULL, 0x26B4C379F5704AEDULL, 0xA99B42DAE834D95AULL,
        0xC7060B94FC7C0AAAULL, 0xEC34BB6B02A712F2ULL, 0x749A4CFFE0ADD1BCULL, 0x3BD84DA5FEF44C3EULL
    } },
    { "P521Schnorr/KeyAgg coefficient", {
        0xEFD10514A4CE7827ULL, 0x6358CE37B43973FBULL, 0xE3DD920E59C49A41ULL, 0x65C9A37D3869F2C9ULL,
        0x1925D45712295BD7ULL, 0xC3EDA32579E68EBAULL, 0xD83CF7C70FD39790ULL, 0xBD9AEC8F77421662ULL
    } },
    { "P521Schnorr/MuSig/aux", {
        0x1E930DC467EB4303ULL, 0xAA0D3B9008B3F7FFULL, 0x54AB24498F7A1AB4ULL, 0xB43B54437227C5FFULL,
        0x66099AAB478B2D81ULL, 0x2C395BC18A6591B3ULL, 0x55CBABB422D19E0CULL, 0x93FC3F2A626F70D8ULL
    } },
    { "P521Schnorr/MuSig/nonce", {
        0x406A7E7ED21DFF32ULL, 0x1E9E7F3BE209CC39ULL, 0xADC5F08C94CFD033ULL, 0x94496EF581D56EC2ULL,
        0xC9D1F4EBC132E5E0ULL, 0x11770FF277523E0BULL, 0xDB8BC592C9EFE162ULL, 0x137F7B45C66CBF0AULL
    } },
    { "P521Schnorr/MuSig/noncecoef", {
        0x5EBC4A63B65229EAULL, 0x5FDD76190461EEBAULL, 0x403D67BA0A89AC12ULL, 0xCE8CBC8A9D516419ULL,
        0xFEF17E975D89A0D3ULL, 0x1B04B40C99F0F582ULL, 0xED91E60DB31D24BBULL, 0x6018E772C295D2E0ULL
    } },
    { "P521Schnorr/FROST/nonce", {
        0xB337EE5E66B5C855ULL, 0x02E6998051DF17AEULL, 0x0508FFDEA5B4E296ULL, 0xD3BE943764D2D2F1ULL,
        0x6520AE04017A130BULL, 0xBE9AE97A987EB6C1ULL, 0x5E37E04B8C465079ULL, 0xC5AAA299443B9EBCULL
    } },
    { "P521Schnorr/FROST/roster", {
        0xD648F6189E1BBC20ULL, 0xC4281269BC2157A0ULL, 0xE561B640BF1ABE38ULL, 0x2763E508699A83DAULL,
        0x2DF442727842EC59ULL, 0xDF0AA401633486B5ULL, 0xBFD124A744FC5412ULL, 0xB5A7EF8CD520BCA6ULL
    } },
    { "P521Schnorr/FROST/rho", {
        0x51F9B92DEA116FFCULL, 0xE844AE181E556ECEULL, 0xE7C2E0F8F15BF6E8ULL, 0xC1E913644BA4FD85ULL,
        0x6799F524A73121B4ULL, 0x174B0EED740945CEULL, 0xF7D04D8A89232B84ULL, 0x571B32E0EC3725D9ULL
    } },
    { "P521Schnorr/FROST/dkg_pop", {
        0xA77F1044BF9AFBA2ULL, 0xB640F92B9EB4053CULL, 0x6AA912CEEB397641ULL, 0x6DE84A135FE5B708ULL,
        0x6ABD33F89FB2676DULL, 0x019743F89AEE3D0BULL, 0xC0D865E573D3CD81ULL, 0x4911E5230A249ACDULL
    } },
    { "P521Schnorr/BIP32/master", {
        0x06A854974C7A5134ULL, 0x568AD37EA3803193ULL, 0x9F679CB8A9B94832ULL, 0x01334C88706D1E7AULL,
        0x720B0F4EC45F3951ULL, 0x1859C45F59215E50ULL, 0x9FD7C1F768692839ULL, 0xCE909E10BADB88C8ULL
    } },
    { "P521Schnorr/BIP32/child", {
        0xDD51DD5C8FA5CD7FULL, 0xDEE7294FC9311F36ULL, 0xEE960D6B1B110AF9ULL, 0xBB4888E63CC30DA3ULL,
        0x3C2A12F8F12C6A63ULL, 0x720F81F6EE6D7ACEULL, 0x802D11E0D86F870FULL, 0x67EF901C6C69BA0BULL
    } },
    { "P521Schnorr/BIP32/fingerprint", {
        0xA25FBEBE959E9808ULL, 0xD7B0AC78095F1B15ULL, 0x13A65B95B75D6C89ULL, 0x8CBA853CE4C89EE6ULL,
        0xACBA08DB49EA609EULL, 0x3EB125AC1B321D88ULL, 0x1A65944AF6DDCD1DULL, 0x61DA33F6F1ADA29FULL
    } }
};

static const uint64_t *lookup_precomp_midstate(const char *tag) {
    size_t n = sizeof(P521_PRECOMP_MIDSTATES) / sizeof(P521_PRECOMP_MIDSTATES[0]);
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(tag, P521_PRECOMP_MIDSTATES[i].tag) == 0) {
            return P521_PRECOMP_MIDSTATES[i].midstate;
        }
    }
    return NULL;
}

void p521_tagged_init(p521_tagged_ctx_t *t, const char *tag) {
    const uint64_t *ms = lookup_precomp_midstate(tag);
    if (ms) {
        memcpy(t->sha.state, ms, sizeof(t->sha.state));
        t->sha.total_lo = 128ULL;
        t->sha.total_hi = 0ULL;
        t->sha.buf_len = 0U;
        return;
    }

    uint8_t tag_hash[P521_HASH_SIZE];
    p521_sha512_hash((const uint8_t *)tag, strlen(tag), tag_hash);

    p521_sha512_init(&t->sha);
    p521_sha512_update(&t->sha, tag_hash, sizeof(tag_hash));
    p521_sha512_update(&t->sha, tag_hash, sizeof(tag_hash));
    p521_backend_memzero(tag_hash, sizeof(tag_hash));
}

void p521_tagged_update(p521_tagged_ctx_t *t, const uint8_t *data, size_t len) {
    p521_sha512_update(&t->sha, data, len);
}

void p521_tagged_update_u8(p521_tagged_ctx_t *t, uint8_t v) {
    p521_sha512_update(&t->sha, &v, 1U);
}

void p521_tagged_update_u32_be(p521_tagged_ctx_t *t, uint32_t v) {
    uint8_t buf[4];
    buf[0] = (uint8_t)(v >> 24);
    buf[1] = (uint8_t)(v >> 16);
    buf[2] = (uint8_t)(v >> 8);
    buf[3] = (uint8_t)(v);
    p521_sha512_update(&t->sha, buf, sizeof(buf));
}

void p521_tagged_update_u64_be(p521_tagged_ctx_t *t, uint64_t v) {
    uint8_t buf[8];
    store_be64(buf, v);
    p521_sha512_update(&t->sha, buf, sizeof(buf));
}

void p521_tagged_final(p521_tagged_ctx_t *t, uint8_t out[P521_HASH_SIZE]) {
    p521_sha512_final(&t->sha, out);
}

p521_status_t p521_tagged_final_challenge(p521_ctx_t *ctx, p521_tagged_ctx_t *t,
                                          p521_scalar_t *out) {
    if (!ctx || !t || !out) {
        if (t) p521_backend_memzero(t, sizeof(*t));
        return P521_ERR_INVALID_ARG;
    }
    /* SHA-512 produces 512 bits (< 2^520 < n), so left-padding with 2 zero bytes
     * yields the canonical challenge integer directly with no mod n reduction. */
    uint8_t padded[P521_SCALAR_SIZE];
    padded[0] = 0U;
    padded[1] = 0U;
    p521_tagged_final(t, padded + 2U);
    p521_status_t st = p521_scalar_from_bytes(ctx, out, padded);
    p521_backend_memzero(padded, sizeof(padded));
    return st;
}

void p521_tagged_wide_init(p521_tagged_wide_ctx_t *w, const char *tag) {
    p521_tagged_init(&w->hi, tag);
    w->lo = w->hi;
    p521_tagged_update_u8(&w->hi, 0x00U);
    p521_tagged_update_u8(&w->lo, 0x01U);
}

void p521_tagged_wide_update(p521_tagged_wide_ctx_t *w, const uint8_t *data, size_t len) {
    p521_tagged_update(&w->hi, data, len);
    p521_tagged_update(&w->lo, data, len);
}

void p521_tagged_wide_update_u8(p521_tagged_wide_ctx_t *w, uint8_t v) {
    p521_tagged_update_u8(&w->hi, v);
    p521_tagged_update_u8(&w->lo, v);
}

void p521_tagged_wide_update_u32_be(p521_tagged_wide_ctx_t *w, uint32_t v) {
    p521_tagged_update_u32_be(&w->hi, v);
    p521_tagged_update_u32_be(&w->lo, v);
}

void p521_tagged_wide_update_u64_be(p521_tagged_wide_ctx_t *w, uint64_t v) {
    p521_tagged_update_u64_be(&w->hi, v);
    p521_tagged_update_u64_be(&w->lo, v);
}

p521_status_t p521_tagged_wide_final_scalar(p521_ctx_t *ctx, p521_tagged_wide_ctx_t *w,
                                            p521_scalar_t *out) {
    if (!ctx || !w || !out) {
        if (w) p521_backend_memzero(w, sizeof(*w));
        return P521_ERR_INVALID_ARG;
    }
    uint8_t wide[P521_WIDE_SCALAR_SIZE];
    p521_tagged_final(&w->hi, wide);
    p521_tagged_final(&w->lo, wide + P521_HASH_SIZE);
    p521_status_t st = p521_scalar_from_wide_bytes(ctx, out, wide, sizeof(wide));
    p521_backend_memzero(wide, sizeof(wide));
    return st;
}

p521_status_t p521_tagged_hash(const char *tag,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t *out, size_t out_len) {
    if (!tag || (!msg && msg_len > 0U) || !out || out_len == 0U || out_len > P521_HASH_SIZE) {
        return P521_ERR_INVALID_ARG;
    }
    p521_tagged_ctx_t t;
    uint8_t digest[P521_HASH_SIZE];
    p521_tagged_init(&t, tag);
    p521_tagged_update(&t, msg, msg_len);
    p521_tagged_final(&t, digest);
    memcpy(out, digest, out_len);
    p521_backend_memzero(digest, sizeof(digest));
    return P521_OK;
}
