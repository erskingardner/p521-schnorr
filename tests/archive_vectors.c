/* A consumer of the production archive. verification/check_archive.py supplies
 * deterministic synthetic inputs and independently checks the returned bytes. */
#include "backend.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "Archive check failed on line %d: %s\n", __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

static void emit(const uint8_t *bytes, size_t n) {
    for (size_t i = 0; i < n; ++i) printf("%02x", (unsigned)bytes[i]);
    putchar('\n');
}

static void emit_scalar(p521_ctx_t *ctx, const p521_scalar_t *s) {
    uint8_t bytes[P521_SCALAR_SIZE];
    CHECK(p521_scalar_to_bytes(ctx, bytes, s) == P521_OK);
    emit(bytes, sizeof(bytes));
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    FILE *inputs = fopen(argv[1], "rb");
    CHECK(inputs);
    p521_ctx_t *ctx = p521_ctx_create();
    CHECK(ctx);

    int op;
    while ((op = fgetc(inputs)) != EOF) {
        uint8_t len, data[255], key[P521_SCALAR_SIZE];
        CHECK(fread(&len, 1, 1, inputs) == 1);
        CHECK(fread(data, 1, len, inputs) == len);
        CHECK(fread(key, 1, sizeof(key), inputs) == sizeof(key));
        if (op == 'R') {
            p521_scalar_t a, b, r;
            CHECK(p521_scalar_from_wide_bytes(ctx, &a, data, len) == P521_OK);
            CHECK(p521_scalar_from_bytes(ctx, &b, key) == P521_OK);
            emit_scalar(ctx, &a);
            CHECK(p521_scalar_add(ctx, &r, &a, &b) == P521_OK);
            emit_scalar(ctx, &r);
            CHECK(p521_scalar_sub(ctx, &r, &a, &b) == P521_OK);
            emit_scalar(ctx, &r);
            CHECK(p521_scalar_mul(ctx, &a, &a, &b) == P521_OK);
            emit_scalar(ctx, &a);
            CHECK(p521_scalar_inv(ctx, &b, &b) == P521_OK);
            emit_scalar(ctx, &b);
        } else {
            CHECK(op == 'S');
            uint8_t sig[P521_SIG_SIZE], aux[P521_AUX_RAND_SIZE] = {0};
            p521_keypair_t kp;
            CHECK(p521_keypair_create(ctx, &kp, key) == P521_OK);
            emit(kp.pubkey, sizeof(kp.pubkey));
            CHECK(p521_schnorr_sign(ctx, sig, data, len, key, aux) == P521_OK);
            emit(sig, sizeof(sig));
            CHECK(p521_schnorr_sign_keypair(ctx, sig, data, len, &kp, aux) == P521_OK);
            emit(sig, sizeof(sig));
            CHECK(p521_schnorr_sign_and_verify(ctx, sig, data, len, key, aux) == P521_OK);
            emit(sig, sizeof(sig));
            CHECK(p521_schnorr_sign_keypair_and_verify(ctx, sig, data, len, &kp, aux) == P521_OK);
            emit(sig, sizeof(sig));
            p521_memzero(&kp, sizeof(kp));
        }
    }
    CHECK(!ferror(inputs));
    CHECK(!fclose(inputs));
    p521_ctx_destroy(ctx);
    return 0;
}
