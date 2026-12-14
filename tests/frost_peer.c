/* Public-header consumer for verification/check_release.py. Test keys only.
 * Participant 1 of 2 uses f(x) = 1 + x. The Python process is participant 2. */
#include <p521_schnorr.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "FROST consumer failed on line %d: %s\n", __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

/* Freeze the layouts and constants in ABI 3. */
_Static_assert(P521_SCHNORR_ABI_VERSION == 3, "review ABI");
_Static_assert(P521_AUX_RAND_SIZE == 32, "aux rand size");
_Static_assert(P521_FROST_PROFILE_ID == 3U, "FROST profile");
_Static_assert(sizeof(p521_musig_secnonce_t) == 340, "MuSig2 nonce size");
_Static_assert(sizeof(p521_musig_session_t) == 540, "MuSig2 session size");
_Static_assert(sizeof(p521_frost_secnonce_t) == 340, "FROST nonce size");
_Static_assert(sizeof(p521_frost_commitment_t) == 144, "FROST commitment size");
_Static_assert(sizeof(p521_frost_sig_share_t) == 76, "FROST share size");

static void send_u32(uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) CHECK(putchar((int)((v >> shift) & 255U)) != EOF);
}

static uint32_t recv_u32(void) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int byte = getchar();
        CHECK(byte != EOF);
        v = (v << 8) | (uint32_t)byte;
    }
    return v;
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    CHECK(strcmp(P521_SCHNORR_VERSION, "0.3.0") == 0);
    p521_ctx_t *ctx = p521_ctx_create();
    CHECK(ctx);
    const uint8_t msg[] = "FROST interoperability";
    p521_frost_key_share_t key = {.id = 1, .threshold = 2, .max_signers = 2};
    p521_frost_pub_share_t pub[2] = {{.id = 1}, {.id = 2}};
    uint8_t sk[P521_SCALAR_SIZE] = {0};
    sk[sizeof(sk) - 1] = 1;
    CHECK(p521_pubkey_create(ctx, key.group_pubkey, sk) == P521_OK);
    for (unsigned i = 0; i < 2; ++i) {
        sk[sizeof(sk) - 1] = (uint8_t)(2 + i);
        CHECK(p521_pubkey_create(ctx, pub[i].public_share, sk) == P521_OK);
    }
    key.secret_share[P521_SCALAR_SIZE - 1] = 2;
    memcpy(key.public_share, pub[0].public_share, P521_PUBKEY_SIZE);

    send_u32(P521_FROST_PROFILE_ID);
    CHECK(fflush(stdout) == 0);
    uint32_t coordinator = recv_u32();
    const p521_frost_signer_t peers[] = {{1, P521_FROST_PROFILE_ID}, {2, recv_u32()}};
    const p521_frost_roster_t roster = {coordinator, peers, 2};
    p521_frost_secnonce_t sn;
    p521_frost_commitment_t cm[2];
    p521_status_t st = p521_frost_nonce_gen(ctx, &sn, cm, &key, &roster, NULL);
    if (st == P521_ERR_PROFILE_MISMATCH) {
        p521_memzero(&key, sizeof(key));
        p521_ctx_destroy(ctx);
        return 12;
    }
    CHECK(st == P521_OK);
    send_u32(cm[0].profile);
    send_u32(cm[0].id);
    CHECK(fwrite(cm[0].hiding, P521_PUBKEY_SIZE, 1, stdout) == 1);
    CHECK(fwrite(cm[0].binding, P521_PUBKEY_SIZE, 1, stdout) == 1);
    CHECK(fflush(stdout) == 0);

    cm[1].profile = recv_u32();
    cm[1].id = recv_u32();
    CHECK(fread(cm[1].hiding, P521_PUBKEY_SIZE, 1, stdin) == 1);
    CHECK(fread(cm[1].binding, P521_PUBKEY_SIZE, 1, stdin) == 1);
    p521_frost_sig_share_t z[2];
    const uint8_t *group = key.group_pubkey;
    size_t len = sizeof(msg) - 1;
    if (strcmp(argv[1], "checked") == 0) {
        CHECK(p521_frost_sign_share_and_verify(ctx, z, &sn, &key, cm, 2, msg, len) == P521_OK);
    } else {
        CHECK(p521_frost_sign_share(ctx, z, &sn, &key, cm, 2, msg, len) == P521_OK);
    }
    z[1].profile = recv_u32();
    z[1].id = recv_u32();
    CHECK(fread(z[1].share, P521_SCALAR_SIZE, 1, stdin) == 1);
    CHECK(p521_frost_verify_share(ctx, z + 1, pub + 1, group, cm, 2, msg, len) == P521_OK);
    uint8_t sig[P521_SIG_SIZE];
    CHECK(p521_frost_aggregate(ctx, sig, group, cm, 2, z, 2, pub, msg, len) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, sig, msg, len, group + 1) == P521_OK);
    send_u32(z[0].profile);
    send_u32(z[0].id);
    CHECK(fwrite(z[0].share, P521_SCALAR_SIZE, 1, stdout) == 1);
    CHECK(fwrite(sig, sizeof(sig), 1, stdout) == 1);
    p521_memzero(&key, sizeof(key));
    p521_ctx_destroy(ctx);
    return 0;
}
