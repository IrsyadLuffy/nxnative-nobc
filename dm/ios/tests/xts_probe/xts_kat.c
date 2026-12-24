#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

static int from_hex(const char *hex, unsigned char *out, size_t expected) {
    if (strlen(hex) != expected * 2) return 0;
    for (size_t i = 0; i < expected; i++) {
        unsigned int value = 0;
        if (sscanf(hex + (i * 2), "%2x", &value) != 1) return 0;
        out[i] = (unsigned char)value;
    }
    return 1;
}

static int xts_kat(void) {
    static const char key_hex[] =
        "11111111111111111111111111111111"
        "22222222222222222222222222222222";
    static const char tweak_hex[] = "33333333330000000000000000000000";
    static const char plain_hex[] =
        "44444444444444444444444444444444"
        "44444444444444444444444444444444";
    static const char cipher_hex[] =
        "c454185e6a16936e39334038acef838b"
        "fb186fff7480adc4289382ecd6d394f0";
    unsigned char key[32], tweak[16], plain[32], expected[32];
    unsigned char output[64], recovered[64];
    int out_len = 0, final_len = 0, recovered_len = 0, recovered_final = 0;
    int ok = 0;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    if (!from_hex(key_hex, key, sizeof(key)) ||
        !from_hex(tweak_hex, tweak, sizeof(tweak)) ||
        !from_hex(plain_hex, plain, sizeof(plain)) ||
        !from_hex(cipher_hex, expected, sizeof(expected))) return 0;

    cipher = EVP_CIPHER_fetch(NULL, "AES-128-XTS", NULL);
    ctx = EVP_CIPHER_CTX_new();
    if (cipher == NULL || ctx == NULL) goto done;

    if (EVP_EncryptInit_ex2(ctx, cipher, key, tweak, NULL) != 1 ||
        EVP_EncryptUpdate(ctx, output, &out_len, plain, sizeof(plain)) != 1 ||
        EVP_EncryptFinal_ex(ctx, output + out_len, &final_len) != 1 ||
        (size_t)(out_len + final_len) != sizeof(expected) ||
        CRYPTO_memcmp(output, expected, sizeof(expected)) != 0) goto done;

    if (EVP_DecryptInit_ex2(ctx, cipher, key, tweak, NULL) != 1 ||
        EVP_DecryptUpdate(ctx, recovered, &recovered_len, output, out_len + final_len) != 1 ||
        EVP_DecryptFinal_ex(ctx, recovered + recovered_len, &recovered_final) != 1 ||
        (size_t)(recovered_len + recovered_final) != sizeof(plain) ||
        CRYPTO_memcmp(recovered, plain, sizeof(plain)) != 0) goto done;

    ok = 1;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(output, sizeof(output));
    OPENSSL_cleanse(recovered, sizeof(recovered));
    return ok;
}

int main(void) {
    if (!xts_kat()) {
        fprintf(stderr, "AES-128-XTS IEEE 1619 known-answer test FAILED\n");
        return 1;
    }
    puts("AES-128-XTS IEEE 1619 known-answer test passed");
    return 0;
}
