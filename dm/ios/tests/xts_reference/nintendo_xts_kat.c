#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

/*
 * Fixed Nintendo-style XTS tweak vectors.
 *
 * Expected ciphertexts were generated with a separate reference calculation:
 * AES-128-ECB for the XTS data key and tweak key, followed by the IEEE 1619
 * XTS xor/alpha-multiply construction. The 16-byte data-unit input is the
 * big-endian encoding used by hactool's get_tweak() loop.
 *
 * These are synthetic test vectors, not ciphertext from a retail NCA.
 */

typedef struct {
    const char *name;
    const char *tweak_hex;
    const char *plain_hex;
    const char *cipher_hex;
} TestVector;

static int decode_hex(const char *hex, unsigned char *out, size_t length) {
    if (strlen(hex) != length * 2) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned int value = 0;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return 0;
        out[i] = (unsigned char)value;
    }
    return 1;
}

static int transform(const unsigned char key[32], const unsigned char tweak[16],
                     const unsigned char input[32], unsigned char output[32],
                     int encrypt) {
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-128-XTS", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first = 0, last = 0, ok = 0;
    if (cipher == NULL || ctx == NULL) goto done;
    if ((encrypt ? EVP_EncryptInit_ex2(ctx, cipher, key, tweak, NULL)
                 : EVP_DecryptInit_ex2(ctx, cipher, key, tweak, NULL)) != 1) goto done;
    if ((encrypt ? EVP_EncryptUpdate(ctx, output, &first, input, 32)
                 : EVP_DecryptUpdate(ctx, output, &first, input, 32)) != 1) goto done;
    if ((encrypt ? EVP_EncryptFinal_ex(ctx, output + first, &last)
                 : EVP_DecryptFinal_ex(ctx, output + first, &last)) != 1) goto done;
    ok = first + last == 32;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ok;
}

static int run_vector(const unsigned char key[32], const TestVector *vector) {
    unsigned char tweak[16], plain[32], expected[32], encrypted[32], recovered[32];
    int ok = 0;
    if (!decode_hex(vector->tweak_hex, tweak, sizeof(tweak)) ||
        !decode_hex(vector->plain_hex, plain, sizeof(plain)) ||
        !decode_hex(vector->cipher_hex, expected, sizeof(expected))) {
        fprintf(stderr, "%s: invalid test-vector encoding\n", vector->name);
        goto done;
    }
    if (!transform(key, tweak, plain, encrypted, 1) ||
        CRYPTO_memcmp(encrypted, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "%s: ciphertext did not match fixed reference value\n", vector->name);
        goto done;
    }
    if (!transform(key, tweak, expected, recovered, 0) ||
        CRYPTO_memcmp(recovered, plain, sizeof(plain)) != 0) {
        fprintf(stderr, "%s: decryption did not recover the known plaintext\n", vector->name);
        goto done;
    }
    printf("%s passed\n", vector->name);
    ok = 1;
done:
    OPENSSL_cleanse(plain, sizeof(plain));
    OPENSSL_cleanse(encrypted, sizeof(encrypted));
    OPENSSL_cleanse(recovered, sizeof(recovered));
    return ok;
}

int main(void) {
    static const unsigned char key[32] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
        0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
        0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
        0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20
    };
    static const TestVector vectors[] = {
        {
            "Nintendo sector 1 fixed XTS vector",
            "00000000000000000000000000000001",
            "13385d82a7ccf1163c6186abd0f51a3f"
            "658aafd4f91e43688eb3d8fd22476c91",
            "85af1951cfe1ea1105780d55c482c465"
            "9147f4f778768af301eeee6abd3e9a3d"
        },
        {
            "Nintendo sector 0x12345678 fixed XTS vector",
            "00000000000000000000000012345678",
            "e80d32577ca1c6eb11365b80a5caef14"
            "3a5f84a9cef3183d6388add2f71c4166",
            "030e6ab6fe1f2bf58ddb9a12da86d672"
            "33105293e835f680e671950614bc014e"
        }
    };

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i)
        if (!run_vector(key, &vectors[i])) return (int)i + 1;

    puts("All fixed Nintendo-style AES-XTS vectors passed");
    return 0;
}
