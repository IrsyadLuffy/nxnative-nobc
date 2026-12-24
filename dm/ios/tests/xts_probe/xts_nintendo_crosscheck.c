#include <mbedtls/aes.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

#define SECTOR_SIZE 0x200
#define HEADER_SIZE 0xC00
#define HEADER_SECTORS (HEADER_SIZE / SECTOR_SIZE)

static int openssl_xts(const unsigned char key[32], const unsigned char tweak[16],
                       const unsigned char input[SECTOR_SIZE], unsigned char output[SECTOR_SIZE],
                       int encrypt) {
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-128-XTS", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first = 0, last = 0, ok = 0;
    if (cipher == NULL || ctx == NULL) goto done;
    if ((encrypt ? EVP_EncryptInit_ex2(ctx, cipher, key, tweak, NULL)
                 : EVP_DecryptInit_ex2(ctx, cipher, key, tweak, NULL)) != 1) goto done;
    if ((encrypt ? EVP_EncryptUpdate(ctx, output, &first, input, SECTOR_SIZE)
                 : EVP_DecryptUpdate(ctx, output, &first, input, SECTOR_SIZE)) != 1) goto done;
    if ((encrypt ? EVP_EncryptFinal_ex(ctx, output + first, &last)
                 : EVP_DecryptFinal_ex(ctx, output + first, &last)) != 1) goto done;
    ok = first + last == SECTOR_SIZE;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ok;
}

static int mbedtls_xts(const unsigned char key[32], const unsigned char tweak[16],
                       const unsigned char input[SECTOR_SIZE], unsigned char output[SECTOR_SIZE],
                       int encrypt) {
    mbedtls_aes_xts_context ctx;
    int ret;
    mbedtls_aes_xts_init(&ctx);
    ret = encrypt ? mbedtls_aes_xts_setkey_enc(&ctx, key, 256)
                  : mbedtls_aes_xts_setkey_dec(&ctx, key, 256);
    if (ret == 0) ret = mbedtls_aes_crypt_xts(&ctx,
        encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
        SECTOR_SIZE, tweak, input, output);
    mbedtls_aes_xts_free(&ctx);
    return ret == 0;
}

/* Matches hactool's get_tweak(): encode the sector number into bytes 15..0. */
static void nintendo_tweak(unsigned char tweak[16], unsigned long long sector) {
    for (int i = 15; i >= 0; --i) {
        tweak[i] = (unsigned char)(sector & 0xff);
        sector >>= 8;
    }
}

static int check_sector(const unsigned char key[32], unsigned long long sector) {
    unsigned char tweak[16], plain[SECTOR_SIZE], ossl[SECTOR_SIZE], mbed[SECTOR_SIZE];
    unsigned char recovered[SECTOR_SIZE];
    nintendo_tweak(tweak, sector);
    for (size_t i = 0; i < sizeof(plain); ++i)
        plain[i] = (unsigned char)((i * 37u + sector * 19u + (i >> 3)) & 0xffu);

    if (!openssl_xts(key, tweak, plain, ossl, 1) ||
        !mbedtls_xts(key, tweak, plain, mbed, 1) ||
        CRYPTO_memcmp(ossl, mbed, sizeof(ossl)) != 0 ||
        !openssl_xts(key, tweak, ossl, recovered, 0) ||
        CRYPTO_memcmp(recovered, plain, sizeof(plain)) != 0 ||
        !mbedtls_xts(key, tweak, mbed, recovered, 0) ||
        CRYPTO_memcmp(recovered, plain, sizeof(plain)) != 0) {
        fprintf(stderr, "AES-XTS cross-check failed for Nintendo sector %llu\n", sector);
        return 0;
    }
    return 1;
}

/*
 * Exercise a complete 0xC00-byte NCA header as six independent 0x200-byte
 * XTS data units. NCA3 uses sectors 0..5. NCA2 uses 0,1 for the first 0x400
 * bytes, then resets each of the four FS-header data units to sector zero.
 */
static int check_header_schedule(const unsigned char key[32], const char *name,
                                 const unsigned long long sectors[HEADER_SECTORS]) {
    unsigned char plain[HEADER_SIZE], openssl_cipher[HEADER_SIZE];
    unsigned char mbed_cipher[HEADER_SIZE], openssl_recovered[HEADER_SIZE];
    unsigned char mbed_recovered[HEADER_SIZE];

    for (size_t i = 0; i < sizeof(plain); ++i)
        plain[i] = (unsigned char)((i * 29u + (i >> 4) + 0x5a) & 0xffu);

    for (size_t i = 0; i < HEADER_SECTORS; ++i) {
        unsigned char tweak[16];
        size_t offset = i * SECTOR_SIZE;
        nintendo_tweak(tweak, sectors[i]);
        if (!openssl_xts(key, tweak, plain + offset, openssl_cipher + offset, 1) ||
            !mbedtls_xts(key, tweak, plain + offset, mbed_cipher + offset, 1)) {
            fprintf(stderr, "%s header encryption failed at sector slot %zu\n", name, i);
            return 0;
        }
    }

    if (CRYPTO_memcmp(openssl_cipher, mbed_cipher, HEADER_SIZE) != 0) {
        fprintf(stderr, "%s OpenSSL/Mbed TLS ciphertext mismatch\n", name);
        return 0;
    }

    for (size_t i = 0; i < HEADER_SECTORS; ++i) {
        unsigned char tweak[16];
        size_t offset = i * SECTOR_SIZE;
        nintendo_tweak(tweak, sectors[i]);
        if (!openssl_xts(key, tweak, openssl_cipher + offset, openssl_recovered + offset, 0) ||
            !mbedtls_xts(key, tweak, mbed_cipher + offset, mbed_recovered + offset, 0)) {
            fprintf(stderr, "%s header decryption failed at sector slot %zu\n", name, i);
            return 0;
        }
    }

    if (CRYPTO_memcmp(openssl_recovered, plain, HEADER_SIZE) != 0 ||
        CRYPTO_memcmp(mbed_recovered, plain, HEADER_SIZE) != 0) {
        fprintf(stderr, "%s header round-trip mismatch\n", name);
        return 0;
    }

    printf("%s 0xC00 header schedule passed\n", name);
    OPENSSL_cleanse(plain, sizeof(plain));
    OPENSSL_cleanse(openssl_cipher, sizeof(openssl_cipher));
    OPENSSL_cleanse(mbed_cipher, sizeof(mbed_cipher));
    OPENSSL_cleanse(openssl_recovered, sizeof(openssl_recovered));
    OPENSSL_cleanse(mbed_recovered, sizeof(mbed_recovered));
    return 1;
}

int main(void) {
    unsigned char key[32];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (unsigned char)(i + 1);

    const unsigned long long sectors[] = {0, 1, 2, 5, 0x12345678ULL};
    for (size_t i = 0; i < sizeof(sectors) / sizeof(sectors[0]); ++i)
        if (!check_sector(key, sectors[i])) return 1;

    const unsigned long long nca3[HEADER_SECTORS] = {0, 1, 2, 3, 4, 5};
    const unsigned long long nca2[HEADER_SECTORS] = {0, 1, 0, 0, 0, 0};
    if (!check_header_schedule(key, "NCA3", nca3)) return 2;
    if (!check_header_schedule(key, "NCA2", nca2)) return 3;

    OPENSSL_cleanse(key, sizeof(key));
    puts("OpenSSL and Mbed TLS agree for Nintendo XTS sector tweaks and full NCA2/NCA3 header schedules");
    return 0;
}
