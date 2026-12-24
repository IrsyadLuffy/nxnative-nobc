#include <mbedtls/aes.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static int openssl_xts(const unsigned char key[32], const unsigned char tweak[16],
                       const unsigned char input[512], unsigned char output[512],
                       int encrypt) {
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-128-XTS", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first = 0, last = 0, ok = 0;
    if (cipher == NULL || ctx == NULL) goto done;
    if ((encrypt ? EVP_EncryptInit_ex2(ctx, cipher, key, tweak, NULL)
                 : EVP_DecryptInit_ex2(ctx, cipher, key, tweak, NULL)) != 1) goto done;
    if ((encrypt ? EVP_EncryptUpdate(ctx, output, &first, input, 512)
                 : EVP_DecryptUpdate(ctx, output, &first, input, 512)) != 1) goto done;
    if ((encrypt ? EVP_EncryptFinal_ex(ctx, output + first, &last)
                 : EVP_DecryptFinal_ex(ctx, output + first, &last)) != 1) goto done;
    ok = first + last == 512;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ok;
}

static int mbedtls_xts(const unsigned char key[32], const unsigned char tweak[16],
                       const unsigned char input[512], unsigned char output[512],
                       int encrypt) {
    mbedtls_aes_xts_context ctx;
    int ret;
    mbedtls_aes_xts_init(&ctx);
    ret = encrypt ? mbedtls_aes_xts_setkey_enc(&ctx, key, 256)
                  : mbedtls_aes_xts_setkey_dec(&ctx, key, 256);
    if (ret == 0) ret = mbedtls_aes_crypt_xts(&ctx,
        encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
        512, tweak, input, output);
    mbedtls_aes_xts_free(&ctx);
    return ret == 0;
}

/* hactool get_tweak(): a sector number encoded from byte 15 backwards. */
static void nintendo_tweak(unsigned char tweak[16], unsigned long long sector) {
    for (int i = 15; i >= 0; --i) {
        tweak[i] = (unsigned char)(sector & 0xff);
        sector >>= 8;
    }
}

static int check_sector(const unsigned char key[32], unsigned long long sector) {
    unsigned char tweak[16], plain[512], ossl[512], mbed[512], recovered[512];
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

int main(void) {
    unsigned char key[32];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (unsigned char)(i + 1);

    /* Check sector zero and nonzero sectors independently. */
    const unsigned long long sectors[] = {0, 1, 2, 5, 0x12345678ULL};
    for (size_t i = 0; i < sizeof(sectors) / sizeof(sectors[0]); ++i)
        if (!check_sector(key, sectors[i])) return 1;

    /* NCA3: six header sectors use consecutive sector numbers 0..5. */
    for (unsigned long long sector = 0; sector < 6; ++sector)
        if (!check_sector(key, sector)) return 2;

    /* NCA2: first two sectors use 0,1; each FS header starts again at sector 0. */
    const unsigned long long nca2_header_sectors[] = {0, 1, 0, 0, 0, 0};
    for (size_t i = 0; i < sizeof(nca2_header_sectors) / sizeof(nca2_header_sectors[0]); ++i)
        if (!check_sector(key, nca2_header_sectors[i])) return 3;

    OPENSSL_cleanse(key, sizeof(key));
    puts("Mbed TLS/OpenSSL agree for Nintendo XTS tweaks and NCA2/NCA3 header schedules");
    return 0;
}
