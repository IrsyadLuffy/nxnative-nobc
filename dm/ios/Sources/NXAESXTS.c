#include "NXAESXTS.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>

int nx_nca_decrypt_header(uint8_t header[0xC00],
                          const uint8_t header_key[32],
                          unsigned int format_version) {
    if (header == NULL || header_key == NULL ||
        (format_version != 2 && format_version != 3)) {
        return 0;
    }

    uint8_t decrypted[0xC00];
    static const uint64_t nca2_sectors[6] = {0, 1, 0, 0, 0, 0};

    for (size_t block = 0; block < 6; ++block) {
        uint64_t sector = format_version == 3 ? (uint64_t)block : nca2_sectors[block];
        if (!nx_aes128_xts_crypt_data_unit(header_key, sector,
                                           header + block * 0x200,
                                           decrypted + block * 0x200,
                                           0x200, 0)) {
            OPENSSL_cleanse(decrypted, sizeof(decrypted));
            return 0;
        }
    }

    memcpy(header, decrypted, sizeof(decrypted));
    OPENSSL_cleanse(decrypted, sizeof(decrypted));
    return 1;
}

int nx_aes128_xts_crypt_data_unit(const uint8_t key[32],
                                  uint64_t sector_number,
                                  const uint8_t *input,
                                  uint8_t *output,
                                  size_t data_length,
                                  int encrypt) {
    if (key == NULL || input == NULL || output == NULL ||
        data_length < 16 || data_length > (size_t)INT_MAX ||
        (data_length % 16) != 0 || (encrypt != 0 && encrypt != 1)) {
        return 0;
    }

    uint8_t tweak[16] = {0};
    uint64_t value = sector_number;
    for (int i = 15; i >= 8; --i) {
        tweak[i] = (uint8_t)(value & 0xffU);
        value >>= 8;
    }

    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-128-XTS", NULL);
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int first = 0;
    int final = 0;
    int ok = 0;

    if (cipher == NULL || context == NULL) {
        goto cleanup;
    }

    int initialized = encrypt
        ? EVP_EncryptInit_ex2(context, cipher, key, tweak, NULL)
        : EVP_DecryptInit_ex2(context, cipher, key, tweak, NULL);
    if (initialized != 1) {
        goto cleanup;
    }

    int updated = encrypt
        ? EVP_EncryptUpdate(context, output, &first, input, (int)data_length)
        : EVP_DecryptUpdate(context, output, &first, input, (int)data_length);
    if (updated != 1) {
        goto cleanup;
    }

    int finalized = encrypt
        ? EVP_EncryptFinal_ex(context, output + first, &final)
        : EVP_DecryptFinal_ex(context, output + first, &final);
    if (finalized != 1 || (size_t)(first + final) != data_length) {
        goto cleanup;
    }

    ok = 1;

cleanup:
    OPENSSL_cleanse(tweak, sizeof(tweak));
    EVP_CIPHER_CTX_free(context);
    EVP_CIPHER_free(cipher);
    return ok;
}
