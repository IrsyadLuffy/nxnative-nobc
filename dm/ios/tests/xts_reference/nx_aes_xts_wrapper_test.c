#include "NXAESXTS.h"

#include <stdio.h>
#include <string.h>

static int from_hex(const char *hex, unsigned char *out, size_t length) {
    if (strlen(hex) != length * 2) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned int value = 0;
        if (sscanf(hex + i * 2, "%2x", &value) != 1) return 0;
        out[i] = (unsigned char)value;
    }
    return 1;
}

int main(void) {
    static const uint8_t key[32] = {
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
        17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
    };
    struct Vector {
        uint64_t sector;
        const char *plain;
        const char *cipher;
    } vectors[] = {
        {1,
         "13385d82a7ccf1163c6186abd0f51a3f658aafd4f91e43688eb3d8fd22476c91",
         "85af1951cfe1ea1105780d55c482c4659147f4f778768af301eeee6abd3e9a3d"},
        {0x12345678,
         "e80d32577ca1c6eb11365b80a5caef143a5f84a9cef3183d6388add2f71c4166",
         "030e6ab6fe1f2bf58ddb9a12da86d67233105293e835f680e671950614bc014e"}
    };

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        uint8_t plain[32], expected[32], encrypted[32], recovered[32];
        if (!from_hex(vectors[i].plain, plain, sizeof(plain)) ||
            !from_hex(vectors[i].cipher, expected, sizeof(expected)) ||
            !nx_aes128_xts_crypt_data_unit(key, vectors[i].sector, plain,
                                           encrypted, sizeof(plain), 1) ||
            memcmp(encrypted, expected, sizeof(expected)) != 0 ||
            !nx_aes128_xts_crypt_data_unit(key, vectors[i].sector, encrypted,
                                           recovered, sizeof(encrypted), 0) ||
            memcmp(recovered, plain, sizeof(plain)) != 0) {
            fprintf(stderr, "XTS wrapper vector %zu failed\n", i);
            return 1;
        }
    }

    uint8_t block[32] = {0};
    if (nx_aes128_xts_crypt_data_unit(key, 0, block, block, 15, 1) ||
        nx_aes128_xts_crypt_data_unit(key, 0, block, block, 17, 1) ||
        nx_aes128_xts_crypt_data_unit(key, 0, block, block, 32, 2)) {
        fprintf(stderr, "XTS wrapper accepted invalid input\n");
        return 2;
    }

    /* Exercise the NCA2/NCA3 six-block sector schedules with dummy data. */
    uint8_t original[0xC00], encrypted[0xC00], recovered[0xC00];
    for (size_t i = 0; i < sizeof(original); ++i)
        original[i] = (uint8_t)((i * 37U + 11U) & 0xffU);

    for (unsigned int version = 2; version <= 3; ++version) {
        static const uint64_t nca2_sectors[6] = {0, 1, 0, 0, 0, 0};
        memcpy(encrypted, original, sizeof(original));
        for (size_t block = 0; block < 6; ++block) {
            uint64_t sector = version == 3 ? (uint64_t)block : nca2_sectors[block];
            uint8_t temporary[0x200];
            if (!nx_aes128_xts_crypt_data_unit(key, sector,
                    original + block * 0x200, temporary, sizeof(temporary), 1)) {
                fprintf(stderr, "NCA%u test encryption failed at block %zu\\n", version, block);
                return 3;
            }
            memcpy(encrypted + block * 0x200, temporary, sizeof(temporary));
        }
        memcpy(recovered, encrypted, sizeof(encrypted));
        if (!nx_nca_decrypt_header(recovered, key, version) ||
            memcmp(recovered, original, sizeof(original)) != 0) {
            fprintf(stderr, "NCA%u header schedule test failed\\n", version);
            return 4;
        }
    }
    if (nx_nca_decrypt_header(recovered, key, 1) ||
        nx_nca_decrypt_header(recovered, key, 4)) {
        fprintf(stderr, "NCA header decryptor accepted unsupported version\\n");
        return 5;
    }

    puts("NX AES-128-XTS wrapper and NCA2/NCA3 schedule tests passed");
    return 0;
}
