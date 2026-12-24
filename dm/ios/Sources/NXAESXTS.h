#ifndef NX_AES_XTS_H
#define NX_AES_XTS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Encrypts or decrypts one XTS data unit using a 32-byte AES-128-XTS key.
 * Nintendo's sector number is encoded as a 16-byte big-endian tweak.
 *
 * The caller owns key/input/output storage. This function does not persist or
 * log key material. data_length must be at least 16 bytes and a multiple of
 * 16; Nintendo NCA header sectors are 0x200 bytes.
 *
 * Returns 1 on success, 0 on invalid arguments or cryptographic failure.
 */
/*
 * Decrypts the encrypted 0xC00-byte NCA header in place.
 * format_version must be 2 or 3. NCA3 uses sectors 0..5; NCA2 uses
 * sectors 0,1,0,0,0,0 for the six 0x200-byte blocks.
 */
int nx_nca_decrypt_header(uint8_t header[0xC00],
                          const uint8_t header_key[32],
                          unsigned int format_version);

int nx_aes128_xts_crypt_data_unit(const uint8_t key[32],
                                  uint64_t sector_number,
                                  const uint8_t *input,
                                  uint8_t *output,
                                  size_t data_length,
                                  int encrypt);

#ifdef __cplusplus
}
#endif

#endif
