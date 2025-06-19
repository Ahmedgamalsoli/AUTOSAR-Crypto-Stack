//
//  aes_key_wrap.h
//  Integrated_crypto_driver
//
//  Created by Ahmed Khalifa on 6/12/25.
//

#ifndef AES_KEY_WRAP_H
#define AES_KEY_WRAP_H

#include <mbedtls/aes.h>
#include <mbedtls/platform.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define AES_KEY_WRAP_RFC3394 0
#define AES_KEY_WRAP_RFC5649 1

// Error codes
#define AES_KEY_WRAP_SUCCESS 0
#define AES_KEY_WRAP_INVALID_KEY -1
#define AES_KEY_WRAP_ALLOC_FAILED -2
#define AES_KEY_WRAP_INVALID_INPUT -3
#define AES_KEY_WRAP_INTEGRITY_FAILED -4
#define AES_KEY_WRAP_INVALID_LENGTH -5
#define AES_KEY_WRAP_CRYPTO_FAILED -6

// Key Wrap functions
int aes_key_wrap_wrap(
    const uint8_t *plainTextIn, size_t plainTextInLen,
    const uint8_t *keyEncKeyIn, size_t keyEncKeyInLen,
    uint8_t **cipherOut, size_t *cipherOutLen,
    int spec
);

int aes_key_wrap_unwrap(
    const uint8_t *cipherTextIn, size_t cipherTextInLen,
    const uint8_t *keyEncKeyIn, size_t keyEncKeyInLen,
    uint8_t **plainTextOut, size_t *plainTextOutLen,
    int spec
);

// Utility functions
int hexdigit2int(char hexdigit);
uint8_t *hex2bytes(const char *hex, size_t *out_len);
char *bytes2hex(const uint8_t *data, size_t len);

#endif // AES_KEY_WRAP_H
