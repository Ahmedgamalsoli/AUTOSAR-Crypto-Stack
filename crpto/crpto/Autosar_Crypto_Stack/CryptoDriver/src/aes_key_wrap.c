//
//  aes_key_wrap.c
//  Integrated_crypto_driver
//
//  Created by Ahmed Khalifa on 6/13/25.
//

#include "aes_key_wrap.h"
#include <mbedtls/aes.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdio.h>

// RFC3394 initial value
static const uint8_t initialValue3394[8] = {0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6,0xA6};
// RFC5649 initial value prefix
static const uint8_t initialValue5649[4] = {0xA6,0x59,0x59,0xA6};

// Helper function for AES ECB encryption
static int aes_ecb_encrypt(mbedtls_aes_context *ctx,
                           const uint8_t *input, uint8_t *output) {
    return mbedtls_aes_crypt_ecb(ctx, MBEDTLS_AES_ENCRYPT, input, output);
}

// Helper function for AES ECB decryption
static int aes_ecb_decrypt(mbedtls_aes_context *ctx,
                           const uint8_t *input, uint8_t *output) {
    return mbedtls_aes_crypt_ecb(ctx, MBEDTLS_AES_DECRYPT, input, output);
}

int aes_key_wrap_wrap(
    const uint8_t *plainTextIn, size_t plainTextInLen,
    const uint8_t *keyEncKeyIn, size_t keyEncKeyInLen,
    uint8_t **cipherOut, size_t *cipherOutLen,
    int spec)
{
    // Initialize output pointers
    *cipherOut = NULL;
    *cipherOutLen = 0;
    
    // Validate key length
    if (keyEncKeyInLen != 16 && keyEncKeyInLen != 24 && keyEncKeyInLen != 32) {
        return AES_KEY_WRAP_INVALID_KEY;
    }

    size_t m = plainTextInLen;
    size_t n = m / 8;
    uint8_t *paddedPlain = NULL;
    size_t paddedLen = m;

    // Handle padding for RFC5649
    if (spec == AES_KEY_WRAP_RFC5649) {
        if (m % 8 != 0) {
            n = (m + 7) / 8; // Round up
            paddedLen = n * 8;
            paddedPlain = (uint8_t *)malloc(paddedLen);
            if (!paddedPlain) return AES_KEY_WRAP_ALLOC_FAILED;
            memcpy(paddedPlain, plainTextIn, m);
            memset(paddedPlain + m, 0, paddedLen - m);
        }
    } else if (spec == AES_KEY_WRAP_RFC3394 && m % 8 != 0) {
        return AES_KEY_WRAP_INVALID_INPUT;
    }

    const uint8_t *plain = paddedPlain ? paddedPlain : plainTextIn;

    // Initialize A (IV)
    uint8_t A[8];
    if (spec == AES_KEY_WRAP_RFC3394) {
        memcpy(A, initialValue3394, 8);
    } else { // RFC5649
        memcpy(A, initialValue5649, 4);
        A[4] = (m >> 24) & 0xFF;
        A[5] = (m >> 16) & 0xFF;
        A[6] = (m >> 8) & 0xFF;
        A[7] = m & 0xFF;
    }

    // Initialize AES context
    mbedtls_aes_context aes_ctx;
    mbedtls_aes_init(&aes_ctx);
    int ret = mbedtls_aes_setkey_enc(&aes_ctx, keyEncKeyIn, keyEncKeyInLen * 8);
    if (ret != 0) {
        if (paddedPlain) free(paddedPlain);
        mbedtls_aes_free(&aes_ctx);
        return AES_KEY_WRAP_CRYPTO_FAILED;
    }

    // Special case for RFC5649 with single block
    if (spec == AES_KEY_WRAP_RFC5649 && n == 1) {
        uint8_t *cipher = (uint8_t *)malloc(16);
        if (!cipher) {
            if (paddedPlain) free(paddedPlain);
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_ALLOC_FAILED;
        }
        
        uint8_t input[16];
        memcpy(input, A, 8);
        memcpy(input + 8, plain, 8);
        
        if (aes_ecb_encrypt(&aes_ctx, input, cipher) != 0) {
            free(cipher);
            if (paddedPlain) free(paddedPlain);
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_CRYPTO_FAILED;
        }
        
        *cipherOut = cipher;
        *cipherOutLen = 16;
        if (paddedPlain) free(paddedPlain);
        mbedtls_aes_free(&aes_ctx);
        return AES_KEY_WRAP_SUCCESS;
    }

    // General case: setup R array
    uint8_t *R = (uint8_t *)malloc(n * 8);
    if (!R) {
        if (paddedPlain) free(paddedPlain);
        mbedtls_aes_free(&aes_ctx);
        return AES_KEY_WRAP_ALLOC_FAILED;
    }
    memcpy(R, plain, n * 8);

    // Perform wrapping rounds
    for (size_t j = 0; j < 6; j++) {
        for (size_t i = 0; i < n; i++) {
            size_t t = n * j + i + 1;
            uint8_t input[16], output[16];
            memcpy(input, A, 8);
            memcpy(input + 8, R + i * 8, 8);
            
            if (aes_ecb_encrypt(&aes_ctx, input, output) != 0) {
                free(R);
                if (paddedPlain) free(paddedPlain);
                mbedtls_aes_free(&aes_ctx);
                return AES_KEY_WRAP_CRYPTO_FAILED;
            }
            
            memcpy(A, output, 8);
            // XOR t into last 4 bytes of A
            A[4] ^= (t >> 24) & 0xFF;
            A[5] ^= (t >> 16) & 0xFF;
            A[6] ^= (t >> 8) & 0xFF;
            A[7] ^= t & 0xFF;
            memcpy(R + i * 8, output + 8, 8);
        }
    }

    // Prepare output
    uint8_t *cipher = (uint8_t *)malloc((n + 1) * 8);
    if (!cipher) {
        free(R);
        if (paddedPlain) free(paddedPlain);
        mbedtls_aes_free(&aes_ctx);
        return AES_KEY_WRAP_ALLOC_FAILED;
    }
    
    memcpy(cipher, A, 8);
    memcpy(cipher + 8, R, n * 8);
    free(R);
    if (paddedPlain) free(paddedPlain);
    mbedtls_aes_free(&aes_ctx);
    
    *cipherOut = cipher;
    *cipherOutLen = (n + 1) * 8;
    return AES_KEY_WRAP_SUCCESS;
}

int aes_key_wrap_unwrap(
    const uint8_t *cipherTextIn, size_t cipherTextInLen,
    const uint8_t *keyEncKeyIn, size_t keyEncKeyInLen,
    uint8_t **plainTextOut, size_t *plainTextOutLen,
    int spec)
{
    // Initialize output pointers
    *plainTextOut = NULL;
    *plainTextOutLen = 0;
    
    // Validate inputs
    if (cipherTextInLen % 8 != 0 || cipherTextInLen < 16) {
        return AES_KEY_WRAP_INVALID_INPUT;
    }
    if (keyEncKeyInLen != 16 && keyEncKeyInLen != 24 && keyEncKeyInLen != 32) {
        return AES_KEY_WRAP_INVALID_KEY;
    }

    size_t n = (cipherTextInLen / 8) - 1; // Number of 64-bit blocks
    uint8_t A[8];
    memcpy(A, cipherTextIn, 8); // First 8 bytes are A

    // Initialize AES context
    mbedtls_aes_context aes_ctx;
    mbedtls_aes_init(&aes_ctx);
    int ret = mbedtls_aes_setkey_dec(&aes_ctx, keyEncKeyIn, keyEncKeyInLen * 8);
    if (ret != 0) {
        mbedtls_aes_free(&aes_ctx);
        return AES_KEY_WRAP_CRYPTO_FAILED;
    }

    uint8_t *plain = NULL;
    size_t plainLen = 0;

    // Special case for RFC5649 with single block
    if (spec == AES_KEY_WRAP_RFC5649 && n == 1) {
        uint8_t output[16];
        if (aes_ecb_decrypt(&aes_ctx, cipherTextIn, output) != 0) {
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_CRYPTO_FAILED;
        }
        
        memcpy(A, output, 8);
        plain = (uint8_t *)malloc(8);
        if (!plain) {
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_ALLOC_FAILED;
        }
        memcpy(plain, output + 8, 8);
        plainLen = 8;
    } else {
        // General case: setup R array
        uint8_t *R = (uint8_t *)malloc(n * 8);
        if (!R) {
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_ALLOC_FAILED;
        }
        memcpy(R, cipherTextIn + 8, n * 8);

        // Perform unwrapping rounds
        for (int j = 5; j >= 0; j--) {
            for (size_t i = n; i > 0; i--) {
                size_t idx = i - 1;
                size_t t = n * j + i;
                uint8_t A_work[8], input[16], output[16];
                memcpy(A_work, A, 8);
                // XOR t into last 4 bytes of A_work
                A_work[4] ^= (t >> 24) & 0xFF;
                A_work[5] ^= (t >> 16) & 0xFF;
                A_work[6] ^= (t >> 8) & 0xFF;
                A_work[7] ^= t & 0xFF;
                memcpy(input, A_work, 8);
                memcpy(input + 8, R + idx * 8, 8);
                
                if (aes_ecb_decrypt(&aes_ctx, input, output) != 0) {
                    free(R);
                    mbedtls_aes_free(&aes_ctx);
                    return AES_KEY_WRAP_CRYPTO_FAILED;
                }
                
                memcpy(A, output, 8);
                memcpy(R + idx * 8, output + 8, 8);
            }
        }

        // Prepare output
        plain = (uint8_t *)malloc(n * 8);
        if (!plain) {
            free(R);
            mbedtls_aes_free(&aes_ctx);
            return AES_KEY_WRAP_ALLOC_FAILED;
        }
        memcpy(plain, R, n * 8);
        plainLen = n * 8;
        free(R);
    }

    mbedtls_aes_free(&aes_ctx);

    // Validate IV and extract length
    if (spec == AES_KEY_WRAP_RFC3394) {
        if (memcmp(A, initialValue3394, 8) != 0) {
            free(plain);
            return AES_KEY_WRAP_INTEGRITY_FAILED;
        }
    } else { // RFC5649
        if (memcmp(A, initialValue5649, 4) != 0) {
            free(plain);
            return AES_KEY_WRAP_INTEGRITY_FAILED;
        }
        size_t extractedLen = (A[4] << 24) | (A[5] << 16) | (A[6] << 8) | A[7];
        if (extractedLen > plainLen) {
            free(plain);
            return AES_KEY_WRAP_INVALID_LENGTH;
        }
        plainLen = extractedLen;
    }

    *plainTextOut = plain;
    *plainTextOutLen = plainLen;
    return AES_KEY_WRAP_SUCCESS;
}

