//
//  main.c
//  keyss_flash
//
//  Created by Ahmed Khalifa on 5/13/25.
//

#include <stdio.h>
//#include "flash_driver.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "include/Crypto.h"
#include "flash_driver/flash_driver.h"
#define AES_KEY_SIZE 16


//const char AES_KEY_DATA1[AES_KEY_SIZE] = {
//    0x00, 0x11, 0x22, 0x33,
//    0x44, 0x55, 0x66, 0x77,
//    0x88, 0x99, 0xaa, 0xbb,
//    0xcc, 0xdd, 0xee, 0xff
//};
//
//const char AES_KEY_DATA2[AES_KEY_SIZE] = {
//    0xff, 0xff, 0xff, 0xff,
//    0x44, 0x55, 0x66, 0x77,
//    0x88, 0x99, 0xaa, 0xbb,
//    0xff, 0xff, 0xff, 0xff
//};
//CryptoKeyElement GCM_KeyElement1 = {
//    .CryptoKeyElementId=0,
//    .CryptoKeyElementAllowPartialAccess = false,
//    .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
//    .CryptoKeyElementInitValue = AES_KEY_DATA1,
//    .CryptoKeyElementPersist = false,
//    .CryptoKeyElementReadAccess = CRYPTO_RA_DENIED,
//    .CryptoKeyElementSize = 16,
//    .CryptoKeyElementWriteAccess =  CRYPTO_WA_DENIED
//};
//
//CryptoKeyElement GCM_KeyElement2 = {
//    .CryptoKeyElementId=0,
//    .CryptoKeyElementAllowPartialAccess = false,
//    .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
//    .CryptoKeyElementInitValue = AES_KEY_DATA2,
//    .CryptoKeyElementPersist = false,
//    .CryptoKeyElementReadAccess = CRYPTO_RA_DENIED,
//    .CryptoKeyElementSize = 16,
//    .CryptoKeyElementWriteAccess =  CRYPTO_WA_DENIED
//};
//
//CryptoKeyType GCM_KeyType = {
//    .CryptoKeyElementArray = { &GCM_KeyElement1 ,&GCM_KeyElement2}
//};
//
//CryptoKey CryptoKey1 = {
//    .CryptoKeyId = 0,
//    .CryptoKeyNvBlockRef=NULL_PTR,
//    .CryptoKeyTypeRef = &GCM_KeyType
//};
//
//
///* PB structure used with Crypto_Init API */
//const Crypto_ConfigType Crypto_PBConfig = {
//  .NumPrimitives     = CRYPTO_MAX_PRIMITIVES,
//  .PrimitiveRefs     = {
//    &MacGenerate_Primitive,
//    &MacVerify_Primitive
//  },
//
//  .NumDriverObjects  = CRYPTO_MAX_DRIVER_OBJECTS,
//  .DriverObjectRefs  = {
//    &CryptoObject_MAC
//  },
//
//  .NumKeys           = CRYPTO_MAX_KEYS,
//  .KeyRefs           = {
//    &CryptoKey1
//  }
//};

// Dummy AES key for testing
uint8_t testKey1[16] = {
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB,
    0xCC, 0xDD, 0xEE, 0xFF
};

uint8_t testKey2[16] = {
    0x01, 0x23, 0x45, 0x67,
    0x89, 0xAB, 0xCD, 0xEF,
    0xFE, 0xDC, 0xBA, 0x98,
    0x76, 0x54, 0x32, 0x10
};
uint8_t testKey3[16] = {
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67
};
void printHex(const char* label, const uint8_t* data, uint32_t length) {
    printf("%s", label);
    for (uint32_t i = 0; i < length; i++) {
        printf("%02X ", data[i]);
    }
    printf("\n");
}
int main(void) {
    Crypto_Init(&Crypto_PBConfig);
    uint8_t out1[32], out2[32];
    uint8_t outputBuffer1[32];
    uint8_t outputBuffer2[32];
    uint32 len1 = sizeof(outputBuffer1);
    uint32 len2 = sizeof(outputBuffer2);
    
    Crypto_DebugPrintRamBlocks();

    printf("\n=== Reading Key Elements 1===\n");

    if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
            printHex("KeyElement 0 read: ", outputBuffer1, len1);
        } else {
            printf("Failed to read KeyElement 0.\n");
        }

        if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
            printHex("KeyElement 1 read: ", outputBuffer2, len2);
        } else {
            printf("Failed to read KeyElement 1.\n");
        }
    printf("=== Writing Key Elements ===\n");

        if (Crypto_KeyElementSet(0, 0, testKey1, sizeof(testKey1)) == E_OK) {
            printf("KeyElement 0 written successfully.\n");
        } else {
            printf("Failed to write KeyElement 0.\n");
        }

        if (Crypto_KeyElementSet(0, 1, testKey2, sizeof(testKey2)) == E_OK) {
            printf("KeyElement 1 written successfully.\n");
        } else {
            printf("Failed to write KeyElement 1.\n");
        }

    printf("\n=== Reading Key Elements 2===\n");

    if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
            printHex("KeyElement 0 read: ", outputBuffer1, len1);
        } else {
            printf("Failed to read KeyElement 0.\n");
        }

        if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
            printHex("KeyElement 1 read: ", outputBuffer2, len2);
        } else {
            printf("Failed to read KeyElement 1.\n");
        }

    /* 2) Mark each key VALID, then read back – should succeed */
        printf("\n=== Validating Keys & Reading ===\n");
        if (Crypto_KeySetValid(0) == E_OK) {
            printf("KeySetValid(0): OK\n");
            if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
                printHex("  Read key0 el0: ", out1, len1);
            else
                printf("  Read key0 el0 FAILED\n");
        } else {
            printf("KeySetValid(0): FAILED\n");
        }

    Crypto_DebugPrintRamBlocks();
    print_flash_memory();
    
   

    
    
    
    
    
    if (Crypto_KeyElementSet(0, 0, testKey3, sizeof(testKey1)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 0.\n");
    }

    if (Crypto_KeyElementSet(0, 1, testKey3, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    Crypto_DebugPrintRamBlocks();

    /* 3) Mark each key INVALID, then read back – should now fail */
        printf("\n=== Invalidating Keys & Attempting Read ===\n");
        if (Crypto_KeySetInvalid(0) == E_OK) {
            printf("KeySetInvalid(0): OK  → read should FAIL\n");
            if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
                printf("  Unexpected SUCCESS on reading invalidated key0\n");
            else
                printf("  Read key0 correctly FAILED\n");
        } else {
            printf("KeySetInvalid(0): FAILED\n");
        }
    Crypto_Init(&Crypto_PBConfig);
    Crypto_DebugPrintRamBlocks();
    print_flash_memory();

    return 0;
}
