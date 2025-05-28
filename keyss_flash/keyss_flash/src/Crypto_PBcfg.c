/*
 * Crypto_PBcfg.c
 *
 *  Created on: Apr 16, 2025
 *      Author: Ahmed Gamal
 
 updated :Ahmed Khalifa
 */
#include "Crypto.h"
#include "../include/Crypto_Cfg.h"
#include <stdbool.h>



// CryptoObject Instantation
CryptoPrimitive MacVerify_Primitive = {
    .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},    
    .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},   
    .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
    .CryptoPrimitiveService = CRYPTO_MACVERIFY,
    .CryptoPrimitiveSupportContext = false,
    .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
    .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},                
    .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}      
};

CryptoPrimitive MacGenerate_Primitive = {
    .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},  
    .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},    
    .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
    .CryptoPrimitiveService = CRYPTO_MACGENERATE,
    .CryptoPrimitiveSupportContext = false,
    .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
    .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},               
    .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}     
};


CryptoDriverObject CryptoObject_MAC = {
    .CryptoDriverObjectId = 0,
    .CryptoQueueSize = 0,  // We aren't supporting Crypto Queues
    .CryptoDefaultRandomKeyRef = NULL_PTR,  // not needed for MAC operations
    .CryptoDefaultRandomPrimitiveRef = NULL_PTR,  // also not needed for MAC
    .CryptoPrimitiveRef = {
        &MacGenerate_Primitive,
        &MacVerify_Primitive
    }
};

const char AES_KEY_DATA1[AES_KEY_SIZE] = {
    0xff, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff
};

const char AES_KEY_DATA2[AES_KEY_SIZE] = {
    0xff, 0xff, 0xff, 0xff,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb,
    0xff, 0xff, 0xff, 0xff
};
CryptoKeyElement GCM_KeyElement1 = {
    .CryptoKeyElementId=0,
    .CryptoKeyElementAllowPartialAccess = false,
    .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
    .CryptoKeyElementInitValue = AES_KEY_DATA1,
    .CryptoKeyElementPersist = true,
    .CryptoKeyElementReadAccess = CRYPTO_RA_ALLOWED,
    .CryptoKeyElementSize = 16,
    .CryptoKeyElementWriteAccess =  CRYPTO_WA_ALLOWED  
};

CryptoKeyElement GCM_KeyElement2 = {
    .CryptoKeyElementId=1,
    .CryptoKeyElementAllowPartialAccess = false,
    .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
    .CryptoKeyElementInitValue = AES_KEY_DATA2,
    .CryptoKeyElementPersist = true,
    .CryptoKeyElementReadAccess = CRYPTO_RA_ALLOWED,
    .CryptoKeyElementSize = 16,
    .CryptoKeyElementWriteAccess =  CRYPTO_WA_ALLOWED
};

CryptoKeyType GCM_KeyType = {
    .CryptoKeyElementArray = { &GCM_KeyElement1 ,&GCM_KeyElement2}
};



// Assignment to struct
CryptoNvBlockDescriptorRefType NvBlockCallbacks_KEY1 = {
    .Crypto_MyComponent_NvBlock_Init= Crypto_MyComponent_NvBlock_Init_KEY1,
    .Crypto_MyComponent_NvBlock_ReadFrom = Crypto_MyComponent_NvBlock_ReadFrom_KEY1,
    .Crypto_MyComponent_NvBlock_WriteTo = Crypto_MyComponent_NvBlock_WriteTo_KEY1,
    .Crypto_MyComponent_NvBlock_Callback = Crypto_MyComponent_NvBlock_Callback_KEY1
};

CryptoNvBlock block1 = {
    .CryptoNvBlockFailedRetries = 3,
    .CryptoNvBlockProcessing = CRYPTO_NB_BLOCK_IMMEDIATE,
    .CryptoNvBlockDescriptorRef = &NvBlockCallbacks_KEY1
};


// Define the storage
CryptoNvStorage cryptoNvStorage = {
    .CryptoNvBlockArray = { &block1 }
};

CryptoKey CryptoKey1 = {
    .CryptoKeyId = 0,
    .CryptoKeyNvBlockRef=&block1,
    .CryptoKeyTypeRef = &GCM_KeyType
};


/* PB structure used with Crypto_Init API */
const Crypto_ConfigType Crypto_PBConfig = {
  .NumPrimitives     = CRYPTO_MAX_PRIMITIVES,
  .PrimitiveRefs     = {
    &MacGenerate_Primitive,
    &MacVerify_Primitive
  },

  .NumDriverObjects  = CRYPTO_MAX_DRIVER_OBJECTS,
  .DriverObjectRefs  = {
    &CryptoObject_MAC
  },

  .NumKeys           = CRYPTO_MAX_KEYS,
  .KeyRefs           = {
    &CryptoKey1
  },
    
  .NumNvBlocks       = CRYPTO_NV_BLOCK_ARRAY_SIZE,
  .NvBlocks          ={&block1
  }
};
