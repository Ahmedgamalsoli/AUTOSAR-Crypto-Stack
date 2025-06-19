/*
 * Crypto_PBcfg.c
 *
 *  Created on: Apr 16, 2025
 *      Author: Ahmed Gamal
 
 updated :Ahmed Khalifa
 */
// #include "Crypto.h"
#include "Crypto.h"
#include "../include/Crypto_Cfg.h"
#include <stdbool.h>


/*==============================================================================
 *                           Primitives Definitions
 *============================================================================*/
CryptoPrimitive MacVerify_Primitive = {
    .CryptoPrimitiveAlgorithmFamily = {CRYPTO_PRIMITIVE_MAC_VERIFY_ALGOFAM},
    .CryptoPrimitiveAlgorithmMode = {CRYPTO_PRIMITIVE_MAC_VERIFY_ALGOMODE},
    .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_PRIMITIVE_MAC_VERIFY_SECFAM},
    .CryptoPrimitiveService = CRYPTO_PRIMITIVE_MAC_VERIFY_SERVICE,
    .CryptoPrimitiveSupportContext = CRYPTO_PRIMITIVE_MAC_VERIFY_SUPPORT_CONTEXT,
    .CryptoPrimitiveAlgorithmFamilyCustomRef = {NULL_PTR},
    .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
    .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};

CryptoPrimitive MacGenerate_Primitive = {
    .CryptoPrimitiveAlgorithmFamily = {CRYPTO_PRIMITIVE_MAC_GENERATE_ALGOFAM},
    .CryptoPrimitiveAlgorithmMode = {CRYPTO_PRIMITIVE_MAC_GENERATE_ALGOMODE},
    .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_PRIMITIVE_MAC_GENERATE_SECFAM},
    .CryptoPrimitiveService = CRYPTO_PRIMITIVE_MAC_GENERATE_SERVICE,
    .CryptoPrimitiveSupportContext = CRYPTO_PRIMITIVE_MAC_GENERATE_SUPPORT_CONTEXT,
    .CryptoPrimitiveAlgorithmFamilyCustomRef = {NULL_PTR},
    .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
    .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};


CryptoPrimitive Encrypt_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},  
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},    
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_ENCRYPT,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},               
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}     
};


CryptoPrimitive Decrypt_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},  
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},    
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_DECRYPT,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},               
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}     
};

CryptoPrimitive KeyWrap_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_AESKEYWRAP},
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_KEYWRAP,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};

CryptoPrimitive KeyUnwrap_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_AESKEYWRAP},
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_KEYUNWRAP,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};

CryptoPrimitive RNG_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_RNG},
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_NOT_SET},
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_RNG},
  .CryptoPrimitiveService = CRYPTO_KEYUNWRAP,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};

CryptoPrimitive AEADencrypt_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_AEADENCRYPT,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};

CryptoPrimitive AEADdecrypt_Primitive = {
  .CryptoPrimitiveAlgorithmFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveAlgorithmMode = {CRYPTO_ALGOMODE_GCM},
  .CryptoPrimitiveAlgorithmSecondaryFamily = {CRYPTO_ALGOFAM_AES},
  .CryptoPrimitiveService = CRYPTO_AEADDECRYPT,
  .CryptoPrimitiveSupportContext = false,
  .CryptoPrimitiveAlgorithmFamilyCustomRef= {NULL_PTR},
  .CryptoPrimitiveAlgorithmModeCustomRef = {NULL_PTR},
  .CryptoPrimitiveAlgorithmSecondaryFamilyCustomRef = {NULL_PTR}
};



/*==============================================================================
 *                           Driver Objects' Definitions
 *============================================================================*/
CryptoDriverObject CryptoObject_MAC = {
    .CryptoDriverObjectId = CRYPTO_DRIVER_OBJECT_ID_MAC,
    .CryptoQueueSize = CRYPTO_DRIVER_QUEUE_SIZE,
    .CryptoDefaultRandomKeyRef = CRYPTO_DRIVER_RANDOM_KEY_REF,
    .CryptoDefaultRandomPrimitiveRef = CRYPTO_DRIVER_RANDOM_PRIMITIVE_REF,
    .CryptoPrimitiveRef = {
        &MacGenerate_Primitive,
        &MacVerify_Primitive,
        &Encrypt_Primitive,
        &Decrypt_Primitive,
        &AEADencrypt_Primitive,
        &AEADdecrypt_Primitive
    }
};

CryptoDriverObject CryptoObject_KEYWRAPPING = {
    .CryptoDriverObjectId = 1,
    .CryptoQueueSize = 0,
    .CryptoDefaultRandomKeyRef = NULL_PTR,
    .CryptoDefaultRandomPrimitiveRef = NULL_PTR,
    .CryptoPrimitiveRef = {
        &KeyWrap_Primitive,
        &KeyUnwrap_Primitive
    }
};

CryptoDriverObject CryptoObject_RNG = {
    .CryptoDriverObjectId = 2,
    .CryptoQueueSize = 0,
    .CryptoDefaultRandomKeyRef = NULL_PTR,
    .CryptoDefaultRandomPrimitiveRef = NULL_PTR,
    .CryptoPrimitiveRef = {
        &RNG_Primitive
    }
};
/*==============================================================================
 *                           Key Data Definitions
 *============================================================================*/
const uint8 CAK_AES_KEY_DATA[CRYPTO_KEY_ELEMENT_CAK_SIZE] = {
    0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
    0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00
};

const uint8 ICK_AES_KEY_DATA[CRYPTO_KEY_ELEMENT_ICK_SIZE] = {0};
const uint8 ICK_ADD_DATA[32] = {0};

const uint8 KEK_AES_KEY_DATA[CRYPTO_KEY_ELEMENT_KEK_SIZE] = {
    0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F
};
const uint8 KEK_ADD_DATA[32] = {0};

const uint8 SAK_AES_KEY_DATA[CRYPTO_KEY_ELEMENT_SAK_SIZE] = {
    0x07, 0x1B, 0x11, 0x3B,
    0x0C, 0xA7, 0x43, 0xFE,
    0xCC, 0xCF, 0x3D, 0x05,
    0x1F, 0x73, 0x73, 0x82};
const uint8 SAK_IV[12] = {0};

const uint8 SECURITY_AccessSeed_DATA[CRYPTO_KEY_ELEMENT_SEC_SEED_SIZE] = {0};

const uint8 AES_KEY_DATA1[CRYPTO_KEY_ELEMENT_GCM1_SIZE] = {
    0x07, 0x1B, 0x11, 0x3B,
    0x0C, 0xA7, 0x43, 0xFE,
    0xCC, 0xCF, 0x3D, 0x05,
    0x1F, 0x73, 0x73, 0x82
};

const uint8 AES_KEY_DATA2[12] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB
};

/*==============================================================================
 *                         CryptoKeyElement Definitions
 *============================================================================*/
/* CAK Key Element */
CryptoKeyElement CryptoKeyElement_CAK = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_CAK_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_CAK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_CAK_FORMAT,
    .CryptoKeyElementInitValue = CAK_AES_KEY_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_CAK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_CAK_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_CAK_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_CAK_WRITE
};

/* ICK Key Element */
CryptoKeyElement CryptoKeyElement_ICK = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_ICK_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_ICK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_ICK_FORMAT,
    .CryptoKeyElementInitValue = ICK_AES_KEY_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_ICK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_ICK_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_ICK_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_ICK_WRITE
};
CryptoKeyElement ADDITIONAL_ICK = {
    .CryptoKeyElementId = 1,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_ICK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_ICK_FORMAT,
    .CryptoKeyElementInitValue = ICK_ADD_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_ICK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_ICK_READ_ACCESS,
    .CryptoKeyElementSize = 32,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_ICK_WRITE
};

/* KEK Key Element */
CryptoKeyElement CryptoKeyElement_KEK = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_KEK_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_KEK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_KEK_FORMAT,
    .CryptoKeyElementInitValue = KEK_AES_KEY_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_KEK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_KEK_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_KEK_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_KEK_WRITE
};
CryptoKeyElement ADDITIONAL_KEK = {
    .CryptoKeyElementId = 1,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_ICK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_ICK_FORMAT,
    .CryptoKeyElementInitValue = KEK_ADD_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_ICK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_ICK_READ_ACCESS,
    .CryptoKeyElementSize = 32,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_ICK_WRITE
};
/* SAK Key Element */
CryptoKeyElement CryptoKeyElement_SAK = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_SAK_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_SAK_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_SAK_FORMAT,
    .CryptoKeyElementInitValue = SAK_AES_KEY_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_SAK_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_SAK_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_SAK_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_SAK_WRITE
};
CryptoKeyElement IV_SAK = {
    .CryptoKeyElementId = 1,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_GCM2_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_GCM2_FORMAT,
    .CryptoKeyElementInitValue = SAK_IV,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_GCM2_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_GCM2_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_GCM2_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_GCM2_WRITE
};
/* Security Seed Element */
CryptoKeyElement CryptoKeyElement_SEC_SEED = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_SEC_SEED_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_SEC_SEED_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_SEC_SEED_FORMAT,
    .CryptoKeyElementInitValue = SECURITY_AccessSeed_DATA,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_SEC_SEED_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_SEC_SEED_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_SEC_SEED_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_SEC_SEED_WRITE
};

/* GCM Key Element 1 */
CryptoKeyElement CryptoKeyElement_GCM1 = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_GCM1_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_GCM1_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_GCM1_FORMAT,
    .CryptoKeyElementInitValue = AES_KEY_DATA1,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_GCM1_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_GCM1_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_GCM1_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_GCM1_WRITE
};

/* GCM Key Element 2 */
CryptoKeyElement IV_GCM = {
    .CryptoKeyElementId = CRYPTO_KEY_ELEMENT_GCM2_ID,
    .CryptoKeyElementAllowPartialAccess = CRYPTO_KEY_ELEMENT_GCM2_ALLOW_PARTIAL,
    .CryptoKeyElementFormat = CRYPTO_KEY_ELEMENT_GCM2_FORMAT,
    .CryptoKeyElementInitValue = AES_KEY_DATA2,
    .CryptoKeyElementPersist = CRYPTO_KEY_ELEMENT_GCM2_PERSIST,
    .CryptoKeyElementReadAccess = CRYPTO_KEY_ELEMENT_GCM2_READ_ACCESS,
    .CryptoKeyElementSize = CRYPTO_KEY_ELEMENT_GCM2_SIZE,
    .CryptoKeyElementWriteAccess = CRYPTO_KEY_ELEMENT_GCM2_WRITE
};


/*==============================================================================
 *                          CryptoKeyType Definitions
 *============================================================================*/
CryptoKeyType CryptoKeyType_GCM = {
    .CryptoKeyElementArray =  { &CryptoKeyElement_GCM1, &IV_GCM }
};
CryptoKeyType CryptoKeyType_CAK = {
    .CryptoKeyElementArray = { &CryptoKeyElement_CAK }
};

CryptoKeyType CryptoKeyType_ICK = {
    .CryptoKeyElementArray = { &CryptoKeyElement_ICK ,&ADDITIONAL_ICK}
};

CryptoKeyType CryptoKeyType_KEK = {
    .CryptoKeyElementArray = { &CryptoKeyElement_KEK,& ADDITIONAL_KEK}
};

CryptoKeyType CryptoKeyType_SAK = {
    .CryptoKeyElementArray = { &CryptoKeyElement_SAK ,&IV_SAK}
};

CryptoKeyType CryptoKeyType_SEC_SEED = {
    .CryptoKeyElementArray = { &CryptoKeyElement_SEC_SEED }
};




/*==============================================================================
 *                         NV Block Descriptors & Storage
 *============================================================================*/
CryptoNvBlockDescriptorRefType NvBlockCallbacks_KEY1 = {
    .Crypto_MyComponent_NvBlock_Init = Crypto_MyComponent_NvBlock_Init_KEY1,
    .Crypto_MyComponent_NvBlock_ReadFrom = Crypto_MyComponent_NvBlock_ReadFrom_KEY1,
    .Crypto_MyComponent_NvBlock_WriteTo = Crypto_MyComponent_NvBlock_WriteTo_KEY1,
    .Crypto_MyComponent_NvBlock_Callback = Crypto_MyComponent_NvBlock_Callback_KEY1
};

CryptoNvBlockDescriptorRefType NvBlockCallbacks_CAK = {
    .Crypto_MyComponent_NvBlock_Init = Crypto_MyComponent_NvBlock_Init_CAK,
    .Crypto_MyComponent_NvBlock_ReadFrom = Crypto_MyComponent_NvBlock_ReadFrom_CAK,
    .Crypto_MyComponent_NvBlock_WriteTo = Crypto_MyComponent_NvBlock_WriteTo_CAK,
    .Crypto_MyComponent_NvBlock_Callback = Crypto_MyComponent_NvBlock_Callback_CAK
};

CryptoNvBlock block1 = {
    .CryptoNvBlockFailedRetries = CRYPTO_NV_BLOCK_FAILED_RETRIES,
    .CryptoNvBlockProcessing = CRYPTO_NV_BLOCK_PROCESSING,
    .CryptoNvBlockDescriptorRef = &NvBlockCallbacks_KEY1
};

CryptoNvBlock CryptoNvBlock_CAK = {
    .CryptoNvBlockFailedRetries = CRYPTO_NV_BLOCK_FAILED_RETRIES,
    .CryptoNvBlockProcessing = CRYPTO_NV_BLOCK_PROCESSING,
    .CryptoNvBlockDescriptorRef = &NvBlockCallbacks_CAK
};

CryptoNvStorage cryptoNvStorage = {
    .CryptoNvBlockArray = { &block1, &CryptoNvBlock_CAK }
};

/*==============================================================================
 *                             CryptoKey Definitions
 *============================================================================*/
CryptoKey CryptoKey_GCM = {
    .CryptoKeyId = CRYPTO_KEY_GCM_ID,
    .CryptoKeyNvBlockRef = &block1,
    .CryptoKeyTypeRef = &CryptoKeyType_GCM
};

CryptoKey CryptoKey_CAK = {
    .CryptoKeyId = CRYPTO_KEY_CAK_ID,
    .CryptoKeyNvBlockRef = &CryptoNvBlock_CAK,
    .CryptoKeyTypeRef = &CryptoKeyType_CAK
};

CryptoKey CryptoKey_ICK = {
    .CryptoKeyId = CRYPTO_KEY_ICK_ID,
    .CryptoKeyNvBlockRef = NULL,
    .CryptoKeyTypeRef = &CryptoKeyType_ICK
};

CryptoKey CryptoKey_KEK = {
    .CryptoKeyId = CRYPTO_KEY_KEK_ID,
    .CryptoKeyNvBlockRef = NULL,
    .CryptoKeyTypeRef = &CryptoKeyType_KEK
};

CryptoKey CryptoKey_SAK = {
    .CryptoKeyId = CRYPTO_KEY_SAK_ID,
    .CryptoKeyNvBlockRef = NULL,
    .CryptoKeyTypeRef = &CryptoKeyType_SAK
};

CryptoKey CryptoKey_SEC_SEED = {
    .CryptoKeyId = CRYPTO_KEY_SEC_SEED_ID,
    .CryptoKeyNvBlockRef = NULL,
    .CryptoKeyTypeRef = &CryptoKeyType_SEC_SEED
};


/*==============================================================================
 *                          JOB PRIMITIVES INFO Definitions                        /////will be used in csm
 *============================================================================*/
//Crpto_job
const Crypto_AlgorithmInfoType aesGCM = {
  .family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
};
// Primitive info definitions
const Crypto_PrimitiveInfoType verifyPrimitive = {
  .service = CRYPTO_MACVERIFY,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};

const Crypto_PrimitiveInfoType macGeneratePrimitive = {
  .service = CRYPTO_MACGENERATE,
  .algorithm = {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};

const Crypto_PrimitiveInfoType encryptPrimitive = {
  .service = CRYPTO_ENCRYPT,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};

const Crypto_PrimitiveInfoType decryptPrimitive = {
  .service = CRYPTO_DECRYPT,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};

const Crypto_PrimitiveInfoType keyWrapPrimitive = {
  .service = CRYPTO_KEYWRAP,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_AESKEYWRAP
  }
};

const Crypto_PrimitiveInfoType keyUnWrapPrimitive = {
  .service = CRYPTO_KEYUNWRAP,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_AESKEYWRAP
  }
};

const Crypto_PrimitiveInfoType RngPrimitive = {
  .service = CRYPTO_RANDOMGENERATE,
  .algorithm =  {.family = CRYPTO_ALGOFAM_RNG,
  .secondaryFamily = CRYPTO_ALGOFAM_RNG,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_NOT_SET
  }
};

const Crypto_PrimitiveInfoType AEADencryptPrimitive = {
  .service = CRYPTO_AEADENCRYPT,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};

const Crypto_PrimitiveInfoType AEADdecryptPrimitive = {
  .service = CRYPTO_AEADDECRYPT,
  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
  .keyLength = 128,                        // AES-128
  .mode = CRYPTO_ALGOMODE_GCM
  }
};


Crypto_JobPrimitiveInfoType gcmMacGenerateJob = {
  .callbackId = 2,                              // Assume 2 maps to MAC generate callback
  .primitiveInfo = &macGeneratePrimitive,
  .crylfKeyId = 11,
  .processingType = CRYPTO_PROCESSING_SYNC
};
// Job definitions
Crypto_JobPrimitiveInfoType gcmVerifyJobPrimitive = {
  .callbackId = 1,                              // Assume 1 maps to MAC verify callback
  .primitiveInfo = &verifyPrimitive,
  .crylfKeyId = 10,                             // Example key ID
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType cmacGenerateJobPrimitive = {
  .callbackId = 1,                              // Assume 1 maps to MAC verify callback
  .primitiveInfo = &Crypto_PrimitiveInfo_CMAC_AES128,
  .crylfKeyId = 10,                             // Example key ID
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType cmacVerifyJobPrimitive = {
  .callbackId = 1,                              // Assume 1 maps to MAC verify callback
  .primitiveInfo = &Crypto_PrimitiveInfo_CMACVerify_AES128,
  .crylfKeyId = 10,                             // Example key ID
  .processingType = CRYPTO_PROCESSING_SYNC
};



const Crypto_PrimitiveInfoType Crypto_PrimitiveInfo_CMACVerify_AES128 = {
    .service ={
    CRYPTO_MACVERIFY
    },
    .algorithm = {
        .family = CRYPTO_ALGOFAM_AES,
        .mode = CRYPTO_ALGOMODE_CMAC, 
        .keyLength = 16
    }
};


Crypto_JobPrimitiveInfoType encryptJob = {
  .callbackId = 3,                              // Assume 3 maps to encryption callback
  .primitiveInfo = &encryptPrimitive,
  .crylfKeyId = 12,
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType decryptJob = {
  .callbackId = 4,                              // Assume 4 maps to decryption callback
  .primitiveInfo = &decryptPrimitive,
  .crylfKeyId = 13,
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType wrapkeyJob = {
  .callbackId = 4,                              // Assume 4 maps to decryption callback
  .primitiveInfo = &keyWrapPrimitive,
  .crylfKeyId = 0,
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType unwrapkeyJob = {
  .callbackId = 4,                              // Assume 4 maps to decryption callback
  .primitiveInfo = &keyUnWrapPrimitive,
  .crylfKeyId = 0,
  .processingType = CRYPTO_PROCESSING_SYNC
};

Crypto_JobPrimitiveInfoType aeadencryptJob = {
  .callbackId = 4,                              // Assume 4 maps to decryption callback
  .primitiveInfo = &AEADencryptPrimitive,
  .crylfKeyId = 0,
  .processingType = CRYPTO_PROCESSING_SYNC
};
Crypto_JobPrimitiveInfoType aeaddecryptJob = {
  .callbackId = 4,                              // Assume 4 maps to decryption callback
  .primitiveInfo = &AEADdecryptPrimitive,
  .crylfKeyId = 0,
  .processingType = CRYPTO_PROCESSING_SYNC
};

const char AES_KEY_DATA[AES_KEY_SIZE] = {
  0x00, 0x11, 0x22, 0x33,
  0x44, 0x55, 0x66, 0x77,
  0x88, 0x99, 0xaa, 0xbb,
  0xcc, 0xdd, 0xee, 0xff
};

//GCM Handler object
const CryptoAlgoHandler GcmHandler = {
    .Reset = AesGcm_Reset,
    .Start = AesGcm_Start,
    .Update = AesGcm_Update,
    .Finish = AesGcm_Finish
};

//CMAC Handler object
const CryptoAlgoHandler CmacHandler = {
    .Reset = AesCmac_Reset,
    .Start = AesCmac_Start,
    .Update = AesCmac_Update,
    .Finish = AesCmac_Finish
};

const Crypto_PrimitiveInfoType Crypto_PrimitiveInfo_GCM_AES128 = {
    .algorithm = {
        .family = CRYPTO_ALGOFAM_AES,
        .mode = CRYPTO_ALGOMODE_GCM,
        .keyLength = 16
    }
    
};
const Crypto_PrimitiveInfoType Crypto_PrimitiveInfo_CMAC_AES128 = {
     .service ={
        CRYPTO_MACGENERATE
    },
    .algorithm = {
        .family = CRYPTO_ALGOFAM_AES,
        .mode = CRYPTO_ALGOMODE_CMAC,
        .keyLength = 16
    }
   
};



//CryptoKeyElement GCM_KeyElement = {
//  .CryptoKeyElementId=0,
//  .CryptoKeyElementAllowPartialAccess = false,
//  .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
//  .CryptoKeyElementInitValue = AES_KEY_DATA,
//  .CryptoKeyElementPersist = false,
//  .CryptoKeyElementReadAccess = CRYPTO_RA_DENIED,
//  .CryptoKeyElementSize = 16,
//  .CryptoKeyElementWriteAccess =  CRYPTO_WA_DENIED  
//};
//
//CryptoKeyType GCM_KeyType = {
//  .CryptoKeyElementRef = { &GCM_KeyElement }
//};
//
//CryptoKey CryptoKey1 = {
//  .CryptoKeyId = 0,
//  .CryptoKeyNvBlockRef=NULL_PTR,
//  .CryptoKeyTypeRef = &GCM_KeyType
//};


/*==============================================================================
 *                       Primary Configuration Structure
 *============================================================================*/
const Crypto_ConfigType Crypto_PBConfig = {
    .NumPrimitives = CRYPTO_MAX_PRIMITIVES,
    .PrimitiveRefs = {
        &MacGenerate_Primitive,
        &MacVerify_Primitive
    },

    .NumDriverObjects = CRYPTO_MAX_DRIVER_OBJECTS,
    .DriverObjectRefs = {
        &CryptoObject_MAC,
        &CryptoObject_KEYWRAPPING,
        &CryptoObject_RNG
    },

    .NumKeys = CRYPTO_MAX_KEYS,
    .KeyRefs = {
        &CryptoKey_GCM,
        &CryptoKey_CAK,
        &CryptoKey_ICK,
        &CryptoKey_KEK,
        &CryptoKey_SAK,
        &CryptoKey_SEC_SEED
    },

    .NumNvBlocks = CRYPTO_NV_BLOCK_ARRAY_SIZE,
    .NvBlocks = {
        &block1,
        &CryptoNvBlock_CAK
    }
};