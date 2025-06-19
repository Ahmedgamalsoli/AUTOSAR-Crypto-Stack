
/*
 * Crypto_PBcfg.c
 *
 *  Created on: Jun 10, 2025
 *      Author: Sarah Sameh
 
 */

#include "Csm.h"
#include "Csm_Cfg.h"
#include "Crypto_GeneralTypes.h"
//#include "Cryif_PBcfg.c"
#include <stdbool.h>



/*==============================================================================
 *                             CSM Key Definitions
 *============================================================================*/

 CsmKey CsmKey_GCM = {
    .CsmKeyId = CSM_KEY_GCM_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &gcmKey
};

CsmKey CsmKey_CAK = {
    .CsmKeyId = CSM_KEY_CAK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &cakKey
};

CsmKey CsmKey_ICK = {
    .CsmKeyId = CSM_KEY_ICK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &ickKey
};

CsmKey CsmKey_KEK = {
    .CsmKeyId = CSM_KEY_KEK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &kekKey
};

CsmKey CsmKey_SAK = {
    .CsmKeyId = CSM_KEY_SAK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &sakKey
};

CsmKey CsmKey_SEC_SEED = {
    .CsmKeyId = CSM_KEY_SEC_SEED_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &secSeedKey
};

CsmKey* CsmKeys[]={
    &CsmKey_GCM, &CsmKey_CAK, &CsmKey_ICK, &CsmKey_KEK , &CsmKey_SAK , &CsmKey_SEC_SEED
};

// ======================
// Queue Instances
// ======================
CsmQueue queue_aes_gcm_mac_generate = {
    .queueSize = 10,        /* Typical queue size */
    .channelRef = &channel1         /* Channel 1 */
};

CsmQueue queue_aes_gcm_mac_verify = {
    .queueSize = 10,
    .channelRef = &channel1
};

CsmQueue queue_aes_gcm_encrypt = {
    .queueSize = 15,        /* Larger queue for encryption */
    .channelRef = &channel1
};

CsmQueue queue_aes_gcm_decrypt = {
    .queueSize = 15,
    .channelRef = &channel1
};

CsmQueue queue_aes_aead_encrypt = {
    .queueSize = 12,
    .channelRef = &channel1
};

CsmQueue queue_aes_aead_decrypt = {
    .queueSize = 12,
    .channelRef = &channel1
};

CsmQueue queue_aes_cmac_generate = {
    .queueSize = 8,
    .channelRef = &channel2
};

CsmQueue queue_aes_cmac_verify = {
    .queueSize = 8,
    .channelRef = &channel2
};

CsmQueue queue_key_wrap = {
    .queueSize = 5,         /* Smaller queue for key operations */
    .channelRef = &channel3
};

CsmQueue queue_key_unwrap = {
    .queueSize = 5,
    .channelRef = &channel3
};

CsmQueue queue_random_num_gen = {
    .queueSize = 20,        /* Larger queue for RNG */
    .channelRef = &channel4
};


// ======================
// Job Instances
// ======================
CsmJob job_aes_gcm_mac_generate = {
    .CsmJobId = 1,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_gcm_mac_generate
};

CsmJob job_aes_gcm_mac_verify = {
    .CsmJobId = 2,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_gcm_mac_verify
};

CsmJob job_aes_gcm_encrypt = {
    .CsmJobId = 3,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_gcm_encrypt
};

CsmJob job_aes_gcm_decrypt = {
    .CsmJobId = 4,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_gcm_decrypt
};

CsmJob job_aes_aead_encrypt = {
    .CsmJobId = 5,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_aead_encrypt
};

CsmJob job_aes_aead_decrypt = {
    .CsmJobId = 6,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_aead_decrypt
};

CsmJob job_aes_cmac_generate = {
    .CsmJobId = 7,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_cmac_generate
};

CsmJob job_aes_cmac_verify = {
    .CsmJobId = 8,
    .CsmJobKeyRef = &CsmKey_GCM,
    .CsmJobQueueRef = &queue_aes_cmac_verify
};

CsmJob job_key_wrap = {
    .CsmJobId = 9,
    .CsmJobKeyRef = &CsmKey_KEK,
    .CsmJobQueueRef = &queue_key_wrap
};

CsmJob job_key_unwrap = {
    .CsmJobId = 10,
    .CsmJobKeyRef = &CsmKey_KEK,
    .CsmJobQueueRef = &queue_key_unwrap
};

CsmJob job_random_num_gen = {
    .CsmJobId = 11,
    .CsmJobKeyRef = NULL_PTR,
    .CsmJobQueueRef = &queue_random_num_gen
};



// ======================
// Configuration Instance
// ======================
const Csm_ConfigType Csm_pbcfg = {
    .KeyRefs = {
        &CsmKey_GCM,
        &CsmKey_CAK,
        &CsmKey_ICK,
        &CsmKey_KEK,
        &CsmKey_SAK,
        &CsmKey_SEC_SEED
    },
    .queues = {
        &queue_aes_gcm_mac_generate,
        &queue_aes_gcm_mac_verify,
        &queue_aes_gcm_encrypt,
        &queue_aes_gcm_decrypt,
        &queue_aes_aead_encrypt,
        &queue_aes_aead_decrypt,
        &queue_aes_cmac_generate,
        &queue_aes_cmac_verify,
        &queue_key_wrap,
        &queue_key_unwrap,
        &queue_random_num_gen
    },
    .jobs = {
        &job_aes_gcm_mac_generate,
        &job_aes_gcm_mac_verify,
        &job_aes_gcm_encrypt,
        &job_aes_gcm_decrypt,
        &job_aes_aead_encrypt,
        &job_aes_aead_decrypt,
        &job_aes_cmac_generate,
        &job_aes_cmac_verify,
        &job_key_wrap,
        &job_key_unwrap,
        &job_random_num_gen
    },
    .numKeys = 6,
    .numQueues = 11,
    .numJobs = 11
};


//
///*==============================================================================
// *                          JOB PRIMITIVES INFO Definitions                        /////will be used in csm
// *============================================================================*/
////Crpto_job
//const Crypto_AlgorithmInfoType aesGCM = {
//  .family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//};
//
//
//// Primitive info definitions
//const Crypto_PrimitiveInfoType verifyPrimitive = {
//  .service = CRYPTO_MACVERIFY,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//const Crypto_PrimitiveInfoType macGeneratePrimitive = {
//  .service = CRYPTO_MACGENERATE,
//  .algorithm = {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//const Crypto_PrimitiveInfoType encryptPrimitive = {
//  .service = CRYPTO_ENCRYPT,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//const Crypto_PrimitiveInfoType decryptPrimitive = {
//  .service = CRYPTO_DECRYPT,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//const Crypto_PrimitiveInfoType keyWrapPrimitive = {
//  .service = CRYPTO_KEYWRAP,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_AESKEYWRAP
//  }
//};
//
//const Crypto_PrimitiveInfoType keyUnWrapPrimitive = {
//  .service = CRYPTO_KEYUNWRAP,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_AESKEYWRAP
//  }
//};
//
//const Crypto_PrimitiveInfoType RngPrimitive = {
//  .service = CRYPTO_RANDOMGENERATE,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_RNG,
//  .secondaryFamily = CRYPTO_ALGOFAM_RNG,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_NOT_SET
//  }
//};
//
//const Crypto_PrimitiveInfoType AEADencryptPrimitive = {
//  .service = CRYPTO_AEADENCRYPT,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//const Crypto_PrimitiveInfoType AEADdecryptPrimitive = {
//  .service = CRYPTO_AEADDECRYPT,
//  .algorithm =  {.family = CRYPTO_ALGOFAM_AES,
//  .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
//  .keyLength = 128,                        // AES-128
//  .mode = CRYPTO_ALGOMODE_GCM
//  }
//};
//
//// Job INFO definitions
//Crypto_JobPrimitiveInfoType verifyJob = {
//  .callbackId = 1,                              // Assume 1 maps to MAC verify callback
//  .primitiveInfo = &verifyPrimitive,
//  .crylfKeyId = 0,                             // Example key ID
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType macGenerateJob = {
//  .callbackId = 2,                              // Assume 2 maps to MAC generate callback
//  .primitiveInfo = &macGeneratePrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType encryptJob = {
//  .callbackId = 3,                              // Assume 3 maps to encryption callback
//  .primitiveInfo = &encryptPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType decryptJob = {
//  .callbackId = 4,                              // Assume 4 maps to decryption callback
//  .primitiveInfo = &decryptPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType wrapkeyJob = {
//  .callbackId = 4,                              // Assume 4 maps to decryption callback
//  .primitiveInfo = &keyWrapPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType unwrapkeyJob = {
//  .callbackId = 4,                              // Assume 4 maps to decryption callback
//  .primitiveInfo = &keyUnWrapPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//
//Crypto_JobPrimitiveInfoType aeadencryptJob = {
//  .callbackId = 4,                              // Assume 4 maps to decryption callback
//  .primitiveInfo = &AEADencryptPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
//Crypto_JobPrimitiveInfoType aeaddecryptJob = {
//  .callbackId = 4,                              // Assume 4 maps to decryption callback
//  .primitiveInfo = &AEADdecryptPrimitive,
//  .crylfKeyId = 0,
//  .processingType = CRYPTO_PROCESSING_SYNC
//};
