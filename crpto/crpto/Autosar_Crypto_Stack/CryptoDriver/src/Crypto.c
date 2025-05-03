/*
 * Crypto.c
 *
 */

#include "Crypto.h"
#include "Crypto_Cfg.h"
#include "Crypto_GeneralTypes.h"
#include "Std_Types.h"
#include "stdbool.h"
#include "stdio.h"
#include "mbedtls/gcm.h"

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
CryptoDriverObject CryptoObject_MAC = {
    .CryptoDriverObjectId = 0,
    .CryptoQueueSize = 0,  // We aren't supporting Crypto Queues
    .CryptoDefaultRandomKeyRef = NULL_PTR,  // not needed for MAC operations
    .CryptoDefaultRandomPrimitiveRef = NULL_PTR,  // also not needed for MAC
    .CryptoPrimitiveRef = {
        &MacGenerate_Primitive,
        &MacVerify_Primitive,
        &Encrypt_Primitive,
        &Decrypt_Primitive
    }
};



//Crpto_job
const Crypto_AlgorithmInfoType aesGCM = {
    .family = CRYPTO_ALGOFAM_AES,
    .secondaryFamily = CRYPTO_ALGOFAM_AES,  // e.g., if hashing is involved with encryption
    .keyLength = 128,                        // AES-128
    .mode = CRYPTO_ALGOMODE_GCM
};
const Crypto_PrimitiveInfoType verifyPrimitive = {
    .service = CRYPTO_MACVERIFY,
    .algorithm = aesGCM
};

Crypto_JobPrimitiveInfoType encryptJob = {
    .callbackId = 1,                              // Assume 1 maps to a callback in your callback table
    .primitiveInfo = &verifyPrimitive,
    .crylfKeyId = 10,                             // Example key ID
    .processingType = CRYPTO_PROCESSING_SYNC
};


const char AES_KEY_DATA[AES_KEY_SIZE] = {
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff
};

CryptoKeyElement GCM_KeyElement = {
    .CryptoKeyElementId=0,
    .CryptoKeyElementAllowPartialAccess = false,
    .CryptoKeyElementFormat = CRYPTO_KE_FORMAT_BIN_OCTET,
    .CryptoKeyElementInitValue = AES_KEY_DATA,
    .CryptoKeyElementPersist = false,
    .CryptoKeyElementReadAccess = CRYPTO_RA_DENIED,
    .CryptoKeyElementSize = 16,
    .CryptoKeyElementWriteAccess =  CRYPTO_WA_DENIED  
};

CryptoKeyType GCM_KeyType = {
    .CryptoKeyElementRef = { &GCM_KeyElement }
};

CryptoKey CryptoKey1 = {
    .CryptoKeyId = 0,
    .CryptoKeyNvBlockRef=NULL_PTR,
    .CryptoKeyTypeRef = &GCM_KeyType
};


/* PB structure used with Crypto_Init API */
const Crypto_ConfigType Crypto_PBConfig = {
  .NumPrimitives     = CRYPTO_MAX_PRIMITIVES,
  .PrimitiveRefs     = {
    &MacGenerate_Primitive,
    &MacVerify_Primitive,
    &Encrypt_Primitive,
    &Decrypt_Primitive
  },

  .NumDriverObjects  = CRYPTO_MAX_DRIVER_OBJECTS,
  .DriverObjectRefs  = {
    &CryptoObject_MAC
  },

  .NumKeys           = CRYPTO_MAX_KEYS,
  .KeyRefs           = {
    &CryptoKey1
  }
};


void Crypto_ReportError(uint8 ApiId, uint8 ErrorId)
{
    printf("Crypto Error - API ID: 0x%02X, Error ID: 0x%02X\n",
           (unsigned)ApiId,
           (unsigned)ErrorId);
}
mbedtls_gcm_context gcm;

/* Global pointer to the active configuration */
static const Crypto_ConfigType* Crypto_GlobalConfigPtr = NULL_PTR;

/* Tracks each key’s validity (0 = valid, 1 = invalid) */
static uint8 Crypto_KeyState[CRYPTO_MAX_KEYS];

driveobject_type Driverobjects[CRYPTO_MAX_DRIVER_OBJECTS] ;

/**
 * @brief   Initialize the Crypto driver.
 * @param   configPtr  Pointer to the post-build configuration (e.g. &Crypto_PBConfig)
 *                    SHALL always be non-NULL
 * @sws     SWS_Crypto_00045  Report CRYPTO_E_INIT_FAILED on any init failure
 * @sws     SWS_Crypto_00198  Mark any key missing in config as invalid
 */
void Crypto_Init(const Crypto_ConfigType* configPtr)
{
    printf("11111Hello, World!\n");

    boolean initFailed = FALSE;

    /* 1) Validate the passed-in configPtr */
    if (configPtr == NULL_PTR) {
        initFailed = TRUE;
    } else {
        Crypto_GlobalConfigPtr = configPtr;
    }
    // printf("10\n");
   
    /* 2) Initialize Driver Objects */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumDriverObjects; ++i) {//2
            // printf("%d\n", Crypto_GlobalConfigPtr->NumDriverObjects);
            if (Crypto_GlobalConfigPtr->DriverObjectRefs[i] == NULL_PTR) {
                // printf("%d\n", Crypto_GlobalConfigPtr->NumDriverObjects);
                initFailed = TRUE;
                // printf("11\n");
            }
            // printf("12\n");
            Driverobjects[i].DriverObjectId = Crypto_GlobalConfigPtr->DriverObjectRefs[i]->CryptoDriverObjectId;
            // printf("13\n");
            Driverobjects[i].status=CRYPTO_JOBSTATE_IDLE;
            // printf("14\n"); 
        }
    }
    // printf("15\n");
    /* 3) Initialize Keys (no NVM: just check presence) */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumKeys; ++i) {
            if (Crypto_GlobalConfigPtr->KeyRefs[i] == NULL_PTR) {
                Crypto_KeyState[i] = KEY_STATE_INVALID;
                initFailed = TRUE;
            } else {
                Crypto_KeyState[i] = KEY_STATE_VALID;
            }
        }
    }

    {
        /* code */
    }
    
    /* 4) Report overall init failure if any sub-step failed */
    if (initFailed) {
        Crypto_ReportError(CRYPTO_INIT_API_ID, CRYPTO_E_INIT_FAILED);

    }
}




static Std_ReturnType AesGcm_Start(driveobject_type* drv, const Crypto_JobType* job) {
    // printf("Start");
    mbedtls_gcm_init(&gcm);
    printf("Start\n");
    printf("55\n");
    // [!] Get key from driveobject_type's CryptoKey
    const CryptoKey* key = &drv->Key;
    if (key->CryptoKeyTypeRef == NULL ||
        key->CryptoKeyTypeRef->CryptoKeyElementRef == NULL) {
        return E_NOT_OK; // Key not configured
    }
    printf("5\n");
    // [!] Access the first CryptoKeyElement
    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementRef;
    const uint8* keyData = keyElement->CryptoKeyElementInitValue;
    size_t keyLength = keyElement->CryptoKeyElementSize;

    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
        return E_NOT_OK; // Invalid AES key size
    }
    printf("4\n");
    // [!] Determine mode (Encrypt for Generate, Decrypt for Verify)
    int mode;
    if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE 
       || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY
       || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT)
        {
            mode =MBEDTLS_GCM_ENCRYPT;
        }
    else(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
        {
            mode =MBEDTLS_GCM_DECRYPT;
        }
    printf("%d Service\n",job->jobPrimitiveInfo->primitiveInfo->service);
    printf("3\n");
    // [!] Set key from CryptoKeyElementInitValue
    int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES,
                                keyData, keyLength * 8);
    if (ret != 0) return E_NOT_OK;

    // [!] Initialize with IV
    uint8 iv[12] = { 0x00, 0x11, 0x22, 0x33, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0xFF, 0xFF };
    size_t iv_len = 12;
    ret = mbedtls_gcm_starts(&gcm, mode, iv, iv_len);
    printf("Start : %d/n",ret);
    return (ret == 0) ? E_OK : E_NOT_OK;
}


static Std_ReturnType AesGcm_Update(driveobject_type* drv, const Crypto_JobType* job) {
    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
    size_t input_len = job->jobPrimitiveInputOutput.inputLength;
    uint8* output = job->jobPrimitiveInputOutput.outputPtr;
    printf("Update");
    size_t output_len = *(job->jobPrimitiveInputOutput.outputLengthPtr);
    printf("10\n");
    int ret = mbedtls_gcm_update(&gcm, input, input_len,
                                output, 32, &output_len);//data --> mac
    printf("11\n");
    printf("%d\n",ret);

    return (ret == 0) ? E_OK : E_NOT_OK;
}
//
static Std_ReturnType AesGcm_Finish(driveobject_type* drv, Crypto_JobType* job) {
    printf("Hamada 1");
    size_t tag_len=16;
    uint8 tag[tag_len];
    size_t output_length = *(job->jobPrimitiveInputOutput.outputLengthPtr);
    uint8 output [output_length];
    int ret; 
    printf("Hamada 2");
    // [!] Finalize and handle Generate/Verify logic
    if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE) {
        // Generate MAC tag
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = tag[i];
        }
        *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)tag_len;
        printf("Finish :");
        for (size_t i = 0; i < 16; i++) {
            printf("%02x ", output[i]);
        }
        printf("\nTag :");
        for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
            printf("%02x ", tag[i]);
        }  
    } 
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
    {
        // Verify MAC tag
        uint8* expected_tag = job->jobPrimitiveInputOutput.secondaryInputPtr;
        // size_t expacted_tag_len = job->jobPrimitiveInputOutput.secondaryInputLength;
        // printf("\nTag :");
        // for (size_t i = 0; i < tag_len; i++) {
        //     printf("%02x ", tag[i]);
        // }
        printf("Hamada");
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len);
        printf("Finish :");
        for (size_t i = 0; i < tag_len; i++) {
            printf("%02x ", output[i]);
        }
        printf("\nTag :");
        for (size_t i = 0; i < tag_len; i++) {
            printf("%02x ", tag[i]);
        }

        if (ret == 0 ) {
            *(job->jobPrimitiveInputOutput.verifyPtr) = CRYPTO_E_VER_OK;
            for(int i = 0;i<tag_len;i++)
            {
                if(expected_tag[i] != tag[i])
                {
                    *(job->jobPrimitiveInputOutput.verifyPtr) = CRYPTO_E_VER_NOT_OK;
                }
            }
            printf("done");
        } else{
            printf("not done");

        }
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT)
    {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        }
        *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)output_length;
        printf("Finish :");
        for (size_t i = 0; i < 16; i++) {
            printf("%02x ", output[i]);
        }
        printf("\nTag :");
        for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
            printf("%02x ", tag[i]);
        }  
    }
else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
    {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        }
        *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)output_length;
        printf("Finish :");
        for (size_t i = 0; i < 16; i++) {
            printf("%02x ", output[i]);
        }
        printf("\nTag :");
        for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
            printf("%02x ", tag[i]);
        }  
    }

    return (ret == 0) ? E_OK : E_NOT_OK;
}

static void AesGcm_Reset(driveobject_type* drv) {
    
    mbedtls_gcm_free(&gcm);
}


//static const CryptoServiceHandler AesGcmHandler = {
//    .Start  = AesGcm_Start,
//    .Update = AesGcm_Update,
//    .Finish = AesGcm_Finish,
//    .Reset  = AesGcm_Reset
//};
//
//static const CryptoServiceHandler* GetHandlerForService(Crypto_ServiceType service) {
//    switch (service) {
//        case CRYPTO_MACGENERATE:
//        case CRYPTO_MACVERIFY:
//            return &AesGcmHandler;
//        // Add other handlers (SHA, RNG, etc.)
//        default:
//            return NULL;
//    }
//}


/* Main processing per AUTOSAR SWS requirements */
Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job)
{
    /* Parameter validation and [SWS_Crypto_00118] */
    if (job == NULL || objectId >= CRYPTO_MAX_DRIVER_OBJECTS) {
        return E_NOT_OK;
    }
    printf("1\n");
    const CryptoDriverObject* const* drv = &Crypto_GlobalConfigPtr->DriverObjectRefs[objectId];
    driveobject_type*            obj   =  &Driverobjects[objectId];                            // our driver object that holds the status
  
//    Crypto_JobStateType          state = ObjectsStatus[objectId];
    uint8  mode  = job->jobPrimitiveInputOutput.mode;
    bool start  = (mode & CRYPTO_OPERATIONMODE_START)  != 0;
    bool update = (mode & CRYPTO_OPERATIONMODE_UPDATE) != 0;
    bool finish = (mode & CRYPTO_OPERATIONMODE_FINISH) != 0;
    bool single = (mode & CRYPTO_OPERATIONMODE_SINGLECALL) == CRYPTO_OPERATIONMODE_SINGLECALL;
    printf("%d\n",single);
    Std_ReturnType retVal = E_NOT_OK;
    printf("2\n");
    obj->Key=CryptoKey1;
    if (*drv == &CryptoObject_MAC) {
        printf("3\n");
        /* START handling per [SWS_Crypto_00020] and note */
        if (obj->status == CRYPTO_JOBSTATE_IDLE) {
            if (!start) { //The only legal operation when you’re in Idle is to start a new job.
                
                return E_NOT_OK;
            }
            /* Initialize new job */
            obj->jobId   = job->jobId;
            obj->status = CRYPTO_JOBSTATE_ACTIVE;
            job->jobState           = CRYPTO_JOBSTATE_ACTIVE;
            printf("4\n");
            AesGcm_Reset(obj);
            printf("5\n");
            AesGcm_Start(obj, job);
            printf("6\n");
            
            
        } else {
            /* ACTIVE state */
            if (start) {
                /* Cancel previous only if not actively being processed */
                
                /* Initialize new job */
                obj->jobId   = job->jobId;
                obj->status = CRYPTO_JOBSTATE_ACTIVE;
                job->jobState = CRYPTO_JOBSTATE_ACTIVE;
                AesGcm_Reset(obj);
                AesGcm_Start(obj, job);

            } else if (obj->jobId   != job->jobId) { //lw galy update aw finish mn job tanya fa da error
                /* UPDATE/FINISH on wrong job */
                return CRYPTO_E_BUSY;
            }
        }

        /* Single-call must perform START, UPDATE, FINISH in order [SWS_Crypto_00017] */
        if (single) {
            update = true;
            finish = true;
        }

        /* UPDATE: feed streaming chunks [SWS_Crypto_00118 note] */
        if (update) {
            retVal = AesGcm_Update(obj, job);
            if (retVal != E_OK) {
                printf("E_NOT_OK");
                /* Cleanup on streaming error [SWS_Crypto_00025] */
                //ObjectsStats[objectId] = CRYPTO_JOBSTATE_IDLE;
                obj->status = CRYPTO_JOBSTATE_IDLE;
                job->jobState = CRYPTO_JOBSTATE_IDLE;
                return retVal;

                }
            }
        }

        /* FINISH: finalize, output, and go to Idle [SWS_Crypto_00023] */
        if (finish) {
            
            retVal =  AesGcm_Finish(obj, job);
            if (retVal == E_OK) {
                //ObjectsStatus[objectId] = CRYPTO_JOBSTATE_IDLE;
                obj->status = CRYPTO_JOBSTATE_IDLE;
                job->jobState = CRYPTO_JOBSTATE_IDLE;
                // Crypto_ResetBuffers(obj);//////////////problem not defined
                AesGcm_Reset(obj);
            } else {
                /* Cleanup on finalization error [SWS_Crypto_00025/00119] */
                //ObjectsStatus[objectId] = CRYPTO_JOBSTATE_IDLE;
                obj->status = CRYPTO_JOBSTATE_IDLE;
                job->jobState           = CRYPTO_JOBSTATE_IDLE;
                // Crypto_ResetBuffers(drv);/////////////////problem not defined
                AesGcm_Reset(obj);
                
            }
            return retVal;
        }

       
    }
    

//main code
int main()
{
    printf("1\n");
    Crypto_JobType macVerifyJob;
    macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

    // Initialize your data, MAC, and result variables (example values)
    uint8_t data[] = {
        0x01, 0x02, 0x03, // Original data
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    // uint8_t data[] = {
    //     0xbc, 0x4f, 0x08, // Original data
    //     0xed, 0x58, 0x36, 0x67, 0xf3, 0x0e, 0x08, 0xc9, 0xa9, 0xe6, 0x7f, 0x7c, 0x77
    // };
     // Your actual data
    uint32 dataLength = sizeof(data);
    printf("%d",dataLength);
    // MAC array (16 bytes)
    uint8_t mac[] = {
        0xb8, 0xfb , 0x4b , 0x0f , 0x2a , 0xd0 , 0x25 , 0xbc , 0xe4 , 0x6b , 0x67 , 0x62 , 0x9f , 0x1b , 0xed , 0x9f 
    }; // Your actual MAC value
    uint32 macLength = sizeof(mac);
    Crypto_VerifyResultType verifyResult;
    printf("2\n");
    // Assign pointers to your data and MAC
    const uint8* dataPtr = data;
    const uint8* macPtr = mac;
    uint8 output[32] ;
    uint32 outputLenght = 32;
    // Crypto_VerifyResultType* verifyPtr = &verifyResult;
    printf("3\n");
    // Configure Input/Output parameters
    macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

    macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
    macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

    macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    printf("4\n");
    // if (macVerifyJob.jobPrimitiveInfo->primitiveInfo != NULL) {
    macVerifyJob.jobPrimitiveInfo = &encryptJob ;
    // }
    printf("5\n");
    printf("%d",macVerifyJob.jobPrimitiveInfo->primitiveInfo->service);
    macVerifyJob.jobPrimitiveInputOutput.mode=CRYPTO_OPERATIONMODE_SINGLECALL;
    // Initialize Crypto module with configuration
     printf("6\n");
    Crypto_Init(&Crypto_PBConfig);
    // printf("4\n");
    // Configure Primitive Information (algorithm details)
    // macVerifyJob.jobPrimitiveInfo.primitiveInfo.service = CRYPTO_MACVERIFY;
    // macVerifyJob.jobPrimitiveInfo.primitiveInfo.algorithm.family = CRYPTO_ALGOFAMILY_CMAC; // Example: CMAC
    // macVerifyJob.jobPrimitiveInfo.primitiveInfo.algorithm.keyLength = 128; // Key length in bits
    // macVerifyJob.jobPrimitiveInfo.primitiveInfo.algorithm.mode = CRYPTO_ALGOMODE_CBC; // Example mode

    // Set cryptographic key ID (example value)
    macVerifyJob.cryptoKeyId = 0; // Use your actual key ID

    // Configure job parameters
    // macVerifyJob.jobPriority = CRYPTO_JOB_PRIORITY_MEDIUM; // Example priority
    // macVerifyJob.PrimitiveInfo.processingType = CRYPTO_PROCESSING_SYNCHRONOUS; // Sync processing
    macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

    // Process the job
    Crypto_ProcessJob(0, &macVerifyJob);
    uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
    // Check verification result
    
    if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE)
    {
        printf("\nOutput Tag :");
        for (size_t i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
            printf("%02x ", output1[i]);
        }
    }
    if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
    {
        if(*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
            printf("MAC verification succeeded - Message is authentic\n");
        } else {
            printf("MAC verification failed - Potential tampering detected!\n");
            // You might also want to handle the error here
        }
    }

    while (1);
    return 0;
}




// // #include <stdio.h>
// #include <string.h>
// // #include <mbedtls/gcm.h>
// // #include <mbedtls/platform.h>

// #define AES_KEY_SIZE 256
// #define IV_LEN 12
// #define TAG_LEN 16


// int main() {
//     mbedtls_gcm_context ctx;
//     int ret;

//     // Sample data
//     unsigned char plaintext[] = "Hello, AES-GCM!";
//     unsigned char key[AES_KEY_SIZE/8] = {
//         0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
//         0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
//         0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
//         0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
//     };
    
//     unsigned char iv[IV_LEN] = {
//         0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
//         0x28, 0x29, 0x2a, 0x2b
//     };

//     // Buffers for encryption results
//     unsigned char ciphertext[sizeof(plaintext)];
//     unsigned char decrypted[sizeof(plaintext)];
//     unsigned char tag[TAG_LEN];
//     size_t output_len;

//     /*********************
//      * Encryption + MAC Generation
//      *********************/
//     mbedtls_gcm_init(&ctx);

//     // 1. Set AES key
//     if ((ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, 
//                                 key, AES_KEY_SIZE)) != 0) {
//         printf("Key setup failed: %d\n", ret);
//         return 1;
//     }

//     // 2. Initialize encryption operation
//     if ((ret = mbedtls_gcm_starts(&ctx, MBEDTLS_GCM_ENCRYPT,
//                                  iv, IV_LEN)) != 0) {
//         printf("GCM start failed: %d\n", ret);
//         return 1;
//     }

//     // 3. Process plaintext
//     size_t input_len = strlen((const char *)plaintext);
//     if ((ret = mbedtls_gcm_update(&ctx, plaintext, input_len,
//                                   ciphertext, sizeof(ciphertext),
//                                   &output_len)) != 0) {
//         printf("Encryption failed: %d\n", ret);
//         return 1;
//     }

//     // 4. Finalize encryption and get MAC tag
//     if ((ret = mbedtls_gcm_finish(&ctx, 
//                                 ciphertext + output_len,  // Final output (if any)
//                                 sizeof(ciphertext) - output_len,
//                                 &output_len,             // Final output length
//                                 tag,                     // Tag buffer
//                                 TAG_LEN)) != 0) {
//         printf("Finish failed: %d\n", ret);
//         return 1;
//     }

//     mbedtls_gcm_free(&ctx);

//     printf("Encryption successful!\n");
//     printf("Ciphertext: ");
//     for (size_t i = 0; i < input_len; i++) printf("%02x ", ciphertext[i]);
//     printf("\nTag: ");
//     for (int i = 0; i < TAG_LEN; i++) printf("%02x ", tag[i]);
//     printf("\n\n");

//     /*********************
//      * Decryption + MAC Verification
//      *********************/
//     mbedtls_gcm_init(&ctx);

//     // 1. Set same AES key
//     if ((ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES,
//                                 key, AES_KEY_SIZE)) != 0) {
//         printf("Key setup failed: %d\n", ret);
//         return 1;
//     }

//     // 2. Initialize decryption with same IV
//     if ((ret = mbedtls_gcm_starts(&ctx, MBEDTLS_GCM_DECRYPT,
//                                  iv, IV_LEN)) != 0) {
//         printf("GCM start failed: %d\n", ret);
//         return 1;
//     }

//     // 3. Process ciphertext
//     if ((ret = mbedtls_gcm_update(&ctx, ciphertext, input_len,
//                                   decrypted, sizeof(decrypted),
//                                   &output_len)) != 0) {
//         printf("Decryption failed: %d\n", ret);
//         return 1;
//     }

//     // 4. Finalize and verify MAC
//     unsigned char check_tag[TAG_LEN];
//     if ((ret = mbedtls_gcm_finish(&ctx,
//                                 decrypted + output_len,   // Final output
//                                 sizeof(decrypted) - output_len,
//                                 &output_len,             // Final output length
//                                 check_tag,               // Tag buffer
//                                 TAG_LEN)) != 0) {
//         printf("Finish failed: %d\n", ret);
//         return 1;
//     }

//     mbedtls_gcm_free(&ctx);

//     // Verify MAC
//     if (memcmp(tag, check_tag, TAG_LEN) != 0) {
//         printf("MAC verification failed!\n");
//         return 1;
//     }

//     printf("Decryption successful!\n");
//     printf("Decrypted: %s\n", decrypted);
//     printf("MAC verification succeeded!\n");
//     while (1);
    
//     return 0;
// }




























// #include "../include/Crypto.h"
// #include "../include/Crypto_Cfg.h"
// #include "../include/Crypto_GeneralTypes.h"
// #include "../include/Std_Types.h"
// #include "stdbool.h"
// #include "stdio.h"

// bool Crypto_ModuleInitialized= FALSE;
// Crypto_JobStateType ObjectsStatus[10] ={CRYPTO_JOBSTATE_IDLE}; //Accessed by object id
// Crypto_JobType* CurrentJobs[10];


// void Crypto_ReportError(uint8 ApiId, uint8 ErrorId)
// {
//     printf("Crypto Error - API ID: 0x%02X, Error ID: 0x%02X\n",
//            (unsigned)ApiId,
//            (unsigned)ErrorId);
// }


// /* Global pointer to the active configuration */
// static const Crypto_ConfigType* Crypto_GlobalConfigPtr = NULL_PTR;

// /* Tracks each key’s validity (0 = valid, 1 = invalid) */
// static uint8 Crypto_KeyState[CRYPTO_MAX_KEYS];



// /**
//  * @brief   Initialize the Crypto driver.
//  * @param   configPtr  Pointer to the post-build configuration (e.g. &Crypto_PBConfig)
//  *                    SHALL always be non-NULL
//  * @sws     SWS_Crypto_00045  Report CRYPTO_E_INIT_FAILED on any init failure
//  * @sws     SWS_Crypto_00198  Mark any key missing in config as invalid
//  */
// void Crypto_Init(const Crypto_ConfigType* configPtr)
// {
//     printf("11111Hello, World!\n");

//     boolean initFailed = FALSE;

//     /* 1) Validate the passed-in configPtr */
//     if (configPtr == NULL_PTR) {
//         initFailed = TRUE;
//     } else {
//         Crypto_GlobalConfigPtr = configPtr;
//     }

//     /* 2) Initialize Driver Objects */
//     if (Crypto_GlobalConfigPtr != NULL_PTR) {
//         for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumDriverObjects; ++i) {
//             if (Crypto_GlobalConfigPtr->DriverObjectRefs[i] == NULL_PTR) {
//                 initFailed = TRUE;
//             }
//         }
//     }

//     /* 3) Initialize Keys (no NVM: just check presence) */
//     if (Crypto_GlobalConfigPtr != NULL_PTR) {
//         for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumKeys; ++i) {
//             if (Crypto_GlobalConfigPtr->KeyRefs[i] == NULL_PTR) {
//                 Crypto_KeyState[i] = KEY_STATE_INVALID;
//                 initFailed = TRUE;
//             } else {
//                 Crypto_KeyState[i] = KEY_STATE_VALID;
//             }
//         }
//     }

//     /* 4) Report overall init failure if any sub-step failed */
//     if (initFailed) {
//         Crypto_ReportError(CRYPTO_INIT_API_ID, CRYPTO_E_INIT_FAILED);

//     }
//  Crypto_ModuleInitialized= TRUE;

// }


// /* Function for Crypto Get Version Info API */
// #if (CRYPTO_VERSION_INFO_API == STD_ON)
// void Crypto_GetVersionInfo (Std_VersionInfoType* versioninfo);
// #endif

// /* Function for Cancel Processing of jobs in Crypto stack */
// Std_ReturnType Crypto_CancelJob (uint32 objectId,Crypto_JobType* job);

// /* Function for Process jobs in Crypto stack */
// Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job) {
//     CryptoDriverObject* driverObject;
//     Std_ReturnType retVal = E_NOT_OK;
//     bool canProcessJob = FALSE;
//     // bool needsReset = FALSE; //Will be used when Start or Finish happens
    
//     // /* [SWS_Crypto_00057] Check initialization */
//     // if (!Crypto_ModuleInitialized) {//this parameter will be a bool var and i will initialize then check it
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_UNINIT);
//     //     return E_NOT_OK;
//     // }

//     // SchM_Enter_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible

//     // /* [SWS_Crypto_00059] Null pointer check */
//     // if (job == NULL_PTR) {
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_POINTER);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* [SWS_Crypto_00058] Validate objectId range */
//     // driverObject = Crypto_GetDriverObject(objectId);//will be implemented
//     // if (driverObject == NULL_PTR) {
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_HANDLE);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* [SWS_Crypto_00064] Validate supported service */
//     // if (!Crypto_IsServiceSupported(driverObject, job->jobPrimitiveInfo->primitiveInfo->service)) {//this function will be implemented
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_HANDLE);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* [SWS_Crypto_00202] Key derivation validation */
//     // if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_KEYDERIVE) {
//     //     if (!Crypto_IsKeyIdValid(job->targetCryptoKeyId)) {
//     //         Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_HANDLE);
//     //         SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //         return E_NOT_OK;
//     //     }
//     // }

//     // /* [SWS_Crypto_00067] Algorithm validation */
//     // if (!Crypto_CheckAlgorithmSupport(driverObject, job->jobPrimitiveInfo->primitiveInfo->algorithm)) {//this function will be implemented
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_HANDLE);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* [SWS_Crypto_00070] Buffer pointer validation */
//     // if (!Crypto_ValidateRequiredPointers(job)) {//this function will be implemented
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_POINTER);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* [SWS_Crypto_00142] Length validation */
//     // if (!Crypto_ValidateLengths(job)) {//this function will be implemented
//     //     Crypto_ReportError(CRYPTO_PROCESSJOB_API_ID, CRYPTO_E_PARAM_VALUE);
//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return E_NOT_OK;
//     // }

//     // /* Context handling [SWS_Crypto_00228-00231] */
//     // if (job->jobPrimitiveInputOutput->mode == CRYPTO_OPERATIONMODE_SAVE_CONTEXT ||
//     //     job->jobPrimitiveInputOutput->mode == CRYPTO_OPERATIONMODE_RESTORE_CONTEXT) {

//     //     if (!driverObject->config.supportContext) {//i will see it later
//     //         SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //         return E_NOT_OK;
//     //     }

//     //     if (job->jobPrimitiveInputOutput->mode == CRYPTO_OPERATIONMODE_SAVE_CONTEXT) {
//     //         /* [SWS_Crypto_00229] Save context validation */
//     //         if (job->jobPrimitiveInputOutput->outputLengthPtr < driverObject->contextSize) {
//     //             SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //             return E_NOT_OK;
//     //         }

//     //         /* [SWS_Crypto_00230] Save context implementation */
//     //         retVal = Crypto_SaveContext(driverObject, job);//i will see it later
//     //     }
//     //     else {
//     //         /* [SWS_Crypto_00231] Restore context validation */
//     //         if (job->jobPrimitiveInputOutput->inputLength < driverObject->contextSize) {
//     //             SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //             return E_NOT_OK;
//     //         }

//     //         retVal = Crypto_RestoreContext(driverObject, job);//i will see it later
//     //     }

//     //     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();//i will make it as soon as possible
//     //     return retVal;
//     // }
// /*
//     mac_gen(job1,data,start)
//     mac_gen(job1,data1,update)
//     mac_gen(job2,data,start)
// */
//     if (ObjectsStatus[objectId] == CRYPTO_JOBSTATE_ACTIVE)
//     {
//         if (job == CurrentJobs[objectId])
//         {
//             if (job->jobPrimitiveInputOutput.mode == CRYPTO_OPERATIONMODE_START)//#define CRYPTO_OPERATIONMODE_START 0x01
//             {
//                 // Reset buffers and restart current job
//                 canProcessJob = true;
//                 // needsReset = true;
//             }
//             else //Update Or Finish(Don't forget to go to idle state and reset buffers)0x02 Error, 0x03 
//             {
//                 canProcessJob = true;
//                 // needsReset = false;
//             }
//         }
//         else // job != currentJob
//         {
//             if (job->jobPrimitiveInputOutput.mode == CRYPTO_OPERATIONMODE_START)
//             {
//                 // Cancel currentJob and start new job
//                 CurrentJobs[objectId] = job;
//                 // input = *CurrentJobs[objectId]->jobPrimitiveInputOutput->inputptr;
//                 // output = *CurrentJobs[objectId]->jobPrimitiveInputOutput->outputptr;
//                 canProcessJob = true;
//                 // needsReset = true;
//                 // Reset buffers, enter ACTIVE state
//             }
//             else
//             {
//                 canProcessJob = false;
//                 retVal = CRYPTO_E_BUSY;
//             }
//         }
//     }
//     else if (ObjectsStatus[objectId] == CRYPTO_JOBSTATE_IDLE)// DriverState == IDLE
//     {
//         if (job->jobPrimitiveInputOutput.mode == CRYPTO_OPERATIONMODE_START)
//         {
//             // Initialize job context, move to ACTIVE
//             canProcessJob = true;
//             // needsReset = false; //we don't need that here as IDLE = Reseted
//             CurrentJobs[objectId] = job;
//             ObjectsStatus[objectId] = CRYPTO_JOBSTATE_ACTIVE;
//             job->jobState = CRYPTO_JOBSTATE_ACTIVE;
//         }
//         else
//         {
//             // No active job to update/finish — reject
//             canProcessJob = false;
//             // needsReset=false;
//             retVal = E_NOT_OK;
//         }
//     }

//     // if (needsReset) {
//     //     Crypto_ResetBuffers(driverObject);//Needs to be implemented
//     // }
    
//     if(canProcessJob)
//     {
//         /* Handle standard processing */
//         //we will stress here later
//         switch(job->jobPrimitiveInfo->primitiveInfo->service) {
//             case CRYPTO_HASH:
//             case CRYPTO_MACGENERATE:
//                 /* [SWS_Crypto_00065] Truncate output if needed */
//                 retVal = Crypto_HandleHmacHash(job, driverObject);
//                 break;

//             case CRYPTO_RANDOMGENERATE:
//                 /* [SWS_Crypto_00252] Random generation handling */
//                 retVal = Crypto_HandleRandomGeneration(job, driverObject);
//                 break;

//             default:
//                 // /* Standard processing */
//                 // if (driverObject->config.executionMode == CRYPTO_EXECUTION_SYNC) {
//                 //     retVal = Crypto_ProcessJobSync(driverObject, job);
//                 // } else {
//                 //     retVal = Crypto_QueueJob(driverObject, job);
//                 // }
//                 // break;
//         }
//     }
//     SchM_Exit_Crypto_CRYPTO_EXCLUSIVE_AREA();
//     return retVal;
// }

// int main()
// {
//     Crypto_JobType macVerifyJob;
//     macVerifyJob.jobState =  CRYPTO_JOBSTATE_IDLE;
//     const uint8* dataPtr=;
//     uint32 dataLength=;
//     const uint8* macPtr=;
//     uint32 macLength=;
//     Crypto_VerifyResultType* verifyPtr=;
//     macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
//     macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//     macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

//     macVerifyJob.jobPrimitiveInputOutput.verifyPtr = verifyPtr;
    
//     Crypto_Init(&Crypto_PBConfig);
//     Crypto_ProcessJob(0,&macVerifyJob);

//     return 0;
// }

