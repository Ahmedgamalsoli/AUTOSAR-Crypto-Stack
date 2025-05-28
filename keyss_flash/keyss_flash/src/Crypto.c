/*
 * Crypto.c
 *
 *  Created on: Apr 15, 2025
 *      Author: Ahmed Gamal
 */

// CryptoSW.c

//static const uint8_t SoftwareKeyTable[][16] = {
//    { 0x00, 0x01, 0x02, ..., 0x0F },  // Key index 0
//    { 0x10, 0x11, 0x12, ..., 0x1F },  // Key index 1
//};

//Std_ReturnType CryptoSW_PerformAesEncrypt(uint8 KeyIndex, const uint8* PlainText, uint8* CipherText)
//{
//    const uint8_t* key = SoftwareKeyTable[KeyIndex];
//
//
//}


#include "../include/Crypto.h"
#include "../include/Crypto_Cfg.h"
#include "../include/Crypto_GeneralTypes.h"
#include "../include/Std_Types.h"
#include "stdbool.h"
#include "stdio.h"
#include <string.h>


void Crypto_ReportError(uint8 ApiId, uint8 ErrorId)
{
    printf("Crypto Error - API ID: 0x%02X, Error ID: 0x%02X\n",
           (unsigned)ApiId,
           (unsigned)ErrorId);
}


/* Global pointer to the active configuration */
static const Crypto_ConfigType* Crypto_GlobalConfigPtr = NULL_PTR;
boolean Crypto_Initialized=false;


/* Tracks each key’s validity (0 = valid, 1 = invalid) */
//static uint8 Crypto_KeyState[CRYPTO_MAX_KEYS];




driveobject_type Driverobjects[CRYPTO_MAX_DRIVER_OBJECTS];


// This simulates the RAM representation of the key in the system
CryptoRamKeyType Crypto_RamKeyBlocks[CRYPTO_MAX_KEYS];


/* Helper to load InitValues into RAM
   If persistentOnly is TRUE, copies only persistent elements */
static void LoadInitValuesForKey(const CryptoKey* keyCfg, CryptoRamKeyType* ramKey, boolean persistentOnly)
{
    const CryptoKeyType* keyType = keyCfg->CryptoKeyTypeRef;
    if (keyType == NULL_PTR) return;

    for (uint32 idx = 0; idx < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; ++idx)
    {
        const CryptoKeyElement* elem = keyType->CryptoKeyElementArray[idx];
        if (elem == NULL_PTR) continue;

        if (!persistentOnly || elem->CryptoKeyElementPersist == TRUE)
        {
            if (elem->CryptoKeyElementInitValue != NULL_PTR && elem->CryptoKeyElementSize > 0U)
            {
                memcpy(ramKey->keyElementData[idx], elem->CryptoKeyElementInitValue, elem->CryptoKeyElementSize);
                ramKey->keyElementSize[idx] = elem->CryptoKeyElementSize;
            }
            else
            {
                ramKey->keyElementSize[idx] = 0;
            }
        }
    }
}

/**
 * @brief   Initialize the Crypto driver.
 * @param   configPtr  Pointer to the post-build configuration (e.g. &Crypto_PBConfig)
 *                    SHALL always be non-NULL
 * @sws     SWS_Crypto_00045  Report CRYPTO_E_INIT_FAILED on any init failure
 * @sws     SWS_Crypto_00198  Mark any key missing in config as invalid
 */
void Crypto_Init(const Crypto_ConfigType* configPtr)
{
    //Crypto_PBConfig.KeyRefs[0]->CryptoKeyNvBlockRef->CryptoNvBlockDescriptorRef->Crypto_MyComponent_NvBlock_Init(NVM_REQ_INITIALIZE);
    printf("11111Hello, World!\n");

    boolean initFailed = FALSE;

    /* 1) Validate the passed-in configPtr */
    if (configPtr == NULL_PTR) {
        initFailed = TRUE;
        printf("1\n");

    } else {
        Crypto_GlobalConfigPtr = configPtr;

    }

    /* 2) Initialize Driver Objects */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumDriverObjects; ++i) {
            if (Crypto_GlobalConfigPtr->DriverObjectRefs[i] == NULL_PTR) {
                initFailed = TRUE;
                printf("2\n");
                Driverobjects[i].DriverObjectId = Crypto_GlobalConfigPtr->DriverObjectRefs[i]->CryptoDriverObjectId;
                Driverobjects[i].status=CRYPTO_JOBSTATE_IDLE;

            }


        }

    }

    /* 3) Validate NvBlocks */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumNvBlocks; ++i) {
            if (Crypto_GlobalConfigPtr->NvBlocks[i] == NULL_PTR) {
                initFailed = TRUE;
                printf("4\n");
            } else {
                    // Optionally validate internal fields of the NvBlock, if needed
                    // Example:
                    // if (Crypto_GlobalConfigPtr->NvBlocks[i]->blockId == INVALID_ID) {
                    //     initFailed = TRUE;
                    // }

            }
        }

    }
    
    /* 4) Initialize Keys (no NVM: just check presence) */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
//        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumKeys; ++i) {
//            if (Crypto_GlobalConfigPtr->KeyRefs[i] == NULL_PTR) {
//                initFailed = TRUE;
//                printf("3\n");
//            } else {
//
//            }
//        }
        
        for (uint32 keyIdx = 0; keyIdx < Crypto_GlobalConfigPtr->NumKeys; ++keyIdx)
            {
                const CryptoKey* keyCfg = Crypto_GlobalConfigPtr->KeyRefs[keyIdx];
                CryptoRamKeyType* ramKey = &Crypto_RamKeyBlocks[keyIdx];

                /* 1. Clear RAM & copy all InitValues (persistent + non-persistent) */
                memset(ramKey, 0, sizeof(CryptoRamKeyType));
                LoadInitValuesForKey(keyCfg, ramKey, FALSE);

                /* 2. Try to overwrite persistent elements from NvM if configured */
                if (keyCfg->CryptoKeyNvBlockRef != NULL_PTR)
                {
                    const CryptoNvBlock* nvBlock = keyCfg->CryptoKeyNvBlockRef;
                    CryptoNvBlockDescriptorRefType* desc = nvBlock->CryptoNvBlockDescriptorRef;

                    Std_ReturnType readStatus = E_NOT_OK;

                    if (desc != NULL_PTR && desc->Crypto_MyComponent_NvBlock_ReadFrom != NULL_PTR)
                    {
                        readStatus = desc->Crypto_MyComponent_NvBlock_ReadFrom((void*)ramKey);
                    }

                    if (readStatus != E_OK)
                    {
                        /* NvM block missing or corrupt: write persistent InitValues */
                        CryptoRamKeyType tmpRam;
                        memset(&tmpRam, 0, sizeof(CryptoRamKeyType));
                        LoadInitValuesForKey(keyCfg, &tmpRam, TRUE);  /* persistent only */

                        if (desc != NULL_PTR && desc->Crypto_MyComponent_NvBlock_WriteTo != NULL_PTR)
                        {
                            uint16 retries = 0;
                            Std_ReturnType wrRet;
                            do {
                                wrRet = desc->Crypto_MyComponent_NvBlock_WriteTo((void*)&tmpRam);
                                retries++;
                            } while (wrRet != E_OK && retries < nvBlock->CryptoNvBlockFailedRetries);
                        }
                    }
                }
                else{
                    initFailed = TRUE;
                }
                /* 3. Leave ramKey->keyValid = FALSE; application must call Crypto_KeySetValid later */
                ramKey->keyValid = FALSE;
            }

    }
    
    

    

    /* 5) Report overall init failure if any sub-step failed */
    if (initFailed) {
        Crypto_ReportError(CRYPTO_INIT_API_ID, CRYPTO_E_INIT_FAILED);
    }
    else{
        Crypto_Initialized=true;
    }
    
}




static Std_ReturnType AesGcm_Start(driveobject_type* drv, const Crypto_JobType* job) {
//    mbedtls_gcm_init(&mbedtls_gcm_context);
//
//    // [!] Get key from driveobject_type's CryptoKey
//    const CryptoKey* key = &drv->Key;
//    if (key->CryptoKeyTypeRef == NULL ||
//        key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
//        return E_NOT_OK; // Key not configured
//    }
//
//    // [!] Access the first CryptoKeyElement
//    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];
//    const uint8* keyData = keyElement->CryptoKeyElementInitValue;
//    size_t keyLength = keyElement->CryptoKeyElementSize;
//
//    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
//    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
//        return E_NOT_OK; // Invalid AES key size
//    }
//
//    // [!] Determine mode (Encrypt for Generate, Decrypt for Verify)
//    int mode = (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE) ?
//                MBEDTLS_GCM_ENCRYPT : MBEDTLS_GCM_DECRYPT;
//
//    // [!] Set key from CryptoKeyElementInitValue
//    int ret = mbedtls_gcm_setkey(&mbedtls_gcm_context, MBEDTLS_CIPHER_ID_AES,
//                                keyData, keyLength * 8);
//    if (ret != 0) return E_NOT_OK;
//
//    // [!] Initialize with IV
//    const uint8* iv = ;
//    size_t iv_len = ;
//    ret = mbedtls_gcm_starts(&mbedtls_gcm_context, mode, iv, iv_len);
    int ret=0;
    return (ret == 0) ? E_OK : E_NOT_OK;
}


static Std_ReturnType AesGcm_Update(driveobject_type* drv, const Crypto_JobType* job) {
//    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
//    size_t input_len = job->jobPrimitiveInputOutput.inputLength;
//    uint8* output = job->jobPrimitiveInputOutput.outputPtr;
//
//    size_t output_len;
//    int ret = mbedtls_gcm_update(&mbedtls_gcm_context, input, input_len,
//                                output, input_len, &output_len);
    int ret=0;

    return (ret == 0) ? E_OK : E_NOT_OK;
}
//
static Std_ReturnType AesGcm_Finish(driveobject_type* drv, Crypto_JobType* job) {
//    uint8* tag = job->jobPrimitiveInputOutput.macData;
//    size_t tag_len = job->jobPrimitiveInputOutput.macLength;
//    int ret;
//
//    // [!] Finalize and handle Generate/Verify logic
//    if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE) {
//        // Generate MAC tag
//        ret = mbedtls_gcm_finish(&mbedtls_gcm_context, tag, tag_len);
//    } else {
////        // Verify MAC tag
//        ret = mbedtls_gcm_finish(&mbedtls_gcm_context, tag, tag_len);
//        if (ret == MBEDTLS_ERR_GCM_AUTH_FAILED) {
//            job->jobPrimitiveInputOutput.verifyPtr = CRYPTO_E_VER_NOT_OK;
//            ret = 0; // Override error to indicate completion
//        } else if (ret == 0) {
//            job->jobPrimitiveInputOutput.verifyPtr = CRYPTO_E_VER_OK;
//        }
//    }
    int ret=0;

    return (ret == 0) ? E_OK : E_NOT_OK;
}

static void AesGcm_Reset(driveobject_type* drv) {
   // mbedtls_gcm_free(&mbedtls_gcm_context);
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


///* Main processing per AUTOSAR SWS requirements */
//Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job)
//{
//    /* Parameter validation and [SWS_Crypto_00118] */
//    if (job == NULL || objectId >= CRYPTO_MAX_DRIVER_OBJECTS) {
//        return E_NOT_OK;
//    }
//
//    CryptoDriverObject*          drv   = &Crypto_GlobalConfigPtr->DriverObjectRefs[objectId]; //cfg cyptodriver
//    driveobject_type*            obj   = Driverobjects[objectId];                            // our driver object that holds the status
//  
////    Crypto_JobStateType          state = ObjectsStatus[objectId];
//    uint8  mode  = job->jobPrimitiveInputOutput.mode;
//
//    bool start  = (mode & CRYPTO_OPERATIONMODE_START)  != 0;
//    bool update = (mode & CRYPTO_OPERATIONMODE_UPDATE) != 0;
//    bool finish = (mode & CRYPTO_OPERATIONMODE_FINISH) != 0;
//    bool single = (mode & CRYPTO_OPERATIONMODE_SINGLECALL) == CRYPTO_OPERATIONMODE_SINGLECALL;
//    Std_ReturnType retVal = E_NOT_OK;
//
//    if (drv == &CryptoObject_MAC) {
//        /* START handling per [SWS_Crypto_00020] and note */
//        if (obj->status == CRYPTO_JOBSTATE_IDLE) {
//            if (!start) { //The only legal operation when you’re in Idle is to start a new job.
//                
//                return E_NOT_OK;
//            }
//            /* Initialize new job */
//            obj->jobId   = job->jobId;
//            obj->status = CRYPTO_JOBSTATE_ACTIVE;
//            job->jobState           = CRYPTO_JOBSTATE_ACTIVE;
//            AesGcm_Reset(drv);
//            AesGcm_Start(obj, job);
//            
//            
//        } else {
//            /* ACTIVE state */
//            if (start) {
//                /* Cancel previous only if not actively being processed */
//                
//                /* Initialize new job */
//                obj->jobId   = job->jobId;
//                obj->status = CRYPTO_JOBSTATE_ACTIVE;
//                job->jobState = CRYPTO_JOBSTATE_ACTIVE;
//                AesGcm_Reset(drv);
//                AesGcm_Start(drv, job);
//
//            } else if (CurrentJobs[objectId] != job) { //lw galy update aw finish mn job tanya fa da error
//                /* UPDATE/FINISH on wrong job */
//                return CRYPTO_E_BUSY;
//            }
//        }
//
//        /* Single-call must perform START, UPDATE, FINISH in order [SWS_Crypto_00017] */
//        if (single) {
//            update = finish = true;
//        }
//
//        /* UPDATE: feed streaming chunks [SWS_Crypto_00118 note] */
//        if (update) {
//            retVal = AesGcm_Update(drv, job);
//            if (retVal != E_OK) {
//                /* Cleanup on streaming error [SWS_Crypto_00025] */
//                ObjectsStatus[objectId] = CRYPTO_JOBSTATE_IDLE;
//                obj->status = CRYPTO_JOBSTATE_IDLE;
//                job->jobState = CRYPTO_JOBSTATE_IDLE;
//                return retVal;
//
//                }
//            }
//        }
//
//        /* FINISH: finalize, output, and go to Idle [SWS_Crypto_00023] */
//        if (finish) {
//            
//            AesGcm_Finish(drv, job)
//            if (retVal == E_OK) {
//                ObjectsStatus[objectId] = CRYPTO_JOBSTATE_IDLE;
//                obj->status = CRYPTO_JOBSTATE_IDLE;
//                job->jobState = CRYPTO_JOBSTATE_IDLE;
//                Crypto_ResetBuffers(drv);
//            } else {
//                /* Cleanup on finalization error [SWS_Crypto_00025/00119] */
//                ObjectsStatus[objectId] = CRYPTO_JOBSTATE_IDLE;
//                job->jobState           = CRYPTO_JOBSTATE_IDLE;
//                Crypto_ResetBuffers(drv);
//                
//            }
//            return retVal;
//        }
//
//       
//    }
//    
//}


 CryptoKey* FindKeyById(uint32 cryptoKeyId) {
    for (uint32 i = 0; i < Crypto_PBConfig.NumKeys; i++) {
        const CryptoKey* key = Crypto_PBConfig.KeyRefs[i];
        if (key != NULL_PTR && key->CryptoKeyId == cryptoKeyId) {
            return key;
        }
    }
    return NULL_PTR;
}

 CryptoKeyElement* FindKeyElementById(CryptoKey* key, uint32 keyElementId) {
    if (key == NULL_PTR || key->CryptoKeyTypeRef == NULL_PTR) {
        return NULL_PTR;
    }

    const CryptoKeyType* keyType = key->CryptoKeyTypeRef;

    for (uint32 i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
        CryptoKeyElement* elem = keyType->CryptoKeyElementArray[i];
        if (elem == NULL_PTR) {
            continue;
        }
        if (elem->CryptoKeyElementId == keyElementId) {
            return elem;
        }
    }

    return NULL_PTR;
}


Std_ReturnType Crypto_KeyElementSet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
) {
    CryptoKey* key = FindKeyById(cryptoKeyId);
    if (!key) return CRYPTO_E_KEY_EMPTY;

    CryptoKeyElement* ke = FindKeyElementById(key, keyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;

    if (ke->CryptoKeyElementWriteAccess != CRYPTO_WA_ALLOWED)
        return CRYPTO_E_KEY_WRITE_FAIL;

    if (ke->CryptoKeyElementSize != keyLength) return CRYPTO_E_KEY_SIZE_MISMATCH;

    
    memcpy(Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[keyElementId], keyPtr, keyLength);
    Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[keyElementId] = keyLength;
   // NvM_Key1_RamBlock.keyElementValid[keyElementId] = true;

    return E_OK;
}


Std_ReturnType Crypto_KeyElementGet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
) {
    CryptoKey* key = FindKeyById(cryptoKeyId);
    if (!key) return CRYPTO_E_KEY_EMPTY;

    CryptoKeyElement* ke = FindKeyElementById(key, keyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;

    if (ke->CryptoKeyElementReadAccess !=CRYPTO_RA_ALLOWED ) return CRYPTO_E_KEY_READ_FAIL;
    
//    if (!NvM_Key1_RamBlock.keyElementValid[keyElementId]) {
//           return CRYPTO_E_KEY_EMPTY;
//       }
    
    if (*resultLengthPtr < ke->CryptoKeyElementSize) return CRYPTO_E_KEY_SIZE_MISMATCH;

    uint32 storedLen = Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[keyElementId];

    memcpy(resultPtr, Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[keyElementId], storedLen);
       *resultLengthPtr = storedLen;

    return E_OK;
}

/**
 * SWS_Crypto_91014
 */
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId)
{
    /* 1) Module initialized? */
    if (Crypto_Initialized == FALSE) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }

    /* 2) cryptoKeyId in range? */
    if (cryptoKeyId >= Crypto_GlobalConfigPtr->NumKeys) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* 3) Driver busy? (replace with your real check) */
    if (Driverobjects[0].status != CRYPTO_JOBSTATE_IDLE) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_BUSY);
        return E_NOT_OK;
    }

    /* 4) All good → mark this key valid */
    Crypto_RamKeyBlocks[cryptoKeyId].keyValid = TRUE;
    uint32_t x = 0;
    Crypto_PBConfig.KeyRefs[0]->CryptoKeyNvBlockRef->CryptoNvBlockDescriptorRef->Crypto_MyComponent_NvBlock_WriteTo(&x);
    return E_OK;
}

/**
 * SWS_Crypto_91020
 */
Std_ReturnType Crypto_KeySetInvalid(uint32 cryptoKeyId)
{
    /* 1) Module initialized? */
    if (Crypto_Initialized == FALSE) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }

    /* 2) cryptoKeyId in range? */
    if (cryptoKeyId >= Crypto_GlobalConfigPtr->NumKeys) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    /* 3) Driver busy? */
    if (Driverobjects[0].status != CRYPTO_JOBSTATE_IDLE) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_BUSY);
        return E_NOT_OK;

    }

    /* 4) All good → mark this key invalid */
    Crypto_RamKeyBlocks[cryptoKeyId].keyValid = FALSE;
    
//    uint32_t x;
//    Crypto_PBConfig.KeyRefs[0]->CryptoKeyNvBlockRef->CryptoNvBlockDescriptorRef->Crypto_MyComponent_NvBlock_ReadFrom(&x);

    return E_OK;
    
}

//// Helper: Serialize RAM to buffer
//void serialize_keyblock(uint8* buffer , uint32 cryptoKeyId) {
//    uint8* p = buffer;
//    for (int i = 0; i < MAX_KEY_ELEMENTS; i++) {
//        memcpy(p, Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[i], MAX_KEY_ELEMENT_SIZE);
//        p += MAX_KEY_ELEMENT_SIZE;
//        memcpy(p, &Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[i], sizeof(uint32));
//        p += sizeof(uint32);
//    }
//    memcpy(p, &Crypto_RamKeyBlocks[cryptoKeyId].keyValid, sizeof(boolean));
//    p += sizeof(boolean);
//}
//
//// Helper: Deserialize buffer to RAM
//void deserialize_keyblock(const uint8* buffer ,uint32 cryptoKeyId ) {
//    const uint8* p = buffer;
//    for (int i = 0; i < MAX_KEY_ELEMENTS; i++) {
//        memcpy(Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[i], p, MAX_KEY_ELEMENT_SIZE);
//        p += MAX_KEY_ELEMENT_SIZE;
//        memcpy(&Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[i], p, sizeof(uint32));
//        p += sizeof(uint32);
//    }
//    memcpy(&Crypto_RamKeyBlocks[cryptoKeyId].keyValid, p, sizeof(boolean));
//    p += sizeof(boolean);
//}

// 1. Init Callback
Std_ReturnType Crypto_MyComponent_NvBlock_Init_KEY1(NVM_InitBlockRequestType InitBlockRequest) {
    if (!flash_init()) {
        return E_NOT_OK;
    }
    return E_OK;
}

//// 2. ReadFrom Callback (flash -> RAM)
//Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_KEY1(const void* NvmBuffer) {
//    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
//    if (!flash_read(FLASH_KEY1_OFFSET, buffer, sizeof(buffer))) {
//        return E_NOT_OK;
//    }
//    deserialize_keyblock(buffer,0);
//    return E_OK;
//}
//
//// 3. WriteTo Callback (RAM -> flash)
//Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_KEY1(void* NvmBuffer) {
//    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
//    serialize_keyblock(buffer,0);
//    if (!flash_erase(FLASH_KEY1_OFFSET, FLASH_KEY1_TOTAL_SIZE)) {
//        return E_NOT_OK;
//    }
//    if (!flash_write(FLASH_KEY1_OFFSET, buffer, FLASH_KEY1_TOTAL_SIZE)) {
//        return E_NOT_OK;
//    }
//    return E_OK;
//}

// 4. Job Finished Callback (optional usage)
Std_ReturnType Crypto_MyComponent_NvBlock_Callback_KEY1(NVM_BlockRequestType BlockRequest, NVM_RequestResultType JobResult) {
    // Could be used for logging or triggering an action after job completion
    (void)BlockRequest;
    (void)JobResult;
    return E_OK;
}



#define KEY1_ID                  0u              /* Index in arrays  */
#define KEY_END_MARKER           (0xFFFFFFFFu)   /* List terminator  */

/*********************************************************************
 *  SERIALIZATION - Write only persistent key elements to buffer
 *  Assumption: keyElementId == array index and all IDs are used
 *********************************************************************/
static void SerializeKey(uint8 *buffer, uint32 keyIdx)
{
    // Zero buffer for deterministic output
    memset(buffer, 0, FLASH_KEY1_TOTAL_SIZE);

    if (keyIdx >= Crypto_PBConfig.NumKeys) return;
    CryptoKey *keyCfg = Crypto_PBConfig.KeyRefs[keyIdx];
    if (keyCfg == NULL_PTR || keyCfg->CryptoKeyTypeRef == NULL_PTR) return;

    const CryptoKeyType *keyType = keyCfg->CryptoKeyTypeRef;
    CryptoRamKeyType *ramKey = &Crypto_RamKeyBlocks[keyIdx];

    uint8 *p = buffer;

    for (uint32 elemId = 0; elemId < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; ++elemId)
    {
        CryptoKeyElement *elemCfg = keyType->CryptoKeyElementArray[elemId];
        if (!elemCfg || elemCfg->CryptoKeyElementPersist == FALSE)
            continue;

        uint32 elemLen = ramKey->keyElementSize[elemId];

        memcpy(p, &elemId, sizeof(uint32));      p += sizeof(uint32);
        memcpy(p, &elemLen, sizeof(uint32));     p += sizeof(uint32);

        if (elemLen > 0) {
            memcpy(p, ramKey->keyElementData[elemId], elemLen);
            p += elemLen;
        }
    }
    uint32 endMarker = KEY_END_MARKER;
    memcpy(p, &endMarker, sizeof(uint32));       p += sizeof(uint32);
    memcpy(p, &ramKey->keyValid, sizeof(boolean)); p += sizeof(boolean);

    // No return value: buffer always holds FIXED size, unused space is zero/garbage
}

/*********************************************************************
 *  DESERIALIZATION - Read buffer to RAM, only persistent elements
 *  Assumption: keyElementId == array index and all IDs are used
 *********************************************************************/
static Std_ReturnType DeserializeKey(const uint8 *buffer, uint32 keyIdx)
{
    if (keyIdx >= Crypto_PBConfig.NumKeys) return E_NOT_OK;
    CryptoKey *keyCfg = Crypto_PBConfig.KeyRefs[keyIdx];
    if (keyCfg == NULL_PTR || keyCfg->CryptoKeyTypeRef == NULL_PTR) return E_NOT_OK;

    CryptoKeyType *keyType = keyCfg->CryptoKeyTypeRef;
    CryptoRamKeyType *ramKey = &Crypto_RamKeyBlocks[keyIdx];

    const uint8 *p = buffer;

    while (1) {
        uint32 elemId;
        memcpy(&elemId, p, sizeof(uint32)); p += sizeof(uint32);
        if (elemId == KEY_END_MARKER) break;
        if ((p + sizeof(uint32)) > buffer+FLASH_KEY1_TOTAL_SIZE) {
               // Not enough bytes to read elemLen
               // Handle error
               break;
           }
        uint32 elemLen;
        memcpy(&elemLen, p, sizeof(uint32)); p += sizeof(uint32);

        if (elemId < CRYPTO_KEY_ELEMENT_ARRAY_SIZE) {
            CryptoKeyElement *elemCfg = keyType->CryptoKeyElementArray[elemId];
            if (elemCfg && elemCfg->CryptoKeyElementPersist == TRUE && elemLen <= MAX_KEY_ELEMENT_SIZE) {
                memcpy(ramKey->keyElementData[elemId], p, elemLen);
                ramKey->keyElementSize[elemId] = elemLen;
            }
        }
        p += elemLen;
    }
    memcpy(&ramKey->keyValid, p, sizeof(boolean));
    return E_OK;
}

/*********************************************************************
 *  NVM CALLBACKS FOR KEY1
 *********************************************************************/

Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_KEY1(const void *NvmBuffer)
{
    (void)NvmBuffer;
    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
    if (!flash_read(FLASH_KEY1_OFFSET, buffer, sizeof(buffer))) return E_NOT_OK;
    if (*(const uint32*)buffer == KEY_END_MARKER) return E_NOT_OK; // Not initialized
    return DeserializeKey(buffer, KEY1_ID);
}

Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_KEY1(void *NvmBuffer)
{
    (void)NvmBuffer;
    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
    SerializeKey(buffer, KEY1_ID);

    if (!flash_erase(FLASH_KEY1_OFFSET, FLASH_KEY1_TOTAL_SIZE)) return E_NOT_OK;
    if (!flash_write(FLASH_KEY1_OFFSET, buffer, FLASH_KEY1_TOTAL_SIZE)) return E_NOT_OK;

    return E_OK;
}





























static void Crypto_PrintHex(const uint8_t* buf, uint32_t len) {
    if (len == 0) {
        printf("(empty)");
    } else {
        for (uint32_t i = 0; i < len; ++i) {
            printf("%02X ", buf[i]);
        }
    }
}
void Crypto_DebugPrintRamBlocks(void)
{
    uint32_t numKeys = CRYPTO_MAX_KEYS;

//    if (Crypto_GlobalConfigPtr != NULL) {
//        numKeys = Crypto_GlobalConfigPtr->NumKeys;
//        if (numKeys > CRYPTO_MAX_KEYS) {
//            numKeys = CRYPTO_MAX_KEYS;
//        }
//    }

    printf("\n\n\n=== Crypto RAM Blocks (NumKeys = %u) ===\n", numKeys);

    for (uint32_t keyId = 0; keyId < numKeys; ++keyId) {
        CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[keyId];

        printf("Key %u: keyValid = %s\n",
               keyId,
               ram->keyValid ? "TRUE" : "FALSE");

        for (uint32_t elId = 0; elId < MAX_KEY_ELEMENTS; ++elId) {
            uint32_t sz = ram->keyElementSize[elId];
            printf("  Element %u: size = %2u; data = ",
                   elId, sz);
            Crypto_PrintHex(ram->keyElementData[elId], sz);
            printf("\n");
        }
        printf("\n");
    }
}
