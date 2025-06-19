/******************************************************************************
 *
 * File: Crypto.c
 *
 * Description: Implementation of the Crypto driver module.
 *
 ******************************************************************************/

#define CryptoKeyElementDataIndex       0
#define CryptoKeyElementIVIndex         1
#define CryptoKeyElementMKAFrameIndex   1



/*******************************************************************************
 *                                  INCLUDES
 ******************************************************************************/

#include "Crypto.h"
#include "Crypto_Cfg.h"
#include "Crypto_GeneralTypes.h"
#include "Std_Types.h"

#include <string.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>

#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/gcm.h"
#include "mbedtls/cmac.h"
#include "mbedtls/cmac.h"
/*******************************************************************************
 *                              GLOBAL VARIABLES
 ******************************************************************************/

static mbedtls_entropy_context entropy;
static mbedtls_ctr_drbg_context ctr_drbg;
static boolean rngSeeded = FALSE;

/* 
Active driver configuration pointer
SWS_Crypto_00215
*/
static const Crypto_ConfigType* Crypto_GlobalConfigPtr = NULL_PTR;

/* Crypto driver initialization flag */
boolean Crypto_Initialized = false;

/* Array of runtime driver objects */
driveobject_type Driverobjects[CRYPTO_MAX_DRIVER_OBJECTS];

/* Simulated RAM representation of keys */
CryptoRamKeyType Crypto_RamKeyBlocks[CRYPTO_MAX_KEYS];

/* Global AES-GCM context (used by all operations) */
mbedtls_gcm_context gcm;

/* Global AES-CMAC context (used by all operations) */
mbedtls_cipher_context_t cmac_ctx;

/*******************************************************************************
 *                           UTILITY / ERROR HANDLING
 ******************************************************************************/

/**
 * @brief Reports a DET-style error to the console
 * @param ApiId    ID of the API that encountered the error
 * @param ErrorId  ID of the specific error that occurred
 */
void Crypto_ReportError(uint8 ApiId, uint8 ErrorId)
{
    printf("Crypto Error - API ID: 0x%02X, Error ID: 0x%02X\n",
           (unsigned)ApiId,
           (unsigned)ErrorId);
}

/*******************************************************************************
 *                         INTERNAL HELPER FUNCTIONS
 ******************************************************************************/

/**
 * @brief Loads key initialization values into RAM key buffer.
 * @param keyCfg        Pointer to the key configuration
 * @param ramKey        Pointer to the RAM key block to be populated
 * @param persistentOnly If TRUE, only persistent elements are copied
 */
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
                printf("hamda11111111111");
            }
            else
            {  
                printf("hamda11111111111");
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
    // printf("11111Hello, World!\n");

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

            }
            Driverobjects[i].DriverObjectId = Crypto_GlobalConfigPtr->DriverObjectRefs[i]->CryptoDriverObjectId;
            Driverobjects[i].status=CRYPTO_JOBSTATE_IDLE;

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

                if (keyCfg == NULL_PTR) {
                    initFailed = TRUE;
                    printf("3\n");
                }
                    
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
                    printf("ahmed gamal");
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
//                    initFailed = TRUE;
                }
                /* 3. Leave ramKey->keyValid = FALSE; application must call Crypto_KeySetValid later */
                ramKey->keyValid = FALSE;
            }

    }
    
    

    

    /* 
    5) Report overall init failure if any sub-step failed 
    SWS_Crypto_00045
    */
    if (initFailed) {
        Crypto_ReportError(CRYPTO_INIT_API_ID, CRYPTO_E_INIT_FAILED);
    }
    else{
        Crypto_Initialized=true;
    }
    
}

/*******************************************************************************
 *                          Handler Lookup Function
 ******************************************************************************/
const CryptoAlgoHandler* getHandler(uint8 mode) {
    switch (mode) {
        case CRYPTO_ALGOMODE_CMAC: return &CmacHandler;
        case CRYPTO_ALGOMODE_GCM:  return &GcmHandler;
        default: return NULL_PTR;
    }
}

/*******************************************************************************
 *                           AES-GCM Engine Functions
 ******************************************************************************/
 Std_ReturnType AesGcm_Start(driveobject_type* drv, const Crypto_JobType* job) {
    mbedtls_gcm_init(&gcm);
    printf("Start\n");
    printf("55\n");
    // [!] Get key from driveobject_type's CryptoKey
    const CryptoKey* key = drv->Key;
    if (key->CryptoKeyTypeRef == NULL ||
        key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
        return E_NOT_OK; // Key not configured
    }
    printf("5\n");
    // [!] Access the first CryptoKeyElement
    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];
    uint8_t keyData[16];
    uint32 keyLength = sizeof(keyData);
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementDataIndex,keyData,&keyLength);
    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
        return E_NOT_OK; // Invalid AES key size
    }
    printf("4\n");
    // [!] Determine mode (Encrypt for Generate, Decrypt for Verify)
    int mode;
     if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE 
       || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY
       || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT
       || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADENCRYPT)
        {
            mode =MBEDTLS_GCM_ENCRYPT;
        }
    else if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT
            || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADDECRYPT)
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
    // uint8 iv[12] = { 0x00, 0x11, 0x22, 0x33, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0xFF, 0xFF };
    uint8_t iv[12] ;
    // uint8 add[20] = {0xE2,0x01,0x06,0xD7,0xCD,0x0D,0xF0,0x76,0x1E,0x8D,0xCD,0x3D,0x88,0xE5,0x4C,0x2A,0x76,0xD4,0x57,0xED};//E20106D7CD0DF0761E8DCD3D
    // E20106D7CD0DF0761E8DCD3D 88E54C2A 76D457ED
    uint32 iv_len = sizeof(iv);
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementIVIndex,iv,&iv_len);
    printf("\n\n\n\n\n\n\n%d\n",iv_len);
    // Crypto_PrintHex(iv,iv_len);
    printf("Generated CMAC Tag: ");
    for (uint32 i = 0; i < iv_len; i++) {
    printf("%02X", iv[i]); // %02X prints a byte as two hexadecimal characters, padded with a leading zero if necessary
    }
    printf("\n");
    ret = mbedtls_gcm_starts(&gcm, mode, iv, iv_len);
//    int ret2 = mbedtls_gcm_update_ad(&gcm,add, iv_len);
    printf("Start : %d/n",ret);
    return (ret == 0) ? E_OK : E_NOT_OK;
}

Std_ReturnType AesGcm_Update(driveobject_type* drv, const Crypto_JobType* job) {
    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
    uint32 input_len = job->jobPrimitiveInputOutput.inputLength;
    printf("%lu\n",input_len);
    uint8* output = job->jobPrimitiveInputOutput.outputPtr;
    printf("Update\n");
    uint32 *output_len = (job->jobPrimitiveInputOutput.outputLengthPtr);
    printf("%d\n",output_len);
    //printf("%lu\n",*output_len);

    int ret =0;
    
    const uint8* aad = job->jobPrimitiveInputOutput.secondaryInputPtr;  // AAD pointer
    uint32 aad_len = job->jobPrimitiveInputOutput.secondaryInputLength; // AAD length
    // Inject associated data (AAD) before processing payload
    
        if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADENCRYPT
            ||job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADDECRYPT) {
            int ret = mbedtls_gcm_update_ad(&gcm, aad, aad_len);
            if (ret != 0) {
                return E_NOT_OK;
            }
        }
    
    printf("10\n");
    if (input && input_len > 0) {
        int ret = mbedtls_gcm_update(&gcm,
                                     input,        // input data
                                     input_len,    // length of input
                                     output,       // output buffer
                                     input_len,    // output buffer length (same as input)
                                     output_len);  // pointer to output length
        if (ret != 0) {
            return E_NOT_OK;
        }
    }
    printf("11\n");
    printf("%d\n",ret);

    return (ret == 0) ? E_OK : E_NOT_OK;
}


 Std_ReturnType AesGcm_Finish(driveobject_type* drv, Crypto_JobType* job) {
    size_t tag_len=16;
    uint8 tag[tag_len];
    
    uint8* output = job->jobPrimitiveInputOutput.outputPtr;
    size_t output_length = *(job->jobPrimitiveInputOutput.outputLengthPtr);
    int ret = 0; 
    // [!] Finalize and handle Generate/Verify logic
    if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE) {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 

        
        // printf("Finish :");
        // for (size_t i = 0; i < 16; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }  
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = tag[i];
        }
        *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)tag_len;
        for (uint32 i = 0; i < tag_len; ++i) {
            printf("%02X", tag[i]);
        }
        printf("\n");
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
    {
        // Verify MAC tag
        uint8* expected_tag = job->jobPrimitiveInputOutput.secondaryInputPtr;
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len);
        // for (size_t i = 0; i < tag_len; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < tag_len; i++) {
        //     printf("%02x ", tag[i]);
        // }
        for (uint32 i = 0; i < tag_len; ++i) {
            printf("%02X", tag[i]);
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
        // *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)output_length;
        // printf("%d\n",*(job->jobPrimitiveInputOutput.outputLengthPtr));
        // printf("%d\n",output_length);
        // printf("Finish :");
        // for (size_t i = 0; i < 16; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }  
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
    {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        }
        // printf("Finish :");
        // for (size_t i = 0; i < 16; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }  
    }
else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADENCRYPT)
    {
        
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len);
        for(int i =0 ;i<output_length;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        }
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.secondaryOutputPtr[i] = tag[i];
        }
        // printf("Finish :");
        // for (size_t i = 0; i < 16; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADDECRYPT)
    {
        const uint8* expected_tag = job->jobPrimitiveInputOutput.tertiaryInputPtr;

        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len);
        for(int i =0 ;i<output_length;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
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
        // printf("Finish :");
        // for (size_t i = 0; i < 16; i++) {
        //     printf("%02x ", output[i]);
        // }
        // printf("\nTag :");
        // for (size_t i = 0; i < sizeof(tag)/sizeof(tag[0]); i++) {
        //     printf("%02x ", tag[i]);
        // }
    }
    return (ret == 0) ? E_OK : E_NOT_OK;
}

void AesGcm_Reset(driveobject_type* drv) {
    
    mbedtls_gcm_free(&gcm);
}



/*******************************************************************************
 *                           AES-CMAC Engine Functions
 ******************************************************************************/
 Std_ReturnType AesCmac_Start(driveobject_type* drv, const Crypto_JobType* job) {

    mbedtls_cipher_init(&cmac_ctx);

    printf("Start\n");
    printf("55\n");
    // [!] Get key from driveobject_type's CryptoKey
    const CryptoKey* key = drv->Key;
    if (key->CryptoKeyTypeRef == NULL ||
        key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
        return E_NOT_OK; // Key not configured
    }
    printf("5\n");
    // [!] Access the first CryptoKeyElement
    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];
    // const uint8* keyData = keyElement->CryptoKeyElementInitValue;
    uint8 keyData[16];

    uint32 len1 = sizeof(keyData);
    uint32 keyLength = keyElement->CryptoKeyElementSize;
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementDataIndex,keyData,&len1);
    // uint32 keyLength = keyElement->CryptoKeyElementSize;
      printf("Generated CMAC Tag: ");
    for (uint32 i = 0; i < keyLength; i++) {
    printf("%02X", keyData[i]); // %02X prints a byte as two hexadecimal characters, padded with a leading zero if necessary
    }
    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
        return E_NOT_OK; // Invalid AES key size
    }
    printf("4\n");
    // [!] Determine mode (Encrypt for Generate, Decrypt for Verify)
    // int mode;
    // if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE 
    //    || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY
    //    || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT)
    //     {
    //         mode =MBEDTLS_GCM_ENCRYPT;
    //     }
    // else if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
    //     {
    //         mode =MBEDTLS_GCM_DECRYPT;
    //     }
    // printf("%d Service\n",job->jobPrimitiveInfo->primitiveInfo->service);
    // printf("3\n");
  
    const mbedtls_cipher_info_t *cipher_info = NULL;

    switch(keyLength){
        case 16: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
        break;

        case 24: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_192_ECB);
        break;

        case 32: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_ECB);
        break;
    }
    

    if (cipher_info == NULL) {
        printf("Failed to get cipher info\n");
        return -1;
    }

    if (mbedtls_cipher_setup(&cmac_ctx, cipher_info) != 0) {
        printf("Failed to setup cipher context\n");
        return -1;
    }

    int ret = mbedtls_cipher_cmac_starts(&cmac_ctx, keyData, keyLength*8);
    
    printf("Start : %d\n",ret);

    return (ret == 0) ? E_OK : E_NOT_OK;
}

// Std_ReturnType AesCmac_Start(driveobject_type* drv, const Crypto_JobType* job) {

//     mbedtls_cipher_init(&cmac_ctx);

//     printf("Start\n");
//     printf("55\n");
//     // [!] Get key from driveobject_type's CryptoKey
//     const CryptoKey* key = drv->Key;
//     if (key->CryptoKeyTypeRef == NULL ||
//         key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
//         return E_NOT_OK; // Key not configured
//     }
//     printf("5\n");
//     // [!] Access the first CryptoKeyElement
//     const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];
//     const uint8* keyData = keyElement->CryptoKeyElementInitValue;
//     uint32 keyLength = keyElement->CryptoKeyElementSize;

//     // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
//     if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
//         return E_NOT_OK; // Invalid AES key size
//     }
//     printf("4\n");
//     // [!] Determine mode (Encrypt for Generate, Decrypt for Verify)
//     // int mode;
//     // if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE 
//     //    || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY
//     //    || job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT)
//     //     {
//     //         mode =MBEDTLS_GCM_ENCRYPT;
//     //     }
//     // else if(job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
//     //     {
//     //         mode =MBEDTLS_GCM_DECRYPT;
//     //     }
//     // printf("%d Service\n",job->jobPrimitiveInfo->primitiveInfo->service);
//     // printf("3\n");
  
//     const mbedtls_cipher_info_t *cipher_info = NULL;

//     switch(keyLength){
//         case 16: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
//         break;

//         case 24: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_192_ECB);
//         break;

//         case 32: cipher_info =  mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_256_ECB);
//         break;
//     }
    

//     if (cipher_info == NULL) {
//         printf("Failed to get cipher info\n");
//         return -1;
//     }

//     if (mbedtls_cipher_setup(&cmac_ctx, cipher_info) != 0) {
//         printf("Failed to setup cipher context\n");
//         return -1;
//     }

//     int ret = mbedtls_cipher_cmac_starts(&cmac_ctx, keyData, keyLength*8);
    
//     printf("Start : %d\n",ret);

//     return (ret == 0) ? E_OK : E_NOT_OK;
// }

 Std_ReturnType AesCmac_Update(driveobject_type* drv, const Crypto_JobType* job) {
    printf("Update");
    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
    uint32 input_len = job->jobPrimitiveInputOutput.inputLength;
    printf("%d\n",input_len);
    printf("Update");
 /*stop here*/
    int ret = mbedtls_cipher_cmac_update(&cmac_ctx, input, input_len);
    printf("11\n");
    printf("%d\n",ret);

    return (ret == 0) ? E_OK : E_NOT_OK;
}

 Std_ReturnType AesCmac_Finish(driveobject_type* drv, Crypto_JobType* job) {
   
    uint8_t computed_tag[16]; // CMAC tag is always 16 bytes for AES

    uint8* output_tag_buffer = job->jobPrimitiveInputOutput.outputPtr;
    uint32* output_tag_length_ptr = (job->jobPrimitiveInputOutput.outputLengthPtr);    
    int ret = mbedtls_cipher_cmac_finish(&cmac_ctx , computed_tag);

    // Copy the generated tag to the job's output buffer
    memcpy(output_tag_buffer, computed_tag, 16);

     for (size_t i = 0; i < 16; ++i) {
            printf("%02X", output_tag_buffer[i]);
    }
    *output_tag_length_ptr = 16;

    printf("finish\n");
    printf("%d\n",ret);
    return (ret == 0) ? E_OK : E_NOT_OK;
}

 void AesCmac_Reset(driveobject_type* drv) {
    
     //mbedtls_cipher_cmac_reset(&cmac_ctx);
     mbedtls_cipher_free(&cmac_ctx);
}



/*******************************************************************************
 *                          Job Management Functions
 ******************************************************************************/

/**
 * @brief Cancels an active Crypto job if it matches the current job ID.
 * @param objectId   Index of the driver object handling the job
 * @param job        Pointer to the job to cancel
 * @return E_OK if cancelled successfully, E_NOT_OK otherwise
 */
Std_ReturnType Crypto_CancelJob(uint32 objectId, Crypto_JobType* job)
{
    if (job == NULL_PTR || objectId >= CRYPTO_MAX_DRIVER_OBJECTS) {
        return E_NOT_OK;
    }

    driveobject_type* obj = &Driverobjects[objectId];

    if (obj->status == CRYPTO_JOBSTATE_ACTIVE && obj->jobId == job->jobId) {
        obj->jobId = 0;
        obj->status = CRYPTO_JOBSTATE_IDLE;
        job->jobState = CRYPTO_JOBSTATE_IDLE;

        uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
        CryptoAlgoHandler* handler= getHandler(mode);//GcmHandler

        handler->Reset(obj); //GcmHandler->reset(object)
        
        return E_OK;
    }

    return E_NOT_OK;
}

/**
 * @brief Processes a Crypto job based on the configured operation mode.
 *        Handles START, UPDATE, FINISH, and SINGLECALL modes.
 * @param objectId   Index of the driver object
 * @param job        Pointer to the Crypto job to process
 * @return E_OK on success, E_NOT_OK or CRYPTO_E_BUSY on failure
 */
Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job)
{

if (job->cryptoKeyId > CRYPTO_MAX_KEYS) {
        return E_NOT_OK;
    }
    printf("reached here\n");
    
    CryptoRamKeyType* ramkey = &Crypto_RamKeyBlocks[job->cryptoKeyId];
    
        printf("reached here1\n");

    if(ramkey->keyElementSize[0] == 0){
        return CRYPTO_E_KEY_EMPTY;
    }
        printf("reached here2\n");

        printf("%d\n",ramkey->keyValid);
    if(ramkey->keyValid == false){
        return CRYPTO_E_KEY_NOT_VALID;
    }
            printf("reached here3\n");

    // Parameter validation [SWS_Crypto_00118]
    if (job == NULL_PTR || objectId >= CRYPTO_MAX_DRIVER_OBJECTS) {
        return E_NOT_OK;
    }
        printf("reached here4\n");


    const CryptoDriverObject* const* drv = &Crypto_GlobalConfigPtr->DriverObjectRefs[objectId];
    driveobject_type* obj = &Driverobjects[objectId];
    obj->Key = Crypto_GlobalConfigPtr->KeyRefs[job->cryptoKeyId];

        printf("reached here5\n");


    // Decode operation mode
    uint8 primitive_inout_mode = job->jobPrimitiveInputOutput.mode;
    bool start  = (primitive_inout_mode & CRYPTO_OPERATIONMODE_START)  != 0;
    bool update = (primitive_inout_mode & CRYPTO_OPERATIONMODE_UPDATE) != 0;
    bool finish = (primitive_inout_mode & CRYPTO_OPERATIONMODE_FINISH) != 0;
    bool single = (primitive_inout_mode & CRYPTO_OPERATIONMODE_SINGLECALL) == CRYPTO_OPERATIONMODE_SINGLECALL;

    Std_ReturnType retVal = E_NOT_OK;
        printf("reached here6\n");


    printf("Job mode: %d\n", job->jobPrimitiveInfo->primitiveInfo->algorithm.mode);




    uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;

    printf("%d\n", mode);
    CryptoAlgoHandler* handler= getHandler(mode);



    // Dispatch to appropriate handler (e.g., MAC or encryption/decryption)
    if (*drv == &CryptoObject_MAC) {
        /* Handle START state */
        if (obj->status == CRYPTO_JOBSTATE_IDLE) {
            if (!start && !single) {
                // Cannot perform UPDATE or FINISH without a START
                return E_NOT_OK;
            }

            // Start new job
            obj->jobId = job->jobId;
            obj->status = CRYPTO_JOBSTATE_ACTIVE;
            job->jobState = CRYPTO_JOBSTATE_ACTIVE;
            printf("reset\n");
            printf("start\n");
            handler->Reset(obj);
            handler->Start(obj,job);

            
        } else {
            // Job already active
            if (start) {
                // Force re-initialization with new job
                obj->jobId = job->jobId;
                obj->status = CRYPTO_JOBSTATE_ACTIVE;
                job->jobState = CRYPTO_JOBSTATE_ACTIVE;

                
                handler->Reset(obj);
                handler->Start(obj,job);
            } else if (obj->jobId != job->jobId) {
                // Trying to update or finish a different job → error
                return CRYPTO_E_BUSY;
            }
        }

        // In SINGLECALL mode, perform update and finish in one go
        if (single) {
            update = true;
            finish = true;
        }
        printf("finish 1\n");
        // Handle UPDATE phase
        if (update) {
            printf("here 11\n");
            
            retVal = handler->Update(obj,job);
            printf("here 22\n");

            if (retVal != E_OK) {
                // Abort job on failure
                obj->status = CRYPTO_JOBSTATE_IDLE;
                job->jobState = CRYPTO_JOBSTATE_IDLE;
                return retVal;
            }
        }

        // Handle FINISH phase
        if (finish) {
            
            retVal = handler->Finish(obj,job);

            // Cleanup after job completion
            obj->status = CRYPTO_JOBSTATE_IDLE;
            job->jobState = CRYPTO_JOBSTATE_IDLE;

            
             handler->Reset(obj);
            //AesGcm_Reset(obj);

            return retVal;
        }
    }
else if (*drv == &CryptoObject_KEYWRAPPING)
    {
        uint8* input = job->jobPrimitiveInputOutput.inputPtr;
        uint32 input_len = job->jobPrimitiveInputOutput.inputLength;
        
        uint8* output = job->jobPrimitiveInputOutput.outputPtr;
        uint32 *output_len = (job->jobPrimitiveInputOutput.outputLengthPtr);
        
        uint8* kek = ramkey->keyElementData[0];
        uint32 kek_len =ramkey->keyElementSize[0];
        if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_KEYWRAP) {
            if (aes_key_wrap_wrap(input, input_len, kek, kek_len,&output, output_len, AES_KEY_WRAP_RFC3394) !=AES_KEY_WRAP_SUCCESS) {
                return E_NOT_OK;
            }
        }
        else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_KEYUNWRAP)
        {
            if (aes_key_wrap_unwrap(input, input_len, kek, kek_len,&output, output_len, AES_KEY_WRAP_RFC3394) !=AES_KEY_WRAP_SUCCESS) {
                return E_NOT_OK;
            }
        }
        job->jobPrimitiveInputOutput.outputPtr=output;
        job->jobPrimitiveInputOutput.outputLengthPtr=output_len;
    }
    else if (*drv == &CryptoObject_RNG)
    {
        
    }

    return E_NOT_OK;
}



/*******************************************************************************
 *                        Key Management Utilities
 ******************************************************************************/

/**
 * @brief Find a CryptoKey configuration by its ID.
 * @param cryptoKeyId The ID of the key to find.
 * @return Pointer to the CryptoKey if found, NULL_PTR otherwise.
 */
CryptoKey* FindKeyById(uint32 cryptoKeyId)
{
    for (uint32 i = 0; i < Crypto_PBConfig.NumKeys; i++) {
        const CryptoKey* key = Crypto_PBConfig.KeyRefs[i];
        if (key != NULL_PTR && key->CryptoKeyId == cryptoKeyId) {
            return key;
        }
    }
    return NULL_PTR;
}

/**
 * @brief Find a specific key element by its ID within a CryptoKey.
 * @param key            Pointer to the CryptoKey.
 * @param keyElementId   ID of the key element to find.
 * @return Pointer to the CryptoKeyElement if found, NULL_PTR otherwise.
 */
CryptoKeyElement* FindKeyElementById(CryptoKey* key, uint32 keyElementId)
{
    if (key == NULL_PTR || key->CryptoKeyTypeRef == NULL_PTR) {
        return NULL_PTR;
    }

    const CryptoKeyType* keyType = key->CryptoKeyTypeRef;

    for (uint32 i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
        CryptoKeyElement* elem = keyType->CryptoKeyElementArray[i];
        if (elem != NULL_PTR && elem->CryptoKeyElementId == keyElementId) {
            return elem;
        }
    }

    return NULL_PTR;
}

/*******************************************************************************
 *                         Key Element Access APIs
 ******************************************************************************/

/**
 * @brief Set a key element in the RAM key store.
 * @param cryptoKeyId   ID of the key to modify.
 * @param keyElementId  ID of the key element to set.
 * @param keyPtr        Pointer to the key data.
 * @param keyLength     Length of the key data.
 * @return E_OK on success, or error code on failure.
 */
Std_ReturnType Crypto_KeyElementSet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
)
{
    printf("\n19\n");
    CryptoKey* key = FindKeyById(cryptoKeyId);
    if (!key) return CRYPTO_E_KEY_EMPTY;
    printf("\n20\n");
    CryptoKeyElement* ke = FindKeyElementById(key, keyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;
    printf("\n21\n");
    if (ke->CryptoKeyElementWriteAccess != CRYPTO_WA_ALLOWED)
        return CRYPTO_E_KEY_WRITE_FAIL;

    if (ke->CryptoKeyElementSize != keyLength)
        return CRYPTO_E_KEY_SIZE_MISMATCH;

    memcpy(Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[keyElementId], keyPtr, keyLength);
    Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[keyElementId] = keyLength;

    return E_OK;
}

/**
 * @brief Retrieve a key element from the RAM key store.
 * @param cryptoKeyId     ID of the key to read from.
 * @param keyElementId    ID of the key element to read.
 * @param resultPtr       Buffer to receive the key element.
 * @param resultLengthPtr Pointer to length of result buffer, updated with actual length.
 * @return E_OK on success, or error code on failure.
 */
Std_ReturnType Crypto_KeyElementGet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
)
{
    CryptoKey* key = FindKeyById(cryptoKeyId);
    if (!key) return CRYPTO_E_KEY_EMPTY;

    CryptoKeyElement* ke = FindKeyElementById(key, keyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;

    if (ke->CryptoKeyElementReadAccess != CRYPTO_RA_ALLOWED)
        return CRYPTO_E_KEY_READ_FAIL;

    if (*resultLengthPtr < ke->CryptoKeyElementSize)
        return CRYPTO_E_KEY_SIZE_MISMATCH;

    uint32 storedLen = Crypto_RamKeyBlocks[cryptoKeyId].keyElementSize[keyElementId];

    memcpy(resultPtr, Crypto_RamKeyBlocks[cryptoKeyId].keyElementData[keyElementId], storedLen);
    *resultLengthPtr = storedLen;

    return E_OK;
}

/*******************************************************************************
 *                      Key Validity Control (Set Valid/Invalid)
 ******************************************************************************/

/**
 * @brief Marks a CryptoKey as valid (usable).
 * @param cryptoKeyId  The ID of the key to validate.
 * @return E_OK on success, or error code if failed.
 * @sws SWS_Crypto_91014
 */
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId)
{
    if (Crypto_Initialized == FALSE) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }
    printf("check1 done");
    if (cryptoKeyId >= Crypto_GlobalConfigPtr->NumKeys) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }
        printf("check2 done");


    if (Driverobjects[0].status != CRYPTO_JOBSTATE_IDLE) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_BUSY);
        return E_NOT_OK;
    }
    printf("check3 done");

    Crypto_RamKeyBlocks[cryptoKeyId].keyValid = TRUE;
        printf("check4 done");


    // Persist to flash if applicable
    uint32_t dummy = 0;
    Crypto_PBConfig.KeyRefs[cryptoKeyId]->CryptoKeyNvBlockRef
        ->CryptoNvBlockDescriptorRef
        ->Crypto_MyComponent_NvBlock_WriteTo(&dummy);

            printf("check5 done");


    return E_OK;
}

/**
 * @brief Marks a CryptoKey as invalid (not usable).
 * @param cryptoKeyId  The ID of the key to invalidate.
 * @return E_OK on success, or error code if failed.
 * @sws SWS_Crypto_91020
 */
Std_ReturnType Crypto_KeySetInvalid(uint32 cryptoKeyId)
{
    if (Crypto_Initialized == FALSE) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_UNINIT);
        return E_NOT_OK;
    }

    if (cryptoKeyId >= Crypto_GlobalConfigPtr->NumKeys) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }

    if (Driverobjects[0].status != CRYPTO_JOBSTATE_IDLE) {
        Crypto_ReportError(CRYPTO_KEYSETINVALID_API_ID, CRYPTO_E_BUSY);
        return E_NOT_OK;
    }

    Crypto_RamKeyBlocks[cryptoKeyId].keyValid = FALSE;

    return E_OK;
}

/*********************************************************************
 * SERIALIZATION & DESERIALIZATION OF CRYPTO KEYS
 *
 * These functions handle the persistent storage of key elements to and
 * from a fixed-size flash buffer.
 *
 * Assumptions:
 * - keyElementId corresponds directly to the array index.
 * - All element IDs are used.
 *********************************************************************/

static void SerializeKey(uint8 *buffer, uint32 keyIdx)
{
    printf("ahmedgamal111111111");
    // Clear the buffer for deterministic output and fixed size
    memset(buffer, 0, FLASH_KEY1_TOTAL_SIZE);

    // Check if key index is valid
    if (keyIdx >= Crypto_PBConfig.NumKeys) return;

    CryptoKey *keyCfg = Crypto_PBConfig.KeyRefs[keyIdx];
    if (keyCfg == NULL_PTR || keyCfg->CryptoKeyTypeRef == NULL_PTR) return;

    const CryptoKeyType *keyType = keyCfg->CryptoKeyTypeRef;
    CryptoRamKeyType *ramKey = &Crypto_RamKeyBlocks[keyIdx];

    uint8 *p = buffer;

    // Iterate over all possible key elements and serialize only persistent ones
    for (uint32 elemId = 0; elemId < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; ++elemId)
    {
        CryptoKeyElement *elemCfg = keyType->CryptoKeyElementArray[elemId];
        if (!elemCfg || elemCfg->CryptoKeyElementPersist == FALSE)
            continue;

        uint32 elemLen = ramKey->keyElementSize[elemId];

        // Store element ID
        memcpy(p, &elemId, sizeof(uint32));
        p += sizeof(uint32);

        // Store element length
        memcpy(p, &elemLen, sizeof(uint32));
        p += sizeof(uint32);

        // Store element data if length > 0
        if (elemLen > 0)
        {
            memcpy(p, ramKey->keyElementData[elemId], elemLen);
            p += elemLen;
        }
    }

    // Write end marker to indicate end of key elements
    uint32 endMarker = KEY_END_MARKER;
    memcpy(p, &endMarker, sizeof(uint32));
    p += sizeof(uint32);

    // Write key valid flag
    memcpy(p, &ramKey->keyValid, sizeof(boolean));
    p += sizeof(boolean);

    // Note: Buffer always holds fixed size; unused space may contain zeros or garbage
}

static Std_ReturnType DeserializeKey(const uint8 *buffer, uint32 keyIdx)
{
    printf("reached Deserialize\n");
    if (keyIdx >= Crypto_PBConfig.NumKeys)
        return E_NOT_OK;

    CryptoKey *keyCfg = Crypto_PBConfig.KeyRefs[keyIdx];
    if (keyCfg == NULL_PTR || keyCfg->CryptoKeyTypeRef == NULL_PTR)
        return E_NOT_OK;

    CryptoKeyType *keyType = keyCfg->CryptoKeyTypeRef;
    CryptoRamKeyType *ramKey = &Crypto_RamKeyBlocks[keyIdx];

    const uint8 *p = buffer;

    while (1)
    {
        uint32 elemId;
        memcpy(&elemId, p, sizeof(uint32));
        p += sizeof(uint32);

        // Check for end marker which indicates end of serialized data
        if (elemId == KEY_END_MARKER)
            break;

        // Ensure there are enough bytes remaining for element length
        if ((p + sizeof(uint32)) > buffer + FLASH_KEY1_TOTAL_SIZE)
        {
            // Buffer overrun or corrupted data detected
            break;
        }
printf("ahmedgamal6");
        uint32 elemLen;
        memcpy(&elemLen, p, sizeof(uint32));
        p += sizeof(uint32);

        // Validate element ID and length before copying data
        if (elemId < CRYPTO_KEY_ELEMENT_ARRAY_SIZE)
        {
            CryptoKeyElement *elemCfg = keyType->CryptoKeyElementArray[elemId];
            if (elemCfg && elemCfg->CryptoKeyElementPersist == TRUE && elemLen <= MAX_KEY_ELEMENT_SIZE)
            {
                printf("ahmedgamal5");
                memcpy(ramKey->keyElementData[elemId], p, elemLen);
                printf("ahmedgamal4");
                ramKey->keyElementSize[elemId] = elemLen;
            }
        }
printf("ahmedgamal3");
        p += elemLen;
    }
printf("ahmedgamal7");
    // Read the key valid flag from buffer
    memcpy(&ramKey->keyValid, p, sizeof(boolean));
 printf("ahmedgamal");
    return E_OK;
}

/*********************************************************************
 * NVM CALLBACKS FOR KEY1
 *
 * These functions implement the non-volatile memory (NVM) interface
 * for storing and retrieving the KEY1 crypto key from flash memory.
 *********************************************************************/

// Initialize flash hardware for KEY1 block
Std_ReturnType Crypto_MyComponent_NvBlock_Init_KEY1(NVM_InitBlockRequestType InitBlockRequest)
{
    (void)InitBlockRequest;  // Unused parameter
    if (!flash_init())
    {
        return E_NOT_OK;
    }
    return E_OK;
}

// Read KEY1 from flash to RAM
Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_KEY1(const void *NvmBuffer)
{
    (void)NvmBuffer; // NvmBuffer parameter unused here, flash_read used instead

    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
    if (!flash_read(FLASH_KEY1_OFFSET, buffer, sizeof(buffer)))
        return E_NOT_OK;
    print_flash_memory();
    // Check if buffer is initialized by checking end marker presence
    if (*(const uint32 *)buffer == KEY_END_MARKER)
        {
            printf("hamada3");
            return E_NOT_OK; // Not initialized
        }

    return DeserializeKey(buffer, CRYPTO_KEY_GCM_ID);
}

// Write KEY1 from RAM to flash
Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_KEY1(void *NvmBuffer)
{
    (void)NvmBuffer; // Unused parameter

    uint8 buffer[FLASH_KEY1_TOTAL_SIZE];
    SerializeKey(buffer, CRYPTO_KEY_GCM_ID);

    if (!flash_erase(FLASH_KEY1_OFFSET, FLASH_KEY1_TOTAL_SIZE))
        return E_NOT_OK;

    if (!flash_write(FLASH_KEY1_OFFSET, buffer, FLASH_KEY1_TOTAL_SIZE))
        return E_NOT_OK;

    return E_OK;
}

// Optional callback after flash job completion for KEY1 (can be used for logging or further processing)
Std_ReturnType Crypto_MyComponent_NvBlock_Callback_KEY1(NVM_BlockRequestType BlockRequest, NVM_RequestResultType JobResult)
{
    (void)BlockRequest;
    (void)JobResult;
    return E_OK;
}

/*********************************************************************
 * NVM CALLBACKS FOR CAK
 *
 * Similar to KEY1 callbacks but for CAK key storage and retrieval.
 *********************************************************************/

// Initialize flash hardware for CAK block
Std_ReturnType Crypto_MyComponent_NvBlock_Init_CAK(NVM_InitBlockRequestType InitBlockRequest)
{
    (void)InitBlockRequest;  // Unused parameter
    if (!flash_init())
    {
        return E_NOT_OK;
    }
    return E_OK;
}

// Read CAK from flash to RAM
Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_CAK(const void *NvmBuffer)
{
    (void)NvmBuffer;

    uint8 buffer[FLASH_CAK_TOTAL_SIZE];
    if (!flash_read(FLASH_CAK_OFFSET, buffer, sizeof(buffer)))
        {
            // printf("hamda1");
            return E_NOT_OK;
        }

    if (*(const uint32 *)buffer == KEY_END_MARKER)
        {
            printf("hamda2");
            return E_NOT_OK; // Not initialized
        }

    return DeserializeKey(buffer, CRYPTO_KEY_CAK_ID);
}

// Write CAK from RAM to flash
Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_CAK(void *NvmBuffer)
{
    (void)NvmBuffer;

    uint8 buffer[FLASH_CAK_TOTAL_SIZE];
    SerializeKey(buffer, CRYPTO_KEY_CAK_ID);

    if (!flash_erase(FLASH_CAK_OFFSET, FLASH_CAK_TOTAL_SIZE))
        return E_NOT_OK;

    if (!flash_write(FLASH_CAK_OFFSET, buffer, FLASH_CAK_TOTAL_SIZE))
        return E_NOT_OK;

    return E_OK;
}

// Optional callback after flash job completion for CAK (can be used for logging or further processing)
Std_ReturnType Crypto_MyComponent_NvBlock_Callback_CAK(NVM_BlockRequestType BlockRequest, NVM_RequestResultType JobResult)
{
    (void)BlockRequest;
    (void)JobResult;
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

    // Optional check (commented out for now)
    // if (Crypto_GlobalConfigPtr != NULL) {
    //     numKeys = Crypto_GlobalConfigPtr->NumKeys;
    //     if (numKeys > CRYPTO_MAX_KEYS) {
    //         numKeys = CRYPTO_MAX_KEYS;
    //     }
    // }

    const char* keyNames[] = {
        [CRYPTO_KEY_GCM_ID]        = "GCM",
        [CRYPTO_KEY_CAK_ID]        = "CAK",
        [CRYPTO_KEY_ICK_ID]        = "ICK",
        [CRYPTO_KEY_KEK_ID]        = "KEK",
        [CRYPTO_KEY_SAK_ID]        = "SAK",
        [CRYPTO_KEY_SEC_SEED_ID]   = "SEC_SEED"
    };

    printf("\n\n\n=== Crypto RAM Blocks (NumKeys = %u) ===\n", numKeys);

    for (uint32_t keyId = 0; keyId < numKeys; ++keyId) {
        CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[keyId];

        const char* keyName = (keyId < sizeof(keyNames) / sizeof(keyNames[0]) && keyNames[keyId]) ? keyNames[keyId] : "UNKNOWN";

        printf("Key %u (%s): keyValid = %s\n",
               keyId,
               keyName,
               ram->keyValid ? "TRUE" : "FALSE");

        for (uint32_t elId = 0; elId < MAX_KEY_ELEMENTS; ++elId) {
            uint32_t sz = ram->keyElementSize[elId];
            printf("  Element %u: size = %2u; data = ", elId, sz);
            Crypto_PrintHex(ram->keyElementData[elId], sz);
            printf("\n");
        }
        printf("\n");
    }
}


Std_ReturnType Crypto_RandomSeed(
    uint32 cryptoKeyId,
    const uint8* seedPtr,
    uint32 seedLength
) {
    if(cryptoKeyId >= CRYPTO_MAX_KEYS){
        return E_NOT_OK;
    }

    CryptoRamKeyType * ramkey = &Crypto_RamKeyBlocks[cryptoKeyId];

    if(ramkey->keyElementSize[CryptoKeyElementDataIndex] == 0){
        
        return CRYPTO_E_KEY_EMPTY;
    }

    if(ramkey->keyValid == false){
        return CRYPTO_E_KEY_NOT_VALID;
    }


    if (seedPtr == NULL || seedLength == 0) {
        return E_NOT_OK;
    }

    if (rngSeeded) {
        return E_OK;  // Already seeded
    }

    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    int ret = mbedtls_ctr_drbg_seed(
        &ctr_drbg,
        mbedtls_entropy_func,
        &entropy,
        seedPtr,
        seedLength
    );

    if (ret != 0) {
        return E_NOT_OK;
    }

    rngSeeded = TRUE;
    return E_OK;
}



Std_ReturnType Crypto_KeyGenerate(uint32 cryptoKeyId)
{
    if (cryptoKeyId >= CRYPTO_MAX_KEYS) {
        return E_NOT_OK;
    }

    if (!rngSeeded) {
        // RNG is not initialized (call Crypto_RandomSeed() first)
        return E_NOT_OK;
    }


    CryptoRamKeyType* ramkey = &Crypto_RamKeyBlocks[cryptoKeyId];


    if(ramkey->keyElementSize[CryptoKeyElementDataIndex] == 0){
        return CRYPTO_E_KEY_EMPTY;
    }

    if(ramkey->keyValid == false){
        return CRYPTO_E_KEY_NOT_VALID;
    }

    uint8* keyDataBuffer = ramkey->keyElementData[CryptoKeyElementDataIndex];
    uint32 keyDataSize = ramkey->keyElementSize[CryptoKeyElementDataIndex];
    

    int ret = mbedtls_ctr_drbg_random(&ctr_drbg, keyDataBuffer, keyDataSize);
    if (ret != 0) {
        return E_NOT_OK;
    }
    
    // Key generation successful 
    return E_OK;
}

Std_ReturnType Crypto_KeyCopy (
 uint32 cryptoKeyId,
 uint32 targetCryptoKeyId
 ){

        // Validity Checks
    if (cryptoKeyId >= CRYPTO_MAX_KEYS || targetCryptoKeyId >= CRYPTO_MAX_KEYS){
                return E_NOT_OK;
    }

    CryptoKey* CryptoSourceKey = FindKeyById(cryptoKeyId);
    CryptoKey* CryptoTargetKey = FindKeyById(targetCryptoKeyId);

    if (CryptoSourceKey == NULL || CryptoTargetKey == NULL ) {
    return CRYPTO_E_KEY_NOT_AVAILABLE;
    }

        
    CryptoRamKeyType* sourceKey = &Crypto_RamKeyBlocks[cryptoKeyId];
    CryptoRamKeyType* targetKey = &Crypto_RamKeyBlocks[targetCryptoKeyId];


    for(int i=0 ; i<    CRYPTO_KEY_ELEMENT_ARRAY_SIZE ; i++){
    CryptoKeyElement* CryptoSourceKeyElement = FindKeyElementById(CryptoSourceKey,i);
    CryptoKeyElement* CryptoTargetKeyElement = FindKeyElementById(CryptoTargetKey,i);
        
        if (CryptoSourceKeyElement == NULL || CryptoTargetKeyElement == NULL) {
            continue; 
        }

        uint8 readAccess = CryptoSourceKey->CryptoKeyTypeRef->CryptoKeyElementArray[i]->CryptoKeyElementReadAccess;
        if (readAccess != CRYPTO_RA_ALLOWED) {
            return CRYPTO_E_KEY_READ_FAIL;
        }

        uint8 writeAccess = CryptoTargetKey->CryptoKeyTypeRef->CryptoKeyElementArray[i]->CryptoKeyElementWriteAccess;
        if (writeAccess != CRYPTO_WA_ALLOWED) {
            return CRYPTO_E_KEY_WRITE_FAIL;
        }

        
        // === Check for uninitialized (empty) keys ===
        if (sourceKey->keyElementSize[i] == 0 ) {
        return CRYPTO_E_KEY_EMPTY; //Request failed because of uninitialized source key element
        }
    

        if (targetKey->keyElementSize[i] < sourceKey->keyElementSize[i]) {
        return CRYPTO_E_KEY_SIZE_MISMATCH;  // Prevent overflow
        }

        memcpy(
            targetKey->keyElementData[i],
            sourceKey->keyElementData[i],
            sourceKey->keyElementSize[i]
        );

        // Optional: copy size if your design expects target size to reflect source
        targetKey->keyElementSize[i] = sourceKey->keyElementSize[i];
    }
    return E_OK;

    }
 

Std_ReturnType Crypto_KeyElementCopy(
 uint32 cryptoKeyId,
 uint32 keyElementId,
 uint32 targetCryptoKeyId,
 uint32 targetKeyElementId
 ){
    
    // Validity Checks
    if (cryptoKeyId >= CRYPTO_MAX_KEYS || targetCryptoKeyId >= CRYPTO_MAX_KEYS ||
        keyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE || targetKeyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE) {
        return E_NOT_OK;
    }

    CryptoKey* CryptoSourceKey = FindKeyById(cryptoKeyId);
    CryptoKey* CryptoTargetKey = FindKeyById(targetCryptoKeyId);

    

    if (CryptoSourceKey == NULL || CryptoTargetKey == NULL ) {
    return CRYPTO_E_KEY_NOT_AVAILABLE;
}

    
    CryptoRamKeyType* sourcekey = &Crypto_RamKeyBlocks[cryptoKeyId];
    CryptoRamKeyType* targetkey = &Crypto_RamKeyBlocks[targetCryptoKeyId];


    

    CryptoKeyElement* CryptoSourceKeyElement = FindKeyElementById(CryptoSourceKey,keyElementId);
    CryptoKeyElement* CryptoTargetKeyElement = FindKeyElementById(CryptoTargetKey,targetKeyElementId);


    if(CryptoSourceKeyElement == NULL || CryptoTargetKeyElement==NULL){
        return CRYPTO_E_KEY_NOT_AVAILABLE; //Request failed, the requested key element of at least one requested key is not available
    }


    uint8 readAccess= CryptoSourceKey->CryptoKeyTypeRef->CryptoKeyElementArray[keyElementId]->CryptoKeyElementReadAccess;
    if(readAccess !=  CRYPTO_RA_ALLOWED){
        return  CRYPTO_E_KEY_READ_FAIL; //Request failed, not allowed to extract key element
    }

    uint8 writeAccess= CryptoTargetKey->CryptoKeyTypeRef->CryptoKeyElementArray[targetKeyElementId]->CryptoKeyElementWriteAccess;
    if(writeAccess !=   CRYPTO_WA_ALLOWED){
        return  CRYPTO_E_KEY_WRITE_FAIL; //Request failed, not allowed to write key element
    }

    


        // === Check for uninitialized (empty) keys ===
    if (sourcekey->keyElementSize[keyElementId] == 0 ) {
        return CRYPTO_E_KEY_EMPTY; //Request failed because of uninitialized source key element
    }
    


    // Bounds checks
    if (targetkey->keyElementSize[targetKeyElementId] < sourcekey->keyElementSize[keyElementId]) {
        return CRYPTO_E_KEY_SIZE_MISMATCH;  // Prevent overflow
    }

    // Copy source key element data to target key element
    memcpy(
        (targetkey->keyElementData[targetKeyElementId]) ,
        (sourcekey->keyElementData[keyElementId]), sourcekey->keyElementSize[keyElementId]
    );

    return E_OK;

 }

Std_ReturnType Crypto_KeyElementCopyPartial(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetCryptoKeyId,
    uint32 targetKeyElementId
) {
    // Validity Checks
    if (cryptoKeyId >= CRYPTO_MAX_KEYS || targetCryptoKeyId >= CRYPTO_MAX_KEYS ||
        keyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE || targetKeyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE) {
        return E_NOT_OK;
    }

    if (keyElementCopyLength == 0) {
    return E_OK; // Nothing to copy, but not an error
    }

    CryptoKey* CryptoSourceKey = FindKeyById(cryptoKeyId);
    CryptoKey* CryptoTargetKey = FindKeyById(targetCryptoKeyId);

    

    if (CryptoSourceKey == NULL || CryptoTargetKey == NULL ) {
    return CRYPTO_E_KEY_NOT_AVAILABLE;
}

    
    CryptoRamKeyType* sourcekey = &Crypto_RamKeyBlocks[cryptoKeyId];
    CryptoRamKeyType* targetkey = &Crypto_RamKeyBlocks[targetCryptoKeyId];


    

    CryptoKeyElement* CryptoSourceKeyElement = FindKeyElementById(CryptoSourceKey,keyElementId);
    CryptoKeyElement* CryptoTargetKeyElement = FindKeyElementById(CryptoTargetKey,targetKeyElementId);


    if(CryptoSourceKeyElement == NULL || CryptoTargetKeyElement==NULL){
        return CRYPTO_E_KEY_NOT_AVAILABLE; //Request failed, the requested key element of at least one requested key is not available
    }


    uint8 readAccess= CryptoSourceKey->CryptoKeyTypeRef->CryptoKeyElementArray[keyElementId]->CryptoKeyElementReadAccess;
    if(readAccess !=  CRYPTO_RA_ALLOWED){
        return  CRYPTO_E_KEY_READ_FAIL; //Request failed, not allowed to extract key element
    }

    uint8 writeAccess= CryptoTargetKey->CryptoKeyTypeRef->CryptoKeyElementArray[targetKeyElementId]->CryptoKeyElementWriteAccess;
    if(writeAccess !=   CRYPTO_WA_ALLOWED){
        return  CRYPTO_E_KEY_WRITE_FAIL; //Request failed, not allowed to write key element
    }

    


        // === Check for uninitialized (empty) keys ===
    if (sourcekey->keyElementSize[keyElementId] == 0 ) {
        return CRYPTO_E_KEY_EMPTY; //Request failed because of uninitialized source key element
    }
    


    // Bounds checks
    if (keyElementSourceOffset + keyElementCopyLength > sourcekey->keyElementSize[keyElementId] ||
        keyElementTargetOffset + keyElementCopyLength > targetkey->keyElementSize[targetKeyElementId]) {
        return CRYPTO_E_KEY_SIZE_MISMATCH;  // Prevent overflow
    }

    // Do the actual copy
    memcpy(
        &(targetkey->keyElementData[targetKeyElementId][keyElementTargetOffset]) ,
        &(sourcekey->keyElementData[keyElementId][keyElementSourceOffset]),
        keyElementCopyLength
    );

    return E_OK;
}


Std_ReturnType Crypto_KeyDerive (uint32 cryptoKeyId,uint32 targetCryptoKeyId)
{
    int ret = 0;
    uint8_t K[16]; // Intermediate key

    if (cryptoKeyId > CRYPTO_MAX_KEYS || targetCryptoKeyId > CRYPTO_MAX_KEYS) {
        return E_NOT_OK;
    }
    
    CryptoRamKeyType* sourcekey = &Crypto_RamKeyBlocks[cryptoKeyId];
    CryptoRamKeyType* targetkey = &Crypto_RamKeyBlocks[targetCryptoKeyId];
    CryptoRamKeyType sourceKey = {
        .keyElementSize[0] = 16,
        .keyValid = true
    };

    CryptoRamKeyType targetKey = {
        .keyElementSize[0] = 16,
        .keyValid = true,
    };
   
    if(sourcekey->keyElementSize[CryptoKeyElementDataIndex] == 0 || targetkey->keyElementSize[CryptoKeyElementDataIndex] == 0){
        
        return CRYPTO_E_KEY_EMPTY;
    }

    // Get AES-128 cipher info
    const mbedtls_cipher_info_t* cipher_info = 
        mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
    if (!cipher_info) {
        return E_NOT_OK;
    }

    if (sourcekey->keyElementSize[CryptoKeyElementDataIndex] == 16) {
        memcpy(K, sourcekey->keyElementData[CryptoKeyElementDataIndex], 16);
    }else {
        // Derive K using fixed key (16 zero bytes)
        const uint8_t zero_key[16] = {0};
        ret = mbedtls_cipher_cmac(
            mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB),
            zero_key,
            128,
            sourcekey->keyElementData[CryptoKeyElementDataIndex],
            sourcekey->keyElementSize[CryptoKeyElementDataIndex],
            K
        );
        // printf("FIRST RETURN = %d",ret);
        if (ret != 0) {
            // Crypto_LogError("AES-CMAC step1 failed", ret);
            return E_NOT_OK;
        }
    }
    // Step 2: Prepare data buffer (RFC 4615 Section 3)
    Crypto_KdfConfig_AesCmacPrf128Type* cfg = &targetkey->kdfConfig->cfg.aesCmacPrf128;

    // CORRECTED DATA BUFFER: [label] || [separator] || [context] || [output_length]
    // size_t data_len = cfg->counterLength + cfg->labelLength + cfg->separatorLength + cfg->contextLength + 2; //4 for outputlength var

// Define maximum buffer size (adjust based on your requirements)
    #define MAX_DERIVE_BUFFER 256
    // if (data_len > MAX_DERIVE_BUFFER) {
    //     return E_NOT_OK;  // Handle oversized data
    // }
    
    uint8_t data[MAX_DERIVE_BUFFER];
    uint32 data_length = sizeof(data);
    // uint8_t* p = data;
    Crypto_KeyElementGet(targetCryptoKeyId,CryptoKeyElementMKAFrameIndex,data,&data_length);
    // Build buffer contiguously on stack
    // memcpy(p, cfg->counter, cfg->counterLength);
    // p += cfg->counterLength;
    
    // memcpy(p, cfg->label, cfg->labelLength);
    // p += cfg->labelLength;
    
    // memcpy(p, cfg->separator, cfg->separatorLength);
    // p += cfg->separatorLength;
    
    // memcpy(p, cfg->context, cfg->contextLength);
    // p += cfg->contextLength;
    
    // // Output length in bits (big-endian, 2 bytes)
    // *p++ = 0x00;  // High byte (0 for 128 bits)
    // *p++ = 0x80;  // Low byte (128 in hex)
    // Crypto_PrintHex(data, sizeof(data));
    
    // Step 3: Final CMAC
    ret = mbedtls_cipher_cmac(
        mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB),
        K, 128,
        data, data_length,
        targetkey->keyElementData[CryptoKeyElementDataIndex]
    );

    if (ret != 0) return E_NOT_OK;
    
    targetkey->keyValid = true;

    return E_OK;
}

Std_ReturnType Crypto_CFGSet(uint32 targetCryptoKeyId, uint32 targetKeyElementId, const Crypto_KdfConfig_AesCmacPrf128Type* cfgPtr, uint32 cfgLength)
{
    CryptoKey* targetKey = FindKeyById(targetCryptoKeyId);
    if (!targetKey) return CRYPTO_E_KEY_EMPTY;
    
    CryptoKeyElement* ke = FindKeyElementById(targetKey, targetKeyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;
   
    // if (ke->CryptoKeyElementWriteAccess != CRYPTO_WA_ALLOWED)
    //     return CRYPTO_E_KEY_WRITE_FAIL;
    // // if (ke->CryptoKeyElementSize != cfgLength)
    // //     return CRYPTO_E_KEY_SIZE_MISMATCH;

    // Assign kdfConfig
    static Crypto_KdfConfigType kdfConfigs;  // Ensure this has proper size and scope
    kdfConfigs= (Crypto_KdfConfigType){
        .kdfAlgorithm = CRYPTO_KDFALGORITHM_AES_CMAC_PRF_128,
        .cfg.aesCmacPrf128 = *cfgPtr
    };

    Crypto_RamKeyBlocks[targetCryptoKeyId].kdfConfig = &kdfConfigs;
    Crypto_RamKeyBlocks[targetCryptoKeyId].keyValid = true;

    return E_OK;
}

/*copykeypartial_example main*/
// int main()
// {
//     // Crypto_JobType macVerifyJob;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;
//     // // uint8_t data[] = {
//     // //     0xbc, 0x4f, 0x08, // Original data
//     // //     0xed, 0x58, 0x36, 0x67, 0xf3, 0x0e, 0x08, 0xc9, 0xa9, 0xe6, 0x7f, 0x7c, 0x77
//     // // };
//     // // Initialize your data, MAC, and result variables (example values)
//     // uint8_t data[] = {
//     //     0x01, 0x02, 0x03, // Original data
//     //     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
//     // };

//     // uint32 dataLength = sizeof(data);
//     // printf("%d",dataLength);
//     // // MAC array (16 bytes)
//     // uint8_t mac[] = {
//     //     0xb8, 0xfb , 0x4b , 0x0f , 0x2a , 0xd0 , 0x25 , 0xbc , 0xe4 , 0x6b , 0x67 , 0x62 , 0x9f , 0x1b , 0xed , 0x9f 
//     // }; 
//     // // Your actual MAC value
//     // uint32 macLength = sizeof(mac);
//     // Crypto_VerifyResultType verifyResult;
    

//     // macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

//     // macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
//     // macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    
    
//     // macVerifyJob.jobPrimitiveInfo = &verifyJob ;
   
//     // macVerifyJob.jobPrimitiveInputOutput.mode=CRYPTO_OPERATIONMODE_SINGLECALL;
//     // // Initialize Crypto module with configuration
//     // Crypto_Init(&Crypto_PBConfig);
//     // macVerifyJob.cryptoKeyId = 0; // Use your actual key ID
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // // Process the job
//     // Crypto_ProcessJob(0, &macVerifyJob);
//     // uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
//     // // Check verification result
    
//     // // if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE)
//     // // {
//     // printf("\nOutput:");
//     // for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }

//     // if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
//     // {
//     //     if(*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
//     //         printf("\nMAC verification succeeded - Message is authentic\n");
//     //     } else {
//     //         printf("\nMAC verification failed - Potential tampering detected!\n");
//     //     }
//     // }
 

/*key_generation_example (SAK)*/
// int main()
// {
//     Crypto_Init(&Crypto_PBConfig);
//     uint32_t cryptoKeyId = 0;  // In a real system, this would be used to identify the key
//         const uint8_t seedData[] = {0x12, 0x34, 0x56, 0x78};  // Example seed
//         uint32_t seedLength = sizeof(seedData);

//         Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);

//         if (result == E_OK) {
//             printf("Random number generator seeded successfully.\n");
//            Crypto_KeySetValid(0);
//             Crypto_KeyGenerate(0);

//         } else {
//             printf("Failed to seed the random number generator.\n");
//         }
//         CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[cryptoKeyId];
//         Crypto_PrintHex(ram->keyElementData[0], ram->keyElementSize[0]);
//         while (1);
// }




















/*
    Dangeraus Area
 */
/*FULLY FEATURE TEST */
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
uint8_t testkey4[12] = {
    0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11
};


void printHex(const char* label, const uint8_t* data, uint32_t length) {
    printf("%s", label);
    for (uint32_t i = 0; i < length; i++) {
        printf("%02X ", data[i]);
    }
    printf("\n");
}





#define CHUNK_SIZE 128
#define MAC_MAX_SIZE 16  // Adjust according to MAC algorithm output
#define CRYPTO_KEY_ID 0  // Replace with your key ID

uint8 macOutput[MAC_MAX_SIZE];
uint32 macOutputLength;

//#define CHUNK_SIZE 128  // Define as appropriate for your platform

Std_ReturnType GenerateMacFromMemory(const uint8 *data, uint32 dataSize) {
    Crypto_JobType job;
    Std_ReturnType result;
    uint8 buffer[CHUNK_SIZE];
    uint8 outbuffer[CHUNK_SIZE];
    uint32 outbuffer_size;
    uint32 offset = 0;

    // ------------------------
    // START phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.outputPtr = outbuffer;
    job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    job.jobPrimitiveInfo = &macGenerateJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
    Crypto_KeySetValid(CRYPTO_KEY_ID);
    result = Crypto_ProcessJob(0, &job);
    if (result != E_OK) {
        return result;
    }

    // ------------------------
    // UPDATE phase
    // ------------------------
    while (offset < dataSize) { 
        uint32 chunkLen = ((dataSize - offset) > CHUNK_SIZE) ? CHUNK_SIZE : (dataSize - offset);
        memcpy(buffer, data + offset, chunkLen);

        memset(&job, 0, sizeof(Crypto_JobType));
        job.jobPrimitiveInputOutput.inputPtr = buffer;
        job.jobPrimitiveInputOutput.inputLength = chunkLen;
        job.jobPrimitiveInputOutput.outputPtr = outbuffer;
        job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInfo = &macGenerateJob;
        job.cryptoKeyId = CRYPTO_KEY_ID;
        job.jobState = CRYPTO_JOBSTATE_ACTIVE;

        result = Crypto_ProcessJob(0, &job);
        if (result != E_OK) {
            return result;
        }

        offset += chunkLen;
    }

    // ------------------------
    // FINISH phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.outputPtr = macOutput;
    job.jobPrimitiveInputOutput.outputLengthPtr = &macOutputLength;
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInfo = &macGenerateJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;

    result = Crypto_ProcessJob(0, &job);
    if (result == E_OK) {
        printf("MAC (hex): ");
        for (uint32 i = 0; i < macOutputLength; ++i) {
            printf("%02X", macOutput[i]);
        }
        printf("\n");
    }

    return result;
}


Std_ReturnType VerifyMacFromMemoryBuffered(const uint8 *data, uint32 dataSize, const uint8 *macPtr, uint32 macLength) {
    uint8 buffer[CHUNK_SIZE];
    Crypto_VerifyResultType verifyResult = FALSE;
    Crypto_JobType job;
    Std_ReturnType result;
    uint8 outbuffer[CHUNK_SIZE];
    uint32 outbuffer_size=CHUNK_SIZE;
    uint32 offset = 0;

    // ------------------------
    // START phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    job.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    job.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    job.jobPrimitiveInfo = &verifyJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
    Crypto_KeySetValid(CRYPTO_KEY_ID);

    result = Crypto_ProcessJob(0, &job);
    if (result != E_OK) {
        return result;
    }

    // ------------------------
    // UPDATE phase
    // ------------------------
    while (offset < dataSize) {
        uint32 chunkSize = (dataSize - offset > CHUNK_SIZE) ? CHUNK_SIZE : (dataSize - offset);
        memcpy(buffer, data + offset, chunkSize);

        memset(&job, 0, sizeof(Crypto_JobType));
        job.jobPrimitiveInputOutput.inputPtr = buffer;
        job.jobPrimitiveInputOutput.inputLength = chunkSize;
        job.jobPrimitiveInputOutput.outputPtr = outbuffer;
        job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInfo = &verifyJob;
        job.cryptoKeyId = CRYPTO_KEY_ID;
        job.jobState = CRYPTO_JOBSTATE_ACTIVE;

        result = Crypto_ProcessJob(0, &job);
        if (result != E_OK) {
            return result;
        }

        offset += chunkSize;
    }

    // ------------------------
    // FINISH phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    job.jobPrimitiveInputOutput.outputPtr = outbuffer;
    job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
    job.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    job.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    job.jobPrimitiveInfo = &verifyJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;

    result = Crypto_ProcessJob(0, &job);

    if (job.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
        if (*(job.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
            printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
        } else {
            printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
        }
    }

    return (result == E_OK && verifyResult) ? E_OK : E_NOT_OK;
}


 Std_ReturnType Crypto_KeyElementIdsGet (
 uint32 cryptoKeyId,
 uint32* keyElementIdsPtr,
 uint32* keyElementIdsLengthPtr
 ){
     // Validate key ID range
    if (cryptoKeyId >= CRYPTO_MAX_KEYS) {
        return E_NOT_OK;
    }
    
    //Check for NULL Pointers
    if(keyElementIdsPtr== NULL || keyElementIdsLengthPtr==NULL){
        return E_NOT_OK;
    }

    CryptoRamKeyType* ramkey = &Crypto_RamKeyBlocks[cryptoKeyId];


    uint32 bufferSize = *keyElementIdsLengthPtr;  // Total slots in user-provided buffer
    uint32 validElementCount = 0;                // Number of valid key element IDs found

    for(uint32 i=0 ; i< CRYPTO_KEY_ELEMENT_ARRAY_SIZE ; i++){
        if(ramkey->keyElementSize[i] > 0){
            if(validElementCount >= bufferSize){
                //No enough space to store more IDs
                return E_NOT_OK;
            }
            else{
                keyElementIdsPtr[validElementCount]= i;
                validElementCount++;
            }
        }
    }
    *keyElementIdsLengthPtr = validElementCount; // The actual number of valid elements found
    return E_OK;
 }

    void PrintKeyData(const char* label, uint32 keyId) {
    printf("%s\n", label);
    for (int i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
        printf("Element %d: size = %u, data = ", i, Crypto_RamKeyBlocks[keyId].keyElementSize[i]);
        for (int j = 0; j < Crypto_RamKeyBlocks[keyId].keyElementSize[i]; j++) {
            printf("%02X ", Crypto_RamKeyBlocks[keyId].keyElementData[i][j]);
        }
        printf("\n");
    }
    printf("\n");
}

//main code
int main(void)
{
    
 
     // Initialize Crypto module with configuration
     Crypto_Init(&Crypto_PBConfig);

      // Crypto_KeySetValid(0);
    // for (int i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
    //     Crypto_RamKeyBlocks[0].keyElementSize[i] = 4;  // 4-byte key element
    //     for (int j = 0; j < 4; j++) {
    //         Crypto_RamKeyBlocks[0].keyElementData[i][j] = (uint8)((i + 1) * 10 + j); // e.g., 10 11 12 13, 20 21 22 23 ...
    //     }
    // }

    // Setup target key (ID = 1)
       // Crypto_KeySetValid(1);
    /***********************************  Crypto_KeyElementIds Test    ***************************/
    // uint32 cryptoKeyId = 0;
    // uint32 keyElementIds[CRYPTO_KEY_ELEMENT_ARRAY_SIZE];  // buffer to store results
    // uint32 bufferLength = CRYPTO_KEY_ELEMENT_ARRAY_SIZE;  // max number of elements to find

    // Prepare key
    // Crypto_KeySetValid(cryptoKeyId);


    // // Call the function
    // Std_ReturnType ret = Crypto_KeyElementIdsGet(cryptoKeyId, keyElementIds, &bufferLength);

    // // Print results
    // printf("Return code: %d\n", ret);
    // printf("Found %u valid key element IDs:\n", bufferLength);
    // for (uint32 i = 0; i < bufferLength; i++) {
    //     printf(" - ID: %u\n", keyElementIds[i]);
    // }


    /***********************************  Crypto_KeyCopy Test    ***************************/

    // if (Crypto_KeyElementSet(1, 1, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
    // for (int i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
    //     Crypto_RamKeyBlocks[1].keyElementSize[i] = 4; // must be ≥ source size
    //     memset(Crypto_RamKeyBlocks[1].keyElementData[i], 0xAA, 4); // Fill with dummy data
    // }

    // Print before copy
    // PrintKeyData("Before Copy - Source Key (ID 0):", 0);
    // PrintKeyData("Before Copy - Target Key (ID 1):", 1);

    // // Call the copy function
    // Std_ReturnType ret = Crypto_KeyCopy(0, 1);
    // printf("Copy Result: %d\n\n", ret);

    // // Print after copy
    // PrintKeyData("After Copy - Target Key (ID 1):", 1);

    /***********************************  Crypto_KeyElementCopyPartial Test    ***************************/
//     // Setup source key (index 0)
//          printf("setkey0 valid\n");

//     Crypto_KeySetValid(0);
//              printf("key 0 is valid\n");

//     Crypto_RamKeyBlocks[0].keyElementSize[0]=10;// size of first element
//     for (int i = 0; i < 10; i++) {
//         Crypto_RamKeyBlocks[0].keyElementData[0][i] = (uint8)(i + 1); // fill with 1..10
//     }

//     // Setup target key (index 1)
//              printf("setkey3 valid\n");

//     Crypto_KeySetValid(1);
//              printf("key3 is valid\n");

//     Crypto_RamKeyBlocks[1].keyElementSize[0] = 10; // size of first element
//     //memset(Crypto_RamKeyBlocks[3].keyElementData[0], 0, 10); // clear target data

//              printf("calling copy partial\n");
//  printf("Before copy:\n");
//     printf("Source key data: ");
//     for (int i = 0; i < 10; i++) {
//         printf("%d ", Crypto_RamKeyBlocks[0].keyElementData[0][i]);
//     }
//     printf("\n");

//     printf("Target key data: ");
//     for (int i = 0; i < 10; i++) {
//         printf("%d ", Crypto_RamKeyBlocks[1].keyElementData[0][i]);
//     }
//     printf("\n");


    // Call your copy function: copy 5 bytes from source offset 2 to target offset 0
    // Std_ReturnType ret = Crypto_KeyElementCopyPartial(
    //     0,  // source key index
    //     0,  // source element id
    //     2,  // source offset
    //     0,  // target offset
    //     5,  // length to copy
    //     3,  // target key index
    //     0   // target element id
    // );

    // Std_ReturnType ret= Crypto_KeyElementCopy(0,0,1,0);
    //          printf("copy done\n");


    // printf("Copy result: %d\n", ret);
    // printf("Target key data after copy: ");
    // for (int i = 0; i < 10; i++) {
    //     printf("%d ", Crypto_RamKeyBlocks[1].keyElementData[0][i]);
    // }
    // printf("\n");



//  uint32 ids[5];
//     uint32 len = 5;

// //     printf("--------------Testing Crypto_KeyElementIdsGet--------------");

// //     if (Crypto_KeyElementIdsGet(0, ids, &len) == E_OK) {
// //     printf("Found %u key elements:\n", len);
// //     for (uint32 i = 0; i < len; i++) {
// //     printf(" - ID %u\n", ids[i]);
// //     }
// //     } else {
// //     printf("Failed to get key element IDs.\n");
// //     }
    
    
// //     uint8 y[]="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";

    
// //     uint8 x[300]= { [0 ... 300-1] = 0xFF };
    
    
    
    
    
    

// //     if (GenerateMacFromMemory(x,300) == E_OK) {
// //             printf("MAC generated successfully.\nMAC (hex): ");
// //             for (uint32 i = 0; i < macOutputLength; ++i) {
// //                 printf("%02X", macOutput[i]);
// //             }
// //             printf("\n");
// //         } else {
// //             printf("MAC generation failed.\n");
// //         }
// //     uint8_t mac1[] = {
// //         0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
// //     };
// //     VerifyMacFromMemoryBuffered(x,300, macOutput, macOutputLength);

    
    
    
    
    
//      // Initialize your data, MAC, and result variables (example values)


//      // data[0]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[1]=(*uint8)(mpdu & 0x00000000ff00)
//      // data[2]=(*uint8)(mpdu & 0x000000ff0000)
//      // data[3]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[4]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[5]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[6]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[0]=(*uint8)(mpdu & 0x0000000000ff)


 
//     //  uint32 dataLength = sizeof(data);
//     //  printf("%d",dataLength);
//     //  // MAC array (16 bytes)
//     //  uint8_t mac[] = {
//     //      0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
//     //  };
//     //  // f2f91fdb018a9a53983058f000a4aeb0
//     //  // 8a224a6f583667f30e08c9a9e67f7c77
//     //  // Your actual MAC value
//     //  uint32 macLength = sizeof(mac);
//     //  Crypto_VerifyResultType verifyResult;
    
//     //  // Assign pointers to your data and MAC

    
     
     // Initialize Crypto module with configuration
     //Crypto_Init(&Crypto_PBConfig);
    

//     // // ============================================================================
//     // // Step 1: MAC Verification
//     // // ============================================================================

//     // Crypto_JobType macVerifyJob;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

//     // macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
//     // macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
//     // macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // macVerifyJob.jobPrimitiveInfo = &verifyJob;
//     // macVerifyJob.cryptoKeyId = 0;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // // Process MAC verify job
//     // Crypto_KeySetValid(0);

//     // Crypto_ProcessJob(0, &macVerifyJob);

//     // printf("\n[MAC VERIFY] Output:\n");
//     // uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }

//     // if (macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
//     //     if (*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
//     //         printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
//     //     } else {
//     //         printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
//     //     }
//     // }

    // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================
    // uint8_t data[] = {
    //     0x08,0x00,0x0F,0x10,0x11,0x12,
    //     0x13,0x14,0x15,0x16,0x17,0x18,
    //     0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    //     0x1F,0x20,0x21,0x22,0x23,0x24,
    //     0x25,0x26,0x27,0x28,0x29,0x2A,
    //     0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
    //     0x31,0x32,0x33,0x34,0x00,0x04
    //     };
    // const uint8* dataPtr = data;
    // uint32 dataLength = sizeof(data);
    // //  const uint8* macPtr = mac;
    // // uint32 outputLenght = 128;
    // uint8 output[128] ;
    // uint32 outputLenght = 128;
    // // uint32 outputLenght = sizeof(output);
    // printf("\n%d\n",outputLenght);
    // Crypto_JobType GenerateJob;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

    // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

    // GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
    // printf("\n%d\n",outputLenght);
    // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
    // // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
    // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    // if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
    // GenerateJob.cryptoKeyId = 0;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    // Crypto_KeySetValid(0);

    // // Process MAC generate job
    // Crypto_ProcessJob(0, &GenerateJob);

    // printf("\n[MAC GENERATE] Output:\n");
    // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
    //     printf("%02x ", output1[i]);
    // }
    // printf("\n");
     // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================
    
    
    // uint8_t datamac[] = {
    //     0x08,0x00,0x0F,0x10,0x11,0x12,
    //                            0x13,0x14,0x15,0x16,0x17,0x18,
    //                            0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    //                            0x1F,0x20,0x21,0x22,0x23,0x24,
    //                            0x25,0x26,0x27,0x28,0x29,0x2A,
    //                            0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
    //                            0x31,0x32,0x33,0x34,0x00,0x04
    // };
    // uint32 dataLengthmac = sizeof(datamac);
    // uint8 outbuffer[128];
    // uint32 outdataLengthmac = sizeof(outbuffer);

    // const uint8* dataPtrmac = datamac;

    // Crypto_JobType GenerateJob;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtrmac;
    // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLengthmac;
    
    // GenerateJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
    // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLengthmac;
    
    // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
    
    // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    // GenerateJob.cryptoKeyId = 0;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    // Crypto_KeySetValid(0);
    
    // // Process MAC generate job
    // Crypto_ProcessJob(0, &GenerateJob);
    
    // printf("\n[MAC GENERATE] Output:\n");
    // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
    //     printf("%02x ", output1[i]);
    // }
    // printf("\n");

//     // // ============================================================================
//     // // Step 3: Encryption
//     // // ============================================================================

//     // Crypto_JobType EncryptJob;
//     // EncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // EncryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // EncryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // EncryptJob.jobPrimitiveInputOutput.outputPtr = output;
//     // EncryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // EncryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // EncryptJob.jobPrimitiveInfo = &encryptJob;
//     // EncryptJob.cryptoKeyId = 0;
//     // EncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // Crypto_KeySetValid(0);

//     // // Process encryption job
//     // Crypto_ProcessJob(0, &EncryptJob);

//     // printf("\n[ENCRYPTION] Encrypted Output:\n");
//     // output1 = EncryptJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(EncryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }
//     // printf("\n");

//     // // ============================================================================
//     // // Step 4: Decryption
//     // // ============================================================================

//     // Crypto_JobType DecryptJob;
//     // DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // DecryptJob.jobPrimitiveInputOutput.inputPtr = output1; // previously encrypted data
//     // DecryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // DecryptJob.jobPrimitiveInputOutput.outputPtr = output;
//     // DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // DecryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // DecryptJob.jobPrimitiveInfo = &decryptJob;
//     // DecryptJob.cryptoKeyId = 0;
//     // DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // Crypto_KeySetValid(0);

//     // // Process decryption job
//     // Crypto_ProcessJob(0, &DecryptJob);

//     // printf("\n[DECRYPTION] Decrypted Output:\n");
//     // output1 = DecryptJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(DecryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }
//     // printf("\n");

//     // // ============================================================================



    // uint8_t out1[32], out2[32];
    // uint8_t outputBuffer1[32];
    // uint8_t outputBuffer2[32];
    // uint32 len1 = sizeof(outputBuffer1);
    // uint32 len2 = sizeof(outputBuffer2);
    
    // Crypto_DebugPrintRamBlocks();

//     // printf("\n=== Reading Key Elements 1===\n");

//     // if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
//     //         printHex("KeyElement 0 read: ", outputBuffer1, len1);
//     //     } else {
//     //         printf("Failed to read KeyElement 0.\n");
//     //     }

//     //     if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
//     //         printHex("KeyElement 1 read: ", outputBuffer2, len2);
//     //     } else {
//     //         printf("Failed to read KeyElement 1.\n");
//     //     }
//     // printf("=== Writing Key Elements ===\n");

        // if (Crypto_KeyElementSet(0, 0, testKey1, sizeof(testKey1)) == E_OK) {
        //     printf("KeyElement 0 written successfully.\n");
        // } else {
        //     printf("Failed to write KeyElement 0.\n");
        // }

//     //     if (Crypto_KeyElementSet(0, 1, testKey2, sizeof(testKey2)) == E_OK) {
//     //         printf("KeyElement 1 written successfully.\n");
//     //     } else {
//     //         printf("Failed to write KeyElement 1.\n");
//     //     }

//     // printf("\n=== Reading Key Elements 2===\n");

    // if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
    //         printHex("KeyElement 0 read: ", outputBuffer1, len1);
    //     } else {
    //         printf("Failed to read KeyElement 0.\n");
    //     }

//     //     if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
//     //         printHex("KeyElement 1 read: ", outputBuffer2, len2);
//     //     } else {
//     //         printf("Failed to read KeyElement 1.\n");
//     //     }

//     // /* 2) Mark each key VALID, then read back – should succeed */
//     //     printf("\n=== Validating Keys & Reading ===\n");
//     //     if (Crypto_KeySetValid(0) == E_OK) {
//     //         printf("KeySetValid(0): OK\n");
//     //         if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
//     //             printHex("  Read key0 el0: ", out1, len1);
//     //         else
//     //             printf("  Read key0 el0 FAILED\n");
//     //     } else {
//     //         printf("KeySetValid(0): FAILED\n");
//     //     }
//     // printf("\n=== Validating Keys & Reading ===\n");
//     // if (Crypto_KeySetValid(1) == E_OK) {
//     //     printf("KeySetValid(0): OK\n");
//     //     if (Crypto_KeyElementGet(1, 0, out1, &len1) == E_OK)
//     //         printHex("  Read key0 el0: ", out1, len1);
//     //     else
//     //         printf("  Read key0 el0 FAILED\n");
//     // } else {
//     //     printf("KeySetValid(0): FAILED\n");
//     // }
//     // Crypto_DebugPrintRamBlocks();
//     // print_flash_memory();
    



    
    
    
    
    
//     // if (Crypto_KeyElementSet(0, 0, testKey3, sizeof(testKey1)) == E_OK) {
//     //     printf("KeyElement 0 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 0.\n");
//     // }

//     // if (Crypto_KeyElementSet(0, 1, testKey3, sizeof(testKey2)) == E_OK) {
//     //     printf("KeyElement 1 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 1.\n");
//     // }
    
//     // if (Crypto_KeyElementSet(1, 0, testKey3, sizeof(testKey2)) == E_OK) {
//     //     printf("KeyElement 1 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 1.\n");
//     // }
//     // Crypto_DebugPrintRamBlocks();

//     // /* 3) Mark each key INVALID, then read back – should now fail */
//     //     printf("\n=== Invalidating Keys & Attempting Read ===\n");
//     //     if (Crypto_KeySetInvalid(0) == E_OK) {
//     //         printf("KeySetInvalid(0): OK  → read should FAIL\n");
//     //         if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
//     //             printf("  Unexpected SUCCESS on reading invalidated key0\n");
//     //         else
//     //             printf("  Read key0 correctly FAILED\n");
//     //     } else {
//     //         printf("KeySetInvalid(0): FAILED\n");
//     //     }
//     // Crypto_Init(&Crypto_PBConfig);
//     // Crypto_DebugPrintRamBlocks();
//     // print_flash_memory();
    
    
    // uint32 cryptoKeyId = 0;  // In a real system, this would be used to identify the key
    // const uint8_t seedData[] = {0x12, 0x34, 0x56, 0x78};  // Example seed
    // uint32_t seedLength = sizeof(seedData);

    // Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);
        
    // if (result == E_OK) {
    //     printf("Random number generator seeded successfully.\n");
        
    //     Crypto_KeySetValid(0);
    //     Crypto_DebugPrintRamBlocks();
    //     Crypto_KeyGenerate(0);
        
    // } else {
    //     printf("Failed to seed the random number generator.\n");
    // }
    // //     Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);
            
    // //     if (result == E_OK) {
    // //         printf("Random number generator seeded successfully.\n");
            
    // //         Crypto_KeySetValid(0);
    // //         Crypto_DebugPrintRamBlocks();
    // //         Crypto_KeyGenerate(0);
            
    // //     } else {
    // //         printf("Failed to seed the random number generator.\n");
    // //     }

    // uint8_t key_bytes[16] = { // AES-128 Key
    //     0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    //     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    // };
    // uint32_t key_len_bytes = 512;

    // // uint8_t message_empty[] = {0x11, 0x11, 0x11, 0x11} ;// Empty message
    // // uint32_t message_empty_len =4 ;

    // uint8_t chunk_size = 128;
// // const uint8_t my_512_bytes[] = {
// //     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
// //     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
// //     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
// //     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
// //     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
// //     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
// //     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
// //     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
// //     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
// //     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
// //     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
// //     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
// //     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
// //     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
// //     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
// //     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, // End of first 256 bytes

// //     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
// //     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
// //     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
// //     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
// //     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
// //     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
// //     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
// //     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
// //     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
// //     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
// //     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
// //     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
// //     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
// //     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
// //     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
// //     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF  // End of second 256 bytes
// // };

// // const uint32_t MY_512_BYTES_LEN = sizeof(my_512_bytes); // This will now correctly be 512
// uint8_t message[] = {
//     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
//     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
//     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
//     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
//     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
//     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
//     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
//     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
//     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
//     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
//     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
//     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
//     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
//     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
//     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
//     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, // End of first 256 bytes

//     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
//     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
//     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
//     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
//     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
//     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
//     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
//     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
//     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
//     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
//     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
//     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
//     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
//     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
//     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
//     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF
// };



//     const uint32_t message_len= sizeof(message);

//     int bytes_processed=0;





//     uint8_t expected_tag_empty[16] = { // Expected CMAC for empty message
//         0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
//         0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46
//     };


    /*// =======================================================================================
    ********************************         CMAC_TEST          ********************************
    // // ====================================================================================*/

printf("message\n");



    uint8 message[] = {
    0x6B, 0xC1, 0xBE, 0xE2, 
    0x2E, 0x40, 0x9F, 0x96,
    0xE9, 0x3D, 0x7E, 0x11,
    0x73, 0x93, 0x17, 0x2A,
    0xAE, 0x2D, 0x8A, 0x57,
    0x1E, 0x03, 0xAC, 0x9C,
    0x9E, 0xB7, 0x6F, 0xAC,
    0x45, 0xAF, 0x8E, 0x51,
    0x30, 0xC8, 0x1C, 0x46,
    0xA3, 0x5C, 0xE4, 0x11
    };
    
    uint8_t message_len= sizeof(message);

    int bytes_processed=0;
     
    uint8_t chunk_size = 128;

    Crypto_KeySetValid(0);

// //     uint8 actual_tag[16]; // Buffer to receive generated tag
// //     uint32 actual_tag_len = sizeof(actual_tag); // Max size of output buffer
// //                 printf("calling processjobstart \n");

    Crypto_JobType cmacJob;
    cmacJob.jobState = CRYPTO_JOBSTATE_IDLE;
    cmacJob.jobPrimitiveInputOutput.inputPtr = NULL;
    cmacJob.jobPrimitiveInputOutput.inputLength = 0;
    cmacJob.jobPrimitiveInputOutput.outputPtr = actual_tag;
    cmacJob.jobPrimitiveInputOutput.outputLengthPtr = &actual_tag_len;
    cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    cmacJob.cryptoKeyId = 0;
    cmacJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
        printf("calling processjob111 \n");

// //     cmacJob.jobPrimitiveInfo = &AesCMACJob;

// //     printf("calling processjob \n");
// //     Crypto_ProcessJob(0,&cmacJob);
// //      uint32_t current_chunk_len;
// //     while(bytes_processed < message_len){
       
// //         if(message_len-bytes_processed >= chunk_size){
// //             current_chunk_len= chunk_size;
// //         }
// //         else {
// //              current_chunk_len= message_len-bytes_processed;
// //         }
// //         printf("bytes processed: %d\n", bytes_processed);

    cmacJob.jobPrimitiveInputOutput.inputPtr = &message[bytes_processed] ;
    cmacJob.jobPrimitiveInputOutput.inputLength = current_chunk_len;
    cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
    Crypto_ProcessJob(0,&cmacJob);
    bytes_processed += current_chunk_len;
    }

// //     cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;

// //     Crypto_ProcessJob(0,&cmacJob);

// //     printf("CMAC tag length = %u bytes\n", actual_tag_len);

// //     printf("Generated CMAC Tag: ");
// //     for (uint32 i = 0; i < actual_tag_len; i++) {
// //     printf("%02X", actual_tag[i]); // %02X prints a byte as two hexadecimal characters, padded with a leading zero if necessary
// //     }

//     Crypto_DebugPrintRamBlocks();

//     /****************************************test key derivatoion ******************************************/
//     #define MAX_DERIVE_BUFFER 256
//     uint32_t cryptoKeyId = 0; //already defined
//     uint32 targetCryptoKeyId = 1;
    
//     // Set source key (16 bytes)
//     // CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[targetCryptoKeyId];
//    // Test configuration
//     Crypto_KdfConfig_AesCmacPrf128Type cfg = {
//     .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
//     .labelLength = 8,
//     .counter = (uint8_t[]){0x01},
//     .counterLength = 1,
//     .separator = (uint8_t[]){0x00},
//     .separatorLength = 1,
//     .context = (uint8_t[]){0x01,0x02,0x01,0x04},
//     .contextLength = 4
//     };//not constant so user should define it

//     size_t data_len = cfg.counterLength + cfg.labelLength + cfg.separatorLength + cfg.contextLength + 2; //4 for outputlength var
//     // if (data_len > MAX_DERIVE_BUFFER) {
//     //     return E_NOT_OK;  // Handle oversized data
//     // }
    
//     uint8_t data5[MAX_DERIVE_BUFFER];
//     uint8_t* p = data5;

//     // Build buffer contiguously on stack
//     memcpy(p, cfg.counter, cfg.counterLength);
//     p += cfg.counterLength;
    
//     memcpy(p, cfg.label, cfg.labelLength);
//     p += cfg.labelLength;
    
//     memcpy(p, cfg.separator, cfg.separatorLength);
//     p += cfg.separatorLength;
    
//     memcpy(p, cfg.context, cfg.contextLength);
//     p += cfg.contextLength;
    
//     // Output length in bits (big-endian, 2 bytes)
//     *p++ = 0x00;  // High byte (0 for 128 bits)
//     *p++ = 0x80;  // Low byte (128 in hex)
//     uint8_t testkeyDerive[16] = {
//         0xb5, 0x7a, 0x0b, 0x05,
//         0xf4, 0x3e, 0x96, 0x00,
//         0xc3, 0xc4, 0xd1, 0x5c,
//         0x1e, 0x3c, 0x26, 0xe8
//     };


//     if (Crypto_KeyElementSet(0, 0, testkeyDerive, sizeof(testkeyDerive)) == E_OK) {
//         printf("KeyElement 3 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 3.\n");
//     }
//     if (Crypto_KeyElementSet(1, 3, data5, sizeof(data5)) == E_OK) {
//         printf("CFG written successfully.\n");
//     } else {
//         printf("Failed to write CFG 0.\n");
//     }
//     // Execute derivation
//     Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
//     // Crypto_DebugPrintRamBlocks();
//     //keyID 1 , element 0 should now contain:
//     // b5 7a 0b 05 f4 3e 96 00 c3 c4 d1 5c 1e 3c 26 e8 
//     while (1);
// }


 #define MAX_DERIVE_BUFFER 256
/****************************************test key derivatoion ******************************************/
int main(void)
{

    Crypto_Init(&Crypto_PBConfig);
    uint32_t cryptoKeyId = 1; //already defined
    uint32 targetCryptoKeyId = 2;
    Crypto_KeySetValid(cryptoKeyId);
    Crypto_KeySetValid(targetCryptoKeyId);
    // Set source key (16 bytes)
    // CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[targetCryptoKeyId];
   // Test configuration
    Crypto_KdfConfig_AesCmacPrf128Type cfg = {
    .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
    .labelLength = 8,
    .counter = (uint8_t[]){0x01},
    .counterLength = 1,
    .separator = (uint8_t[]){0x00},
    .separatorLength = 1,
    .context = (uint8_t[]){0x01,0x02,0x01,0x04},
    .contextLength = 4
    };//not constant so user should define it

    size_t data_len = cfg.counterLength + cfg.labelLength + cfg.separatorLength + cfg.contextLength + 2; //4 for outputlength var
    // if (data_len > MAX_DERIVE_BUFFER) {
    //     return E_NOT_OK;  // Handle oversized data
    // }
    
    uint8_t data5[16];
    uint8_t* p = data5;

    // Build buffer contiguously on stack
    memcpy(p, cfg.counter, cfg.counterLength);
    p += cfg.counterLength;
    
    memcpy(p, cfg.label, cfg.labelLength);
    p += cfg.labelLength;
    
    memcpy(p, cfg.separator, cfg.separatorLength);
    p += cfg.separatorLength;
    
    memcpy(p, cfg.context, cfg.contextLength);
    p += cfg.contextLength;
    
    // Output length in bits (big-endian, 2 bytes)
    *p++ = 0x00;  // High byte (0 for 128 bits)
    *p++ = 0x80;  // Low byte (128 in hex)
    uint8_t derivation[32] = {
    0x01, 0x49, 0x45, 0x45,
    0x45, 0x38, 0x30, 0x32,
    0x31, 0x20, 0x49, 0x43,
    0x4B, 0x00, 0x96, 0x43,
    0x7A, 0x93, 0xCC, 0xF1,
    0x0D, 0x9D, 0xFE, 0x34,
    0x78, 0x46, 0xCC, 0xE5,
    0x2C, 0x7D, 0x00, 0x80
};

    uint8_t testkeyDerive[16] = {
    0x13, 0x5B, 0xD7, 0x58,
    0xB0, 0xEE, 0x5C, 0x11,
    0xC5, 0x5F, 0xF6, 0xAB,
    0x19, 0xFD, 0xB1, 0x99
};


    printHex("Read key0 el0: ", data5, 16);
    Std_ReturnType ret=1;
    if (Crypto_KeyElementSet(cryptoKeyId,CryptoKeyElementDataIndex, testkeyDerive, sizeof(testkeyDerive)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 3.\n");
    }
    if (Crypto_KeyElementSet(targetCryptoKeyId, CryptoKeyElementMKAFrameIndex, derivation, sizeof(derivation)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 3.\n");
    }
    // ret = Crypto_KeyElementSet(targetCryptoKeyId, 1, data5, sizeof(data5));
    // if ( ret== E_OK) {
    //     printf("CFG written successfully.\n");
    // } else {
    //     printf("Failed to write CFG 0.\n");
    // }
    // printf("\nret is %d\n",ret);
    // Execute derivation
    Crypto_DebugPrintRamBlocks();
    Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
    Crypto_DebugPrintRamBlocks();
    //keyID 1 , element 0 should now contain:
    // b5 7a 0b 05 f4 3e 96 00 c3 c4 d1 5c 1e 3c 26 e8 
    while (1);
}

/*MAC Generation*/
// int main(void)
// {
    // // print_flash_memory();
    // Crypto_Init(&Crypto_PBConfig);
    // // print_flash_memory();
    // uint8_t data[] = {
    // 0x08,0x00,0x0F,0x10,0x11,0x12,
    // 0x13,0x14,0x15,0x16,0x17,0x18,
    // 0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    // 0x1F,0x20,0x21,0x22,0x23,0x24,
    // 0x25,0x26,0x27,0x28,0x29,0x2A,
    // 0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
    // 0x31,0x32,0x33,0x34,0x00,0x04
    // };
    // const uint8* dataPtr = data;
    // uint32 dataLength = sizeof(data);
    // // //  const uint8* macPtr = mac;
    // uint8 output[128] ;
    // // uint32 outputLenght = 128;
    // uint32 outputLenght = sizeof(output);
    // // printf("\n%d\n",outputLenght);
    // Crypto_JobType GenerateJob;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

    // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

    // GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
    // printf("\n%d\n",outputLenght);
    // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
    // // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
    // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    // // Crypto_DebugPrintRamBlocks();
    // // if (Crypto_KeyElementSet(2, 0, testkey4, sizeof(testkey4)) == E_OK) {
    // //     printf("KeyElement 0 written successfully.\n");
    // // } else {
    // //     printf("Failed to write KeyElement 0.\n");
    // // }
    // // Crypto_DebugPrintRamBlocks();
    // if (Crypto_KeyElementSet(1, 0, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
   
    // uint8_t out1[32], out2[32];
    // // uint8_t outputBuffer1[32];
    // // uint8_t outputBuffer2[32];
    // uint32 len1 = sizeof(out1);
    // // uint32 len2 = sizeof(outputBuffer2);
    // Crypto_KeySetValid(4);
    // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
    // {
    //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
    // }
    // else
    // {
    //     printf("  Read key0 correctly FAILED\n");
    // }
    // printHex("KeyElement 0 read: ", out1, len1);
    // GenerateJob.cryptoKeyId = 4;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Crypto_DebugPrintRamBlocks();
    // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
    // {
    //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
    // }
    // else
    // {
    //     printf("  Read key0 correctly FAILED\n");
    // }
    // printHex("KeyElement 0 read: ", out1, len1);
    // if (Crypto_KeyElementSet(4, 1, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
    // // Process MAC generate job
    // Crypto_ProcessJob(0, &GenerateJob);
    // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
    // {
    //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
    // }
    // else
    // {
    //     printf("  Read key0 correctly FAILED\n");
    // }
    // printHex("KeyElement 0 read: ", out1, len1);
    // printf("\n[MAC GENERATE] Output:\n");
    // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
    //     printf("%02x ", output1[i]);
    // }
    // printf("\n");
    // Crypto_KeyElementSet(1, 0, testkey4, sizeof(testkey4));//cak
    // Crypto_KeyElementSet(2, 2, testkey4, sizeof(testkey4));//context
    // Crypto_KeyDerive(1,2);
    // Crypto_KeyElementGet(2,0,buffer,buffersize);
//     while (1);
// }

// /*Encryption*/
// int main(void)
// {
//     Crypto_Init(&Crypto_PBConfig);
//     uint8_t data[] = {
//     0x08,0x00,0x0F,0x10,0x11,0x12,
//     0x13,0x14,0x15,0x16,0x17,0x18,
//     0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
//     0x1F,0x20,0x21,0x22,0x23,0x24,
//     0x25,0x26,0x27,0x28,0x29,0x2A,
//     0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
//     0x31,0x32,0x33,0x34,0x00,0x04
//     };
//     const uint8* dataPtr = data;
//     uint32 dataLength = sizeof(data);
//     //  const uint8* macPtr = mac;
//     // uint32 outputLenght = 128;
//     uint8 output[128] ;
//     uint32 outputLenght = 128;
//     // uint32 outputLenght = sizeof(output);
//     printf("\n%d\n",outputLenght);
//     Crypto_JobType GenerateJob;
//     GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
//     printf("\n%d\n",outputLenght);
//     GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
//     // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
//     GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     GenerateJob.jobPrimitiveInfo = &encryptJob;
//     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
//         printf("KeyElement 0 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 0.\n");
//     }
//     GenerateJob.cryptoKeyId = 0;
//     GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
//     Crypto_KeySetValid(0);

//     // Process MAC generate job
//     Crypto_ProcessJob(0, &GenerateJob);

//     printf("\n[MAC GENERATE] Output:\n");
//     uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
//     for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//         printf("%02x ", output1[i]);
//     }
//     printf("\n");
//     while (1);
// }

// int main()
// {
//     Crypto_Init(&Crypto_PBConfig);
//     const uint8* dataPtr = frame->payload;
    
//     uint8 output3[128] ;
//     uint32 outputLenght3 = 128;
//     printf("\n%d\n",outputLenght3);

//     Crypto_JobType GenerateJob;
//     GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     GenerateJob.jobPrimitiveInputOutput.outputPtr = output3;
//     printf("\n%d\n",outputLenght3);
//     GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght3;

//     GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     GenerateJob.jobPrimitiveInfo = &macGenerateJob;
//     uint8_t testkey4[16] = {
//     0x07, 0x1B, 0x11, 0x3B,
//     0x0C, 0xA7, 0x43, 0xFE,
//     0xCC, 0xCF, 0x3D, 0x05,
//     0x1F, 0x73, 0x73, 0x82};

//     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
//         printf("KeyElement 0 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 0.\n");
//     }

//     GenerateJob.cryptoKeyId = 0;
//     GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     Crypto_KeySetValid(0);
//      // Process MAC generate job
//     Crypto_ProcessJob(0, &GenerateJob);
//     printf("Helmy rewesh \n");
//     printf("\n[MAC GENERATE] Output:\n");
//     uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
//     for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//         printf("%02x ", output1[i]);
//     }
//     printf("\n");
//     memcpy(frame->icv, output1, ICV_LENGTH); // Copy the generated MAC to the frame's ICV
//     printf("philo ahtal \n");
//     /*Encryption*/
//     uint8 output[128] ;
//     uint32 outputLenght = 128;
//     Crypto_JobType GenerateJob2;
//     GenerateJob2.jobState = CRYPTO_JOBSTATE_IDLE;

//     GenerateJob2.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     GenerateJob2.jobPrimitiveInputOutput.inputLength = dataLength;

//     GenerateJob2.jobPrimitiveInputOutput.outputPtr = output;
//     printf("\n%d\n",outputLenght);
//     GenerateJob2.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
//     // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
//     GenerateJob2.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     GenerateJob2.jobPrimitiveInfo = &encryptJob;
//     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
//         printf("KeyElement 0 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 0.\n");
//     }
//     GenerateJob2.cryptoKeyId = 0;
//     GenerateJob2.jobState = CRYPTO_JOBSTATE_ACTIVE;
//     Crypto_KeySetValid(0);

//     // Process MAC generate job
//     Crypto_ProcessJob(0, &GenerateJob2);
//     printf("Helmy fager \n");
//     printf("\n[MAC GENERATE] Output:\n");
//     uint8*output2 = GenerateJob2.jobPrimitiveInputOutput.outputPtr; 
    
//     for (int i = 0; i < *(GenerateJob2.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//         printf("%02x ", output2[i]);
//     }
//     printf("\n");
//     printf("philo shabaka \n");
//     printf("\n");

// /******************************************* check icv *************************************/
//     Crypto_JobType macVerifyJob;
//     Crypto_VerifyResultType verifyResult;
//     uint32 outputLenght1 = sizeof(output1);
//     uint8 output6[128] ;
//     uint32 outputLenght6 = 128;
//     macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = output1;
//     macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = outputLenght1;

//     macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
//     macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
//     macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     macVerifyJob.jobPrimitiveInfo = &verifyJob;
//     macVerifyJob.cryptoKeyId = 0;
//     macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // Process MAC verify job
//     Crypto_KeySetValid(0);

//     Crypto_ProcessJob(0, &macVerifyJob);

//     printf("\n[MAC VERIFY] Output:\n");
//     uint8* output6 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
//     for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//         printf("%02x ", output6[i]);
//     }

//     if (macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
//         if (*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
//             printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
//         } else {
//             printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
//         }
//     }
// }