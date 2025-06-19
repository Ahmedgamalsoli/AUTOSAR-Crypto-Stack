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
#include "aes_key_wrap.h"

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
    boolean initFailed = FALSE;
    /* 1) Validate the passed-in configPtr */
    if (configPtr == NULL_PTR) {
        initFailed = TRUE;

    } else {
        Crypto_GlobalConfigPtr = configPtr;

    }

    /* 2) Initialize Driver Objects */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumDriverObjects; ++i) {
            if (Crypto_GlobalConfigPtr->DriverObjectRefs[i] == NULL_PTR) {
                initFailed = TRUE;
            }
            Driverobjects[i].DriverObjectId = Crypto_GlobalConfigPtr->DriverObjectRefs[i]->CryptoDriverObjectId;
            Driverobjects[i].status=CRYPTO_JOBSTATE_IDLE;
        }
    }

    /* 3) Validate NvBlocks */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {
        for (uint32 i = 0; i < Crypto_GlobalConfigPtr->NumNvBlocks; ++i) {
            if (Crypto_GlobalConfigPtr->NvBlocks[i] == NULL_PTR) 
                initFailed = TRUE;    
        }
    }
    
    /* 4) Initialize Keys (no NVM: just check presence) */
    if (Crypto_GlobalConfigPtr != NULL_PTR) {      
        for (uint32 keyIdx = 0; keyIdx < Crypto_GlobalConfigPtr->NumKeys; ++keyIdx)
            {
                const CryptoKey* keyCfg = Crypto_GlobalConfigPtr->KeyRefs[keyIdx];
                CryptoRamKeyType* ramKey = &Crypto_RamKeyBlocks[keyIdx];

                /* 1. Clear RAM & copy all InitValues (persistent + non-persistent) */
                memset(ramKey, 0, sizeof(CryptoRamKeyType));
                LoadInitValuesForKey(keyCfg, ramKey, FALSE);

                if (keyCfg == NULL_PTR) {
                    initFailed = TRUE;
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
    // [!] Get key from driveobject_type's CryptoKey
    const CryptoKey* key = drv->Key;
    if (key->CryptoKeyTypeRef == NULL ||
        key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
        return E_NOT_OK; // Key not configured
    }
    // [!] Access the first CryptoKeyElement
    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];
    uint8_t keyData[16];
    uint32 keyLength = sizeof(keyData);
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementDataIndex,keyData,&keyLength);

    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
        return E_NOT_OK; // Invalid AES key size
    }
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
    // [!] Set key from CryptoKeyElementInitValue
    int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES,
                                keyData, keyLength * 8);
    if (ret != 0) return E_NOT_OK;
    uint8_t iv[12] ;
    uint32 iv_len = sizeof(iv);
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementIVIndex,iv,&iv_len);
    ret = mbedtls_gcm_starts(&gcm, mode, iv, iv_len);
    return (ret == 0) ? E_OK : E_NOT_OK;
}

Std_ReturnType AesGcm_Update(driveobject_type* drv, const Crypto_JobType* job) {
    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
    uint32 input_len = job->jobPrimitiveInputOutput.inputLength;

    uint8* output = job->jobPrimitiveInputOutput.outputPtr;

    uint32 *output_len = (job->jobPrimitiveInputOutput.outputLengthPtr);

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
    

    if (input && input_len > 0) {
    int ret = mbedtls_gcm_update(&gcm, input, input_len,
                                 output, (size_t)*output_len, (size_t*)output_len);//data --> mac
        if (ret != 0) {
            return E_NOT_OK;
        }
    }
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
  
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = tag[i];
        }
        *(job->jobPrimitiveInputOutput.outputLengthPtr) = (uint32)tag_len;
        for (uint32 i = 0; i < tag_len; ++i) {

        }

    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
    {
        // Verify MAC tag
        uint8* expected_tag = job->jobPrimitiveInputOutput.secondaryInputPtr;
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len);
        if (ret == 0 ) {
            *(job->jobPrimitiveInputOutput.verifyPtr) = CRYPTO_E_VER_OK;
            for(int i = 0;i<tag_len;i++)
            {
                if(expected_tag[i] != tag[i])
                {
                    *(job->jobPrimitiveInputOutput.verifyPtr) = CRYPTO_E_VER_NOT_OK;
                }
            }
        } 
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_ENCRYPT)
    {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        }
    }
    else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_DECRYPT)
    {
        ret = mbedtls_gcm_finish(&gcm,output,sizeof(output),&output_length, tag, tag_len); 
        for(int i =0 ;i<tag_len;i++)
        {
            job->jobPrimitiveInputOutput.outputPtr[i] = output[i];
        } 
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
        } 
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

    // [!] Get key from driveobject_type's CryptoKey
    const CryptoKey* key = drv->Key;
    if (key->CryptoKeyTypeRef == NULL ||
        key->CryptoKeyTypeRef->CryptoKeyElementArray[0] == NULL) {
        return E_NOT_OK; // Key not configured
    }
    // [!] Access the first CryptoKeyElement
    const CryptoKeyElement* keyElement = key->CryptoKeyTypeRef->CryptoKeyElementArray[0];

    uint8 keyData[16];

    uint32 len1 = sizeof(keyData);
    uint32 keyLength = keyElement->CryptoKeyElementSize;
    Crypto_KeyElementGet(key->CryptoKeyId,CryptoKeyElementDataIndex,keyData,&len1);

    // [!] Validate key length (e.g., 16, 24, 32 bytes for AES)
    if (keyLength != 16 && keyLength != 24 && keyLength != 32) {
        return E_NOT_OK; // Invalid AES key size
    }
  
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
        return -1;
    }

    if (mbedtls_cipher_setup(&cmac_ctx, cipher_info) != 0) {
        return -1;
    }

    int ret = mbedtls_cipher_cmac_starts(&cmac_ctx, keyData, keyLength*8);
    

    return (ret == 0) ? E_OK : E_NOT_OK;
}

 Std_ReturnType AesCmac_Update(driveobject_type* drv, const Crypto_JobType* job) {

    const uint8* input = job->jobPrimitiveInputOutput.inputPtr;
    uint32 input_len = job->jobPrimitiveInputOutput.inputLength;

    int ret = mbedtls_cipher_cmac_update(&cmac_ctx, input, input_len);

    return (ret == 0) ? E_OK : E_NOT_OK;
}

 Std_ReturnType AesCmac_Finish(driveobject_type* drv, Crypto_JobType* job) {
   
    uint8_t computed_tag[16]; // CMAC tag is always 16 bytes for AES

    uint8* output_tag_buffer = job->jobPrimitiveInputOutput.outputPtr;
    uint32* output_tag_length_ptr = (job->jobPrimitiveInputOutput.outputLengthPtr);    
    int ret = mbedtls_cipher_cmac_finish(&cmac_ctx , computed_tag);

    // Copy the generated tag to the job's output buffer
    memcpy(output_tag_buffer, computed_tag, 16);

    *output_tag_length_ptr = 16;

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
    
    CryptoRamKeyType* ramkey = &Crypto_RamKeyBlocks[job->cryptoKeyId];
    

    if(ramkey->keyElementSize[0] == 0){
        return CRYPTO_E_KEY_EMPTY;
    }

    if(ramkey->keyValid == false){
        return CRYPTO_E_KEY_NOT_VALID;
    }


    // Parameter validation [SWS_Crypto_00118]
    if (job == NULL_PTR || objectId >= CRYPTO_MAX_DRIVER_OBJECTS) {
        return E_NOT_OK;
    }



    const CryptoDriverObject* const* drv = &Crypto_GlobalConfigPtr->DriverObjectRefs[objectId];
    driveobject_type* obj = &Driverobjects[objectId];
    obj->Key = Crypto_GlobalConfigPtr->KeyRefs[job->cryptoKeyId];



    // Decode operation mode
    uint8 primitive_inout_mode = job->jobPrimitiveInputOutput.mode;
    bool start  = (primitive_inout_mode & CRYPTO_OPERATIONMODE_START)  != 0;
    bool update = (primitive_inout_mode & CRYPTO_OPERATIONMODE_UPDATE) != 0;
    bool finish = (primitive_inout_mode & CRYPTO_OPERATIONMODE_FINISH) != 0;
    bool single = (primitive_inout_mode & CRYPTO_OPERATIONMODE_SINGLECALL) == CRYPTO_OPERATIONMODE_SINGLECALL;

    Std_ReturnType retVal = E_NOT_OK;


    uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;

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
        // Handle UPDATE phase
        if (update) {
            
            retVal = handler->Update(obj,job);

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
            if (aes_key_wrap_wrap(input, input_len, kek, kek_len,&output, (size_t*)output_len, AES_KEY_WRAP_RFC3394) !=AES_KEY_WRAP_SUCCESS) {
                return E_NOT_OK;
            }
        }
        else if (job->jobPrimitiveInfo->primitiveInfo->service == CRYPTO_KEYUNWRAP)
        {
            if (aes_key_wrap_unwrap(input, input_len, kek, kek_len,&output, (size_t*)output_len, AES_KEY_WRAP_RFC3394) !=AES_KEY_WRAP_SUCCESS) {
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
    CryptoKey* key = FindKeyById(cryptoKeyId);
    if (!key) return CRYPTO_E_KEY_EMPTY;
    CryptoKeyElement* ke = FindKeyElementById(key, keyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;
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

    if (cryptoKeyId >= Crypto_GlobalConfigPtr->NumKeys) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_PARAM_HANDLE);
        return E_NOT_OK;
    }


    if (Driverobjects[0].status != CRYPTO_JOBSTATE_IDLE) {
        Crypto_ReportError(CRYPTO_KEYSETVALID_API_ID, CRYPTO_E_BUSY);
        return E_NOT_OK;
    }

    Crypto_RamKeyBlocks[cryptoKeyId].keyValid = TRUE;


    // Persist to flash if applicable
    uint32_t dummy = 0;
    Crypto_PBConfig.KeyRefs[cryptoKeyId]->CryptoKeyNvBlockRef
        ->CryptoNvBlockDescriptorRef
        ->Crypto_MyComponent_NvBlock_WriteTo(&dummy);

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
        uint32 elemLen;
        memcpy(&elemLen, p, sizeof(uint32));
        p += sizeof(uint32);

        // Validate element ID and length before copying data
        if (elemId < CRYPTO_KEY_ELEMENT_ARRAY_SIZE)
        {
            CryptoKeyElement *elemCfg = keyType->CryptoKeyElementArray[elemId];
            if (elemCfg && elemCfg->CryptoKeyElementPersist == TRUE && elemLen <= MAX_KEY_ELEMENT_SIZE)
            {
                memcpy(ramKey->keyElementData[elemId], p, elemLen);
                ramKey->keyElementSize[elemId] = elemLen;
            }
        }

        p += elemLen;
    }

    // Read the key valid flag from buffer
    memcpy(&ramKey->keyValid, p, sizeof(boolean));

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
            return E_NOT_OK;
        }

    if (*(const uint32 *)buffer == KEY_END_MARKER)
        {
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
    } else {
        for (uint32_t i = 0; i < len; ++i) {
            printf("%02X ", buf[i]);
        }
    }
}

void Crypto_DebugPrintRamBlocks(void)
{
    uint32_t numKeys = CRYPTO_MAX_KEYS;

    const char* keyNames[] = {
        [CRYPTO_KEY_GCM_ID]        = "GCM",
        [CRYPTO_KEY_CAK_ID]        = "CAK",
        [CRYPTO_KEY_ICK_ID]        = "ICK",
        [CRYPTO_KEY_KEK_ID]        = "KEK",
        [CRYPTO_KEY_SAK_ID]        = "SAK",
        [CRYPTO_KEY_SEC_SEED_ID]   = "SEC_SEED"
    };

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

        if (ret != 0) {
            // Crypto_LogError("AES-CMAC step1 failed", ret);
            return E_NOT_OK;
        }
    }
    // Step 2: Prepare data buffer (RFC 4615 Section 3)
    Crypto_KdfConfig_AesCmacPrf128Type* cfg = &targetkey->kdfConfig->cfg.aesCmacPrf128;

// Define maximum buffer size (adjust based on your requirements)
    #define MAX_DERIVE_BUFFER 256
    
    uint8_t data[MAX_DERIVE_BUFFER];
    uint32 data_length = sizeof(data);
    Crypto_KeyElementGet(targetCryptoKeyId,CryptoKeyElementMKAFrameIndex,data,&data_length);
    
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

/*Not Used Now */
Std_ReturnType Crypto_CFGSet(uint32 targetCryptoKeyId, uint32 targetKeyElementId, const Crypto_KdfConfig_AesCmacPrf128Type* cfgPtr, uint32 cfgLength)
{
    CryptoKey* targetKey = FindKeyById(targetCryptoKeyId);
    if (!targetKey) return CRYPTO_E_KEY_EMPTY;
    
    CryptoKeyElement* ke = FindKeyElementById(targetKey, targetKeyElementId);
    if (!ke) return CRYPTO_E_KEY_NOT_AVAILABLE;
   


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
