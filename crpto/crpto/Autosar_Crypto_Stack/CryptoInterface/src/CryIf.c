/*
 * CryIf.c
 *
 */

#include <stdio.h>
#include "cryif.h"
#include "crypto.h"



/* Active driver configuration pointer */
static const CryIf_ConfigType* CryIf_GlobalConfigPtr = NULL_PTR;
/*******************************************************************************
 *                           UTILITY / ERROR HANDLING
 ******************************************************************************/

/**
 * @brief Reports a DET-style error to the console
 * @param ApiId    ID of the API that encountered the error
 * @param ErrorId  ID of the specific error that occurred
 */
void CryIf_ReportError(uint8 ApiId, uint8 ErrorId)
{
    printf("CryIf Error - API ID: 0x%02X, Error ID: 0x%02X\n",
           (unsigned)ApiId,
           (unsigned)ErrorId);
}


void CryIf_Init(const CryIf_ConfigType* configPtr) {
    if (configPtr == NULL) {
        CryIf_ReportError(API_ID_CRYIF_INIT, CRYIF_E_INIT_FAILED);
        return;
    }else
    {
        CryIf_GlobalConfigPtr=configPtr;
    }

    // Use configPtr to initialize channels
    for (uint8 i = 0; i < configPtr->NumChannels; i++) {
        // Example initialization logic for each channel
    }

    // Use configPtr to initialize keys
    for (uint8 i = 0; i < configPtr->NumKeys; i++) {
        // Example initialization logic for each key
    }

    // Configuration successful
}


// Assume INVALID_KEY_ID is defined appropriately
#define INVALID_KEY_ID 0xFFFFFFFF

/*******************************************************************************
 *                       PROCESS JOB FUNCTION
 ******************************************************************************/
Std_ReturnType CryIf_ProcessJob(uint32 channelId, Crypto_JobType* job) {
    // Check if module is initialized
    if (CryIf_GlobalConfigPtr == NULL) {
        CryIf_ReportError(API_ID_CRYIF_PROCESS_JOB, CRYIF_E_UNINIT);
        return E_NOT_OK;
    }
    
    // Validate job parameter
    if (job == NULL || job->jobPrimitiveInfo == NULL) {
        CryIf_ReportError(API_ID_CRYIF_PROCESS_JOB, CRYIF_E_PARAM_POINTER);
        return E_NOT_OK;
    }

    // Access the crylfKeyId from the job
    uint32 crylfKeyId = job->jobPrimitiveInfo->crylfKeyId;
    uint32 cryptoKeyId = INVALID_KEY_ID;

    // Map crylfKeyId to cryptoKeyId using the configuration
    for (uint8_t i = 0; i < CryIf_GlobalConfigPtr->NumKeys; i++) {
        if (CryIf_GlobalConfigPtr->KeyRefs[i]->CryIfKeyId == crylfKeyId) {
            const CryIfKey* keyRef = CryIf_GlobalConfigPtr->KeyRefs[i];
            cryptoKeyId = keyRef && keyRef->CryIfKeyRef ? keyRef->CryIfKeyRef->CryptoKeyId : INVALID_KEY_ID;
            break;
        }
    }

    if (cryptoKeyId == INVALID_KEY_ID) {
        // Consider adding specific error reporting if required
        return E_NOT_OK;
    }

    // Set the cryptoKeyId in the job structure
    job->cryptoKeyId = cryptoKeyId;

    // Loop through the channels to find the matching channelId
    for (uint8_t i = 0; i < CryIf_GlobalConfigPtr->NumChannels; i++) {
        if (CryIf_GlobalConfigPtr->ChannelRefs[i]->CryIfChannelId == channelId) {
            uint32 objectId = CryIf_GlobalConfigPtr->ChannelRefs[i]->CryIfDriverObjectRef->CryptoDriverObjectId;
            return Crypto_ProcessJob(objectId, job);
        }
    }

    // Report handle error if channelId not found
    CryIf_ReportError(API_ID_CRYIF_PROCESS_JOB, CRYIF_E_PARAM_HANDLE);
    return E_NOT_OK;
}

Std_ReturnType CryIf_CancelJob (
 uint32 channelId,
 Crypto_JobType* job
 ){
    
    // Loop through the channels to find the matching channelId
    for (uint8_t i = 0; i < CryIf_GlobalConfigPtr->NumChannels; i++) {
        if (CryIf_GlobalConfigPtr->ChannelRefs[i]->CryIfChannelId == channelId) {
            uint32 objectId = CryIf_GlobalConfigPtr->ChannelRefs[i]->CryIfDriverObjectRef->CryptoDriverObjectId;
        return Crypto_CancelJob( objectId,  job);
        }
    }
    return E_NOT_OK;
 }

 /*******************************************************************************
 *                      Key Management Interface
 ******************************************************************************/

Std_ReturnType CryIf_KeyElementSet (
 uint32 cryIfKeyId,
 uint32 keyElementId,
 const uint8* keyPtr,
 uint32 keyLength
 ){

    if(cryIfKeyId >= CRYIF_MAX_KEYS) return E_NOT_OK;

    // Map the CryIf Key ID to the actual CryptoKeyId
    const CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    
     uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;


    return Crypto_KeyElementSet(mapped_cryptoKeyId,keyElementId,keyPtr,keyLength);
 }


Std_ReturnType CryIf_KeySetValid (
 uint32 cryIfKeyId
 ){
    if(cryIfKeyId > CRYIF_MAX_KEYS) return E_NOT_OK;

    CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;

    // Forward the request to the underlying crypto driver
    return Crypto_KeySetValid(mapped_cryptoKeyId);
 }

 Std_ReturnType CryIf_KeySetInvalid (
 uint32 cryIfKeyId
 ){
    if(cryIfKeyId > CRYIF_MAX_KEYS) return E_NOT_OK;

    CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;
     


        
    return Crypto_KeySetInvalid(mapped_cryptoKeyId);
 }

 
Std_ReturnType CryIf_KeyElementGet(
 uint32 cryIfKeyId,
 uint32 keyElementId,
 uint8* resultPtr,
 uint32* resultLengthPtr
 ){
    if(cryIfKeyId >= CRYIF_MAX_KEYS || resultPtr==NULL || resultLengthPtr==NULL) return E_NOT_OK;
    
    // Map the CryIf Key ID to the actual CryptoKeyId
    CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;


    // Forward the request to the underlying crypto driver
    return Crypto_KeyElementGet(mapped_cryptoKeyId,keyElementId,resultPtr,resultLengthPtr);
 }


Std_ReturnType CryIf_KeyElementCopy(
 uint32 cryIfKeyId,
 uint32 keyElementId,
 uint32 targetCryIfKeyId,
 uint32 targetKeyElementId
 ){
    if(cryIfKeyId >= CRYIF_MAX_KEYS || targetCryIfKeyId >= CRYIF_MAX_KEYS ||
    keyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE ||
    targetKeyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE) return E_NOT_OK;

    
   CryIfKey* keyConfigSource = CryIf_PBConfig.KeyRefs[cryIfKeyId];
   CryIfKey* keyConfigTarget = CryIf_PBConfig.KeyRefs[targetCryIfKeyId];


    if (keyConfigSource == NULL || keyConfigSource->CryIfKeyRef == NULL ||
        keyConfigTarget == NULL || keyConfigTarget->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }


    uint32 mapped_source_cryptoKeyId = keyConfigSource->CryIfKeyRef->CryptoKeyId;
    uint32 mapped_target_cryptoKeyId = keyConfigTarget->CryIfKeyRef->CryptoKeyId;


    return Crypto_KeyElementCopy(mapped_source_cryptoKeyId, keyElementId , mapped_target_cryptoKeyId , targetKeyElementId);
 }

 Std_ReturnType CryIf_KeyCopy (
 uint32 cryIfKeyId,
 uint32 targetCryIfKeyId
 ){
    if(cryIfKeyId >= CRYIF_MAX_KEYS || targetCryIfKeyId >= CRYIF_MAX_KEYS) return E_NOT_OK;

    
   CryIfKey* keyConfigSource = CryIf_PBConfig.KeyRefs[cryIfKeyId];
   CryIfKey* keyConfigTarget = CryIf_PBConfig.KeyRefs[targetCryIfKeyId];


    if (keyConfigSource == NULL || keyConfigSource->CryIfKeyRef == NULL ||
        keyConfigTarget == NULL || keyConfigTarget->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }


    uint32 mapped_source_cryptoKeyId = keyConfigSource->CryIfKeyRef->CryptoKeyId;
    uint32 mapped_target_cryptoKeyId = keyConfigTarget->CryIfKeyRef->CryptoKeyId;


    return Crypto_KeyCopy(mapped_source_cryptoKeyId, mapped_target_cryptoKeyId);
 }

Std_ReturnType CryIf_KeyElementCopyPartial(
 uint32 cryIfKeyId,
 uint32 keyElementId,
 uint32 keyElementSourceOffset,
 uint32 keyElementTargetOffset,
 uint32 keyElementCopyLength,
 uint32 targetCryIfKeyId,
 uint32 targetKeyElementId
 ){

   if(cryIfKeyId >= CRYIF_MAX_KEYS || targetCryIfKeyId >= CRYIF_MAX_KEYS ||
    keyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE ||
    targetKeyElementId >= CRYPTO_KEY_ELEMENT_ARRAY_SIZE) return E_NOT_OK;

   CryIfKey* keyConfigSource = CryIf_PBConfig.KeyRefs[cryIfKeyId];
   CryIfKey* keyConfigTarget = CryIf_PBConfig.KeyRefs[targetCryIfKeyId];


    if (keyConfigSource == NULL || keyConfigSource->CryIfKeyRef == NULL ||
        keyConfigTarget == NULL || keyConfigTarget->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }


    uint32 mapped_source_cryptoKeyId = keyConfigSource->CryIfKeyRef->CryptoKeyId;
    uint32 mapped_target_cryptoKeyId = keyConfigTarget->CryIfKeyRef->CryptoKeyId;



   return  Crypto_KeyElementCopyPartial(mapped_source_cryptoKeyId, keyElementId, keyElementSourceOffset,
     keyElementTargetOffset, keyElementCopyLength,
    mapped_target_cryptoKeyId , targetKeyElementId);
 }



Std_ReturnType CryIf_RandomSeed (
 uint32 cryIfKeyId,
 const uint8* seedPtr,
 uint32 seedLength
 ){
    if(cryIfKeyId >= CRYIF_MAX_KEYS) return E_NOT_OK;

    if(seedPtr==NULL || seedLength==0){
        return E_NOT_OK;
    }

    CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;


    return Crypto_RandomSeed(mapped_cryptoKeyId,seedPtr,seedLength);
    
 }

 
Std_ReturnType CryIf_KeyGenerate(
 uint32 cryIfKeyId
 ){
    if(cryIfKeyId >= CRYIF_MAX_KEYS) return E_NOT_OK;
    CryIfKey* keyConfig = CryIf_PBConfig.KeyRefs[cryIfKeyId];
    if (keyConfig == NULL || keyConfig->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryptoKeyId = keyConfig->CryIfKeyRef->CryptoKeyId;

    return  Crypto_KeyGenerate(mapped_cryptoKeyId);
 }

 Std_ReturnType CryIf_KeyDerive (
 uint32 cryIfKeyId,
 uint32 targetCryIfKeyId
 ){
     if(cryIfKeyId >= CRYIF_MAX_KEYS || targetCryIfKeyId >= CRYIF_MAX_KEYS) return E_NOT_OK;

    
   CryIfKey* keyConfigSource = CryIf_PBConfig.KeyRefs[cryIfKeyId];
   CryIfKey* keyConfigTarget = CryIf_PBConfig.KeyRefs[targetCryIfKeyId];


    if (keyConfigSource == NULL || keyConfigSource->CryIfKeyRef == NULL ||
        keyConfigTarget == NULL || keyConfigTarget->CryIfKeyRef == NULL)
    {
        return E_NOT_OK;
    }


    uint32 mapped_source_cryptoKeyId = keyConfigSource->CryIfKeyRef->CryptoKeyId;
    uint32 mapped_target_cryptoKeyId = keyConfigTarget->CryIfKeyRef->CryptoKeyId;


    return Crypto_KeyDerive(mapped_source_cryptoKeyId,  mapped_target_cryptoKeyId );
 }
