#include "Csm.h"
#include "Csm_Cfg.h"
#include "cryIf.h"
#include "Crypto.h"
#include "Crypto_Cfg.h"
#include "Crypto_GeneralTypes.h"
#include "Std_Types.h"
#include "stdbool.h"
#include "stdio.h"
#include "mbedtls/gcm.h"


// Std_ReturnType MapCsmToCryIf(uint32 csmId, uint32* cryIfIdOut) {
//     for (uint32 i = 0; i < NUM_CSM_TO_CRYIF_MAP_ENTRIES; i++) {
//         if (CsmToCryIf_KeyMapTable[i].csmKeyElementId == csmId) {
//             *cryIfIdOut = CsmToCryIf_KeyMapTable[i].cryIfKeyElementId;
//             return E_OK;
//         }
//     }
//     return E_NOT_OK;  // not found
// }


// ======================
// Error Reporting
// ======================
void Csm_ReportError(uint8 ApiId, uint8 ErrorId) {
    printf("CSM Error - API ID: 0x%02X, Error ID: 0x%02X\n",
           (unsigned)ApiId,
           (unsigned)ErrorId);
}

// ======================
// Error Code Definitions
// ======================
#define CSM_E_PARAM_POINTER     0x01
#define CSM_E_NULL_KEY          0x10
#define CSM_E_NULL_QUEUE        0x20
#define CSM_E_NULL_JOB          0x30
#define CSM_E_JOB_KEY_NULL      0x41
#define CSM_E_JOB_QUEUE_NULL    0x42

// ======================
// Global Configuration
// ======================
Csm_ConfigType* Csm_PBConfig = NULL;

// ======================
// Initialization Function
// ======================
void Csm_Init(const Csm_ConfigType* configPtr) {
    const uint8 CSM_INIT_API_ID = 0x00;  // Service ID for Csm_init

    // Validate configuration pointer
    if (configPtr == NULL) {
        Csm_ReportError(CSM_INIT_API_ID, CSM_E_PARAM_POINTER);
        return;
    }

    // Validate keys array
    for (uint32_t i = 0; i < configPtr->numKeys; i++) {
        if (configPtr->KeyRefs[i] == NULL) {
            Csm_ReportError(CSM_INIT_API_ID, CSM_E_NULL_KEY);
            return;
        }
    }

//    // Validate queues array
//    for (uint32_t i = 0; i < configPtr->numQueues; i++) {
//        if (configPtr->queues[i] == NULL) {
//            Csm_ReportError(CSM_INIT_API_ID, CSM_E_NULL_QUEUE);
//            return;
//        }
//    }

//    // Validate jobs array and job references
//    for (uint32_t i = 0; i < configPtr->numJobs; i++) {
//        if (configPtr->jobs[i] == NULL) {
//            Csm_ReportError(CSM_INIT_API_ID, CSM_E_NULL_JOB);
//            return;
//        }
//        
//        // Validate job's key reference
//        if (configPtr->jobs[i]->CsmJobKeyRef == NULL) {
//            Csm_ReportError(CSM_INIT_API_ID, CSM_E_JOB_KEY_NULL);
//            return;
//        }
//        
//        // Validate job's queue reference
//        if (configPtr->jobs[i]->CsmJobQueueRef == NULL) {
//            Csm_ReportError(CSM_INIT_API_ID, CSM_E_JOB_QUEUE_NULL);
//            return;
//        }
//    }

    // Set global configuration pointer after successful validation
    Csm_PBConfig = configPtr;
    
    // Additional initialization logic would go here
    printf("CSM initialized successfully!\n");
}




Std_ReturnType Csm_KeyElementSet(
    uint32 csmKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
){
    if(csmKeyId >= CSM_MAX_KEYS) return E_NOT_OK;

    // Map the CSM Key ID to the actual CryIf Key ID
    const CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyElementSet(mapped_cryIfKeyId, keyElementId, keyPtr, keyLength);
}

Std_ReturnType Csm_KeySetValid(
    uint32 csmKeyId
){
    if(csmKeyId >= CSM_MAX_KEYS) return E_NOT_OK;

    CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        // printf("2");
        // while(1);
        return E_NOT_OK;
    }
// printf("3");
    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_KeySetValid(mapped_cryIfKeyId);
}

Std_ReturnType Csm_KeySetInvalid(
    uint32 csmKeyId
){
    if(csmKeyId >= CSM_MAX_KEYS) return E_NOT_OK;

    CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_KeySetInvalid(mapped_cryIfKeyId);
}

Std_ReturnType Csm_KeyElementGet(
    uint32 csmKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
){
    if(csmKeyId >= CSM_MAX_KEYS || resultPtr == NULL || resultLengthPtr == NULL)
        return E_NOT_OK;

    CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyElementGet(mapped_cryIfKeyId, keyElementId, resultPtr, resultLengthPtr);
}

 Std_ReturnType Csm_KeyCopy(
 uint32 keyId,
 uint32 targetKeyId)
 {
    if(keyId >= CSM_MAX_KEYS || targetKeyId >= CSM_MAX_KEYS )
        return E_NOT_OK;

    CsmKey* keyConfigSource = Csm_PBConfig->KeyRefs[keyId];
    CsmKey* keyConfigTarget = Csm_PBConfig->KeyRefs[targetKeyId];

    if(keyConfigSource == NULL || keyConfigSource->CsmKeyRef == NULL ||
       keyConfigTarget == NULL || keyConfigTarget->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_source_cryIfKeyId = keyConfigSource->CsmKeyRef->CryIfKeyId;
    uint32 mapped_target_cryIfKeyId = keyConfigTarget->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyCopy(mapped_source_cryIfKeyId,mapped_target_cryIfKeyId);

 }

 Std_ReturnType Csm_KeyElementCopy(
 uint32 keyId,
 uint32 keyElementId,
 uint32 targetKeyId,
 uint32 targetKeyElementId
 ){
      if(keyId >= CSM_MAX_KEYS || targetKeyId >= CSM_MAX_KEYS )
        return E_NOT_OK;

    CsmKey* keyConfigSource = Csm_PBConfig->KeyRefs[keyId];
    CsmKey* keyConfigTarget = Csm_PBConfig->KeyRefs[targetKeyId];

    if(keyConfigSource == NULL || keyConfigSource->CsmKeyRef == NULL ||
       keyConfigTarget == NULL || keyConfigTarget->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_source_cryIfKeyId = keyConfigSource->CsmKeyRef->CryIfKeyId;
    uint32 mapped_target_cryIfKeyId = keyConfigTarget->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyElementCopy(mapped_source_cryIfKeyId, keyElementId , mapped_target_cryIfKeyId , targetKeyElementId );

 }


Std_ReturnType Csm_KeyElementCopyPartial(
    uint32 KeyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetCsmKeyId,
    uint32 targetKeyElementId
){
    if(KeyId >= CSM_MAX_KEYS || targetCsmKeyId >= CSM_MAX_KEYS )
        return E_NOT_OK;

    CsmKey* keyConfigSource = Csm_PBConfig->KeyRefs[KeyId];
    CsmKey* keyConfigTarget = Csm_PBConfig->KeyRefs[targetCsmKeyId];

    if(keyConfigSource == NULL || keyConfigSource->CsmKeyRef == NULL ||
       keyConfigTarget == NULL || keyConfigTarget->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_source_cryIfKeyId = keyConfigSource->CsmKeyRef->CryIfKeyId;
    uint32 mapped_target_cryIfKeyId = keyConfigTarget->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyElementCopyPartial(
        mapped_source_cryIfKeyId, keyElementId, keyElementSourceOffset,
        keyElementTargetOffset, keyElementCopyLength,
        mapped_target_cryIfKeyId, targetKeyElementId
    );
}

Std_ReturnType Csm_RandomSeed(
    uint32 csmKeyId,
    const uint8* seedPtr,
    uint32 seedLength
){
    if(csmKeyId >= CSM_MAX_KEYS) return E_NOT_OK;

    if(seedPtr == NULL || seedLength == 0)
    {
        return E_NOT_OK;
    }

    CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_RandomSeed(mapped_cryIfKeyId, seedPtr, seedLength);
}

Std_ReturnType Csm_KeyGenerate(
    uint32 csmKeyId
){
    if(csmKeyId >= CSM_MAX_KEYS) return E_NOT_OK;

    CsmKey* keyConfig = Csm_PBConfig->KeyRefs[csmKeyId];
    if(keyConfig == NULL || keyConfig->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_cryIfKeyId = keyConfig->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyGenerate(mapped_cryIfKeyId);
}

 Std_ReturnType Csm_KeyDerive(
 uint32 keyId,
 uint32 targetKeyId
 ){
  if(keyId >= CSM_MAX_KEYS || targetKeyId >= CSM_MAX_KEYS )
        return E_NOT_OK;

    CsmKey* keyConfigSource = Csm_PBConfig->KeyRefs[keyId];
    CsmKey* keyConfigTarget = Csm_PBConfig->KeyRefs[targetKeyId];

    if(keyConfigSource == NULL || keyConfigSource->CsmKeyRef == NULL ||
       keyConfigTarget == NULL || keyConfigTarget->CsmKeyRef == NULL)
    {
        return E_NOT_OK;
    }

    uint32 mapped_source_cryIfKeyId = keyConfigSource->CsmKeyRef->CryIfKeyId;
    uint32 mapped_target_cryIfKeyId = keyConfigTarget->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyDerive(mapped_source_cryIfKeyId,mapped_target_cryIfKeyId);

 }


Std_ReturnType Csm_MacGenerate (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* macPtr,
    uint32* macLengthPtr
)
{
    // Validate input parameters
    if(dataPtr == NULL || macPtr == NULL || macLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType generateJob;
    
    // Initialize job state
    generateJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    generateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    generateJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    // Set secondary input to NULL (as in the example)
    generateJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
    generateJob.jobPrimitiveInputOutput.secondaryInputLength = 0;
    
    // Configure output parameters
    generateJob.jobPrimitiveInputOutput.outputPtr = macPtr;
    generateJob.jobPrimitiveInputOutput.outputLengthPtr = macLengthPtr;
    
    // Set operation mode
    generateJob.jobPrimitiveInputOutput.mode = mode;
    
    // Lookup the primitive info for the job
    // This would typically come from a configuration table based on jobId
    //generateJob.jobPrimitiveInfo = Csm_GetJobPrimitiveInfo(jobId);
    
    // If primitive info lookup fails
//    if(generateJob.jobPrimitiveInfo == NULL)
//    {
//        return E_NOT_OK;
//    }

    if(jobId  == 0){
        // Use pre-configured primitive info for MAC verify
        generateJob.jobPrimitiveInfo = &cmacGenerateJobPrimitive;
    }
    else if (jobId ==1){
       generateJob.jobPrimitiveInfo = &gcmMacGenerateJob;
    }

    // Set the CryIf Key ID (typically from configuration)
    generateJob.jobPrimitiveInfo->crylfKeyId = 0;
    
    // Set job to active state
    generateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &generateJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(generateJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    return E_OK;
}


Std_ReturnType Csm_MacVerify (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* macPtr,
    uint32 macLength,
    Crypto_VerifyResultType* verifyPtr
)
{
    // Validate input parameters
    if(dataPtr == NULL || macPtr == NULL || verifyPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType macVerifyJob;
    
    // Initialize job state
    macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    // Set secondary input as MAC
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    
    // Prepare output buffer (might be used for intermediate processing)
    uint8 outBuffer[128];
    uint32 outDataLength = sizeof(outBuffer);
    
    // macVerifyJob.jobPrimitiveInputOutput.outputPtr = outBuffer;
    // macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outDataLength;
    
    // Set verification pointer
    macVerifyJob.jobPrimitiveInputOutput.verifyPtr = verifyPtr;
    
    // Set operation mode
    macVerifyJob.jobPrimitiveInputOutput.mode = mode;
    
    // Use pre-configured primitive info for MAC verify
    if(jobId  == 0){
        macVerifyJob.jobPrimitiveInfo = &cmacVerifyJobPrimitive;
    }
    else if (jobId ==1){
       macVerifyJob.jobPrimitiveInfo = &gcmVerifyJobPrimitive;
    }
  
    
    // Set the CryIf Key ID (typically from configuration)
    macVerifyJob.jobPrimitiveInfo->crylfKeyId = 0;
    
    // Set job to active state
    macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &macVerifyJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(macVerifyJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    // Optional: Additional verification based on service type
    if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
    {
        if(*verifyPtr == CRYPTO_E_VER_OK)
        {
            // MAC verification succeeded
            printf("MAC verification succeeded - Message is authentic\n");
        }
        else
        {
            // MAC verification failed
            printf("MAC verification failed - Potential tampering detected!\n");
        }
    }
    
    return E_OK;
}


Std_ReturnType Csm_Encrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
)
{
    // Validate input parameters
    if(dataPtr == NULL || resultPtr == NULL || resultLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType EncryptJob;
    
    // Initialize job state
    EncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    EncryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    EncryptJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    // Set secondary input to NULL (default for encryption)
    EncryptJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
    EncryptJob.jobPrimitiveInputOutput.secondaryInputLength = 0;
    
    // Configure output parameters
    EncryptJob.jobPrimitiveInputOutput.outputPtr = resultPtr;
    EncryptJob.jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    
    // Set operation mode
    EncryptJob.jobPrimitiveInputOutput.mode = mode;
    
    // Use pre-configured primitive info for encryption
    EncryptJob.jobPrimitiveInfo = &encryptJob;
    
    // Set the CryIf Key ID (typically from configuration)
    EncryptJob.jobPrimitiveInfo->crylfKeyId = 0;
    
    // Set job to active state
    EncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &EncryptJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(EncryptJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    return E_OK;
}


Std_ReturnType Csm_Decrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
)
{
    // Validate input parameters
    if(dataPtr == NULL || resultPtr == NULL || resultLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType DecryptJob;
    
    // Initialize job state
    DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    DecryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    DecryptJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    // Set secondary input to NULL (default for decryption)
    DecryptJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
    DecryptJob.jobPrimitiveInputOutput.secondaryInputLength = 0;
    
    // Configure output parameters
    DecryptJob.jobPrimitiveInputOutput.outputPtr = resultPtr;
    DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = resultLengthPtr;
    
    // Set operation mode
    DecryptJob.jobPrimitiveInputOutput.mode = mode;
    
    // Use pre-configured primitive info for decryption
    DecryptJob.jobPrimitiveInfo = &decryptJob;
    
    // Set the CryIf Key ID (typically from configuration)
    DecryptJob.jobPrimitiveInfo->crylfKeyId = 0;
    
    // Set job to active state
    DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &DecryptJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(DecryptJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    return E_OK;
}


Std_ReturnType Csm_AEADEncrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* plaintextPtr,
    uint32 plaintextLength,
    const uint8* associatedDataPtr,
    uint32 associatedDataLength,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* tagPtr,
    uint32* tagLengthPtr
)
{
    // Validate input parameters
    if(plaintextPtr == NULL ||
       associatedDataPtr == NULL ||
       ciphertextPtr == NULL ||
       ciphertextLengthPtr == NULL ||
       tagPtr == NULL ||
       tagLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType AeadEncryptJob;
    
    // Initialize job state
    AeadEncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    AeadEncryptJob.jobPrimitiveInputOutput.inputPtr = plaintextPtr;
    AeadEncryptJob.jobPrimitiveInputOutput.inputLength = plaintextLength;
    
    // Configure Associated Data
    AeadEncryptJob.jobPrimitiveInputOutput.secondaryInputPtr = associatedDataPtr;
    AeadEncryptJob.jobPrimitiveInputOutput.secondaryInputLength = associatedDataLength;
    
    // Configure output parameters for ciphertext
    AeadEncryptJob.jobPrimitiveInputOutput.outputPtr = ciphertextPtr;
    AeadEncryptJob.jobPrimitiveInputOutput.outputLengthPtr = ciphertextLengthPtr;
    
    // Configure output parameters for authentication tag
    AeadEncryptJob.jobPrimitiveInputOutput.secondaryOutputPtr = tagPtr;
    AeadEncryptJob.jobPrimitiveInputOutput.secondaryOutputLengthPtr = tagLengthPtr;
    
    // Set operation mode
    AeadEncryptJob.jobPrimitiveInputOutput.mode = mode;
    
    // Use pre-configured primitive info for AEAD encryption
    AeadEncryptJob.jobPrimitiveInfo = &aeadencryptJob;
    
    // Set the CryIf Key ID (typically from configuration)
    AeadEncryptJob.jobPrimitiveInfo->crylfKeyId = 4;  // As in the example
    
    // Set job to active state
    AeadEncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &AeadEncryptJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(AeadEncryptJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    return E_OK;
}


Std_ReturnType Csm_AEADDecrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* ciphertextPtr,
    uint32 ciphertextLength,
    const uint8* associatedDataPtr,
    uint32 associatedDataLength,
    const uint8* tagPtr,
    uint32 tagLength,
    uint8* plaintextPtr,
    uint32* plaintextLengthPtr,
    Crypto_VerifyResultType* verifyPtr
)
{
    // Validate input parameters
    if(ciphertextPtr == NULL ||
       associatedDataPtr == NULL ||
       tagPtr == NULL ||
       plaintextPtr == NULL ||
       plaintextLengthPtr == NULL ||
       verifyPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType decryptJob;
    
    // Initialize job state
    decryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // Configure input parameters
    decryptJob.jobPrimitiveInputOutput.inputPtr = ciphertextPtr;
    decryptJob.jobPrimitiveInputOutput.inputLength = ciphertextLength;
    
    // Configure Associated Data
    decryptJob.jobPrimitiveInputOutput.secondaryInputPtr = associatedDataPtr;
    decryptJob.jobPrimitiveInputOutput.secondaryInputLength = associatedDataLength;
    
    // Configure Tag input
    decryptJob.jobPrimitiveInputOutput.tertiaryInputPtr = tagPtr;
    decryptJob.jobPrimitiveInputOutput.tertiaryInputLength = tagLength;
    
    // Configure output parameters for plaintext
    decryptJob.jobPrimitiveInputOutput.outputPtr = plaintextPtr;
    decryptJob.jobPrimitiveInputOutput.outputLengthPtr = plaintextLengthPtr;
    
    // Configure verification pointer
    decryptJob.jobPrimitiveInputOutput.verifyPtr = verifyPtr;
    
    // Set operation mode
    decryptJob.jobPrimitiveInputOutput.mode = mode;
    
    // Use pre-configured primitive info for AEAD decryption
    decryptJob.jobPrimitiveInfo = &aeaddecryptJob;
    
    // Set the CryIf Key ID (typically from configuration)
    decryptJob.jobPrimitiveInfo->crylfKeyId = 4;  // As in the example
    
    // Set job to active state
    decryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(0, &decryptJob);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
    if(decryptJob.jobState != CRYPTO_JOBSTATE_IDLE)
    {
        return E_NOT_OK;
    }
    
    // Optional: Check verification result
    if(decryptJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADDECRYPT)
    {
        if(*verifyPtr == CRYPTO_E_VER_OK)
        {
            printf("[DECRYPTION] MAC verification succeeded - Message is authentic\n");
        }
        else
        {
            printf("[DECRYPTION] MAC verification failed - Potential tampering detected!\n");
        }
    }
    
    return E_OK;
}

Std_ReturnType Csm_JobKeyWrap(
    uint32 jobId,
    uint32 sourceKeyId,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr
)
{
    const uint8 inputPtr[32];
    uint32 inputLength = sizeof(inputPtr);
    // Validate input parameters
    if(ciphertextPtr == NULL || ciphertextLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType WrapJob;
    
    // Initialize job state
    WrapJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
   // Csm_KeyElementGet(sourceKeyId,0,inputPtr,&inputLength);
    if (Csm_KeyElementGet(sourceKeyId, 0, inputPtr, &inputLength) != E_OK) {
        return E_NOT_OK;
    }     // Configure input parameters
    WrapJob.jobPrimitiveInputOutput.inputPtr = inputPtr;
    WrapJob.jobPrimitiveInputOutput.inputLength = inputLength;
    
    // Configure output parameters
    WrapJob.jobPrimitiveInputOutput.outputPtr = ciphertextPtr;
    WrapJob.jobPrimitiveInputOutput.outputLengthPtr = ciphertextLengthPtr;
    
    // Use pre-configured primitive info for key wrap
    WrapJob.jobPrimitiveInfo = &wrapkeyJob;
    
    // Set the CryIf Key ID
    WrapJob.jobPrimitiveInfo->crylfKeyId = CRYIF_KEY_KEK_ID;
    
    // Set job to active state
    WrapJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(2, &WrapJob);
    for (int i = 0; i < *(WrapJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", WrapJob.jobPrimitiveInputOutput.outputPtr[i]);
    }
    memcpy(ciphertextPtr,WrapJob.jobPrimitiveInputOutput.outputPtr,*ciphertextLengthPtr);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
//    if(WrapJob.jobState != CRYPTO_JOBSTATE_IDLE)
//    {
//        return E_NOT_OK;
//    }
    
    return E_OK;
}

Std_ReturnType Csm_JobKeyUnwrap(
    uint32 jobId,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* unwrapped,
    uint32* unwrappedLengthPtr
)
{
    const uint8 inputPtr[32];
    uint32 inputLength = sizeof(inputPtr);
    // Validate input parameters
    if(ciphertextPtr == NULL || ciphertextLengthPtr == NULL)
    {
        return E_NOT_OK;
    }

    // Create and configure the Crypto Job
    Crypto_JobType UNWrapJob;
    
    // Initialize job state
    UNWrapJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
   // Csm_KeyElementGet(sourceKeyId,0,inputPtr,&inputLength);
//    if (Csm_KeyElementGet(sourceKeyId, 0, inputPtr, &inputLength) != E_OK) {
//        return E_NOT_OK;
//    }     // Configure input parameters
    UNWrapJob.jobPrimitiveInputOutput.inputPtr = ciphertextPtr;
    UNWrapJob.jobPrimitiveInputOutput.inputLength = *ciphertextLengthPtr;
    
    // Configure output parameters
    UNWrapJob.jobPrimitiveInputOutput.outputPtr = unwrapped;
    UNWrapJob.jobPrimitiveInputOutput.outputLengthPtr = unwrappedLengthPtr;
    
    // Use pre-configured primitive info for key wrap
    UNWrapJob.jobPrimitiveInfo = &unwrapkeyJob;
    
    // Set the CryIf Key ID
    UNWrapJob.jobPrimitiveInfo->crylfKeyId = CRYIF_KEY_KEK_ID;
    
    // Set job to active state
    UNWrapJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process the job through CryIf
    Std_ReturnType result = CryIf_ProcessJob(2, &UNWrapJob);
    for (int i = 0; i < *(UNWrapJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", UNWrapJob.jobPrimitiveInputOutput.outputPtr[i]);
    }
    memcpy(unwrapped,UNWrapJob.jobPrimitiveInputOutput.outputPtr,*unwrappedLengthPtr);
    
    // Check job processing result
    if(result != E_OK)
    {
        return E_NOT_OK;
    }
    
    // Additional checks can be added here
    // For example, checking final job state
//    if(WrapJob.jobState != CRYPTO_JOBSTATE_IDLE)
//    {
//        return E_NOT_OK;
//    }
    
    return E_OK;
}

