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


void Csm_Init(const Csm_ConfigType* configPtr){

}

Std_ReturnType MapCsmToCryIf(uint32 csmId, uint32* cryIfIdOut) {
    // for (uint32 i = 0; i < NUM_CSM_TO_CRYIF_MAP_ENTRIES; i++) {
    //     if (CsmToCryIf_KeyMapTable[i].csmKeyElementId == csmId) {
    //         *cryIfIdOut = CsmToCryIf_KeyMapTable[i].cryIfKeyElementId;
    //         return E_OK;
    //     }
    // }
    // return E_NOT_OK;  // not found
}


 Std_ReturnType Csm_KeyElementSet (
 uint32 keyId,
 uint32 keyElementId,
 const uint8* keyElementPtr,
 uint32 keyElementLength
 ){
    if(keyId <100 )
    if(keyElementPtr == NULL) return E_NOT_OK;

    if (CsmKeys[keyId] == NULL_PTR || CsmKeys[keyId]->CsmKeyRef == NULL_PTR) {
    return E_NOT_OK; }

    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;
    

   return CryIf_KeyElementSet(mapped_cryIfKeyId,keyElementId,keyElementPtr,keyElementLength);

 }
 
 Std_ReturnType Csm_KeySetValid (
 uint32 keyId){

    if (CsmKeys[keyId] == NULL_PTR || CsmKeys[keyId]->CsmKeyRef == NULL_PTR) {
    return E_NOT_OK; }

    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;

   return CryIf_KeyElementSet(mapped_cryIfKeyId);

 }

  Std_ReturnType Csm_RandomSeed (
 uint32 keyId,
 const uint8* seedPtr,
 uint32 seedLength
 ){
    
    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;
    return CryIf_RandomSeed(mapped_cryIfKeyId,seedPtr,seedLength);
 }

 Std_ReturnType Csm_KeyElementCopy(
 uint32 keyId,
 uint32 keyElementId,
 uint32 targetKeyId,
 uint32 targetKeyElementId
 ){
    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;

    CsmKey* csmkey = CsmKeys[targetKeyId];
    uint8 mapped_targetcryIfKeyId= csmkey->CsmKeyRef->CryIfKeyId;

     
   
    return CryIf_KeyElementCopy(mapped_cryIfKeyId,keyElementId, mapped_targetcryIfKeyId, keyElementId);

 }

Std_ReturnType Csm_KeyGenerate(
 uint32 keyId
 ){    
    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;
    return CryIf_KeyGenerate(mapped_cryIfKeyId);
 }

 Std_ReturnType Csm_KeyDerive(
 uint32 keyId,
 uint32 targetKeyId
 ){
    CsmKey* csmkey = CsmKeys[keyId];
    uint8 mapped_cryIfKeyId = csmkey->CsmKeyRef->CryIfKeyId;

    CsmKey* csmkey = CsmKeys[targetKeyId];
    uint8 mapped_targetcryIfKeyId= csmkey->CsmKeyRef->CryIfKeyId;

    return CryIf_KeyGenerate(mapped_cryIfKeyId, mapped_targetcryIfKeyId);
 }

uint32_t jobtypeID_Counter = 0;
Std_ReturnType Csm_MacGenerate(
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* macPtr,
    uint32* macLengthPtr
   )
   {
   if (dataPtr == NULL || macPtr == NULL || macLengthPtr == NULL || jobId >= NUM_CSM_JOBS) {
       return E_NOT_OK;
   }
//    if (macLength % 8 != 0) {
//        return E_NOT_OK; // OR Error handling
//    }

   Std_ReturnType returnVal;
   Crypto_JobType macGenerateJob ={
    .jobPriority = JobList[jobId].CsmJobPriority,
   };



   CsmKey CsmKey = CsmKeys[JobList[jobId].CsmJobKeyRef->CsmKeyId]; // Getting the the required CsmKey from the CsmJob
   macGenerateJob.jobId = jobId; // Make an algorithm for id assignments
   
   // Set the input data and MAC pointers along with their lengths
   macGenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
   macGenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

   // Set the output data and MAC pointers along with their lengths
   macGenerateJob.jobPrimitiveInputOutput.outputPtr = macPtr ;      				
   macGenerateJob.jobPrimitiveInputOutput.outputLengthPtr = macLengthPtr;				
   
   macGenerateJob.jobPrimitiveInputOutput.mode = mode ;
   

   macGenerateJob.jobPrimitiveInputOutput.cryIfKeyId = CsmKey.CsmKeyRef->CryIfKeyId; //Fetch the cryIfKeyId from the referenced CsmKey

   
   Crypto_JobPrimitiveInfoType Crypto_JobPrimitiveInfoInstance;

   
   Crypto_PrimitiveInfoType primitiveInfoInstance ={
    .service= CRYPTO_MACGENERATE,   // Set the crypto service type to MAC generation

    /* Configure algorithm parameters for the MAC operation*/
    .algorithm = {
        .family= JobList[jobId].CsmJobPrimitiveRef.CsmMacGenerate.CsmMacGenerateConfig.CsmMacGenerateAlgorithmFamily,
        .keyLength = JobList[jobId].CsmJobPrimitiveRef.CsmMacGenerate.CsmMacGenerateConfig.CsmMacGenerateAlgorithmKeyLength,
        .mode =JobList[jobId].CsmJobPrimitiveRef.CsmMacGenerate.CsmMacGenerateConfig.CsmMacGenerateAlgorithmMode,
    }
   };
   macGenerateJob.jobPrimitiveInfo= &Crypto_JobPrimitiveInfoInstance;
   macGenerateJob.jobPrimitiveInfo->primitiveInfo= &primitiveInfoInstance;
   macGenerateJob.jobPrimitiveInfo->processingType = JobList[jobId].CsmProcessingMode;
   macGenerateJob.jobPrimitiveInfo->crylfKeyId =  CsmKey.CsmKeyRef->CryIfKeyId;
   macGenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
   
   returnVal = CryIf_ProcessJob(channelId, &macGenerateJob);
   switch (returnVal) {
           case E_OK:
           case CRYPTO_E_BUSY:
           case CRYPTO_E_KEY_NOT_VALID:
           case CRYPTO_E_KEY_SIZE_MISMATCH:
           case CRYPTO_E_KEY_EMPTY:
               return returnVal;
   
           default:
               // All other CryIf-specific errors are not in CSM's return spec.
               return E_NOT_OK;
   }
   }
   
   



Std_ReturnType Csm_MacVerify(
 uint32 jobId,
 Crypto_OperationModeType mode,
 const uint8* dataPtr,
 uint32 dataLength,
 const uint8* macPtr,
 uint32 macLength,
 Crypto_VerifyResultType* verifyPtr
)
{
if (dataPtr == NULL || macPtr == NULL || verifyPtr == NULL || jobId >= NUM_CSM_JOBS) {
    return E_NOT_OK;
}
if (macLength % 8 != 0) {
    return E_NOT_OK; // OR Error handling
}
Std_ReturnType returnVal;
Crypto_JobType macVerifyJob ={
    .jobPriority = JobList[jobId].CsmJobPriority,
};

CsmKey_Type CsmKey = CsmKeys[JobList[jobId].CsmJobKeyRef->CsmKeyId]; // Getting the the required CsmKey from the CsmJob
macVerifyJob.jobId = jobId; // Make an algorithm for id assignments

// Set the input data and MAC pointers along with their lengths
macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//maclength is in BITS so it had to be casted to BYTES
macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength / 8; 

macVerifyJob.jobPrimitiveInputOutput.verifyPtr = verifyPtr;
macVerifyJob.jobPrimitiveInputOutput.mode = mode; 
macVerifyJob.jobPrimitiveInputOutput.cryIfKeyId = CsmKey.CsmKeyRef->CryifKeyId; //Getting the cryifKeyid from the CsmKey
//macVerifyJob.cryptokeyid = cryifkey[cryIfKeyId].keyref->id //Cryif -> Cryptokey in CRYIF layer



//macVerifyJob.PrimitiveInfo.primitiveInfo.callbackId = ; 			//todo : for Asynchronous

Crypto_JobPrimitiveInfoType Crypto_JobPrimitiveInfoInstance;


Crypto_PrimitiveInfoType primitiveInfoInstance ={
    .service= CRYPTO_MACVERIFY,   // Set the crypto service type to MAC Verify

    /* Configure algorithm parameters for the MAC operation*/
    .algorithm = {
        .family= JobList[jobId].CsmJobPrimitiveRef.CsmMacVerify.CsmMacVerifyConfig.CsmMacVerifyAlgorithmFamily,
        .keyLength = JobList[jobId].CsmJobPrimitiveRef.CsmMacVerify.CsmMacVerifyConfig.CsmMacVerifyAlgorithmKeyLength,
        .mode =JobList[jobId].CsmJobPrimitiveRef.CsmMacVerify.CsmMacVerifyConfig.CsmMacVerifyAlgorithmMode,
    }
   };


macVerifyJob.jobPrimitiveInfo = &Crypto_JobPrimitiveInfoInstance;

macVerifyJob.jobPrimitiveInfo->primitiveInfo= & primitiveInfoInstance;

macVerifyJob.jobPrimitiveInfo->processingType = JobList[jobId].CsmProcessingMode;
macVerifyJob.jobPrimitiveInfo->crylfKeyId = CsmKey.CsmKeyRef->CryifKeyId; 

macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

returnVal = CryIf_ProcessJob(channelId, &macVerifyJob);
switch (returnVal) {
        case E_OK:
        case CRYPTO_E_BUSY:
        case CRYPTO_E_KEY_NOT_VALID:
        case CRYPTO_E_KEY_SIZE_MISMATCH:
        case CRYPTO_E_KEY_EMPTY:
            return returnVal;

        default:
            // All other CryIf-specific errors are not in CSM's return spec.
            return E_NOT_OK;
}
}

