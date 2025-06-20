/*
 * CSM.h
 *
 */

#ifndef CSM_H_
#define CSM_H_

/*==================[Includes]===============================================*/
#include "Std_Types.h"
#include "Csm_Cfg.h"
/*==================[Type Definitions]=======================================*/
#define CSM_MAX_KEYS        6

#define MIN_CSM_KEY_ID
#define MAX_CSM_KEY_ID


Std_ReturnType Csm_KeyElementGet(
    uint32 csmKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
                                 );
Std_ReturnType Csm_KeyElementSet(
    uint32 csmKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
                                 );
Std_ReturnType Csm_KeySetValid(
    uint32 csmKeyId
                               );
Std_ReturnType Csm_KeySetInvalid(
    uint32 csmKeyId
                                 );

 Std_ReturnType Csm_KeyCopy(
 uint32 keyId,
 uint32 targetKeyId);

 
 Std_ReturnType Csm_KeyElementCopy(
 uint32 keyId,
 uint32 keyElementId,
 uint32 targetKeyId,
 uint32 targetKeyElementId
 );
                                 
Std_ReturnType Csm_KeyElementCopyPartial(
    uint32 csmKeyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetCsmKeyId,
    uint32 targetKeyElementId
                                         );
Std_ReturnType Csm_RandomSeed(
    uint32 csmKeyId,
    const uint8* seedPtr,
    uint32 seedLength
                              );
Std_ReturnType Csm_KeyGenerate(
    uint32 csmKeyId
                               );
 Std_ReturnType Csm_KeyDerive(
 uint32 keyId,
 uint32 targetKeyId
 );

Std_ReturnType Csm_MacGenerate (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* macPtr,
    uint32* macLengthPtr
                                );

Std_ReturnType Csm_MacVerify (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    const uint8* macPtr,
    uint32 macLength,
    Crypto_VerifyResultType* verifyPtr
                              );

Std_ReturnType Csm_Encrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
                            );

Std_ReturnType Csm_Decrypt (
    uint32 jobId,
    Crypto_OperationModeType mode,
    const uint8* dataPtr,
    uint32 dataLength,
    uint8* resultPtr,
    uint32* resultLengthPtr
                            );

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
                                );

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
                                );
Std_ReturnType Csm_JobKeyWrap(
                              uint32 jobId,
                              uint32 sourceKeyId,
                              uint8* ciphertextPtr,
                              uint32* ciphertextLengthPtr
                              );
Std_ReturnType Csm_JobKeyUnwrap(
    uint32 jobId,
    uint8* ciphertextPtr,
    uint32* ciphertextLengthPtr,
    uint8* unwrapped,
    uint32* unwrappedLengthPtr
                                );
// ======================
// Configuration Type
// ======================
typedef struct {
    const CsmKey* KeyRefs[6];
    CsmQueue* queues[11];
    CsmJob* jobs[11];
    uint32 numKeys;
    uint32 numQueues;
    uint32 numJobs;
} Csm_ConfigType;


void Csm_Init(const Csm_ConfigType* configPtr);
Std_ReturnType MapCsmToCryIf(uint32 csmId, uint32* cryIfIdOut);

/* ===================[EXTERN DECLARATIONS]================================= */

/*===============================
 * Extern CryIfKey Definitions
 *===============================*/
extern CryIfKey gcmKey;
extern CryIfKey cakKey;
extern CryIfKey ickKey;
extern CryIfKey kekKey;
extern CryIfKey sakKey;
extern CryIfKey secSeedKey;

/*===============================
 * Extern CryIfChannel Definitions
 *===============================*/
extern CryIfChannel channel1;
extern CryIfChannel channel2;
extern CryIfChannel channel3;
extern CryIfChannel channel4;




extern const Csm_ConfigType Csm_pbcfg;

#endif /* CSM_H_ */
