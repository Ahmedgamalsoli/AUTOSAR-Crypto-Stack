/*
 * CryIf.h
 *
 */

#ifndef CRYIF_H_
#define CRYIF_H_

/*==================[Includes]===============================================*/
#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"
#include "CryIf_Cfg.h"
/*==================[Type Definitions]=======================================*/
// Macros for identifiers
#define API_ID_CRYIF_INIT         0x00
#define API_ID_CRYIF_PROCESS_JOB  0x01
// Development error codes for CryIf module
#define CRYIF_E_UNINIT            0x00 // API request called before initialization
#define CRYIF_E_INIT_FAILED       0x01 // Initialization of CryIf module failed
#define CRYIF_E_PARAM_POINTER     0x02 // Invalid parameter (null pointer)
#define CRYIF_E_PARAM_HANDLE      0x03 // Invalid parameter (out of range)
#define CRYIF_E_PARAM_VALUE       0x04 // Invalid parameter (invalid value)
#define CRYIF_E_KEY_SIZE_MISMATCH 0x05 // Key element size mismatch


/* Configuration structure for initializing the Crypto Driver */
typedef struct {
    uint8 NumChannels;
    const CryIfChannel* ChannelRefs[CRYIF_MAX_CHANNELS];

    uint8 NumKeys;
    const CryIfKey* KeyRefs[CRYIF_MAX_KEYS];
} CryIf_ConfigType;


void CryIf_Init(const CryIf_ConfigType* configPtr);
Std_ReturnType CryIf_ProcessJob(uint32 channelId, Crypto_JobType* job);
Std_ReturnType CryIf_CancelJob (uint32 channelId,Crypto_JobType* job );
Std_ReturnType CryIf_KeyElementSet (uint32 cryIfKeyId,uint32 keyElementId,const uint8* keyPtr,uint32 keyLength);
Std_ReturnType CryIf_KeyElementGet(uint32 cryIfKeyId,uint32 keyElementId,uint8* resultPtr,uint32* resultLengthPtr);
Std_ReturnType CryIf_KeySetValid ( uint32 cryIfKeyId);
Std_ReturnType CryIf_KeySetInvalid (uint32 cryIfKeyId);
Std_ReturnType CryIf_RandomSeed (
 uint32 cryIfKeyId,
 const uint8* seedPtr,
 uint32 seedLength
                                 );

Std_ReturnType CryIf_KeyGenerate(uint32 cryIfKeyId );

 Std_ReturnType CryIf_KeyDerive (
 uint32 cryIfKeyId,
 uint32 targetCryIfKeyId
 );

 Std_ReturnType CryIf_KeyCopy (uint32 cryIfKeyId , uint32 targetCryIfKeyId);

 Std_ReturnType CryIf_KeyElementCopy(
 uint32 cryIfKeyId,
 uint32 keyElementId,
 uint32 targetCryIfKeyId,
 uint32 targetKeyElementId
 );

Std_ReturnType CryIf_KeyElementCopyPartial(
 uint32 cryIfKeyId,
 uint32 keyElementId,
 uint32 keyElementSourceOffset,
 uint32 keyElementTargetOffset,
 uint32 keyElementCopyLength,
 uint32 targetCryIfKeyId,
 uint32 targetKeyElementId
                                           );
//Std_ReturnType MapCryIfToCrypto(uint32 cryIfId, uint32* cryptoIdOut);

/* ===================[EXTERN DECLARATIONS]================================= */

extern CryptoKey CryptoKey_CAK;
extern CryptoKey CryptoKey_ICK;
extern CryptoKey CryptoKey_KEK;
extern CryptoKey CryptoKey_SAK;
extern CryptoKey CryptoKey_SEC_SEED;
extern CryptoKey CryptoKey_GCM;

extern const CryIf_ConfigType CryIf_PBConfig;


extern CryptoDriverObject CryptoObject_MAC;
extern CryptoDriverObject CryptoObject_KEYWRAPPING;
extern CryptoDriverObject CryptoObject_RNG;


#endif /* CRYIF_H_ */



