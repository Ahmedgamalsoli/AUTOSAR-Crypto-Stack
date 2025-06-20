/******************************************************************************
 *
 * Module: Crypto
 *
 * File Name: Crypto.h
 *
 * Description: Header file for the Crypto Driver
 *
 * Author: Ahmed Gamal
 *
 ******************************************************************************/

#ifndef CRYPTO_H_
#define CRYPTO_H_

#include "Crypto_GeneralTypes.h"
#include "Crypto_Cfg.h"
#include "flash_driver.h"
#include "stdbool.h"
#include "NvM_Types.h"
/*******************************************************************************
 *                             Flash Key Definitions                           *
 ******************************************************************************/
#define FLASH_KEY1_OFFSET           0x0000
#define FLASH_KEY1_TOTAL_SIZE       (MAX_KEY_ELEMENTS * (MAX_KEY_ELEMENT_SIZE + sizeof(uint32) + sizeof(uint32)) + sizeof(boolean) + sizeof(uint32))

#define FLASH_CAK_OFFSET            0x0200
#define FLASH_CAK_TOTAL_SIZE        (MAX_KEY_ELEMENTS * (MAX_KEY_ELEMENT_SIZE + sizeof(uint32) + sizeof(uint32)) + sizeof(boolean) + sizeof(uint32))

#define KEY_END_MARKER              (0xFFFFFFFFu)   /* List terminator  */

/*******************************************************************************
 *                             Key Configuration                               *
 ******************************************************************************/
#define MAX_KEY_ELEMENTS            2               /* Maximum number of key elements */
// #define MAX_KEY_ELEMENTS            4               /* Maximum number of key elements */
#define MAX_KEY_ELEMENT_SIZE        32              /* Size of each key element in bytes */

#define KEY_STATE_VALID             ((uint8)0)
#define KEY_STATE_INVALID           ((uint8)1)



/*******************************************************************************
 *                              API Service IDs                                *
 ******************************************************************************/
#define CRYPTO_INIT_API_ID                 0
#define CRYPTO_PROCESSJOB_API_ID           1
#define CRYPTO_KEYSETVALID_API_ID          2
#define CRYPTO_KEYSETINVALID_API_ID        3

/*******************************************************************************
 *                           Data Type Definitions                             *
 ******************************************************************************/

/* Runtime representation of a crypto driver object */
typedef struct {
    uint32 DriverObjectId;                   /* Identifier of the Driver Object */
    Crypto_JobStateType status;             /* Current state of the job: Idle or Active */
    uint32 jobId;                            /* Currently handled job ID */
    CryptoKey* Key;                          /* Pointer to the associated key */
} driveobject_type;

/* Configuration structure for initializing the Crypto Driver */
typedef struct {
    uint8   NumPrimitives;
    const CryptoPrimitive*       PrimitiveRefs[CRYPTO_MAX_PRIMITIVES];

    uint8   NumDriverObjects;
    const CryptoDriverObject*    DriverObjectRefs[CRYPTO_MAX_DRIVER_OBJECTS];

    uint8   NumKeys;
    const CryptoKey*             KeyRefs[CRYPTO_MAX_KEYS];

    uint8   NumNvBlocks;
    const CryptoNvBlock*         NvBlocks[CRYPTO_NV_BLOCK_ARRAY_SIZE];
} Crypto_ConfigType;

/* Structure representing RAM storage of a key */


/* AES-CMAC-PRF-128 Specific Configuration */
typedef struct {
    const uint8_t* counter;
    uint32 counterLength;
    const uint8_t* label;
    uint32 labelLength;
    const uint8_t* separator;  // Typically single 0x00 byte
    uint32 separatorLength;    // Usually 1
    const uint8_t* context;
    uint32 contextLength;
    // Output length omitted (fixed to 128 bits)
} Crypto_KdfConfig_AesCmacPrf128Type;


/* AUTOSAR KDF Algorithm Types */
typedef enum {
    CRYPTO_KDFALGORITHM_HKDF_SHA256,
    CRYPTO_KDFALGORITHM_AES_CMAC_PRF_128,
    // ... other algorithms
} Crypto_KdfAlgorithmType;

typedef struct {
    Crypto_KdfAlgorithmType kdfAlgorithm;
    union {
        Crypto_KdfConfig_AesCmacPrf128Type aesCmacPrf128;
        // ... other algorithm configs
    } cfg;
} Crypto_KdfConfigType;
/*cryptoramkeytype */
typedef struct {
    uint8   keyElementData[MAX_KEY_ELEMENTS][MAX_KEY_ELEMENT_SIZE];
    uint32  keyElementSize[MAX_KEY_ELEMENTS];
    bool    keyValid;
    Crypto_KdfConfigType* kdfConfig; // KDF parameters
} CryptoRamKeyType;

typedef struct {
    void (*Reset)(driveobject_type*);
    Std_ReturnType (*Start)(driveobject_type*, const Crypto_JobType*);
    Std_ReturnType (*Update)(driveobject_type*, const Crypto_JobType*);
    Std_ReturnType (*Finish)(driveobject_type*, Crypto_JobType*);
} CryptoAlgoHandler;



/*******************************************************************************
 *                               DET Error Codes                               *
 ******************************************************************************/
#define CRYPTO_E_UNINIT             0x00    /* API called before initialization */
#define CRYPTO_E_INIT_FAILED        0x01    /* Initialization failure */
#define CRYPTO_E_PARAM_POINTER      0x02    /* Invalid null pointer parameter */
#define CRYPTO_E_PARAM_HANDLE       0x04    /* Parameter out of range */
#define CRYPTO_E_PARAM_VALUE        0x05    /* Invalid parameter value */
#define CRYPTO_E_SMALL_BUFFER       0x06    /* Buffer too small for operation */

/*******************************************************************************
 *                       Function Prototypes - Public APIs                     *
 ******************************************************************************/
/* Report Error Function */
void Crypto_ReportError(uint8 ApiId, uint8 ErrorId);

/* Load Init Value Function */
static void LoadInitValuesForKey(const CryptoKey* keyCfg, CryptoRamKeyType* ramKey, boolean persistentOnly);

/* Initialization function */
void Crypto_Init(const Crypto_ConfigType* configPtr);

/* Process crypto job (MAC, encryption, etc.) */
Std_ReturnType Crypto_ProcessJob(uint32 objectId, Crypto_JobType* job);

/* Cancel crypto job*/
Std_ReturnType Crypto_CancelJob(uint32 objectId, Crypto_JobType* job);

/* Set a key element into the key store */
Std_ReturnType Crypto_KeyElementSet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
);

/* Retrieve a key element from the key store */
Std_ReturnType Crypto_KeyElementGet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
);

/* copy key element*/
Std_ReturnType Crypto_KeyElementCopy(
 uint32 cryptoKeyId,
 uint32 keyElementId,
 uint32 targetCryptoKeyId,
 uint32 targetKeyElementId
 );

 Std_ReturnType Crypto_KeyCopy (
 uint32 cryptoKeyId,
 uint32 targetCryptoKeyId
 );

 Std_ReturnType Crypto_KeyElementCopyPartial(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint32 keyElementSourceOffset,
    uint32 keyElementTargetOffset,
    uint32 keyElementCopyLength,
    uint32 targetCryptoKeyId,
    uint32 targetKeyElementId
);


Std_ReturnType Crypto_RandomSeed(
    uint32 cryptoKeyId,
    const uint8* seedPtr,
    uint32 seedLength
);

Std_ReturnType Crypto_KeyGenerate(uint32 cryptoKeyId);


/* Mark key as valid or invalid */
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId);
Std_ReturnType Crypto_KeySetInvalid(uint32 cryptoKeyId);

/* Debug function for printing RAM key data */
void Crypto_DebugPrintRamBlocks(void);


 Std_ReturnType Crypto_KeyDerive (
 uint32 cryptoKeyId,
 uint32 targetCryptoKeyId
 );

Std_ReturnType Crypto_CFGSet(
uint32 targetCryptoKeyId, 
uint32 targetKeyElementId, 
const Crypto_KdfConfig_AesCmacPrf128Type* cfgPtr, 
uint32 cfgLength
);

CryptoKey* FindKeyById(uint32 cryptoKeyId);
CryptoKeyElement* FindKeyElementById(CryptoKey* key, uint32 keyElementId);
/*******************************************************************************
 *                    NVM Integration (KEY1 and CAK Blocks)                    *
 ******************************************************************************/

/* NVM operations for KEY1 */
Std_ReturnType Crypto_MyComponent_NvBlock_Init_KEY1(NVM_InitBlockRequestType req);
Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_KEY1(const void* NvmBuffer);
Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_KEY1(void* NvmBuffer);
Std_ReturnType Crypto_MyComponent_NvBlock_Callback_KEY1(NVM_BlockRequestType req, NVM_RequestResultType result);

/* NVM operations for CAK */
Std_ReturnType Crypto_MyComponent_NvBlock_Init_CAK(NVM_InitBlockRequestType req);
Std_ReturnType Crypto_MyComponent_NvBlock_ReadFrom_CAK(const void* NvmBuffer);
Std_ReturnType Crypto_MyComponent_NvBlock_WriteTo_CAK(void* NvmBuffer);
Std_ReturnType Crypto_MyComponent_NvBlock_Callback_CAK(NVM_BlockRequestType req, NVM_RequestResultType result);

/*******************************************************************************
 *                   /*GCM Functions                                          *
 ******************************************************************************/
 Std_ReturnType AesGcm_Start(driveobject_type* drv, const Crypto_JobType* job);
 Std_ReturnType AesGcm_Update(driveobject_type* drv, const Crypto_JobType* job);
 Std_ReturnType AesGcm_Finish(driveobject_type* drv,  Crypto_JobType* job);
 void AesGcm_Reset(driveobject_type* drv);



/*******************************************************************************
 *                   /*CMAC Functions                                          *
 ******************************************************************************/
 Std_ReturnType AesCmac_Start(driveobject_type* drv, const Crypto_JobType* job);
 Std_ReturnType AesCmac_Update(driveobject_type* drv, const Crypto_JobType* job);
 Std_ReturnType AesCmac_Finish(driveobject_type* drv, Crypto_JobType* job);
 void AesCmac_Reset(driveobject_type* drv);






/*******************************************************************************
 *                   /* function for lookingup handler Object                  *
 ******************************************************************************/
const CryptoAlgoHandler* getHandler(uint8 mode);  

/*******************************************************************************
 *                        External Configuration Objects                       *
 ******************************************************************************/

/* Crypto Primitives */
extern CryptoPrimitive MacVerify_Primitive;
extern CryptoPrimitive MacGenerate_Primitive;
extern CryptoPrimitive Encrypt_Primitive;
extern CryptoPrimitive Decrypt_Primitive;

/* Primitive Info */
extern const Crypto_AlgorithmInfoType aesGCM;
extern const Crypto_PrimitiveInfoType verifyPrimitive;
extern const Crypto_PrimitiveInfoType macGeneratePrimitive;
extern const Crypto_PrimitiveInfoType encryptPrimitive;
extern const Crypto_PrimitiveInfoType decryptPrimitive;

/* Job Primitive Info */
//extern Crypto_JobPrimitiveInfoType verifyJob;
//extern Crypto_JobPrimitiveInfoType CMACVerifyJob;

extern Crypto_JobPrimitiveInfoType gcmVerifyJobPrimitive;
extern Crypto_JobPrimitiveInfoType cmacVerifyJobPrimitive;

extern Crypto_JobPrimitiveInfoType cmacGenerateJobPrimitive;
extern Crypto_JobPrimitiveInfoType gcmMacGenerateJob;

// extern Crypto_JobPrimitiveInfoType AesCMACJob;
// extern Crypto_JobPrimitiveInfoType macGenerateJob;
extern Crypto_JobPrimitiveInfoType encryptJob;
extern Crypto_JobPrimitiveInfoType decryptJob;
extern Crypto_JobPrimitiveInfoType aeadencryptJob;
extern Crypto_JobPrimitiveInfoType aeaddecryptJob;
extern Crypto_JobPrimitiveInfoType unwrapkeyJob;
extern Crypto_JobPrimitiveInfoType wrapkeyJob;

/* AES Key Data */
extern const char AES_KEY_DATA[AES_KEY_SIZE];

/* Crypto Objects and NVM Blocks */
extern CryptoDriverObject CryptoObject_MAC;
extern CryptoDriverObject CryptoObject_KEYWRAPPING;
extern CryptoDriverObject CryptoObject_RNG;

extern CryptoNvBlockDescriptorRefType NvBlockCallbacks_KEY1;
extern CryptoNvBlock block1;

extern CryptoNvBlockDescriptorRefType NvBlockCallbacks_CAK;
extern CryptoNvBlock CryptoNvBlock_CAK;

/* Crypto Driver Configuration (to be passed to Crypto_Init) */
extern const Crypto_ConfigType Crypto_PBConfig;

/*GCM Handler Object*/
extern const CryptoAlgoHandler GcmHandler;

/*CMAC Handler Object*/
extern const CryptoAlgoHandler CmacHandler;

extern const Crypto_PrimitiveInfoType Crypto_PrimitiveInfo_GCM_AES128 ;
extern const Crypto_PrimitiveInfoType Crypto_PrimitiveInfo_CMAC_AES128 ;

extern CryptoKey CryptoKey_CAK;
extern CryptoKey CryptoKey_ICK;
extern CryptoKey CryptoKey_KEK;
extern CryptoKey CryptoKey_SAK;
extern CryptoKey CryptoKey_SEC_SEED;
extern CryptoKey CryptoKey_GCM;

#endif 
/* CRYPTO_H_ */
