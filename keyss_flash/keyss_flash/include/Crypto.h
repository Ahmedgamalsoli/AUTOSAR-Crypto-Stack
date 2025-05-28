 /******************************************************************************
 *
 * Module: Crypto
 *
 * File Name: Crypto.h
 *
 * Description: Header file for - Crypto Driver
 *
 * Author: Ahmed Gamal
 ******************************************************************************/

 #ifndef CRYPTO_H_
 #define CRYPTO_H_
 #include "Crypto_GeneralTypes.h"
 #include "Crypto_Cfg.h"
#include "../flash_driver/flash_driver.h"
#include "stdbool.h"


#define FLASH_KEY1_OFFSET 0x0000
#define FLASH_KEY1_TOTAL_SIZE (MAX_KEY_ELEMENTS * (MAX_KEY_ELEMENT_SIZE + sizeof(uint32) )+ sizeof(boolean))

#define KEY_STATE_VALID      ((uint8)0)
#define KEY_STATE_INVALID    ((uint8)1)
/*******************************************************************************
 *                              API IDs                              *
 *******************************************************************************/
#define CRYPTO_INIT_API_ID 0
#define CRYPTO_PROCESSJOB_API_ID 1
#define CRYPTO_KEYSETVALID_API_ID 2
#define CRYPTO_KEYSETINVALID_API_ID 3

 /*******************************************************************************
  *                              Module Data Types                              *
  *******************************************************************************/
 
 /* Data Structure required for initializing the Crypto Driver */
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

//typedef struct {
//    // Initialize context (e.g., set key, IV)
//    Std_ReturnType (*Start)(CryptoDriverObject* drv, const Crypto_JobType* job);
//    // Process data chunks (UPDATE)
//    Std_ReturnType (*Update)(CryptoDriverObject* drv, const Crypto_JobType* job);
//    // Finalize and generate/verify outputs (FINISH)
//    Std_ReturnType (*Finish)(CryptoDriverObject* drv, Crypto_JobType* job);
//    // Reset context (e.g., free mbedtls_gcm_context)
//    void (*Reset)(CryptoDriverObject* drv);
//} CryptoServiceHandler;


typedef struct {
    uint32 DriverObjectId; // Identifier of the Driver Object.
    Crypto_JobStateType status;       // Idle or Active
    uint32 jobId;   // Current job being handled
//    boolean        isProcessing; // Flag: job actively processing
//    const CryptoServiceHandler* handler;    // Active service handler
    CryptoKeyElement Key;
} driveobject_type;



#define MAX_KEY_ELEMENTS 2
#define MAX_KEY_ELEMENT_SIZE 32  // Adjust according to key size

typedef struct {
    uint8 keyElementData[MAX_KEY_ELEMENTS][MAX_KEY_ELEMENT_SIZE];
    uint32 keyElementSize[MAX_KEY_ELEMENTS];
    bool keyValid;
} CryptoRamKeyType;


 /*******************************************************************************
  *                      DET Error Codes                                        *
  *******************************************************************************/
 
 /* API called before initialization */
 #define CRYPTO_E_UNINIT          0x00
 
 /* Initialization failure */
 #define CRYPTO_E_INIT_FAILED     0x01
 
 /* Invalid null pointer parameter */
 #define CRYPTO_E_PARAM_POINTER   0x02
 
 /* Parameter out of range */
 #define CRYPTO_E_PARAM_HANDLE    0x04
 
 /* Invalid parameter value */
 #define CRYPTO_E_PARAM_VALUE     0x05
 
 /* Buffer too small for operation */
 #define CRYPTO_E_SMALL_BUFFER    0x06
 
 /*******************************************************************************
  *                      Function Prototypes                                    *
  *******************************************************************************/
 
 /* Function for Crypto Initialization API */
 void Crypto_Init (const Crypto_ConfigType* configPtr);
 
Std_ReturnType Crypto_KeyElementSet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    const uint8* keyPtr,
    uint32 keyLength
                                    ) ;
Std_ReturnType Crypto_KeyElementGet(
    uint32 cryptoKeyId,
    uint32 keyElementId,
    uint8* resultPtr,
    uint32* resultLengthPtr
                                    );


void Crypto_DebugPrintRamBlocks(void);
Std_ReturnType Crypto_KeySetValid(uint32 cryptoKeyId);
Std_ReturnType Crypto_KeySetInvalid(uint32 cryptoKeyId);

 /*******************************************************************************
  *                       External Variables                                    *
  *******************************************************************************/
/* Extern declarations for Crypto primitives */
extern CryptoPrimitive MacVerify_Primitive;
extern CryptoPrimitive MacGenerate_Primitive;

/* Extern declaration for Crypto driver object */
extern CryptoDriverObject CryptoObject_MAC;

/* Extern declarations for Crypto key element and key types */
extern CryptoKeyElement GCM_KeyElement;
extern CryptoKeyType GCM_KeyType;
extern CryptoKey CryptoKey1;


extern CryptoNvBlockDescriptorRefType NvBlockCallbacks_KEY1;
extern CryptoNvBlock block1 ;


 /* Extern PB structures to be used by Crypto and other modules */
 extern const Crypto_ConfigType Crypto_PBConfig;

 #endif /* CRYPTO_H_ */
 
