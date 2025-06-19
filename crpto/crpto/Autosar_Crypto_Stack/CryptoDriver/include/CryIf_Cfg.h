#ifndef CRYIF_CFG_H
#define CRYIF_CFG_H

/*
 *  CRYIF__Cfg.h
 * 
 */

#ifdef __cplusplus
extern "C" {
#endif

/* ===================[INCLUDES]============================================= */
#include "Std_Types.h"
#include "Crypto_GeneralTypes.h"
#include "stdbool.h"
#include "../../CryptoDriver/include/Crypto_Cfg.h"
/* ===================[VERSION INFORMATION]================================== */
#define CRYPTO_GENERALTYPES_AR_RELEASE_MAJOR_VERSION    (4U)
#define CRYPTO_GENERALTYPES_AR_RELEASE_MINOR_VERSION    (4U)
#define CRYPTO_GENERALTYPES_AR_RELEASE_REVISION_VERSION (0U)





/*----------------------------------------------------------------------------*/
/*--- PBCFG Sizing Macros – keep these in sync with your instantiation below */
/*----------------------------------------------------------------------------*/
#define CRYIF_MAX_CHANNELS          (4u)
#define CRYIF_MAX_KEYS              (6u)


/*------------------------------------------
 * Key Configuration
 *----------------------------------------*/
/* GCM Key */
#define CRYIF_KEY_GCM_ID                 0

/* CAK Key */
#define CRYIF_KEY_CAK_ID                 1

/* ICK Key */
#define CRYIF_KEY_ICK_ID                 2

/* KEK Key */
#define CRYIF_KEY_KEK_ID                 3

/* SAK Key */
#define CRYIF_KEY_SAK_ID                 4

/* Security Access Seed Key */
#define CRYIF_KEY_SEC_SEED_ID            5



/*------------------------------------------
 * Channel Configuration
 *----------------------------------------*/
#define CRYIF_CHANNEL_AES_GCM_ID         0
#define CRYIF_CHANNEL_AES_CMAC_ID        1
#define CRYIF_CHANNEL_KEYWRAP_ID            2
#define CRYIF_CHANNEL_TRNG_ID            3

// /* ===================[CHECK VERSION COMPATIBILITY]========================= */
// #if (   (CRYPTO_GENERALTYPES_AR_RELEASE_MAJOR_VERSION != STD_AR_RELEASE_MAJOR_VERSION) \
//      || (CRYPTO_GENERALTYPES_AR_RELEASE_MINOR_VERSION != STD_AR_RELEASE_MINOR_VERSION) )
// #error "AutoSAR version mismatch between Crypto_GeneralTypes.h and Std_Types.h"
// #endif






/* =====================================================================================
 * Containers
 * ===================================================================================== */
/*------------------------------------------
 * Channel Configuration
 *----------------------------------------*/
typedef struct {
    uint32 CryIfChannelId;
    CryptoDriverObject* CryIfDriverObjectRef; // Reference to CryptoDriverObject
} CryIfChannel;

typedef struct {
    uint32 CryIfKeyId; // Identifier for the CryIf key
    CryptoKey* CryIfKeyRef; // Reference to CryptoKey
} CryIfKey;







/* ===================[EXTERN DECLARATIONS]================================= */

// extern CryptoKey CryptoKeyType_CAK;
// extern CryptoKey CryptoKeyType_ICK;
// extern CryptoKey CryptoKeyType_KEK;
// extern CryptoKey CryptoKeyType_SAK;
// extern CryptoKey CryptoKeyType_SEC_SEED;
// extern CryptoKey CryptoKeyType_GCM;

// extern CryptoDriverObject CryptoObject_MAC;

/* ===================[END OF FILE]========================================= */

#ifdef __cplusplus
}
#endif

#endif 

