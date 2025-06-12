#ifndef CSM_CFG_H
#define CSM_CFG_H

#include "Std_Types.h"
#include "Cryif_Cfg.h"
/* Module Variant and Feature Support */
#define CSM_CONFIG_VARIANT           VARIANT_PRE_COMPILE
#define CSM_POST_BUILD_VARIANT_SUPPORT   STD_OFF



/*------------------------------------------
 * Key Configuration
 *----------------------------------------*/
/* GCM Key */
#define CSM_KEY_GCM_ID                 0

/* CAK Key */
#define CSM_KEY_CAK_ID                 1

/* ICK Key */
#define CSM_KEY_ICK_ID                 2

/* KEK Key */
#define CSM_KEY_KEK_ID                 3

/* SAK Key */
#define CSM_KEY_SAK_ID                 4

/* Security Access Seed Key */
#define CSM_KEY_SEC_SEED_ID            5

/*------------------------------------------
 * KeyElement Configuration
 *----------------------------------------*/
/* GCM Key Elements */
#define CSM_KEYELEMENT_GCM_ELEMENT1_ID        100
#define CSM_KEYELEMENT_GCM_ELEMENT2_ID        101

/* CAK Key Element */
#define CSM_KEYELEMENT_CAK_ID                 102

/* ICK Key Element */
#define CSM_KEYELEMENT_ICK_ID                 103

/* KEK Key Element */
#define CSM_KEYELEMENT_KEK_ID                 104

/* SAK Key Element */
#define CSM_KEYELEMENT_SAK_ID                 105

/* Security Access Seed Key Element */
#define CSM_KEYELEMENT_SEC_SEED_ID            106


/*Number of CSM Key map entries */
#define NUM_CSM_TO_CRYIF_MAP_ENTRIES (sizeof(CsmToCryIf_KeyMapTable) / sizeof(CsmToCryIf_KeyMapTable[0]))




/* -------- Container: CsmGeneral (1) -------- */
// Container struct for CsmGeneral
typedef struct {
    boolean CsmDevErrorDetect;
    boolean CsmVersionInfoApi;
} CsmGeneral;



/* -------- Container: CsmCallbacks (0..1) -------- */
/* Function pointer type for callback functions */
typedef void (*Csm_CallbackFuncType)(void);

/* Configuration for one CsmCallback element */
typedef struct {
    Csm_CallbackFuncType CsmCallbackFunc; /**< Function to call when an async operation finishes */
} CsmCallback;

/* Container for CsmCallbacks (may contain multiple CsmCallback elements) */
typedef struct {
    const CsmCallback* CsmCallbackList; /* Array of CsmCallback elements */
    uint8 NumOfCsmCallbacks;            /* Number of CsmCallback elements */
} CsmCallbacks;


/* -------- Container: CsmInOutRedirections (0..1) -------- */
/* Container for CSM In/Out Redirections */
#define CSM_IN_OUT_REDIR_COUNT  1U

typedef struct {
    uint32 CsmInputKeyElementId;
    uint32 CsmOutputKeyElementId;
    uint32 CsmSecondaryInputKeyElementId;
    uint32 CsmSecondaryOutputKeyElementId;
    uint32 CsmTertiaryInputKeyElementId;
    uint32 CsmTertiaryOutputKeyElementId;
} CsmInOutRedirection;



/* -------- Container: CsmJobs (0..1) -------- */

/* Configuration Enum for CsmJob Interface Usage */
typedef enum {
  CRYPTO_USE_FNC,             // Port not used
  CRYPTO_USE_PORT,            // Port used
  CRYPTO_USE_PORT_OPTIMIZED   // Use DATA_REFERENCE
} CsmJobInterfaceUsePortType;
/* Enum for Context Interface Usage */
typedef enum {
  CRYPTO_CTX_USE_FNC,      // Port not used (default)
  CRYPTO_CTX_USE_PORT      // Port used for context operations
} CsmJobServiceInterfaceContextUsePortType;


typedef struct {
    uint32_t CsmKeyId;       // Identifier for the CSM Key
    bool CsmKeyUsePort;      // Indicates if RTE interfaces are needed
    CryIfKey* CsmKeyRef;     // Reference to the CryIfKey
} CsmKey;

/* Configuration structure for CsmQueue container */
typedef struct {
    /* CsmQueueSize parameter */
    uint32 queueSize;
    
    /* CsmChannelRef - Reference to Crypto Interface channel */
    CryIfChannel channelRef;
    
    /* CsmQueueMainFunctionRef - Reference to CsmMainFunction */
    //CsmMainFunctionType mainFunctionRef;
} CsmQueue;

typedef struct {
    uint32 CsmJobId;                                     /* Unique job ID */
    CsmJobInterfaceUsePortType CsmJobInterfaceUsePort;   /* Whether to use the Job Interface Port */
    uint32 CsmJobPriority;                               /* Job execution priority */
    CsmJobServiceInterfaceContextUsePortType CsmJobServiceInterfaceContextUsePort; /* Whether to use the Service Context Port */
    Crypto_ProcessingType CsmProcessingMode;             /* Sync or Async processing */
    CsmInOutRedirection CsmInOutRedirectionRef;                  /* Reference to input/output redirection (NULL if unused) */
    const CsmKey* CsmJobKeyRef;                      /* Reference to cryptographic key */
    CsmCallback* CsmJobPrimitiveCallbackRef;             /* Reference to CsmCallback */
   // CsmPrimitives* CsmJobPrimitiveRef;                   /* Reference to CsmPrimitives */
    CsmQueue* CsmJobQueueRef;                            /* Reference to CsmQueue */
} CsmJob;



//CSM KeyMap to map CSM keyelement Ids to CryIf keyelement Ids
typedef struct {
    uint32 csmKeyElementId;
    uint32 cryIfKeyElementId;
} Csm_KeyMapType;



const Csm_KeyMapType CsmToCryIf_KeyMapTable[] = {
    { CSM_KEYELEMENT_GCM_ELEMENT1_ID, CRYIF_KEYELEMENT_GCM_ELEMENT1_ID },
    { CSM_KEYELEMENT_GCM_ELEMENT2_ID, CRYIF_KEYELEMENT_GCM_ELEMENT2_ID },
    { CSM_KEYELEMENT_CAK_ID,          CRYIF_KEYELEMENT_CAK_ID },
    { CSM_KEYELEMENT_ICK_ID,          CRYIF_KEYELEMENT_ICK_ID },
    { CSM_KEYELEMENT_KEK_ID,          CRYIF_KEYELEMENT_KEK_ID },
    { CSM_KEYELEMENT_SAK_ID,          CRYIF_KEYELEMENT_SAK_ID },
    { CSM_KEYELEMENT_SEC_SEED_ID,     CRYIF_KEYELEMENT_SEC_SEED_ID },
};


#endif /* CSM_CFG_H */
