
/*
 * Crypto_PBcfg.c
 *
 *  Created on: Jun 10, 2025
 *      Author: Sarah Sameh
 
 */

#include "Csm.h"
#include "Csm_Cfg.h"
#include "Crypto_GeneralTypes.h"

#include "../include/Crypto_Cfg.h"
#include <stdbool.h>



/*==============================================================================
 *                             CSM Key Definitions
 *============================================================================*/

 CsmKey CsmKey_GCM = {
    .CsmKeyId = CSM_KEY_GCM_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &gcmKey
};

CsmKey CsmKey_CAK = {
    .CsmKeyId = CSM_KEY_CAK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &cakKey
};

CsmKey CsmKey_ICK = {
    .CsmKeyId = CSM_KEY_ICK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &ickKey
};

CsmKey CsmKey_KEK = {
    .CsmKeyId = CSM_KEY_KEK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &kekKey
};

CsmKey CsmKey_SAK = {
    .CsmKeyId = CSM_KEY_SAK_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &sakKey
};

CsmKey CsmKey_SEC_SEED = {
    .CsmKeyId = CSM_KEY_SEC_SEED_ID,
    .CsmKeyUsePort = false,
    .CsmKeyRef = &secSeedKey
};

CsmKey* CsmKeys[]={
    &CsmKey_GCM, &CsmKey_CAK, &CsmKey_ICK, &CsmKey_KEK , &CsmKey_SAK , &CsmKey_SEC_SEED
};