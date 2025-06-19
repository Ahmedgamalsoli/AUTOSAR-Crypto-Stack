//
//  Cryif_PBcfg.c
//  Integrated_crypto_driver
//
//  Created by Ahmed Khalifa on 6/3/25.
//

#include "Cryif.h"
#include "../../CryptoDriver/include/Crypto.h"
#include "../../CryptoDriver/include/Crypto_Cfg.h"
#include "Cryif_Cfg.h"
#include <stdbool.h>




/*==============================================================================
 *                             CryIfKey Definitions
 *============================================================================*/

CryIfKey gcmKey = {
    .CryIfKeyId = CRYIF_KEY_GCM_ID,
    .CryIfKeyRef = &CryptoKey_GCM
};

CryIfKey cakKey = {
    .CryIfKeyId = CRYIF_KEY_CAK_ID,
    .CryIfKeyRef = &CryptoKey_CAK
};

CryIfKey ickKey = {
    .CryIfKeyId = CRYIF_KEY_ICK_ID,
    .CryIfKeyRef = &CryptoKey_ICK
};

CryIfKey kekKey = {
    .CryIfKeyId = CRYIF_KEY_KEK_ID,
    .CryIfKeyRef = &CryptoKey_KEK
};

CryIfKey sakKey = {
    .CryIfKeyId = CRYIF_KEY_SAK_ID,
    .CryIfKeyRef = &CryptoKey_SAK
};

CryIfKey secSeedKey = {
    .CryIfKeyId = CRYIF_KEY_SEC_SEED_ID,
    .CryIfKeyRef = &CryptoKey_SEC_SEED
};


/*==============================================================================
 *                          CHANNELS Definitions
 *============================================================================*/

CryIfChannel channel1 = {
    .CryIfChannelId = CRYIF_CHANNEL_AES_GCM_ID,
    .CryIfDriverObjectRef = &CryptoObject_MAC
};

CryIfChannel channel2 = {
    .CryIfChannelId = CRYIF_CHANNEL_AES_CMAC_ID,
    .CryIfDriverObjectRef = &CryptoObject_MAC
};

CryIfChannel channel3 = {
    .CryIfChannelId = CRYIF_CHANNEL_KEYWRAP_ID,
    .CryIfDriverObjectRef = &CryptoObject_KEYWRAPPING
};

CryIfChannel channel4 = {
    .CryIfChannelId = CRYIF_CHANNEL_TRNG_ID,
    .CryIfDriverObjectRef = &CryptoObject_RNG
};

/*==============================================================================
 *                       Primary Configuration Structure
 *============================================================================*/

const CryIf_ConfigType CryIf_PBConfig = {
    .NumChannels = CRYIF_MAX_CHANNELS,
    .ChannelRefs = {&channel1, &channel2, &channel3, &channel4},
        
    .NumKeys = CRYIF_MAX_KEYS,
    .KeyRefs = {&gcmKey, &cakKey, &ickKey, &kekKey, &sakKey, &secSeedKey}
};
