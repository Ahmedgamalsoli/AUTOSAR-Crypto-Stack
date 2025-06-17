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
#define MAX_CSM_KEYS        6

#define MIN_CSM_KEY_ID      
#define MAX_CSM_KEY_ID




/* Configuration structure for initializing the Crypto Driver */
typedef struct {
   
} Csm_ConfigType;


void Csm_Init(const Csm_ConfigType* configPtr);
Std_ReturnType MapCsmToCryIf(uint32 csmId, uint32* cryIfIdOut);

/* ===================[EXTERN DECLARATIONS]================================= */

extern CryIfKey cakKey;
extern CryIfKey ickKey;
extern CryIfKey kekKey;
extern CryIfKey sakKey;
extern CryIfKey secSeedKey;
extern CryIfKey gcmKey;

extern CsmKey* CsmKeys[];


#endif /* CSM_H_ */
