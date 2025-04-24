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
 /*******************************************************************************
  *                              Module Data Types                              *
  *******************************************************************************/
 
 /* Data Structure required for initializing the Crypto Driver */
 typedef struct Crypto_ConfigType
 {
 
 }Crypto_ConfigType;
 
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
 
 /* Function for Crypto Get Version Info API */
 #if (CRYPTO_VERSION_INFO_API == STD_ON)
 void Crypto_GetVersionInfo (Std_VersionInfoType* versioninfo);
 #endif
 
 /* Function for Cancel Processing of jobs in Crypto stack */
 Std_ReturnType Crypto_CancelJob (uint32 objectId,Crypto_JobType* job);
 
 /* Function for Process jobs in Crypto stack */
 Std_ReturnType Crypto_ProcessJob (uint32 objectId,Crypto_JobType* job);
 
 /*******************************************************************************
  *                       External Variables                                    *
  *******************************************************************************/
 
 /* Extern PB structures to be used by Crypto and other modules */
 extern const Crypto_ConfigType Crypto_Configuration;
 
 #endif /* CRYPTO_H_ */
 