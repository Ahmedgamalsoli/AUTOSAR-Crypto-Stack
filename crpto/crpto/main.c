//
//  main.c
//  Integrated_crypto_driver
//
//  Created by Ahmed Khalifa on 5/30/25.
//

//#include <stdio.h>
//
//int main(int argc, const char * argv[]) {
//    // insert code here...
//    printf("Hello, World!\n");
//    return 0;
//}
//Std_ReturnType Csm_MacVerify(
//    uint32 jobId,
//    Crypto_OperationModeType mode,
//    const uint8* dataPtr,
//    uint32 dataLength,
//    const uint8* macPtr,
//    uint32 macLength,
//    Crypto_VerifyResultType* verifyPtr
//   )
//   {
//   if(dataPtr == NULL  macPtr == NULL  verifyPtr == NULL){
//   return E_NOT_OK;     //return failure on invalid input
//   }
//   
//   Crypto_JobType macVerifyJob;
//   
//   //macVerifyJob.jobId = jobId; // Make an algorithm for id assignments
//   
//   if ( macVerifyJob.jobState ==  CRYPTO_JOBSTATE_ACTIVE ){
//       //return CryIf_ProcessJob(channelId, &macVerifyJob) //Process the job if it's active
//   }
//   else{
//      macVerifyJob.jobState =  CRYPTO_JOBSTATE_ACTIVE; //activate the job state
//   }
//   // Set the input data and MAC pointers along with their lengths
//   macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//   macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
//   
//   macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//   macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;
//   
//   //macVerifyJob.jobPrimitiveInputOutput.outputPtr = ;
//   //macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = ;
//   
//   macVerifyJob.jobPrimitiveInputOutput.verifyPtr = verifyPtr;
//   //macVerifyJob.jobPrimitiveInputOutput.mode = mode; ??????????????????????
//   
//   
//   
//   
//   //macVerifyJob.PrimitiveInfo.primitiveInfo.callbackId = ; //todo : for Asynchronous
//   macVerifyJob.PrimitiveInfo->primitiveInfo->service = CRYPTO_MACVERIFY;
//   macVerifyJob.PrimitiveInfo.primitiveInfo.algorithm.family = JobList[jobid].csmjobprimitiveref.csmMacVerify.csmmacverifyconfig.CsmMacVerifyAlgorithmFamily ;
//   macVerifyJob.PrimitiveInfo.primitiveInfo.algorithm.keyLength = JobList[jobid].csmjobprimitiveref.csmMacVerify.csmmacverifyconfig.CsmMacVerifyAlgorithmKeyLength;
//   macVerifyJob.PrimitiveInfo.primitiveInfo.algorithm.mode =JobList[jobid].csmjobprimitiveref.csmMacVerify.csmmacverifyconfig.CsmMacVerifyAlgorithmMode ;
//   
//   //macVerifyJob.cryptoKeyId =;
//   //macVerifyJob.targetCryptoKeyId =;
//   macVerifyJob.jobPriority = JobList[jobid].CsmJobPriority;
//   //macVerifyJob.PrimitiveInfo.cryIfKeyId = JobList[jobid].CsmJobKeyRef; //as2lllll GPT
//   macVerifyJob.PrimitiveInfo.processingType = JobList[jobid].CsmProcessingMode;
//   macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
//   
//   //Std_ReturnType ret= return CryIf_ProcessJob(channelId, &macVerifyJob);
//   
//   if(ret != E_OK){
//   return E_NOT_OK;
//   }
//   
//   if(*verifyPtr != CRYPTO_E_VER_OK ){
//   return E_NOT_OK;
//   }
//   return E_OK;
//   
//   
//   
//   }
#include "Autosar_Crypto_Stack/CryptoDriver/include/Crypto.h"
#include "mbedtls/gcm.h"
#include <stdio.h>
#include <string.h>
#include "Autosar_Crypto_Stack/CryptoDriver/include/CryIf_Cfg.h"
#include "Autosar_Crypto_Stack/CryptoDriver/include/cryif.h"
#include "aes_key_wrap.h"
#include "Autosar_Crypto_Stack/CryptoDriver/include/Csm.h"
// Dummy AES key for testing
uint8_t testKey1[16] = {
    0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB,
    0xCC, 0xDD, 0xEE, 0xFF
};

uint8_t testKey2[16] = {
    0x01, 0x23, 0x45, 0x67,
    0x89, 0xAB, 0xCD, 0xEF,
    0xFE, 0xDC, 0xBA, 0x98,
    0x76, 0x54, 0x32, 0x10
};
uint8_t testKey3[16] = {
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67,
    0x67, 0x67, 0x67, 0x67
};
uint8_t testkey4[16] = {
    0x1a,0xb9,0x02,0x4f,
    0xa0,0x4a,0x03,0xfe,
    0xb9,0x02,0x4f,0xa0,
    0x4a,0x03,0xfe,0x11
};

// Utility function to print buffer
void print_buffer(const char* label, const uint8_t* buffer, uint32_t length) {
    printf("%s:\n", label);
    for (uint32_t i = 0; i < length; i++) {
        printf("%02x ", buffer[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n");
}
void printHex(const char* label, const uint8_t* data, uint32_t length) {
    printf("%s", label);
    for (uint32_t i = 0; i < length; i++) {
        printf("%02X ", data[i]);
    }
    printf("\n");
}

// Convert hex digit to integer
int hexdigit2int(char hexdigit) {
    if (hexdigit >= '0' && hexdigit <= '9') {
        return hexdigit - '0';
    } else if (hexdigit >= 'A' && hexdigit <= 'F') {
        return hexdigit - 'A' + 10;
    } else if (hexdigit >= 'a' && hexdigit <= 'f') {
        return hexdigit - 'a' + 10;
    }
    return -1; // Invalid hex digit
}

// Convert hex string to byte array
uint8_t *hex2bytes(const char *hex, size_t *out_len) {
    size_t hex_len = strlen(hex);
    if (hex_len % 2 != 0) {
        *out_len = 0;
        return NULL;
    }
    
    size_t len = hex_len / 2;
    uint8_t *bytes = (uint8_t *)malloc(len);
    if (!bytes) {
        *out_len = 0;
        return NULL;
    }
    
    for (size_t i = 0; i < len; i++) {
        int high = hexdigit2int(hex[2*i]);
        int low = hexdigit2int(hex[2*i + 1]);
        
        if (high < 0 || low < 0) {
            free(bytes);
            *out_len = 0;
            return NULL;
        }
        
        bytes[i] = (high << 4) | low;
    }
    
    *out_len = len;
    return bytes;
}

// Convert byte array to hex string
char *bytes2hex(const uint8_t *data, size_t len) {
    const char *hex_chars = "0123456789ABCDEF";
    char *hex = (char *)malloc(len * 2 + 1);
    if (!hex) return NULL;
    
    for (size_t i = 0; i < len; i++) {
        hex[2*i] = hex_chars[(data[i] >> 4) & 0x0F];
        hex[2*i + 1] = hex_chars[data[i] & 0x0F];
    }
    hex[len * 2] = '\0';
    return hex;
}





#define CHUNK_SIZE 512
#define MAC_MAX_SIZE 16  // Adjust according to MAC algorithm output
#define CRYPTO_KEY_ID 0  // Replace with your key ID

uint8 macOutput[MAC_MAX_SIZE];
uint32 macOutputLength;

//#define CHUNK_SIZE 128  // Define as appropriate for your platform

Std_ReturnType GenerateMacFromMemory(const uint8 *data, uint32 dataSize) {
    Crypto_JobType job;
    Std_ReturnType result;
    uint8 buffer[CHUNK_SIZE];
    uint8 outbuffer[CHUNK_SIZE];
    uint32 outbuffer_size=CHUNK_SIZE;
    uint32 offset = 0;

    // ------------------------
    // START phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.outputPtr = outbuffer;
    job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    job.jobPrimitiveInfo = &gcmMacGenerateJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
    Crypto_KeySetValid(CRYPTO_KEY_ID);
    result = Crypto_ProcessJob(0, &job);
    if (result != E_OK) {
        return result;
    }

    // ------------------------
    // UPDATE phase
    // ------------------------
    while (offset < dataSize) {
        uint32 chunkLen = ((dataSize - offset) > CHUNK_SIZE) ? CHUNK_SIZE : (dataSize - offset);
        memcpy(buffer, data + offset, chunkLen);

        memset(&job, 0, sizeof(Crypto_JobType));
        job.jobPrimitiveInputOutput.inputPtr = buffer;
        job.jobPrimitiveInputOutput.inputLength = chunkLen;
        job.jobPrimitiveInputOutput.outputPtr = outbuffer;
        job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInfo = &gcmMacGenerateJob;
        job.cryptoKeyId = CRYPTO_KEY_ID;
        job.jobState = CRYPTO_JOBSTATE_ACTIVE;

        result = Crypto_ProcessJob(0, &job);
        if (result != E_OK) {
            return result;
        }

        offset += chunkLen;
    }

    // ------------------------
    // FINISH phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.outputPtr = macOutput;
    job.jobPrimitiveInputOutput.outputLengthPtr = &macOutputLength;
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInfo = &gcmMacGenerateJob;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;

    result = Crypto_ProcessJob(0, &job);
    if (result == E_OK) {
        printf("MAC (hex): ");
        for (uint32 i = 0; i < macOutputLength; ++i) {
            printf("%02X", macOutput[i]);
        }
        printf("\n");
    }

    return result;
}


Std_ReturnType VerifyMacFromMemoryBuffered(const uint8 *data, uint32 dataSize, const uint8 *macPtr, uint32 macLength) {
    uint8 buffer[CHUNK_SIZE];
    Crypto_VerifyResultType verifyResult = FALSE;
    Crypto_JobType job;
    Std_ReturnType result;
    uint8 outbuffer[CHUNK_SIZE];
    uint32 outbuffer_size=CHUNK_SIZE;
    uint32 offset = 0;

    // ------------------------
    // START phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    job.jobPrimitiveInputOutput.inputLength = 0;
    job.jobPrimitiveInputOutput.inputPtr = NULL;
    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    job.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    job.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    job.jobPrimitiveInfo = &gcmVerifyJobPrimitive;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
    Crypto_KeySetValid(CRYPTO_KEY_ID);

    result = Crypto_ProcessJob(0, &job);
    if (result != E_OK) {
        return result;
    }

    // ------------------------
    // UPDATE phase
    // ------------------------
    while (offset < dataSize) {
        uint32 chunkSize = (dataSize - offset > CHUNK_SIZE) ? CHUNK_SIZE : (dataSize - offset);
        memcpy(buffer, data + offset, chunkSize);

        memset(&job, 0, sizeof(Crypto_JobType));
        job.jobPrimitiveInputOutput.inputPtr = buffer;
        job.jobPrimitiveInputOutput.inputLength = chunkSize;
        job.jobPrimitiveInputOutput.outputPtr = outbuffer;
        job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
        job.jobPrimitiveInfo = &gcmVerifyJobPrimitive;
        job.cryptoKeyId = CRYPTO_KEY_ID;
        job.jobState = CRYPTO_JOBSTATE_ACTIVE;

        result = Crypto_ProcessJob(0, &job);
        if (result != E_OK) {
            return result;
        }

        offset += chunkSize;
    }

    // ------------------------
    // FINISH phase
    // ------------------------
    memset(&job, 0, sizeof(Crypto_JobType));
    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    job.jobPrimitiveInputOutput.outputPtr = outbuffer;
    job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
    job.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    job.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    job.jobPrimitiveInfo = &gcmVerifyJobPrimitive;
    job.cryptoKeyId = CRYPTO_KEY_ID;
    job.jobState = CRYPTO_JOBSTATE_ACTIVE;

    result = Crypto_ProcessJob(0, &job);

    if (job.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
        if (*(job.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
            printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
        } else {
            printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
        }
    }

    return (result == E_OK && verifyResult==CRYPTO_E_VER_OK) ? E_OK : E_NOT_OK;
}

//#define AEAD_MAX_SIZE 128
//#define AEAD_TAG_SIZE 16
//
//uint8 aeadTagOutput[AEAD_TAG_SIZE];
//uint32 aeadTagLength = AEAD_TAG_SIZE;
//
//Std_ReturnType EncryptAeadFromMemoryBuffered(const uint8 *data, uint32 dataSize,
//                                             const uint8 *aad, uint32 aadSize,
//                                             uint8 *ciphertextOut, uint32 *cipherLen) {
//    Crypto_JobType job;
//    Std_ReturnType result;
//    uint8 buffer[CHUNK_SIZE];
//    uint32 offset = 0;
//    uint32 outLen = *cipherLen;
//    uint8 outbuffer[CHUNK_SIZE];
//    uint32 outbuffer_size=CHUNK_SIZE;
//    // ------------------------
//    // START phase
//    // ------------------------
//    memset(&job, 0, sizeof(Crypto_JobType));
//    job.jobPrimitiveInputOutput.inputPtr = aad;
//    job.jobPrimitiveInputOutput.inputLength = aadSize;
//    job.jobPrimitiveInputOutput.outputPtr = outbuffer;
//    job.jobPrimitiveInputOutput.outputLengthPtr = &outbuffer_size;
//    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
//    job.jobPrimitiveInfo = &aeadencryptJob;
//    job.cryptoKeyId = CRYPTO_KEY_ID;
//    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//    Crypto_KeySetValid(CRYPTO_KEY_ID);
//
//    result = Crypto_ProcessJob(0, &job);
//    if (result != E_OK) return result;
//
//    // ------------------------
//    // UPDATE phase
//    // ------------------------
//    while (offset < dataSize) {
//        uint32 chunkLen = ((dataSize - offset) > CHUNK_SIZE) ? CHUNK_SIZE : (dataSize - offset);
//        memcpy(buffer, data + offset, chunkLen);
//
//        memset(&job, 0, sizeof(Crypto_JobType));
//        job.jobPrimitiveInputOutput.inputPtr = buffer;
//        job.jobPrimitiveInputOutput.inputLength = chunkLen;
//        job.jobPrimitiveInputOutput.outputPtr = ciphertextOut + offset;
//        job.jobPrimitiveInputOutput.outputLengthPtr = &chunkLen;
//        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
//        job.jobPrimitiveInfo = &aeadencryptJob;
//        job.cryptoKeyId = CRYPTO_KEY_ID;
//        job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//
//        result = Crypto_ProcessJob(0, &job);
//        if (result != E_OK) return result;
//
//        offset += chunkLen;
//    }
//
//    // ------------------------
//    // FINISH phase
//    // ------------------------
//    memset(&job, 0, sizeof(Crypto_JobType));
//    job.jobPrimitiveInputOutput.inputPtr = NULL;
//    job.jobPrimitiveInputOutput.inputLength = 0;
//    job.jobPrimitiveInputOutput.outputPtr = ciphertextOut + offset;
//    job.jobPrimitiveInputOutput.outputLengthPtr = &aeadTagLength;
//    job.jobPrimitiveInputOutput.secondaryOutputPtr = aeadTagOutput;
//    job.jobPrimitiveInputOutput.secondaryOutputLengthPtr = &aeadTagLength;
//    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
//    job.jobPrimitiveInfo = &aeadencryptJob;
//    job.cryptoKeyId = CRYPTO_KEY_ID;
//    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//
//    result = Crypto_ProcessJob(0, &job);
//
//    if (result == E_OK) {
//        memcpy(ciphertextOut + offset, aeadTagOutput, aeadTagLength);
//        *cipherLen = offset + aeadTagLength;
//    }
//
//    return result;
//}
//
//Std_ReturnType DecryptAeadFromMemoryBuffered(const uint8 *ciphertextWithTag, uint32 totalLen,
//                                             const uint8 *aad, uint32 aadLen,
//                                             uint8 *plaintextOut, uint32 *plainLen) {
//    Crypto_JobType job;
//    Std_ReturnType result;
//    uint8 buffer[CHUNK_SIZE];
//    uint32 offset = 0;
//    uint32 cipherLen = totalLen - AEAD_TAG_SIZE;
//    const uint8 *tagPtr = ciphertextWithTag + cipherLen;
//    boolean verifyResult = FALSE;
//
//    // ------------------------
//    // START phase
//    // ------------------------
//    memset(&job, 0, sizeof(Crypto_JobType));
//    job.jobPrimitiveInputOutput.inputPtr = aad;
//    job.jobPrimitiveInputOutput.inputLength = aadLen;
//    job.jobPrimitiveInputOutput.secondaryInputPtr = tagPtr;
//    job.jobPrimitiveInputOutput.secondaryInputLength = AEAD_TAG_SIZE;
//    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
//    job.jobPrimitiveInfo = &aeaddecryptJob;
//    job.cryptoKeyId = CRYPTO_KEY_ID;
//    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
//    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//    Crypto_KeySetValid(CRYPTO_KEY_ID);
//
//    result = Crypto_ProcessJob(0, &job);
//    if (result != E_OK) return result;
//
//    // ------------------------
//    // UPDATE phase
//    while (offset < cipherLen) {
//        uint32 chunkLen = ((cipherLen - offset) > CHUNK_SIZE) ? CHUNK_SIZE : (cipherLen - offset);
//
//        memset(&job, 0, sizeof(Crypto_JobType));
//        job.jobPrimitiveInputOutput.inputPtr = ciphertextWithTag + offset;
//        job.jobPrimitiveInputOutput.inputLength = chunkLen;
//        job.jobPrimitiveInputOutput.outputPtr = plaintextOut + offset;
//        job.jobPrimitiveInputOutput.outputLengthPtr = &chunkLen;
//        job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
//        job.jobPrimitiveInfo = &aeaddecryptJob;
//        job.cryptoKeyId = CRYPTO_KEY_ID;
//        job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//
//        result = Crypto_ProcessJob(0, &job);
//        if (result != E_OK) return result;
//
//        offset += chunkLen;
//    }
//
//    // ------------------------
//    // FINISH phase
//    memset(&job, 0, sizeof(Crypto_JobType));
//    job.jobPrimitiveInputOutput.inputPtr = NULL;
//    job.jobPrimitiveInputOutput.inputLength = 0;
//    job.jobPrimitiveInputOutput.outputPtr = NULL;
//    job.jobPrimitiveInputOutput.outputLengthPtr = NULL;
//    job.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
//    job.jobPrimitiveInfo = &aeaddecryptJob;
//    job.cryptoKeyId = CRYPTO_KEY_ID;
//    job.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;
//    job.jobState = CRYPTO_JOBSTATE_ACTIVE;
//
//    result = Crypto_ProcessJob(0, &job);
//
//    if (result == E_OK && verifyResult == CRYPTO_E_VER_OK) {
//        *plainLen = cipherLen;
//        printf("[AEAD DECRYPT] Decryption successful. Tag verified.\n");
//        return E_OK;
//    } else {
//        printf("[AEAD DECRYPT] Decryption failed. Tag mismatch.\n");
//        return E_NOT_OK;
//    }
//}
// #define KHALIFA
#ifdef KHALIFA
//main code
int main(void)
{
    // Initialize Crypto module with configuration
    Crypto_Init(&Crypto_PBConfig);
    CryIf_Init(&CryIf_PBConfig);
    Csm_Init(&Csm_pbcfg);
//    uint8 y[]="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    
    
    uint8 x[300]= { [0 ... 300-1] = 0xFF };
    
//    if (GenerateMacFromMemory(x,300) == E_OK) {
//        printf("MAC generated successfully.\nMAC (hex): ");
//        for (uint32 i = 0; i < macOutputLength; ++i) {
//            printf("%02X", macOutput[i]);
//        }
//        printf("\n");
//    } else {
//        printf("MAC generation failed.\n");
//    }
    uint8_t mac1[] = {
        0xBE, 0x8C, 0x39, 0xE8,
            0x0C, 0xAC, 0x9A, 0x1D,
            0x9E, 0x97, 0xE7, 0xCC,
            0x17, 0xD2, 0x18, 0xF2
    };
    VerifyMacFromMemoryBuffered(x,300, mac1, macOutputLength);
    VerifyMacFromMemoryBuffered(x,300, mac1, macOutputLength);
    VerifyMacFromMemoryBuffered(x,300, mac1, macOutputLength);
    VerifyMacFromMemoryBuffered(x,300, mac1, macOutputLength);

    
    printf("============================================================================\n");
    
    
    
    
    // Initialize your data, MAC, and result variables (example values)
//    uint8_t data[] = {
//        0x08,0x00,0x0F,0x10,0x11,0x12,
//                               0x13,0x14,0x15,0x16,0x17,0x18,
//                               0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
//                               0x1F,0x20,0x21,0x22,0x23,0x24,
//                               0x25,0x26,0x27,0x28,0x29,0x2A,
//                               0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
//                               0x31,0x32,0x33,0x34,0x00,0x04
//    };
//    
//    // data[0]=(*uint8)(mpdu & 0x0000000000ff)
//    // data[1]=(*uint8)(mpdu & 0x00000000ff00)
//    // data[2]=(*uint8)(mpdu & 0x000000ff0000)
//    // data[3]=(*uint8)(mpdu & 0x0000000000ff)
//    // data[4]=(*uint8)(mpdu & 0x0000000000ff)
//    // data[5]=(*uint8)(mpdu & 0x0000000000ff)
//    // data[6]=(*uint8)(mpdu & 0x0000000000ff)
//    // data[0]=(*uint8)(mpdu & 0x0000000000ff)
//    
//    
//    
//    //uint32 dataLength = sizeof(data);
//    // MAC array (16 bytes)
//    uint8_t mac[] = {
//        0xEE, 0x40, 0x09, 0x47,
//            0x74, 0x1F, 0xB8, 0xA6,
//            0x5C, 0x38, 0x52, 0x03,
//            0x0F, 0xF3, 0x4E, 0x87
//    };
    // f2f91fdb018a9a53983058f000a4aeb0
    // 8a224a6f583667f30e08c9a9e67f7c77
    // Your actual MAC value
   
    uint32 outputLenght = 16;
    uint8 output[16] ;
    
    Crypto_Init(&Crypto_PBConfig);

    // Initialize Crypto module with configuration
    //Crypto_Init(&Crypto_PBConfig);
    
    
    // ============================================================================
    // Step 1: MAC Verification
    // ============================================================================
    uint8_t data[] = {
        0x08,0x00,0x0F,0x10,0x11,0x12,
                               0x13,0x14,0x15,0x16,0x17,0x18,
                               0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
                               0x1F,0x20,0x21,0x22,0x23,0x24,
                               0x25,0x26,0x27,0x28,0x29,0x2A,
                               0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
                               0x31,0x32,0x33,0x34,0x00,0x04
    };
    
    // MAC array (16 bytes)
    uint8_t mac[] = {
        0xEE, 0x40, 0x09, 0x47,
            0x74, 0x1F, 0xB8, 0xA6,
            0x5C, 0x38, 0x52, 0x03,
            0x0F, 0xF3, 0x4E, 0x87
    };
    uint32 macLength = sizeof(mac);
    Crypto_VerifyResultType verifyResult;
    
    // Assign pointers to your data and MAC
    const uint8* dataPtr = data;
    uint32 dataLength = sizeof(data);
    printf("%lu",dataLength);

    const uint8* macPtr = mac;
    
    uint8 outbuffer[128];
    uint32 outdataLength = sizeof(outbuffer);
    Crypto_KeySetValid(0);

    
    Crypto_JobType macVerifyJob;
    macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;
    
    macVerifyJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
    macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
    
    macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
    
    macVerifyJob.jobPrimitiveInfo = &gcmVerifyJobPrimitive;
    macVerifyJob.jobPrimitiveInfo->crylfKeyId = 0;
    macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    // Process MAC verify job
    
    CryIf_ProcessJob(0, &macVerifyJob);
    
    printf("\n[MAC VERIFY] Output:\n");
    uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    
    if (macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
        if (*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
            printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic2\n");
        } else {
            printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
        }
    }
    
    {
        // Sample input data
            uint8_t data[] = {
                0x08, 0x00, 0x0F, 0x10, 0x11, 0x12,
                0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
                0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
                0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
                0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
                0x31, 0x32, 0x33, 0x34, 0x00, 0x04
            };
            uint32_t dataLength = sizeof(data);
            
            // MAC array (16 bytes)
            uint8_t mac[] = {
                0xEE, 0x40, 0x09, 0x47,
                0x74, 0x1F, 0xB8, 0xA6,
                0x5C, 0x38, 0x52, 0x03,
                0x0F, 0xF3, 0x4E, 0x87
            };
            uint32_t macLength = sizeof(mac);
            
            // Verification result
            Crypto_VerifyResultType verifyResult;
            
            // Prepare for MAC verification
            Crypto_KeySetValid(0);  // Ensure key is valid
            printf("\n\nreached here\n\n");
            // Perform MAC verification
            Std_ReturnType result = Csm_MacVerify(
                1,                              // Job ID
                CRYPTO_OPERATIONMODE_SINGLECALL,// Operation mode
                data,                           // Input data
                dataLength,                     // Input data length
                mac,                            // MAC to verify
                macLength,                      // MAC length
                &verifyResult                   // Verification result
            );
            // printf("\n\nreached here\n\n");
            // while(1);
            // Check overall result
            if(result == E_OK)
            {
                // Print detailed verification result
                if(verifyResult == CRYPTO_E_VER_OK)
                {
                    printf("\nMAC Verification Successful!\n");
                }
                else
                {
                    printf("\nMAC Verification Failed!\n");
                }
            }
            else
            {
                printf("MAC Verification Process Failed!\n");
            }
    }
    // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================
    {
        Crypto_KeySetValid(0);

        uint8_t data[] = {
            0x08,0x00,0x0F,0x10,0x11,0x12,
            0x13,0x14,0x15,0x16,0x17,0x18,
            0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
            0x1F,0x20,0x21,0x22,0x23,0x24,
            0x25,0x26,0x27,0x28,0x29,0x2A,
            0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
            0x31,0x32,0x33,0x34,0x00,0x04
        };
        uint32 dataLength = sizeof(data);
        
        uint8 outbuffer[128];
        uint32 outdataLength = sizeof(outbuffer);
        
        const uint8* dataPtr = data;

        Crypto_JobType GenerateJob;
        GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;
        
        GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
        GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;
        
        uint32 *dummy = 0;
        GenerateJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
        GenerateJob.jobPrimitiveInputOutput.secondaryInputLength = 0;

        GenerateJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
        GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
        
        GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
        
        GenerateJob.jobPrimitiveInfo = &gcmMacGenerateJob;
        GenerateJob.jobPrimitiveInfo->crylfKeyId = 0;
        GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
        
        // Process MAC generate job
        CryIf_ProcessJob(0, &GenerateJob);
        
        printf("\n[MAC GENERATE] Output:\n");
        output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
        for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
            printf("%02x ", output1[i]);
        }
        printf("\n");

    }
    printf("============================================================================\n");
    printf("============================================================================\n");

    {
        // Sample input data
        uint8_t data[] = {
            0x08, 0x00, 0x0F, 0x10, 0x11, 0x12,
            0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
            0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
            0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
            0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
            0x31, 0x32, 0x33, 0x34, 0x00, 0x04
        };
        uint32_t dataLength = sizeof(data);
        
        // Output buffer for MAC
        uint8_t macBuffer[16];
        uint32 macLength = sizeof(macBuffer);
        
        // Job ID (in a real system, this would be from a configuration)
        uint32_t jobId = 1;
        printf("\n\n1\n\n");
        // Call MAC Generate API
        Std_ReturnType result = Csm_MacGenerate(
                                                jobId,                      // Job ID
                                                CRYPTO_OPERATIONMODE_SINGLECALL,  // Operation Mode
                                                data,                       // Input data pointer
                                                dataLength,                 // Input data length
                                                macBuffer,                  // Output MAC buffer
                                                &macLength                  // Output MAC length
                                                );
        printf("\n\n1\n\n");                                   
        
        // Check result
        if(result == E_OK)
        {
            printf("MAC Generation Successful!\n");
            printf("MAC Length: %d\n", macLength);
            
            // Print MAC
            printf("MAC Value: ");
            for(uint32_t i = 0; i < macLength; i++)
            {
                printf("%02X ", macBuffer[i]);
            }
            printf("\n");
        }
        else
        {
            printf("MAC Generation Failed!\n");
        }

    }
    // ============================================================================
    // Step 3: Encryption
    // ============================================================================
    {
        uint8_t data[] = {
            0x08,0x00,0x0F,0x10,0x11,0x12,
            0x13,0x14,0x15,0x16,0x17,0x18,
            0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
            0x1F,0x20,0x21,0x22,0x23,0x24,
            0x25,0x26,0x27,0x28,0x29,0x2A,
            0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
            0x31,0x32,0x33,0x34,0x00,0x04
        };
        uint32 dataLength = sizeof(data);
        
        uint8 outbuffer[128];
        uint32 outdataLength = sizeof(outbuffer);
        
        const uint8* dataPtr = data;
        Crypto_KeySetValid(0);

        Crypto_JobType EncryptJob;
        EncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
        
        EncryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
        EncryptJob.jobPrimitiveInputOutput.inputLength = dataLength;
        
        EncryptJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
        EncryptJob.jobPrimitiveInputOutput.secondaryInputLength = 0;
        
        EncryptJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
        EncryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
        
        EncryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
        
        EncryptJob.jobPrimitiveInfo = &encryptJob;
        EncryptJob.jobPrimitiveInfo->crylfKeyId = 0;
        EncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
        
        
        // Process encryption job
        CryIf_ProcessJob(0, &EncryptJob);
        
        printf("\n[ENCRYPTION] Encrypted Output:\n");
        output1 = EncryptJob.jobPrimitiveInputOutput.outputPtr;
        for (int i = 0; i < *(EncryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
            printf("%02x ", output1[i]);
        }
        printf("\n");
        {
            // Sample input data
               uint8_t originalData[] = {
                   0x08, 0x00, 0x0F, 0x10, 0x11, 0x12,
                   0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                   0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
                   0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
                   0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
                   0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
                   0x31, 0x32, 0x33, 0x34, 0x00, 0x04
               };
               uint32_t dataLength = sizeof(originalData);
               
               // Buffers for encryption and decryption
               uint8_t encryptedBuffer[128];
               uint8_t decryptedBuffer[128];
               uint32 encryptedDataLength = sizeof(encryptedBuffer);
               uint32 decryptedDataLength = sizeof(decryptedBuffer);
               
               // Prepare for cryptographic operations
               Crypto_KeySetValid(0);  // Ensure key is valid
               
               // Step 1: Encryption
               Std_ReturnType encryptResult = Csm_Encrypt(
                   1,                              // Job ID
                   CRYPTO_OPERATIONMODE_SINGLECALL,// Operation mode
                   originalData,                   // Input data
                   dataLength,                     // Input data length
                   encryptedBuffer,                // Output buffer for encrypted data
                   &encryptedDataLength            // Output buffer length
               );
               
               // Step 2: Decryption
               Std_ReturnType decryptResult = Csm_Decrypt(
                   2,                              // Job ID
                   CRYPTO_OPERATIONMODE_SINGLECALL,// Operation mode
                   encryptedBuffer,                // Input encrypted data
                   encryptedDataLength,            // Encrypted data length
                   decryptedBuffer,                // Output buffer for decrypted data
                   &decryptedDataLength            // Output buffer length
               );
               
               // Check results and print output
               if(encryptResult == E_OK && decryptResult == E_OK)
               {
                   // Print Encrypted Output
                   printf("[ENCRYPTION] Encrypted Output:\n");
                   for (uint32_t i = 0; i < encryptedDataLength; i++) {
                       printf("%02x ", encryptedBuffer[i]);
                   }
                   printf("\n");

                   // Print Decrypted Output
                   printf("[DECRYPTION] Decrypted Output:\n");
                   for (uint32_t i = 0; i < decryptedDataLength; i++) {
                       printf("%02x ", decryptedBuffer[i]);
                   }
                   printf("\n");

                   // Optional: Verify decrypted data matches original
                   if(memcmp(originalData, decryptedBuffer, dataLength) == 0)
                   {
                       printf("Decryption successful: Data matches original!\n");
                   }
                   else
                   {
                       printf("Decryption failed: Data does not match original!\n");
                   }
               }
               else
               {
                   printf("Encryption or Decryption Process Failed!\n");
               }
        }
    // ============================================================================
    // Step 4: Decryption
    // ============================================================================
    
        
        Crypto_KeySetValid(0);

        Crypto_JobType DecryptJob;
        DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
        
        DecryptJob.jobPrimitiveInputOutput.inputPtr = output1; // previously encrypted data
        DecryptJob.jobPrimitiveInputOutput.inputLength = dataLength;
        
        DecryptJob.jobPrimitiveInputOutput.secondaryInputPtr = NULL;
        DecryptJob.jobPrimitiveInputOutput.secondaryInputLength = 0;
        
        DecryptJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
        DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
        
        DecryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
        
        DecryptJob.jobPrimitiveInfo = &decryptJob;
        DecryptJob.jobPrimitiveInfo->crylfKeyId = 0;
        DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
        
        
        // Process decryption job
        CryIf_ProcessJob(0, &DecryptJob);
        
        printf("\n[DECRYPTION] Decrypted Output:\n");
        output1 = DecryptJob.jobPrimitiveInputOutput.outputPtr;
        for (int i = 0; i < *(DecryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
            printf("%02x ", output1[i]);
        }
        printf("\n");
        
    }
    // ============================================================================
    // Step 5: keys manipulation
    // ============================================================================
    
    
    
    uint8_t out1[32], out2[32];
    uint8_t outputBuffer1[32];
    uint8_t outputBuffer2[32];
    uint32 len1 = sizeof(outputBuffer1);
    uint32 len2 = sizeof(outputBuffer2);
    
    Crypto_DebugPrintRamBlocks();
    
    printf("\n=== Reading Key Elements 1===\n");
    
    if (Csm_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
        printHex("KeyElement 0 read: ", outputBuffer1, len1);
    } else {
        printf("Failed to read KeyElement 0.\n");
    }
    
    if (Csm_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
        printHex("KeyElement 1 read: ", outputBuffer2, len2);
    } else {
        printf("Failed to read KeyElement 1.\n");
    }
    printf("=== Writing Key Elements ===\n");
    
    if (Csm_KeyElementSet(0, 0, testKey1, sizeof(testKey1)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 0.\n");
    }
    
    if (Csm_KeyElementSet(0, 1, testKey2, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    
    printf("\n=== Reading Key Elements 2===\n");
    
    if (Csm_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
        printHex("KeyElement 0 read: ", outputBuffer1, len1);
    } else {
        printf("Failed to read KeyElement 0.\n");
    }
    
    if (Csm_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
        printHex("KeyElement 1 read: ", outputBuffer2, len2);
    } else {
        printf("Failed to read KeyElement 1.\n");
    }
    
    /* 2) Mark each key VALID, then read back – should succeed */
    printf("\n=== Validating Keys & Reading ===\n");
    if (Csm_KeySetValid(0) == E_OK) {
        printf("KeySetValid(0): OK\n");
        if (Csm_KeyElementGet(0, 0, out1, &len1) == E_OK)
            printHex("  Read key0 el0: ", out1, len1);
        else
            printf("  Read key0 el0 FAILED\n");
    } else {
        printf("KeySetValid(0): FAILED\n");
    }
    printf("\n=== Validating Keys & Reading ===\n");
    if (Csm_KeySetValid(1) == E_OK) {
        printf("KeySetValid(0): OK\n");
        if (Csm_KeyElementGet(1, 0, out1, &len1) == E_OK)
            printHex("  Read key0 el0: ", out1, len1);
        else
            printf("  Read key0 el0 FAILED\n");
    } else {
        printf("KeySetValid(0): FAILED\n");
    }
    Crypto_DebugPrintRamBlocks();
    print_flash_memory();
    
    
    
 
    
    
    
    
    if (Csm_KeyElementSet(0, 0, testKey3, sizeof(testKey1)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 0.\n");
    }
    
    if (Csm_KeyElementSet(0, 1, testKey3, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    
    if (Csm_KeyElementSet(1, 0, testKey3, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    Crypto_DebugPrintRamBlocks();
    
    /* 3) Mark each key INVALID, then read back – should now fail */
    printf("\n=== Invalidating Keys & Attempting Read ===\n");
    if (Csm_KeySetInvalid(0) == E_OK) {
        printf("KeySetInvalid(0): OK  → read should FAIL\n");
        if (Csm_KeyElementGet(0, 0, out1, &len1) == E_OK)
            printf("  Unexpected SUCCESS on reading invalidated key0\n");
        else
            printf("  Read key0 correctly FAILED\n");
    } else {
        printf("KeySetInvalid(0): FAILED\n");
    }
    Crypto_Init(&Crypto_PBConfig);
    Crypto_DebugPrintRamBlocks();
    print_flash_memory();
    
    
    uint32_t cryptoKeyId = 0;  // In a real system, this would be used to identify the key
    const uint8_t seedData[] = {0x12, 0x34, 0x56, 0x78};  // Example seed
    uint32_t seedLength = sizeof(seedData);
    
    Std_ReturnType result = Csm_RandomSeed(cryptoKeyId, seedData, seedLength);
    
    if (result == E_OK) {
        printf("Random number generator seeded successfully.\n");
        Csm_KeySetValid(0);
        Csm_KeyGenerate(0);
    } else {
        printf("Failed to seed the random number generator.\n");
    }
    Crypto_DebugPrintRamBlocks();
    
    
    
    printf("============================================================================\n");
    printf("============================================================================\n");
    
    //    /*test key derivatoion */
    //    // uint32_t cryptoKeyId = 0;
    //    uint32 targetCryptoKeyId = 1;
    //    // Test configuration
    //    Crypto_KdfConfig_AesCmacPrf128Type cfg = {
    //        .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
    //        .labelLength = 8,
    //        .separator = (uint8_t[]){0x00},
    //        .separatorLength = 1,
    //        .context = (uint8_t[]){0x01,0x02,0x01,0x04},
    //        .contextLength = 4
    //    };
    //    // Set source key (16 bytes)
    //
    //    CryptoRamKeyType sourceKey = {
    //        .keyElementData[0] = {0x1a,0xb9,0x02,0x4f,0xa0,0x4a,0x03,0xfe,
    //                            0xb9,0x02,0x4f,0xa0,0x4a,0x03,0xfe,0x11},
    //        .keyElementSize[0] = 16,
    //        .keyValid = true
    //    };
    //
    //    // Target key buffer
    //    // uint8_t derived[16];
    //    CryptoRamKeyType targetKey = {
    //        .keyElementSize[0] = 16,
    //        .keyValid = true,
    //        .kdfConfig = &(Crypto_KdfConfigType){
    //            .kdfAlgorithm = CRYPTO_KDFALGORITHM_AES_CMAC_PRF_128,
    //            .cfg.aesCmacPrf128 = cfg
    //        }
    //    };
    //
    //    Crypto_RamKeyBlocks[cryptoKeyId]        = sourceKey ;
    //    Crypto_RamKeyBlocks[targetCryptoKeyId]  = targetKey ;
    //
    //    // Execute derivation
    //    Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
    //    Crypto_DebugPrintRamBlocks();
    //
    //
    
    // ============================================================================
    // Step 6: keys wrapping
    // ============================================================================
    {
        uint32_t sourceKeyId = 4;  // Assume this is the key to be wrapped
        
        // Output buffer for wrapped key
        uint8_t output_key[24];
        uint32_t output_key_length = sizeof(output_key);
        
        // Prepare for key wrapping operation
        // Ensure key is valid
        if (Csm_KeySetValid(3) != E_OK) {
            printf("Key validation failed!\n");
            return 1;
        }
        
        // Perform Key Wrap
        Std_ReturnType wrapResult = Csm_JobKeyWrap(
            1,                      // Job ID
            sourceKeyId,            // Source Key ID to wrap
            output_key,             // Output buffer for wrapped key
            &output_key_length      // Output buffer length
        );
        
        // Check key wrap results and print output
        if(wrapResult == E_OK)
        {
            // Print Wrapped Key
            printf("\n[KEY WRAP] Wrapped Key Output:\n");
            for (uint32_t i = 0; i < output_key_length; i++) {
                printf("%02x ", output_key[i]);
            }
            printf("\n");
        }
        else
        {
            printf("Key Wrap Process Failed!\n");
            return 1;
        }
//        Std_ReturnType Csm_JobKeyUnwrap(
//            uint32 jobId,
//            uint8* ciphertextPtr,
//            uint32* ciphertextLengthPtr,
//            uint8* unwrapped,
//            uint32* unwrappedLengthPtr
//        )

        
        // Check key wrap results and print output
        if(wrapResult == E_OK)
        {
            // Print Wrapped Key
            printf("\n[KEY WRAP] Wrapped Key Output:\n");
            for (uint32_t i = 0; i < output_key_length; i++) {
                printf("%02x ", output_key[i]);
            }
            printf("\n");
        }
        else
        {
            printf("Key Wrap Process Failed!\n");
            return 1;
        }
        uint8 unwrapped[16];
        uint32 unwrappedLengthPtr=sizeof(unwrapped);
        Std_ReturnType unwrapResult = Csm_JobKeyUnwrap(
            1,                      // Job ID
            output_key,            // Source Key ID to wrap
            &output_key_length,             // Output buffer for wrapped key
            unwrapped,      // Output buffer length
            &unwrappedLengthPtr
        );
        
        if(unwrapResult == E_OK)
        {
            // Print Wrapped Key
            printf("\n[KEY WRAP] UNWrapped Key Output:\n");
            for (uint32_t i = 0; i < unwrappedLengthPtr; i++) {
                printf("%02x ", unwrapped[i]);
            }
            printf("\n");
        }
        else
        {
            printf("Key Wrap Process Failed!\n");
            return 1;
        }

    }
    printf("============================================================================\n");
    printf("============================================================================\n");
     uint8_t kek_key[] = {
        0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB,
        0xCC, 0xDD, 0xEE, 0xFF
    };
    uint8 KEK_AES_KEY_DATA[] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F
    };
    const uint8* in=kek_key;
    //const uint8* key_input = kek_key;
    printf("Contents of pointer 'in':\n");
       for (int i = 0; i < 16; i++) {
           printf("0x%02X ", in[i]);
       }
       printf("\n");
    
    uint32 key_input_length = sizeof(kek_key);
    
    uint8 output_key[24] ;
    uint32 output_key_length = sizeof(output_key);
    
    Crypto_KeySetValid(CRYIF_KEY_KEK_ID);

    Crypto_JobType WrapJob;
    WrapJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    WrapJob.jobPrimitiveInputOutput.inputPtr = in;
    WrapJob.jobPrimitiveInputOutput.inputLength = key_input_length;
    
    WrapJob.jobPrimitiveInputOutput.outputPtr = output_key;
    WrapJob.jobPrimitiveInputOutput.outputLengthPtr = &output_key_length;
    
    //WrapJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
    
    WrapJob.jobPrimitiveInfo = &wrapkeyJob;
    WrapJob.jobPrimitiveInfo->crylfKeyId = CRYIF_KEY_KEK_ID;
    WrapJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    
    // Process decryption job
    CryIf_ProcessJob(2, &WrapJob);
//    aes_key_wrap_unwrap(in, key_input_length, kek, kek_len,
//                             &output_key, &output_key_length, AES_KEY_WRAP_RFC3394);
    printf("\n[Wrapping] WRAPPED Key Output:\n");
    output1 = WrapJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(WrapJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    
//    printf("============================================================================\n");
    Crypto_KeySetValid(CRYIF_KEY_KEK_ID);

    Crypto_JobType UNWrapJob;
    UNWrapJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    UNWrapJob.jobPrimitiveInputOutput.inputPtr = output1;
    UNWrapJob.jobPrimitiveInputOutput.inputLength = *WrapJob.jobPrimitiveInputOutput.outputLengthPtr;
    
    UNWrapJob.jobPrimitiveInputOutput.outputPtr = output_key;
    UNWrapJob.jobPrimitiveInputOutput.outputLengthPtr = &output_key_length;
    
    //WrapJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
    
    UNWrapJob.jobPrimitiveInfo = &unwrapkeyJob;
    UNWrapJob.jobPrimitiveInfo->crylfKeyId = CRYIF_KEY_KEK_ID;
    UNWrapJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
    
    // Process decryption job
    CryIf_ProcessJob(2, &UNWrapJob);
//    aes_key_wrap_unwrap(in, key_input_length, kek, kek_len,
//                             &output_key, &output_key_length, AES_KEY_WRAP_RFC3394);
    printf("\n[UNWrapping] UNWRAPPED Key Output:\n");
    output1 = UNWrapJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(UNWrapJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    printf("\n");
    
    printf("============================================================================\n");
    // Example key and plaintext
    const char *kek_hex = "000102030405060708090A0B0C0D0e0f";
    const char *plain_hex = "00112233445566778899AABBCCDDEEFF";
    
    size_t kek_len=16, plain_len=16;
    uint8_t *kek = KEK_AES_KEY_DATA;
    uint8_t *plain = kek_key;
    
    // Wrap key
    uint8_t *wrapped = NULL;
    size_t wrapped_len;
    int rv = aes_key_wrap_wrap(plain, plain_len, kek, kek_len,
                               &wrapped, &wrapped_len, AES_KEY_WRAP_RFC3394);
    
    if (rv == AES_KEY_WRAP_SUCCESS) {
        for (int i = 0; i < 24; i++) {
            printf("%02x ", wrapped[i]);
        }
        char *wrapped_hex = bytes2hex(wrapped, wrapped_len);
        printf("\nWrapped: %s\n", wrapped_hex);
        free(wrapped_hex);
        
        // Unwrap key
        uint8_t *unwrapped = NULL;
        size_t unwrapped_len;
        rv = aes_key_wrap_unwrap(wrapped, wrapped_len, kek, kek_len,
                                 &unwrapped, &unwrapped_len, AES_KEY_WRAP_RFC3394);
        if (rv == AES_KEY_WRAP_SUCCESS) {
            char *unwrapped_hex = bytes2hex(unwrapped, unwrapped_len);
            printf("Unwrapped: %s\n", unwrapped_hex);
            free(unwrapped_hex);
            free(unwrapped);
        } else {
            printf("Unwrap failed: %d\n", rv);
        }
        free(wrapped);
    } else {
        printf("Wrap failed: %d\n", rv);
    }
    
    // Cleanup
    //free(kek);
    //free(plain);
    
    
    // ============================================================================
    // Step 7: Key derivation
    // ============================================================================
    // CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[cryptoKeyId];
       // Crypto_PrintHex(ram->keyElementData[0], ram->keyElementSize[0]);
    printf("============================================================================\n");
    printf("============================================================================\n");
       /*test key derivatoion */
       // uint32_t cryptoKeyId = 0; //already defined
//       uint32 targetCryptoKeyId = 1;
//       // Test configuration
//       Crypto_KdfConfig_AesCmacPrf128Type cfg = {
//           .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
//           .labelLength = 8,
//           .counter = (uint8_t[]){0x01},
//           .counterLength = 1,
//           .separator = (uint8_t[]){0x00},
//           .separatorLength = 1,
//           .context = (uint8_t[]){0x01,0x02,0x01,0x04},
//           .contextLength = 4
//       };//not constant so user should define it
//
//       // Set source key (16 bytes)
//
//
//       if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
//           printf("KeyElement 0 written successfully.\n");
//       } else {
//           printf("Failed to write KeyElement 0.\n");
//       }
//       if (Crypto_CFGSet(1, 0, &cfg, sizeof(cfg)) == E_OK) {
//           printf("CFG written successfully.\n");
//       } else {
//           printf("Failed to write CFG 0.\n");
//       }
//       // Target key buffer
//       // uint8_t derived[16];
//
//       // Execute derivation
//       Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
//       Crypto_DebugPrintRamBlocks();
//    return 0;
    
    // ============================================================================
    // Step 2020: AEAD Encryption
    // ============================================================================
    {
        uint8_t data[] = {
            0x08,0x00,0x0F,0x10,0x11,0x12,
            0x13,0x14,0x15,0x16,0x17,0x18,
            0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
            0x1F,0x20,0x21,0x22,0x23,0x24,
            0x25,0x26,0x27,0x28,0x29,0x2A,
            0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
            0x31,0x32,0x33,0x34,0x00,0x04
        };
        
        
        uint8_t y[1456];
        memset(y, 0xFF, sizeof(y));

        // 20 bytes of Additional Authenticated Data
        uint8 additionalData[20] = {
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5,
            0xF6, 0x07, 0x18, 0x29, 0x3A,
            0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
            0x90, 0xAB, 0xBC, 0xCD, 0xDE
        };
        
        
        uint32 dataLength = sizeof(y);
        
        uint8 outbuffer[1456];
        uint32 outdataLength = sizeof(outbuffer);
        uint8 outTAGbuffer[16];
        uint32 outTAGLength = sizeof(outTAGbuffer);
        
        const uint8* dataPtr = y;
        
        CryIf_KeySetValid(4);

        
        Crypto_JobType aeadenc;
        aeadenc.jobState = CRYPTO_JOBSTATE_IDLE;
        
        aeadenc.jobPrimitiveInputOutput.inputPtr = dataPtr;
        aeadenc.jobPrimitiveInputOutput.inputLength = dataLength;
        
        uint8_t aad[] = {
            0xAA, 0xBB, 0xCC, 0xDD,
            0x11, 0x22, 0x33, 0x44
        };
        uint32_t aadLength = sizeof(additionalData);
        aeadenc.jobPrimitiveInputOutput.secondaryInputPtr = additionalData;
        aeadenc.jobPrimitiveInputOutput.secondaryInputLength = aadLength;
        
        aeadenc.jobPrimitiveInputOutput.outputPtr = outbuffer;
        aeadenc.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
        
        aeadenc.jobPrimitiveInputOutput.secondaryOutputPtr = outTAGbuffer;
        aeadenc.jobPrimitiveInputOutput.secondaryOutputLengthPtr = &outTAGLength;
        aeadenc.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
        
        aeadenc.jobPrimitiveInfo = &aeadencryptJob;
        aeadenc.jobPrimitiveInfo->crylfKeyId = 4;
        aeadenc.jobState = CRYPTO_JOBSTATE_ACTIVE;
        
        
        // Process encryption job
        CryIf_ProcessJob(0, &aeadenc);
        
        uint8_t *ciphertext = aeadenc.jobPrimitiveInputOutput.outputPtr;
        uint32_t ciphertext_len = *(aeadenc.jobPrimitiveInputOutput.outputLengthPtr);

        uint8_t *tag = aeadenc.jobPrimitiveInputOutput.secondaryOutputPtr;
        uint32_t tag_len = *(aeadenc.jobPrimitiveInputOutput.secondaryOutputLengthPtr);

        printf("\n[ENCRYPTION] Ciphertext:\n");
        for (uint32_t i = 0; i < ciphertext_len; i++) {
            printf("%02x ", ciphertext[i]);
        }
        printf("\n");

        printf("[ENCRYPTION] Authentication Tag:\n");
        for (uint32_t i = 0; i < tag_len; i++) {
            printf("%02x ", tag[i]);
        }
        printf("\n");

        printf("============================================================================\n");

        printf("\n");
    
        {
            // ============================================================================
                // Step 1: AEAD Encryption
                // ============================================================================
                
                // Large input data (all 0xFF)
                uint8_t plaintextData[1456];
                memset(plaintextData, 0xFF, sizeof(plaintextData));
                uint32_t plaintextDataLength = sizeof(plaintextData);
                
                // Additional Authenticated Data
                uint8_t associatedData[20] = {
                    0xA1, 0xB2, 0xC3, 0xD4, 0xE5,
                    0xF6, 0x07, 0x18, 0x29, 0x3A,
                    0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
                    0x90, 0xAB, 0xBC, 0xCD, 0xDE
                };
                uint32_t associatedDataLength = sizeof(associatedData);
                
                // Buffers for ciphertext and tag
                uint8_t ciphertextBuffer[1456];
                uint8_t tagBuffer[16];
                uint32 ciphertextLength = sizeof(ciphertextBuffer);
                uint32 tagLength = sizeof(tagBuffer);
                
                // Prepare for cryptographic operation
                if (CryIf_KeySetValid(4) != E_OK) {
                    printf("Key validation failed!\n");
                    // return 1;
                }
                
                // Perform AEAD Encryption
                Std_ReturnType encryptResult = Csm_AEADEncrypt(
                    1,                              // Job ID
                    CRYPTO_OPERATIONMODE_SINGLECALL,// Operation mode
                    plaintextData,                  // Plaintext data
                    plaintextDataLength,            // Plaintext length
                    associatedData,                 // Associated data
                    associatedDataLength,           // Associated data length
                    ciphertextBuffer,               // Ciphertext output buffer
                    &ciphertextLength,              // Ciphertext length
                    tagBuffer,                      // Authentication tag output buffer
                    &tagLength                      // Authentication tag length
                );
                
                // Check encryption results and print output
                if(encryptResult == E_OK)
                {
                    // Print Ciphertext
                    print_buffer("[ENCRYPTION] Ciphertext", ciphertextBuffer, ciphertextLength);

                    // Print Authentication Tag
                    print_buffer("[ENCRYPTION] Authentication Tag", tagBuffer, tagLength);
                }
                else
                {
                    printf("AEAD Encryption Process Failed!\n");
                    // return 1;
                }

                // ============================================================================
                // Step 2: AEAD Decryption
                // ============================================================================
                
                // Buffer for decrypted plaintext
                uint8_t decryptedPlaintextBuffer[1456];
                uint32 decryptedPlaintextLength = sizeof(decryptedPlaintextBuffer);
                
                // Verification result
                Crypto_VerifyResultType verifyResult;
                
                // Prepare for cryptographic operation
                if (CryIf_KeySetValid(4) != E_OK) {
                    printf("Key validation failed!\n");
                    // return 1;
                }
            associatedDataLength = sizeof(associatedData);
                // Perform AEAD Decryption
                Std_ReturnType decryptResult = Csm_AEADDecrypt(
                    2,                              // Job ID
                    CRYPTO_OPERATIONMODE_SINGLECALL,// Operation mode
                    ciphertextBuffer,               // Ciphertext from encryption
                    ciphertextLength,               // Ciphertext length
                    associatedData,                 // Associated data
                    associatedDataLength,           // Associated data length
                    tagBuffer,                      // Authentication tag from encryption
                    tagLength,                      // Authentication tag length
                    decryptedPlaintextBuffer,       // Plaintext output buffer
                    &decryptedPlaintextLength,      // Plaintext length
                    &verifyResult                   // Verification result
                );
                
                // Check decryption results and print output
                if(decryptResult == E_OK)
                {
                    // Print Decrypted Plaintext
                    print_buffer("[DECRYPTION] Decrypted Output", decryptedPlaintextBuffer, decryptedPlaintextLength);

                    // Print Verification Result
                    printf("[DECRYPTION] Verification Result: %s\n",
                           (verifyResult == CRYPTO_E_VER_OK) ? "Authentic" : "Not Authentic");

                    // Verify decrypted data matches original plaintext
                    if(memcmp(plaintextData, decryptedPlaintextBuffer, decryptedPlaintextLength) == 0)
                    {
                        printf("[DECRYPTION] Data successfully decrypted and verified!\n");
                    }
                    else
                    {
                        printf("[DECRYPTION] Decrypted data does not match original!\n");
                    }
                }
                else
                {
                    printf("AEAD Decryption Process Failed!\n");
                    // return 1;
                }
        }
    // ============================================================================
    // Step 2020: AEAD Decryption
    // ============================================================================
    
        CryIf_KeySetValid(4);

        
        
        Crypto_JobType DecryptJob;
        DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;
        
        DecryptJob.jobPrimitiveInputOutput.inputPtr = ciphertext; // previously encrypted data
        DecryptJob.jobPrimitiveInputOutput.inputLength = ciphertext_len;
        
        DecryptJob.jobPrimitiveInputOutput.secondaryInputPtr = additionalData;
        DecryptJob.jobPrimitiveInputOutput.secondaryInputLength = aadLength;
        
        DecryptJob.jobPrimitiveInputOutput.tertiaryInputPtr = tag;
        DecryptJob.jobPrimitiveInputOutput.tertiaryInputLength = tag_len;
        
        DecryptJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
        DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLength;
        DecryptJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;

        DecryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
        
        DecryptJob.jobPrimitiveInfo = &aeaddecryptJob;
        DecryptJob.jobPrimitiveInfo->crylfKeyId = 4;
        DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
        
        
        // Process decryption job
        CryIf_ProcessJob(0, &DecryptJob);
        
        printf("\n[DECRYPTION] Decrypted Output:\n");
        output1 = DecryptJob.jobPrimitiveInputOutput.outputPtr;
        for (int i = 0; i < *(DecryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
            printf("%02x ", output1[i]);
        }
        printf("\n");
        if (DecryptJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_AEADDECRYPT) {
            if (*(DecryptJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
                printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic2\n");
            } else {
                printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
            }
        }
    }
    printf("============================================================================\n");
    printf("============================================================================\n");
    printf("============================================================================\n");
    printf("============================================================================\n");

    {
        // Sample input data
        uint8_t data[] = {
            0x08, 0x00, 0x0F, 0x10, 0x11, 0x12,
            0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E,
            0x1F, 0x20, 0x21, 0x22, 0x23, 0x24,
            0x25, 0x26, 0x27, 0x28, 0x29, 0x2A,
            0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
            0x31, 0x32, 0x33, 0x34, 0x00, 0x04
        };
        uint32_t dataLength = sizeof(data);
        
        // Output buffer for MAC
        uint8_t macBuffer[128];
        uint32 macLength = sizeof(macBuffer);
        
        // Job ID (in a real system, this would be from a configuration)
        uint32_t jobId = 1;
        
        // Call MAC Generate API
        Std_ReturnType result = Csm_MacGenerate(
                                                jobId,                      // Job ID
                                                CRYPTO_OPERATIONMODE_SINGLECALL,  // Operation Mode
                                                data,                       // Input data pointer
                                                dataLength,                 // Input data length
                                                macBuffer,                  // Output MAC buffer
                                                &macLength                  // Output MAC length
                                                );
        
        // Check result
        if(result == E_OK)
        {
            printf("MAC Generation Successful!\n");
            printf("MAC Length: %d\n", macLength);
            
            // Print MAC
            printf("MAC Value: ");
            for(uint32_t i = 0; i < macLength; i++)
            {
                printf("%02X ", macBuffer[i]);
            }
            printf("\n");
        }
        else
        {
            printf("MAC Generation Failed!\n");
        }
    }
        //                printf("\n\nreached here1667\n\n");
        // while(1);
//    // Output buffers
//    uint8 encryptedOutput[AEAD_MAX_SIZE];
//    uint32 encryptedLen = sizeof(encryptedOutput);
//
//    uint8 decryptedOutput[AEAD_MAX_SIZE];
//    uint32 decryptedLen = sizeof(decryptedOutput);
//    
//    printf("AEAD Encrypt/Decrypt Demo with 20 Bytes AAD\n");
//
//        // Encrypt
//        Std_ReturnType encResult = EncryptAeadFromMemoryBuffered(
//            x, sizeof(x),
//            additionalData, sizeof(additionalData),
//            encryptedOutput, &encryptedLen
//        );
//
//        if (encResult == E_OK) {
//            printf("Encrypted (%lu bytes):\n", encryptedLen);
//            for (uint32 i = 0; i < encryptedLen; ++i) {
//                printf("%02X ", encryptedOutput[i]);
//                if ((i + 1) % 16 == 0) printf("\n");
//            }
//        } else {
//            printf("Encryption failed.\n");
//            return 1;
//        }
//
//        // Decrypt
//        Std_ReturnType decResult = DecryptAeadFromMemoryBuffered(
//            encryptedOutput, encryptedLen,
//            additionalData, sizeof(additionalData),
//            decryptedOutput, &decryptedLen
//        );
//
//        if (decResult == E_OK) {
//            printf("\nDecrypted (%lu bytes):\n", decryptedLen);
//            for (uint32 i = 0; i < decryptedLen; ++i) {
//                printf("%02X ", decryptedOutput[i]);
//                if ((i + 1) % 16 == 0) printf("\n");
//            }
//        } else {
//            printf("Decryption failed. Integrity check failed!\n");
//            return 1;
//        }
while(1);
}
#endif 

/* Ahmed Gamal */
#define AhmedGamal
#ifdef AhmedGamal

int main(){
    Crypto_Init(&Crypto_PBConfig);
    CryIf_Init(&CryIf_PBConfig);
    Csm_Init(&Csm_pbcfg);

    uint32_t cryptoKeyId = 1; 
    uint32 targetCryptoKeyId = 2;
    Csm_KeySetValid(cryptoKeyId);
    Csm_KeySetValid(targetCryptoKeyId);
  
    uint8_t derivation[32] = {
        0x01, 0x49, 0x45, 0x45,
        0x45, 0x38, 0x30, 0x32,
        0x31, 0x20, 0x49, 0x43,
        0x4B, 0x00, 0x96, 0x43,
        0x7A, 0x93, 0xCC, 0xF1,
        0x0D, 0x9D, 0xFE, 0x34,
        0x78, 0x46, 0xCC, 0xE5,
        0x2C, 0x7D, 0x00, 0x80
    };

    uint8_t testkeyDerive[16] = {
        0x13, 0x5B, 0xD7, 0x58,
        0xB0, 0xEE, 0x5C, 0x11,
        0xC5, 0x5F, 0xF6, 0xAB,
        0x19, 0xFD, 0xB1, 0x99
    };

    Std_ReturnType ret=1;
    if (Csm_KeyElementSet(cryptoKeyId,CryptoKeyElementDataIndex, testkeyDerive, sizeof(testkeyDerive)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 3.\n");
    }
    if (Csm_KeyElementSet(targetCryptoKeyId, CryptoKeyElementMKAFrameIndex, derivation, sizeof(derivation)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 3.\n");
    }
    Crypto_DebugPrintRamBlocks();
    Csm_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
    Crypto_DebugPrintRamBlocks();
    Csm_KeyElementSet(CRYPTO_KEY_CAK_ID,CryptoKeyElementDataIndex,testkeyDerive,sizeof(testkeyDerive));
    Csm_KeyElementSet(CRYPTO_KEY_SAK_ID,CryptoKeyElementMKAFrameIndex,derivation,sizeof(derivation));
    Csm_KeyDerive(CRYPTO_KEY_CAK_ID,CRYPTO_KEY_SAK_ID);
    Csm_KeyElementGet(CRYPTO_KEY_SAK_ID,CryptoKeyElementDataIndex,derivation,sizeof(derivation));
    while(1);
}
#endif
/*copykeypartial_example main*/
// int main()
// {
//     // Crypto_JobType macVerifyJob;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;
//     // // uint8_t data[] = {
//     // //     0xbc, 0x4f, 0x08, // Original data
//     // //     0xed, 0x58, 0x36, 0x67, 0xf3, 0x0e, 0x08, 0xc9, 0xa9, 0xe6, 0x7f, 0x7c, 0x77
//     // // };
//     // // Initialize your data, MAC, and result variables (example values)
//     // uint8_t data[] = {
//     //     0x01, 0x02, 0x03, // Original data
//     //     0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
//     // };

//     // uint32 dataLength = sizeof(data);
//     // printf("%d",dataLength);
//     // // MAC array (16 bytes)
//     // uint8_t mac[] = {
//     //     0xb8, 0xfb , 0x4b , 0x0f , 0x2a , 0xd0 , 0x25 , 0xbc , 0xe4 , 0x6b , 0x67 , 0x62 , 0x9f , 0x1b , 0xed , 0x9f 
//     // }; 
//     // // Your actual MAC value
//     // uint32 macLength = sizeof(mac);
//     // Crypto_VerifyResultType verifyResult;
    

//     // macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;
    
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

//     // macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
//     // macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    
    
//     // macVerifyJob.jobPrimitiveInfo = &verifyJob ;
   
//     // macVerifyJob.jobPrimitiveInputOutput.mode=CRYPTO_OPERATIONMODE_SINGLECALL;
//     // // Initialize Crypto module with configuration
//     // Crypto_Init(&Crypto_PBConfig);
//     // macVerifyJob.cryptoKeyId = 0; // Use your actual key ID
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // // Process the job
//     // Crypto_ProcessJob(0, &macVerifyJob);
//     // uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
//     // // Check verification result
    
//     // // if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACGENERATE)
//     // // {
//     // printf("\nOutput:");
//     // for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }

//     // if(macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY)
//     // {
//     //     if(*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
//     //         printf("\nMAC verification succeeded - Message is authentic\n");
//     //     } else {
//     //         printf("\nMAC verification failed - Potential tampering detected!\n");
//     //     }
//     // }
 

/*key_generation_example (SAK)*/
// int main()
// {
//     Crypto_Init(&Crypto_PBConfig);
//     uint32_t cryptoKeyId = 0;  // In a real system, this would be used to identify the key
//         const uint8_t seedData[] = {0x12, 0x34, 0x56, 0x78};  // Example seed
//         uint32_t seedLength = sizeof(seedData);

//         Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);

//         if (result == E_OK) {
//             printf("Random number generator seeded successfully.\n");
//            Crypto_KeySetValid(0);
//             Crypto_KeyGenerate(0);

//         } else {
//             printf("Failed to seed the random number generator.\n");
//         }
//         CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[cryptoKeyId];
//         Crypto_PrintHex(ram->keyElementData[0], ram->keyElementSize[0]);
//         while (1);
// }
// //main code
// int main(void)
// {
    
 
//      // Initialize Crypto module with configuration
//      Crypto_Init(&Crypto_PBConfig);

      // Crypto_KeySetValid(0);
    // for (int i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
    //     Crypto_RamKeyBlocks[0].keyElementSize[i] = 4;  // 4-byte key element
    //     for (int j = 0; j < 4; j++) {
    //         Crypto_RamKeyBlocks[0].keyElementData[i][j] = (uint8)((i + 1) * 10 + j); // e.g., 10 11 12 13, 20 21 22 23 ...
    //     }
    // }

    // Setup target key (ID = 1)
       // Crypto_KeySetValid(1);
    /***********************************  Crypto_KeyElementIds Test    ***************************/
    // uint32 cryptoKeyId = 0;
    // uint32 keyElementIds[CRYPTO_KEY_ELEMENT_ARRAY_SIZE];  // buffer to store results
    // uint32 bufferLength = CRYPTO_KEY_ELEMENT_ARRAY_SIZE;  // max number of elements to find

    // Prepare key
    // Crypto_KeySetValid(cryptoKeyId);


    // // Call the function
    // Std_ReturnType ret = Crypto_KeyElementIdsGet(cryptoKeyId, keyElementIds, &bufferLength);

    // // Print results
    // printf("Return code: %d\n", ret);
    // printf("Found %u valid key element IDs:\n", bufferLength);
    // for (uint32 i = 0; i < bufferLength; i++) {
    //     printf(" - ID: %u\n", keyElementIds[i]);
    // }


    /***********************************  Crypto_KeyCopy Test    ***************************/

    // if (Crypto_KeyElementSet(1, 1, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
    // for (int i = 0; i < CRYPTO_KEY_ELEMENT_ARRAY_SIZE; i++) {
    //     Crypto_RamKeyBlocks[1].keyElementSize[i] = 4; // must be ≥ source size
    //     memset(Crypto_RamKeyBlocks[1].keyElementData[i], 0xAA, 4); // Fill with dummy data
    // }

    // Print before copy
    // PrintKeyData("Before Copy - Source Key (ID 0):", 0);
    // PrintKeyData("Before Copy - Target Key (ID 1):", 1);

    // // Call the copy function
    // Std_ReturnType ret = Crypto_KeyCopy(0, 1);
    // printf("Copy Result: %d\n\n", ret);

    // // Print after copy
    // PrintKeyData("After Copy - Target Key (ID 1):", 1);

    /***********************************  Crypto_KeyElementCopyPartial Test    ***************************/
//     // Setup source key (index 0)
//          printf("setkey0 valid\n");

//     Crypto_KeySetValid(0);
//              printf("key 0 is valid\n");

//     Crypto_RamKeyBlocks[0].keyElementSize[0]=10;// size of first element
//     for (int i = 0; i < 10; i++) {
//         Crypto_RamKeyBlocks[0].keyElementData[0][i] = (uint8)(i + 1); // fill with 1..10
//     }

//     // Setup target key (index 1)
//              printf("setkey3 valid\n");

//     Crypto_KeySetValid(1);
//              printf("key3 is valid\n");

//     Crypto_RamKeyBlocks[1].keyElementSize[0] = 10; // size of first element
//     //memset(Crypto_RamKeyBlocks[3].keyElementData[0], 0, 10); // clear target data

//              printf("calling copy partial\n");
//  printf("Before copy:\n");
//     printf("Source key data: ");
//     for (int i = 0; i < 10; i++) {
//         printf("%d ", Crypto_RamKeyBlocks[0].keyElementData[0][i]);
//     }
//     printf("\n");

//     printf("Target key data: ");
//     for (int i = 0; i < 10; i++) {
//         printf("%d ", Crypto_RamKeyBlocks[1].keyElementData[0][i]);
//     }
//     printf("\n");


    // Call your copy function: copy 5 bytes from source offset 2 to target offset 0
    // Std_ReturnType ret = Crypto_KeyElementCopyPartial(
    //     0,  // source key index
    //     0,  // source element id
    //     2,  // source offset
    //     0,  // target offset
    //     5,  // length to copy
    //     3,  // target key index
    //     0   // target element id
    // );

    // Std_ReturnType ret= Crypto_KeyElementCopy(0,0,1,0);
    //          printf("copy done\n");


    // printf("Copy result: %d\n", ret);
    // printf("Target key data after copy: ");
    // for (int i = 0; i < 10; i++) {
    //     printf("%d ", Crypto_RamKeyBlocks[1].keyElementData[0][i]);
    // }
    // printf("\n");



//  uint32 ids[5];
//     uint32 len = 5;

// //     printf("--------------Testing Crypto_KeyElementIdsGet--------------");

// //     if (Crypto_KeyElementIdsGet(0, ids, &len) == E_OK) {
// //     printf("Found %u key elements:\n", len);
// //     for (uint32 i = 0; i < len; i++) {
// //     printf(" - ID %u\n", ids[i]);
// //     }
// //     } else {
// //     printf("Failed to get key element IDs.\n");
// //     }
    
    
// //     uint8 y[]="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";

    
// //     uint8 x[300]= { [0 ... 300-1] = 0xFF };
    
    
    
    
    
    

// //     if (GenerateMacFromMemory(x,300) == E_OK) {
// //             printf("MAC generated successfully.\nMAC (hex): ");
// //             for (uint32 i = 0; i < macOutputLength; ++i) {
// //                 printf("%02X", macOutput[i]);
// //             }
// //             printf("\n");
// //         } else {
// //             printf("MAC generation failed.\n");
// //         }
// //     uint8_t mac1[] = {
// //         0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
// //     };
// //     VerifyMacFromMemoryBuffered(x,300, macOutput, macOutputLength);

    
    
    
    
    
//      // Initialize your data, MAC, and result variables (example values)


//      // data[0]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[1]=(*uint8)(mpdu & 0x00000000ff00)
//      // data[2]=(*uint8)(mpdu & 0x000000ff0000)
//      // data[3]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[4]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[5]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[6]=(*uint8)(mpdu & 0x0000000000ff)
//      // data[0]=(*uint8)(mpdu & 0x0000000000ff)


 
//     //  uint32 dataLength = sizeof(data);
//     //  printf("%d",dataLength);
//     //  // MAC array (16 bytes)
//     //  uint8_t mac[] = {
//     //      0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
//     //  };
//     //  // f2f91fdb018a9a53983058f000a4aeb0
//     //  // 8a224a6f583667f30e08c9a9e67f7c77
//     //  // Your actual MAC value
//     //  uint32 macLength = sizeof(mac);
//     //  Crypto_VerifyResultType verifyResult;
    
//     //  // Assign pointers to your data and MAC

    
     
     // Initialize Crypto module with configuration
     //Crypto_Init(&Crypto_PBConfig);
    

//     // // ============================================================================
//     // // Step 1: MAC Verification
//     // // ============================================================================

//     // Crypto_JobType macVerifyJob;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
//     // macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

//     // macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
//     // macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
//     // macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // macVerifyJob.jobPrimitiveInfo = &verifyJob;
//     // macVerifyJob.cryptoKeyId = 0;
//     // macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // // Process MAC verify job
//     // Crypto_KeySetValid(0);

//     // Crypto_ProcessJob(0, &macVerifyJob);

//     // printf("\n[MAC VERIFY] Output:\n");
//     // uint8* output1 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }

//     // if (macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
//     //     if (*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
//     //         printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
//     //     } else {
//     //         printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
//     //     }
//     // }

    // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================
    // uint8_t data[] = {
    //     0x08,0x00,0x0F,0x10,0x11,0x12,
    //     0x13,0x14,0x15,0x16,0x17,0x18,
    //     0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    //     0x1F,0x20,0x21,0x22,0x23,0x24,
    //     0x25,0x26,0x27,0x28,0x29,0x2A,
    //     0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
    //     0x31,0x32,0x33,0x34,0x00,0x04
    //     };
    // const uint8* dataPtr = data;
    // uint32 dataLength = sizeof(data);
    // //  const uint8* macPtr = mac;
    // // uint32 outputLenght = 128;
    // uint8 output[128] ;
    // uint32 outputLenght = 128;
    // // uint32 outputLenght = sizeof(output);
    // printf("\n%d\n",outputLenght);
    // Crypto_JobType GenerateJob;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

    // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

    // GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
    // printf("\n%d\n",outputLenght);
    // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
    // // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
    // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    // if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
    //     printf("KeyElement 0 written successfully.\n");
    // } else {
    //     printf("Failed to write KeyElement 0.\n");
    // }
    // GenerateJob.cryptoKeyId = 0;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    // Crypto_KeySetValid(0);

    // // Process MAC generate job
    // Crypto_ProcessJob(0, &GenerateJob);

    // printf("\n[MAC GENERATE] Output:\n");
    // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
    //     printf("%02x ", output1[i]);
    // }
    // printf("\n");
     // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================
    
    
    // uint8_t datamac[] = {
    //     0x08,0x00,0x0F,0x10,0x11,0x12,
    //                            0x13,0x14,0x15,0x16,0x17,0x18,
    //                            0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
    //                            0x1F,0x20,0x21,0x22,0x23,0x24,
    //                            0x25,0x26,0x27,0x28,0x29,0x2A,
    //                            0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
    //                            0x31,0x32,0x33,0x34,0x00,0x04
    // };
    // uint32 dataLengthmac = sizeof(datamac);
    // uint8 outbuffer[128];
    // uint32 outdataLengthmac = sizeof(outbuffer);

    // const uint8* dataPtrmac = datamac;

    // Crypto_JobType GenerateJob;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;
    
    // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtrmac;
    // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLengthmac;
    
    // GenerateJob.jobPrimitiveInputOutput.outputPtr = outbuffer;
    // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outdataLengthmac;
    
    // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;
    
    // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    // GenerateJob.cryptoKeyId = 0;
    // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    // Crypto_KeySetValid(0);
    
    // // Process MAC generate job
    // Crypto_ProcessJob(0, &GenerateJob);
    
    // printf("\n[MAC GENERATE] Output:\n");
    // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
    //     printf("%02x ", output1[i]);
    // }
    // printf("\n");

//     // // ============================================================================
//     // // Step 3: Encryption
//     // // ============================================================================

//     // Crypto_JobType EncryptJob;
//     // EncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // EncryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // EncryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // EncryptJob.jobPrimitiveInputOutput.outputPtr = output;
//     // EncryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // EncryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // EncryptJob.jobPrimitiveInfo = &encryptJob;
//     // EncryptJob.cryptoKeyId = 0;
//     // EncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // Crypto_KeySetValid(0);

//     // // Process encryption job
//     // Crypto_ProcessJob(0, &EncryptJob);

//     // printf("\n[ENCRYPTION] Encrypted Output:\n");
//     // output1 = EncryptJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(EncryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }
//     // printf("\n");

//     // // ============================================================================
//     // // Step 4: Decryption
//     // // ============================================================================

//     // Crypto_JobType DecryptJob;
//     // DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // DecryptJob.jobPrimitiveInputOutput.inputPtr = output1; // previously encrypted data
//     // DecryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // DecryptJob.jobPrimitiveInputOutput.outputPtr = output;
//     // DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

//     // DecryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // DecryptJob.jobPrimitiveInfo = &decryptJob;
//     // DecryptJob.cryptoKeyId = 0;
//     // DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

//     // Crypto_KeySetValid(0);

//     // // Process decryption job
//     // Crypto_ProcessJob(0, &DecryptJob);

//     // printf("\n[DECRYPTION] Decrypted Output:\n");
//     // output1 = DecryptJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(DecryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }
//     // printf("\n");

//     // // ============================================================================



    // uint8_t out1[32], out2[32];
    // uint8_t outputBuffer1[32];
    // uint8_t outputBuffer2[32];
    // uint32 len1 = sizeof(outputBuffer1);
    // uint32 len2 = sizeof(outputBuffer2);
    
    // Crypto_DebugPrintRamBlocks();

//     // printf("\n=== Reading Key Elements 1===\n");

//     // if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
//     //         printHex("KeyElement 0 read: ", outputBuffer1, len1);
//     //     } else {
//     //         printf("Failed to read KeyElement 0.\n");
//     //     }

//     //     if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
//     //         printHex("KeyElement 1 read: ", outputBuffer2, len2);
//     //     } else {
//     //         printf("Failed to read KeyElement 1.\n");
//     //     }
//     // printf("=== Writing Key Elements ===\n");

        // if (Crypto_KeyElementSet(0, 0, testKey1, sizeof(testKey1)) == E_OK) {
        //     printf("KeyElement 0 written successfully.\n");
        // } else {
        //     printf("Failed to write KeyElement 0.\n");
        // }

//     //     if (Crypto_KeyElementSet(0, 1, testKey2, sizeof(testKey2)) == E_OK) {
//     //         printf("KeyElement 1 written successfully.\n");
//     //     } else {
//     //         printf("Failed to write KeyElement 1.\n");
//     //     }

//     // printf("\n=== Reading Key Elements 2===\n");

    // if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
    //         printHex("KeyElement 0 read: ", outputBuffer1, len1);
    //     } else {
    //         printf("Failed to read KeyElement 0.\n");
    //     }

//     //     if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
//     //         printHex("KeyElement 1 read: ", outputBuffer2, len2);
//     //     } else {
//     //         printf("Failed to read KeyElement 1.\n");
//     //     }

//     // /* 2) Mark each key VALID, then read back – should succeed */
//     //     printf("\n=== Validating Keys & Reading ===\n");
//     //     if (Crypto_KeySetValid(0) == E_OK) {
//     //         printf("KeySetValid(0): OK\n");
//     //         if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
//     //             printHex("  Read key0 el0: ", out1, len1);
//     //         else
//     //             printf("  Read key0 el0 FAILED\n");
//     //     } else {
//     //         printf("KeySetValid(0): FAILED\n");
//     //     }
//     // printf("\n=== Validating Keys & Reading ===\n");
//     // if (Crypto_KeySetValid(1) == E_OK) {
//     //     printf("KeySetValid(0): OK\n");
//     //     if (Crypto_KeyElementGet(1, 0, out1, &len1) == E_OK)
//     //         printHex("  Read key0 el0: ", out1, len1);
//     //     else
//     //         printf("  Read key0 el0 FAILED\n");
//     // } else {
//     //     printf("KeySetValid(0): FAILED\n");
//     // }
//     // Crypto_DebugPrintRamBlocks();
//     // print_flash_memory();
    



    
    
    
    
    
//     // if (Crypto_KeyElementSet(0, 0, testKey3, sizeof(testKey1)) == E_OK) {
//     //     printf("KeyElement 0 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 0.\n");
//     // }

//     // if (Crypto_KeyElementSet(0, 1, testKey3, sizeof(testKey2)) == E_OK) {
//     //     printf("KeyElement 1 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 1.\n");
//     // }
    
//     // if (Crypto_KeyElementSet(1, 0, testKey3, sizeof(testKey2)) == E_OK) {
//     //     printf("KeyElement 1 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 1.\n");
//     // }
//     // Crypto_DebugPrintRamBlocks();

//     // /* 3) Mark each key INVALID, then read back – should now fail */
//     //     printf("\n=== Invalidating Keys & Attempting Read ===\n");
//     //     if (Crypto_KeySetInvalid(0) == E_OK) {
//     //         printf("KeySetInvalid(0): OK  → read should FAIL\n");
//     //         if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
//     //             printf("  Unexpected SUCCESS on reading invalidated key0\n");
//     //         else
//     //             printf("  Read key0 correctly FAILED\n");
//     //     } else {
//     //         printf("KeySetInvalid(0): FAILED\n");
//     //     }
//     // Crypto_Init(&Crypto_PBConfig);
//     // Crypto_DebugPrintRamBlocks();
//     // print_flash_memory();
    
    
    // uint32 cryptoKeyId = 0;  // In a real system, this would be used to identify the key
    // const uint8_t seedData[] = {0x12, 0x34, 0x56, 0x78};  // Example seed
    // uint32_t seedLength = sizeof(seedData);

    // Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);
        
    // if (result == E_OK) {
    //     printf("Random number generator seeded successfully.\n");
        
    //     Crypto_KeySetValid(0);
    //     Crypto_DebugPrintRamBlocks();
    //     Crypto_KeyGenerate(0);
        
    // } else {
    //     printf("Failed to seed the random number generator.\n");
    // }
    // //     Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);
            
    // //     if (result == E_OK) {
    // //         printf("Random number generator seeded successfully.\n");
            
    // //         Crypto_KeySetValid(0);
    // //         Crypto_DebugPrintRamBlocks();
    // //         Crypto_KeyGenerate(0);
            
    // //     } else {
    // //         printf("Failed to seed the random number generator.\n");
    // //     }

    // uint8_t key_bytes[16] = { // AES-128 Key
    //     0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    //     0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    // };
    // uint32_t key_len_bytes = 512;

    // // uint8_t message_empty[] = {0x11, 0x11, 0x11, 0x11} ;// Empty message
    // // uint32_t message_empty_len =4 ;

    // uint8_t chunk_size = 128;
// // const uint8_t my_512_bytes[] = {
// //     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
// //     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
// //     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
// //     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
// //     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
// //     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
// //     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
// //     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
// //     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
// //     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
// //     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
// //     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
// //     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
// //     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
// //     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
// //     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, // End of first 256 bytes

// //     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
// //     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
// //     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
// //     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
// //     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
// //     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
// //     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
// //     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
// //     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
// //     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
// //     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
// //     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
// //     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
// //     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
// //     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
// //     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF  // End of second 256 bytes
// // };

// // const uint32_t MY_512_BYTES_LEN = sizeof(my_512_bytes); // This will now correctly be 512
// uint8_t message[] = {
//     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
//     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
//     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
//     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
//     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
//     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
//     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
//     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
//     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
//     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
//     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
//     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
//     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
//     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
//     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
//     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF, // End of first 256 bytes

//     0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
//     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
//     0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
//     0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
//     0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
//     0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,
//     0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F,
//     0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F,
//     0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
//     0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F,
//     0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
//     0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
//     0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
//     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
//     0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xEB, 0xEC, 0xED, 0xEE, 0xEF,
//     0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF
// };



//     const uint32_t message_len= sizeof(message);

//     int bytes_processed=0;





//     uint8_t expected_tag_empty[16] = { // Expected CMAC for empty message
//         0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
//         0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46
//     };


    /*// =======================================================================================
    ********************************         CMAC_TEST          ********************************
    // // ====================================================================================*/

// printf("message\n");



//     uint8 message[] = {
//     0x6B, 0xC1, 0xBE, 0xE2, 
//     0x2E, 0x40, 0x9F, 0x96,
//     0xE9, 0x3D, 0x7E, 0x11,
//     0x73, 0x93, 0x17, 0x2A,
//     0xAE, 0x2D, 0x8A, 0x57,
//     0x1E, 0x03, 0xAC, 0x9C,
//     0x9E, 0xB7, 0x6F, 0xAC,
//     0x45, 0xAF, 0x8E, 0x51,
//     0x30, 0xC8, 0x1C, 0x46,
//     0xA3, 0x5C, 0xE4, 0x11
//     };
    
//     uint8_t message_len= sizeof(message);

//     int bytes_processed=0;
     
//     uint8_t chunk_size = 128;

//     Crypto_KeySetValid(0);

// //     uint8 actual_tag[16]; // Buffer to receive generated tag
// //     uint32 actual_tag_len = sizeof(actual_tag); // Max size of output buffer
// //                 printf("calling processjobstart \n");

    // Crypto_JobType cmacJob;
    // cmacJob.jobState = CRYPTO_JOBSTATE_IDLE;
    // cmacJob.jobPrimitiveInputOutput.inputPtr = NULL;
    // cmacJob.jobPrimitiveInputOutput.inputLength = 0;
    // cmacJob.jobPrimitiveInputOutput.outputPtr = actual_tag;
    // cmacJob.jobPrimitiveInputOutput.outputLengthPtr = &actual_tag_len;
    // cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_START;
    // cmacJob.cryptoKeyId = 0;
    // cmacJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    //     printf("calling processjob111 \n");

// //     cmacJob.jobPrimitiveInfo = &AesCMACJob;

// //     printf("calling processjob \n");
// //     Crypto_ProcessJob(0,&cmacJob);
// //      uint32_t current_chunk_len;
// //     while(bytes_processed < message_len){
       
// //         if(message_len-bytes_processed >= chunk_size){
// //             current_chunk_len= chunk_size;
// //         }
// //         else {
// //              current_chunk_len= message_len-bytes_processed;
// //         }
// //         printf("bytes processed: %d\n", bytes_processed);

    // cmacJob.jobPrimitiveInputOutput.inputPtr = &message[bytes_processed] ;
    // cmacJob.jobPrimitiveInputOutput.inputLength = current_chunk_len;
    // cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_UPDATE;
    // Crypto_ProcessJob(0,&cmacJob);
    // bytes_processed += current_chunk_len;
    // }

// //     cmacJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_FINISH;

// //     Crypto_ProcessJob(0,&cmacJob);

// //     printf("CMAC tag length = %u bytes\n", actual_tag_len);

// //     printf("Generated CMAC Tag: ");
// //     for (uint32 i = 0; i < actual_tag_len; i++) {
// //     printf("%02X", actual_tag[i]); // %02X prints a byte as two hexadecimal characters, padded with a leading zero if necessary
// //     }

//     Crypto_DebugPrintRamBlocks();

//     /****************************************test key derivatoion ******************************************/
//     #define MAX_DERIVE_BUFFER 256
//     uint32_t cryptoKeyId = 0; //already defined
//     uint32 targetCryptoKeyId = 1;
    
//     // Set source key (16 bytes)
//     // CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[targetCryptoKeyId];
//    // Test configuration
//     Crypto_KdfConfig_AesCmacPrf128Type cfg = {
//     .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
//     .labelLength = 8,
//     .counter = (uint8_t[]){0x01},
//     .counterLength = 1,
//     .separator = (uint8_t[]){0x00},
//     .separatorLength = 1,
//     .context = (uint8_t[]){0x01,0x02,0x01,0x04},
//     .contextLength = 4
//     };//not constant so user should define it

//     size_t data_len = cfg.counterLength + cfg.labelLength + cfg.separatorLength + cfg.contextLength + 2; //4 for outputlength var
//     // if (data_len > MAX_DERIVE_BUFFER) {
//     //     return E_NOT_OK;  // Handle oversized data
//     // }
    
//     uint8_t data5[MAX_DERIVE_BUFFER];
//     uint8_t* p = data5;

//     // Build buffer contiguously on stack
//     memcpy(p, cfg.counter, cfg.counterLength);
//     p += cfg.counterLength;
    
//     memcpy(p, cfg.label, cfg.labelLength);
//     p += cfg.labelLength;
    
//     memcpy(p, cfg.separator, cfg.separatorLength);
//     p += cfg.separatorLength;
    
//     memcpy(p, cfg.context, cfg.contextLength);
//     p += cfg.contextLength;
    
//     // Output length in bits (big-endian, 2 bytes)
//     *p++ = 0x00;  // High byte (0 for 128 bits)
//     *p++ = 0x80;  // Low byte (128 in hex)
//     uint8_t testkeyDerive[16] = {
//         0xb5, 0x7a, 0x0b, 0x05,
//         0xf4, 0x3e, 0x96, 0x00,
//         0xc3, 0xc4, 0xd1, 0x5c,
//         0x1e, 0x3c, 0x26, 0xe8
//     };


//     if (Crypto_KeyElementSet(0, 0, testkeyDerive, sizeof(testkeyDerive)) == E_OK) {
//         printf("KeyElement 3 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 3.\n");
//     }
//     if (Crypto_KeyElementSet(1, 3, data5, sizeof(data5)) == E_OK) {
//         printf("CFG written successfully.\n");
//     } else {
//         printf("Failed to write CFG 0.\n");
//     }
//     // Execute derivation
//     Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
//     // Crypto_DebugPrintRamBlocks();
//     //keyID 1 , element 0 should now contain:
//     // b5 7a 0b 05 f4 3e 96 00 c3 c4 d1 5c 1e 3c 26 e8 
//     while (1);
// }


//  #define MAX_DERIVE_BUFFER 256
// /****************************************test key derivatoion ******************************************/
// int main(void)
// {

//     Crypto_Init(&Crypto_PBConfig);
//     uint32_t cryptoKeyId = 1; //already defined
//     uint32 targetCryptoKeyId = 2;
//     Crypto_KeySetValid(cryptoKeyId);
//     Crypto_KeySetValid(targetCryptoKeyId);
//     // Set source key (16 bytes)
//     // CryptoRamKeyType* ram = &Crypto_RamKeyBlocks[targetCryptoKeyId];
//    // Test configuration
//     Crypto_KdfConfig_AesCmacPrf128Type cfg = {
//     .label = (uint8_t[]){0x48,0x49,0x20,0x54,0x48,0x45,0x52,0x45},
//     .labelLength = 8,
//     .counter = (uint8_t[]){0x01},
//     .counterLength = 1,
//     .separator = (uint8_t[]){0x00},
//     .separatorLength = 1,
//     .context = (uint8_t[]){0x01,0x02,0x01,0x04},
//     .contextLength = 4
//     };//not constant so user should define it

//     size_t data_len = cfg.counterLength + cfg.labelLength + cfg.separatorLength + cfg.contextLength + 2; //4 for outputlength var
//     // if (data_len > MAX_DERIVE_BUFFER) {
//     //     return E_NOT_OK;  // Handle oversized data
//     // }
    
//     uint8_t data5[16];
//     uint8_t* p = data5;

//     // Build buffer contiguously on stack
//     memcpy(p, cfg.counter, cfg.counterLength);
//     p += cfg.counterLength;
    
//     memcpy(p, cfg.label, cfg.labelLength);
//     p += cfg.labelLength;
    
//     memcpy(p, cfg.separator, cfg.separatorLength);
//     p += cfg.separatorLength;
    
//     memcpy(p, cfg.context, cfg.contextLength);
//     p += cfg.contextLength;
    
//     // Output length in bits (big-endian, 2 bytes)
//     *p++ = 0x00;  // High byte (0 for 128 bits)
//     *p++ = 0x80;  // Low byte (128 in hex)
//     uint8_t derivation[32] = {
//     0x01, 0x49, 0x45, 0x45,
//     0x45, 0x38, 0x30, 0x32,
//     0x31, 0x20, 0x49, 0x43,
//     0x4B, 0x00, 0x96, 0x43,
//     0x7A, 0x93, 0xCC, 0xF1,
//     0x0D, 0x9D, 0xFE, 0x34,
//     0x78, 0x46, 0xCC, 0xE5,
//     0x2C, 0x7D, 0x00, 0x80
// };

//     uint8_t testkeyDerive[16] = {
//     0x13, 0x5B, 0xD7, 0x58,
//     0xB0, 0xEE, 0x5C, 0x11,
//     0xC5, 0x5F, 0xF6, 0xAB,
//     0x19, 0xFD, 0xB1, 0x99
// };


//     printHex("Read key0 el0: ", data5, 16);
//     Std_ReturnType ret=1;
//     if (Crypto_KeyElementSet(cryptoKeyId,CryptoKeyElementDataIndex, testkeyDerive, sizeof(testkeyDerive)) == E_OK) {
//         printf("KeyElement 0 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 3.\n");
//     }
//     if (Crypto_KeyElementSet(targetCryptoKeyId, CryptoKeyElementMKAFrameIndex, derivation, sizeof(derivation)) == E_OK) {
//         printf("KeyElement 1 written successfully.\n");
//     } else {
//         printf("Failed to write KeyElement 3.\n");
//     }
//     // ret = Crypto_KeyElementSet(targetCryptoKeyId, 1, data5, sizeof(data5));
//     // if ( ret== E_OK) {
//     //     printf("CFG written successfully.\n");
//     // } else {
//     //     printf("Failed to write CFG 0.\n");
//     // }
//     // printf("\nret is %d\n",ret);
//     // Execute derivation
//     Crypto_DebugPrintRamBlocks();
//     Crypto_KeyDerive(cryptoKeyId, targetCryptoKeyId);  // Using dummy IDs
//     Crypto_DebugPrintRamBlocks();
//     //keyID 1 , element 0 should now contain:
//     // b5 7a 0b 05 f4 3e 96 00 c3 c4 d1 5c 1e 3c 26 e8 
//     while (1);
// }

// /*MAC Generation*/
// // int main(void)
// // {
//     // // print_flash_memory();
//     // Crypto_Init(&Crypto_PBConfig);
//     // // print_flash_memory();
//     // uint8_t data[] = {
//     // 0x08,0x00,0x0F,0x10,0x11,0x12,
//     // 0x13,0x14,0x15,0x16,0x17,0x18,
//     // 0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
//     // 0x1F,0x20,0x21,0x22,0x23,0x24,
//     // 0x25,0x26,0x27,0x28,0x29,0x2A,
//     // 0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
//     // 0x31,0x32,0x33,0x34,0x00,0x04
//     // };
//     // const uint8* dataPtr = data;
//     // uint32 dataLength = sizeof(data);
//     // // //  const uint8* macPtr = mac;
//     // uint8 output[128] ;
//     // // uint32 outputLenght = 128;
//     // uint32 outputLenght = sizeof(output);
//     // // printf("\n%d\n",outputLenght);
//     // Crypto_JobType GenerateJob;
//     // GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

//     // GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
//     // GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

//     // GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
//     // printf("\n%d\n",outputLenght);
//     // GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
//     // // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
//     // GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

//     // GenerateJob.jobPrimitiveInfo = &macGenerateJob;
//     // // Crypto_DebugPrintRamBlocks();
//     // // if (Crypto_KeyElementSet(2, 0, testkey4, sizeof(testkey4)) == E_OK) {
//     // //     printf("KeyElement 0 written successfully.\n");
//     // // } else {
//     // //     printf("Failed to write KeyElement 0.\n");
//     // // }
//     // // Crypto_DebugPrintRamBlocks();
//     // if (Crypto_KeyElementSet(1, 0, testkey4, sizeof(testkey4)) == E_OK) {
//     //     printf("KeyElement 0 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 0.\n");
//     // }
   
//     // uint8_t out1[32], out2[32];
//     // // uint8_t outputBuffer1[32];
//     // // uint8_t outputBuffer2[32];
//     // uint32 len1 = sizeof(out1);
//     // // uint32 len2 = sizeof(outputBuffer2);
//     // Crypto_KeySetValid(4);
//     // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
//     // {
//     //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
//     // }
//     // else
//     // {
//     //     printf("  Read key0 correctly FAILED\n");
//     // }
//     // printHex("KeyElement 0 read: ", out1, len1);
//     // GenerateJob.cryptoKeyId = 4;
//     // GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    
//     // Crypto_DebugPrintRamBlocks();
//     // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
//     // {
//     //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
//     // }
//     // else
//     // {
//     //     printf("  Read key0 correctly FAILED\n");
//     // }
//     // printHex("KeyElement 0 read: ", out1, len1);
//     // if (Crypto_KeyElementSet(4, 1, testkey4, sizeof(testkey4)) == E_OK) {
//     //     printf("KeyElement 0 written successfully.\n");
//     // } else {
//     //     printf("Failed to write KeyElement 0.\n");
//     // }
//     // // Process MAC generate job
//     // Crypto_ProcessJob(0, &GenerateJob);
//     // if (Crypto_KeyElementGet(4, 1, out1, &len1) == E_OK)
//     // {
//     //     printf("  Unexpected SUCCESS on reading invalidated key0\n");
//     // }
//     // else
//     // {
//     //     printf("  Read key0 correctly FAILED\n");
//     // }
//     // printHex("KeyElement 0 read: ", out1, len1);
//     // printf("\n[MAC GENERATE] Output:\n");
//     // uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
//     // for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
//     //     printf("%02x ", output1[i]);
//     // }
//     // printf("\n");
//     // Crypto_KeyElementSet(1, 0, testkey4, sizeof(testkey4));//cak
//     // Crypto_KeyElementSet(2, 2, testkey4, sizeof(testkey4));//context
//     // Crypto_KeyDerive(1,2);
//     // Crypto_KeyElementGet(2,0,buffer,buffersize);
// //     while (1);
// // }

// // /*Encryption*/
// // int main(void)
// // {
// //     Crypto_Init(&Crypto_PBConfig);
// //     uint8_t data[] = {
// //     0x08,0x00,0x0F,0x10,0x11,0x12,
// //     0x13,0x14,0x15,0x16,0x17,0x18,
// //     0x19,0x1A,0x1B,0x1C,0x1D,0x1E,
// //     0x1F,0x20,0x21,0x22,0x23,0x24,
// //     0x25,0x26,0x27,0x28,0x29,0x2A,
// //     0x2B,0x2C,0x2D,0x2E,0x2F,0x30,
// //     0x31,0x32,0x33,0x34,0x00,0x04
// //     };
// //     const uint8* dataPtr = data;
// //     uint32 dataLength = sizeof(data);
// //     //  const uint8* macPtr = mac;
// //     // uint32 outputLenght = 128;
// //     uint8 output[128] ;
// //     uint32 outputLenght = 128;
// //     // uint32 outputLenght = sizeof(output);
// //     printf("\n%d\n",outputLenght);
// //     Crypto_JobType GenerateJob;
// //     GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

// //     GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
// //     GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

// //     GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
// //     printf("\n%d\n",outputLenght);
// //     GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
// //     // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
// //     GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

// //     GenerateJob.jobPrimitiveInfo = &encryptJob;
// //     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
// //         printf("KeyElement 0 written successfully.\n");
// //     } else {
// //         printf("Failed to write KeyElement 0.\n");
// //     }
// //     GenerateJob.cryptoKeyId = 0;
// //     GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
// //     Crypto_KeySetValid(0);

// //     // Process MAC generate job
// //     Crypto_ProcessJob(0, &GenerateJob);

// //     printf("\n[MAC GENERATE] Output:\n");
// //     uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
// //     for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
// //         printf("%02x ", output1[i]);
// //     }
// //     printf("\n");
// //     while (1);
// // }

// // int main()
// // {
// //     Crypto_Init(&Crypto_PBConfig);
// //     const uint8* dataPtr = frame->payload;
    
// //     uint8 output3[128] ;
// //     uint32 outputLenght3 = 128;
// //     printf("\n%d\n",outputLenght3);

// //     Crypto_JobType GenerateJob;
// //     GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

// //     GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
// //     GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

// //     GenerateJob.jobPrimitiveInputOutput.outputPtr = output3;
// //     printf("\n%d\n",outputLenght3);
// //     GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght3;

// //     GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

// //     GenerateJob.jobPrimitiveInfo = &macGenerateJob;
// //     uint8_t testkey4[16] = {
// //     0x07, 0x1B, 0x11, 0x3B,
// //     0x0C, 0xA7, 0x43, 0xFE,
// //     0xCC, 0xCF, 0x3D, 0x05,
// //     0x1F, 0x73, 0x73, 0x82};

// //     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
// //         printf("KeyElement 0 written successfully.\n");
// //     } else {
// //         printf("Failed to write KeyElement 0.\n");
// //     }

// //     GenerateJob.cryptoKeyId = 0;
// //     GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

// //     Crypto_KeySetValid(0);
// //      // Process MAC generate job
// //     Crypto_ProcessJob(0, &GenerateJob);
// //     printf("Helmy rewesh \n");
// //     printf("\n[MAC GENERATE] Output:\n");
// //     uint8* output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
// //     for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
// //         printf("%02x ", output1[i]);
// //     }
// //     printf("\n");
// //     memcpy(frame->icv, output1, ICV_LENGTH); // Copy the generated MAC to the frame's ICV
// //     printf("philo ahtal \n");
// //     /*Encryption*/
// //     uint8 output[128] ;
// //     uint32 outputLenght = 128;
// //     Crypto_JobType GenerateJob2;
// //     GenerateJob2.jobState = CRYPTO_JOBSTATE_IDLE;

// //     GenerateJob2.jobPrimitiveInputOutput.inputPtr = dataPtr;
// //     GenerateJob2.jobPrimitiveInputOutput.inputLength = dataLength;

// //     GenerateJob2.jobPrimitiveInputOutput.outputPtr = output;
// //     printf("\n%d\n",outputLenght);
// //     GenerateJob2.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;
// //     // uint8 mode = job->jobPrimitiveInfo->primitiveInfo->algorithm.mode;
// //     GenerateJob2.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

// //     GenerateJob2.jobPrimitiveInfo = &encryptJob;
// //     if (Crypto_KeyElementSet(0, 0, testkey4, sizeof(testkey4)) == E_OK) {
// //         printf("KeyElement 0 written successfully.\n");
// //     } else {
// //         printf("Failed to write KeyElement 0.\n");
// //     }
// //     GenerateJob2.cryptoKeyId = 0;
// //     GenerateJob2.jobState = CRYPTO_JOBSTATE_ACTIVE;
// //     Crypto_KeySetValid(0);

// //     // Process MAC generate job
// //     Crypto_ProcessJob(0, &GenerateJob2);
// //     printf("Helmy fager \n");
// //     printf("\n[MAC GENERATE] Output:\n");
// //     uint8*output2 = GenerateJob2.jobPrimitiveInputOutput.outputPtr; 
    
// //     for (int i = 0; i < *(GenerateJob2.jobPrimitiveInputOutput.outputLengthPtr); i++) {
// //         printf("%02x ", output2[i]);
// //     }
// //     printf("\n");
// //     printf("philo shabaka \n");
// //     printf("\n");

// // /******************************************* check icv *************************************/
// //     Crypto_JobType macVerifyJob;
// //     Crypto_VerifyResultType verifyResult;
// //     uint32 outputLenght1 = sizeof(output1);
// //     uint8 output6[128] ;
// //     uint32 outputLenght6 = 128;
// //     macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

// //     macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
// //     macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

// //     macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = output1;
// //     macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = outputLenght1;

// //     macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
// //     macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

// //     macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
// //     macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

// //     macVerifyJob.jobPrimitiveInfo = &verifyJob;
// //     macVerifyJob.cryptoKeyId = 0;
// //     macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

// //     // Process MAC verify job
// //     Crypto_KeySetValid(0);

// //     Crypto_ProcessJob(0, &macVerifyJob);

// //     printf("\n[MAC VERIFY] Output:\n");
// //     uint8* output6 = macVerifyJob.jobPrimitiveInputOutput.outputPtr;
// //     for (int i = 0; i < *(macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
// //         printf("%02x ", output6[i]);
// //     }

// //     if (macVerifyJob.jobPrimitiveInfo->primitiveInfo->service == CRYPTO_MACVERIFY) {
// //         if (*(macVerifyJob.jobPrimitiveInputOutput.verifyPtr) == 0x00) {
// //             printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
// //         } else {
// //             printf("\n[MAC VERIFY] MAC verification failed - Potential tampering detected!\n");
// //         }
// //     }
// // }
