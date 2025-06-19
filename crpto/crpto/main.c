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
#include "Autosar_Crypto_Stack/CryptoInterface/include/CryIf_Cfg.h"
#include "cryif.h"
#include "aes_key_wrap.h"
#include "Csm.h"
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
    job.jobPrimitiveInfo = &macGenerateJob;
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
        job.jobPrimitiveInfo = &macGenerateJob;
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
    job.jobPrimitiveInfo = &macGenerateJob;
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
    boolean verifyResult = FALSE;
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
    job.jobPrimitiveInfo = &verifyJob;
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
        job.jobPrimitiveInfo = &verifyJob;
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
    job.jobPrimitiveInfo = &verifyJob;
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
    
    macVerifyJob.jobPrimitiveInfo = &verifyJob;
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
            printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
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
        
        GenerateJob.jobPrimitiveInfo = &macGenerateJob;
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
        uint32_t *macLength = sizeof(macBuffer);
        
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
               uint32_t encryptedDataLength = sizeof(encryptedBuffer);
               uint32_t decryptedDataLength = sizeof(decryptedBuffer);
               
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
                uint32_t ciphertextLength = sizeof(ciphertextBuffer);
                uint32_t tagLength = sizeof(tagBuffer);
                
                // Prepare for cryptographic operation
                if (CryIf_KeySetValid(4) != E_OK) {
                    printf("Key validation failed!\n");
                    return 1;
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
                    return 1;
                }

                // ============================================================================
                // Step 2: AEAD Decryption
                // ============================================================================
                
                // Buffer for decrypted plaintext
                uint8_t decryptedPlaintextBuffer[1456];
                uint32_t decryptedPlaintextLength = sizeof(decryptedPlaintextBuffer);
                
                // Verification result
                Crypto_VerifyResultType verifyResult;
                
                // Prepare for cryptographic operation
                if (CryIf_KeySetValid(4) != E_OK) {
                    printf("Key validation failed!\n");
                    return 1;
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
                    return 1;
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
                printf("\n[MAC VERIFY] MAC verification succeeded - Message is authentic\n");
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
        uint32_t macLength = sizeof(macBuffer);
        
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
}

