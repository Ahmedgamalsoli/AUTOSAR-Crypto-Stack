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
void printHex(const char* label, const uint8_t* data, uint32_t length) {
    printf("%s", label);
    for (uint32_t i = 0; i < length; i++) {
        printf("%02X ", data[i]);
    }
    printf("\n");
}





#define CHUNK_SIZE 128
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
    uint32 outbuffer_size;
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
    uint32 outbuffer_size;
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

    return (result == E_OK && verifyResult) ? E_OK : E_NOT_OK;
}



//main code
int main(void)
{
    // Initialize Crypto module with configuration
    Crypto_Init(&Crypto_PBConfig);

    
    uint8 y[]="FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";

    
    uint8 x[300]= { [0 ... 300-1] = 0xFF };
    
    
    
    
    
    

    if (GenerateMacFromMemory(x,300) == E_OK) {
            printf("MAC generated successfully.\nMAC (hex): ");
            for (uint32 i = 0; i < macOutputLength; ++i) {
                printf("%02X", macOutput[i]);
            }
            printf("\n");
        } else {
            printf("MAC generation failed.\n");
        }
    uint8_t mac1[] = {
        0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
    };
    VerifyMacFromMemoryBuffered(x,300, macOutput, macOutputLength);

    
    
    
    
    
     // Initialize your data, MAC, and result variables (example values)
     uint8_t data[] = {
         0x37, 0x6f, 0x41, // Original data
         0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
     };

     // data[0]=(*uint8)(mpdu & 0x0000000000ff)
     // data[1]=(*uint8)(mpdu & 0x00000000ff00)
     // data[2]=(*uint8)(mpdu & 0x000000ff0000)
     // data[3]=(*uint8)(mpdu & 0x0000000000ff)
     // data[4]=(*uint8)(mpdu & 0x0000000000ff)
     // data[5]=(*uint8)(mpdu & 0x0000000000ff)
     // data[6]=(*uint8)(mpdu & 0x0000000000ff)
     // data[0]=(*uint8)(mpdu & 0x0000000000ff)


 
     uint32 dataLength = sizeof(data);
     printf("%d",dataLength);
     // MAC array (16 bytes)
     uint8_t mac[] = {
         0xf2, 0xf9 , 0x1f , 0xdb , 0x01 , 0x8a , 0x9a , 0x53 , 0x98 , 0x30 , 0x58 , 0xf0 , 0x00 , 0xa4 , 0xae , 0xb0
     };
     // f2f91fdb018a9a53983058f000a4aeb0
     // 8a224a6f583667f30e08c9a9e67f7c77
     // Your actual MAC value
     uint32 macLength = sizeof(mac);
     Crypto_VerifyResultType verifyResult;
    
     // Assign pointers to your data and MAC
     const uint8* dataPtr = data;
     const uint8* macPtr = mac;
     uint32 outputLenght = 16;
     uint8 output[16] ;
    
     
     // Initialize Crypto module with configuration
     Crypto_Init(&Crypto_PBConfig);
    

    // ============================================================================
    // Step 1: MAC Verification
    // ============================================================================

    Crypto_JobType macVerifyJob;
    macVerifyJob.jobState = CRYPTO_JOBSTATE_IDLE;

    macVerifyJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    macVerifyJob.jobPrimitiveInputOutput.inputLength = dataLength;

    macVerifyJob.jobPrimitiveInputOutput.secondaryInputPtr = macPtr;
    macVerifyJob.jobPrimitiveInputOutput.secondaryInputLength = macLength;

    macVerifyJob.jobPrimitiveInputOutput.outputPtr = output;
    macVerifyJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

    macVerifyJob.jobPrimitiveInputOutput.verifyPtr = &verifyResult;
    macVerifyJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    macVerifyJob.jobPrimitiveInfo = &verifyJob;
    macVerifyJob.cryptoKeyId = 0;
    macVerifyJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

    // Process MAC verify job
    Crypto_KeySetValid(0);

    Crypto_ProcessJob(0, &macVerifyJob);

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

    // ============================================================================
    // Step 2: MAC Generation
    // ============================================================================

    Crypto_JobType GenerateJob;
    GenerateJob.jobState = CRYPTO_JOBSTATE_IDLE;

    GenerateJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    GenerateJob.jobPrimitiveInputOutput.inputLength = dataLength;

    GenerateJob.jobPrimitiveInputOutput.outputPtr = output;
    GenerateJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

    GenerateJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    GenerateJob.jobPrimitiveInfo = &macGenerateJob;
    GenerateJob.cryptoKeyId = 0;
    GenerateJob.jobState = CRYPTO_JOBSTATE_ACTIVE;
    Crypto_KeySetValid(0);

    // Process MAC generate job
    Crypto_ProcessJob(0, &GenerateJob);

    printf("\n[MAC GENERATE] Output:\n");
    output1 = GenerateJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(GenerateJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    printf("\n");

    // ============================================================================
    // Step 3: Encryption
    // ============================================================================

    Crypto_JobType EncryptJob;
    EncryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

    EncryptJob.jobPrimitiveInputOutput.inputPtr = dataPtr;
    EncryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

    EncryptJob.jobPrimitiveInputOutput.outputPtr = output;
    EncryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

    EncryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    EncryptJob.jobPrimitiveInfo = &encryptJob;
    EncryptJob.cryptoKeyId = 0;
    EncryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

    Crypto_KeySetValid(0);

    // Process encryption job
    Crypto_ProcessJob(0, &EncryptJob);

    printf("\n[ENCRYPTION] Encrypted Output:\n");
    output1 = EncryptJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(EncryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    printf("\n");

    // ============================================================================
    // Step 4: Decryption
    // ============================================================================

    Crypto_JobType DecryptJob;
    DecryptJob.jobState = CRYPTO_JOBSTATE_IDLE;

    DecryptJob.jobPrimitiveInputOutput.inputPtr = output1; // previously encrypted data
    DecryptJob.jobPrimitiveInputOutput.inputLength = dataLength;

    DecryptJob.jobPrimitiveInputOutput.outputPtr = output;
    DecryptJob.jobPrimitiveInputOutput.outputLengthPtr = &outputLenght;

    DecryptJob.jobPrimitiveInputOutput.mode = CRYPTO_OPERATIONMODE_SINGLECALL;

    DecryptJob.jobPrimitiveInfo = &decryptJob;
    DecryptJob.cryptoKeyId = 0;
    DecryptJob.jobState = CRYPTO_JOBSTATE_ACTIVE;

    Crypto_KeySetValid(0);

    // Process decryption job
    Crypto_ProcessJob(0, &DecryptJob);

    printf("\n[DECRYPTION] Decrypted Output:\n");
    output1 = DecryptJob.jobPrimitiveInputOutput.outputPtr;
    for (int i = 0; i < *(DecryptJob.jobPrimitiveInputOutput.outputLengthPtr); i++) {
        printf("%02x ", output1[i]);
    }
    printf("\n");

    // ============================================================================



    uint8_t out1[32], out2[32];
    uint8_t outputBuffer1[32];
    uint8_t outputBuffer2[32];
    uint32 len1 = sizeof(outputBuffer1);
    uint32 len2 = sizeof(outputBuffer2);
    
    Crypto_DebugPrintRamBlocks();

    printf("\n=== Reading Key Elements 1===\n");

    if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
            printHex("KeyElement 0 read: ", outputBuffer1, len1);
        } else {
            printf("Failed to read KeyElement 0.\n");
        }

        if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
            printHex("KeyElement 1 read: ", outputBuffer2, len2);
        } else {
            printf("Failed to read KeyElement 1.\n");
        }
    printf("=== Writing Key Elements ===\n");

        if (Crypto_KeyElementSet(0, 0, testKey1, sizeof(testKey1)) == E_OK) {
            printf("KeyElement 0 written successfully.\n");
        } else {
            printf("Failed to write KeyElement 0.\n");
        }

        if (Crypto_KeyElementSet(0, 1, testKey2, sizeof(testKey2)) == E_OK) {
            printf("KeyElement 1 written successfully.\n");
        } else {
            printf("Failed to write KeyElement 1.\n");
        }

    printf("\n=== Reading Key Elements 2===\n");

    if (Crypto_KeyElementGet(0, 0, outputBuffer1, &len1) == E_OK) {
            printHex("KeyElement 0 read: ", outputBuffer1, len1);
        } else {
            printf("Failed to read KeyElement 0.\n");
        }

        if (Crypto_KeyElementGet(0, 1, outputBuffer2, &len2) == E_OK) {
            printHex("KeyElement 1 read: ", outputBuffer2, len2);
        } else {
            printf("Failed to read KeyElement 1.\n");
        }

    /* 2) Mark each key VALID, then read back – should succeed */
        printf("\n=== Validating Keys & Reading ===\n");
        if (Crypto_KeySetValid(0) == E_OK) {
            printf("KeySetValid(0): OK\n");
            if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
                printHex("  Read key0 el0: ", out1, len1);
            else
                printf("  Read key0 el0 FAILED\n");
        } else {
            printf("KeySetValid(0): FAILED\n");
        }
    printf("\n=== Validating Keys & Reading ===\n");
    if (Crypto_KeySetValid(1) == E_OK) {
        printf("KeySetValid(0): OK\n");
        if (Crypto_KeyElementGet(1, 0, out1, &len1) == E_OK)
            printHex("  Read key0 el0: ", out1, len1);
        else
            printf("  Read key0 el0 FAILED\n");
    } else {
        printf("KeySetValid(0): FAILED\n");
    }
    Crypto_DebugPrintRamBlocks();
    print_flash_memory();
    
   

    
    
    
    
    
    if (Crypto_KeyElementSet(0, 0, testKey3, sizeof(testKey1)) == E_OK) {
        printf("KeyElement 0 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 0.\n");
    }

    if (Crypto_KeyElementSet(0, 1, testKey3, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    
    if (Crypto_KeyElementSet(1, 0, testKey3, sizeof(testKey2)) == E_OK) {
        printf("KeyElement 1 written successfully.\n");
    } else {
        printf("Failed to write KeyElement 1.\n");
    }
    Crypto_DebugPrintRamBlocks();

    /* 3) Mark each key INVALID, then read back – should now fail */
        printf("\n=== Invalidating Keys & Attempting Read ===\n");
        if (Crypto_KeySetInvalid(0) == E_OK) {
            printf("KeySetInvalid(0): OK  → read should FAIL\n");
            if (Crypto_KeyElementGet(0, 0, out1, &len1) == E_OK)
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

        Std_ReturnType result = Crypto_RandomSeed(cryptoKeyId, seedData, seedLength);

        if (result == E_OK) {
            printf("Random number generator seeded successfully.\n");
            Crypto_KeyGenerate(0);
            Crypto_KeySetValid(0);  
        } else {
            printf("Failed to seed the random number generator.\n");
        }
    Crypto_DebugPrintRamBlocks();

    return 0;
}

