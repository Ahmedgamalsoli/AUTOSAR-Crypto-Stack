//
//  NvM_Types.h
//  keyss_flash
//
//  Created by Ahmed Khalifa on 5/13/25.
//

// NvM_Types.h
#ifndef NVM_TYPES_H
#define NVM_TYPES_H

// Define NVM_InitBlockRequestType (typically an enum)
typedef enum {
    NVM_REQ_INITIALIZE,   // Initialize the block
    NVM_REQ_ERASE,        // Erase the block
    // Add other request types as per AUTOSAR spec
} NVM_InitBlockRequestType;

// Define NVM_BlockRequestType (e.g., read/write operations)
typedef enum {
    NVM_BLOCK_READ,
    NVM_BLOCK_WRITE,
    // Add other operations as needed
} NVM_BlockRequestType;

// Define NVM_RequestResultType (operation result)
typedef enum {
    NVM_RESULT_OK,        // Operation succeeded
    NVM_RESULT_FAILED,    // Operation failed
    NVM_RESULT_PENDING    // Async operation in progress
} NVM_RequestResultType;

#endif // NVM_TYPES_H
