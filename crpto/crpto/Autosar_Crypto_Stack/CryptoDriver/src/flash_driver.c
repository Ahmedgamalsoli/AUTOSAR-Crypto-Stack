//
//  flash_driver.c
//  keyss_flash
//
//  Created by Ahmed Khalifa on 5/13/25.
//

/* flash_driver.c */
#include "flash_driver.h"
#include <string.h>
#include <stdio.h>
#include <stdint.h>
//#include <stm32f746xx.h>

// Simulate flash ROM as a static array.
#define SIM_FLASH_SIZE  (2048 )  //
//#define FLASH_address 0x0801E000

static uint8_t s_flash_memory[SIM_FLASH_SIZE] = { [0 ... SIM_FLASH_SIZE-1] = 0xFF };
//static uint8_t s_flash_memory[SIM_FLASH_SIZE];
//memset(s_flash_memory, 0xFF, SIM_FLASH_SIZE);

static bool    s_initialized = true;
//memset(s_flash_memory, 0xFF, SIM_FLASH_SIZE);

bool flash_init(void) {
    // On init, erase entire flash (all bytes = 0xFF)
    printf("11111Hello, World!\n");
    memset(s_flash_memory, 0xFF, SIM_FLASH_SIZE);
   //  Bootloader_Flash_Write(FLASH_address, s_flash_memory, SIM_FLASH_SIZE);
    s_initialized = true;
    return true;
}

size_t flash_size(void) {
    return SIM_FLASH_SIZE;
}

bool flash_read(size_t offset, void *out, size_t len) {
    if (!s_initialized || (offset + len) > SIM_FLASH_SIZE || out == NULL) {
        return false;
    }
    printf("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxixixxixixixixixxix\n");
    //memcpy(out, FLASH_address, len);
    // print_flash_memory();
    memcpy(out, &s_flash_memory[offset], len);
    printf("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxixixxixixixixixxix\n");

    return true;
}

bool flash_write(size_t offset, const void *data, size_t len) {
    if (!s_initialized || (offset + len) > SIM_FLASH_SIZE || data == NULL) {
        return false;
    }
    const uint8_t *src = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        uint8_t cur = s_flash_memory[offset + i];
        uint8_t new = src[i];
        // In NOR flash, bits can only go from 1 to 0 without erase
        if ((~cur & new) != 0) {
            // Attempting to set a bit from 0 to 1
            return false;
        }
        s_flash_memory[offset + i] = cur & new;
    }
  //  Bootloader_Flash_Write(FLASH_address, s_flash_memory, SIM_FLASH_SIZE);

    return true;
}

bool flash_erase(size_t offset, size_t len) {
    if (!s_initialized || (offset + len) > SIM_FLASH_SIZE) {
        return false;
    }
    memset(&s_flash_memory[offset], 0xFF, len);
    return true;
}

void print_flash_memory(void) {
    printf("Flash memory contents:\n");
    for (size_t i = 0; i < SIM_FLASH_SIZE; i++) {
        printf("%02X ", s_flash_memory[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }
    printf("\n");
}