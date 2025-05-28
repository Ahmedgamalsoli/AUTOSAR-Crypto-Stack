//
//  flash_driver.h
//  keyss_flash
//
//  Created by Ahmed Khalifa on 5/13/25.
//

#ifndef FLASH_DRIVER_H
#define FLASH_DRIVER_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initialize the flash driver (simulated).
 * Must be called before any other flash operations.
 */
bool flash_init(void);

/**
 * Read data from flash at given offset.
 * @param offset  Byte offset into flash.
 * @param out     Destination buffer (must be at least `len` bytes).
 * @param len     Number of bytes to read.
 * @return true on success, false on out-of-bounds or uninitialized flash.
 */
bool flash_read(size_t offset, void *out, size_t len);

/**
 * Write data to flash at given offset.
 * This will only change bits from 1->0 (to simulate real NOR flash).
 * To set bits back to 1, call flash_erase().
 * @param offset  Byte offset into flash.
 * @param data    Source buffer.
 * @param len     Number of bytes to write.
 * @return true on success, false on out-of-bounds or attempt to write 0->1.
 */
bool flash_write(size_t offset, const void *data, size_t len);

/**
 * Erase a region of flash (set all bytes to 0xFF).
 * Typically flash is erased in blocks; here we allow arbitrary range.
 * @param offset  Byte offset to start erase.
 * @param len     Number of bytes to erase.
 * @return true on success, false on out-of-bounds.
 */
bool flash_erase(size_t offset, size_t len);

/**
 * Size of simulated flash in bytes.
 */
size_t flash_size(void);



void print_flash_memory(void) ;

#ifdef __cplusplus
}
#endif

#endif // FLASH_DRIVER_H
