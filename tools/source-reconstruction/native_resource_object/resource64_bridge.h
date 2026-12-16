#ifndef WIN2WIN_RESOURCE64_BRIDGE_H
#define WIN2WIN_RESOURCE64_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Win2WinResource64 Win2WinResource64;
enum { WIN2WIN_RESOURCE32_IMAGE_SIZE = 16 };

/* Create copies the 16-byte guest input. The returned host handle owns its state. */
Win2WinResource64* w2w_resource64_create(const uint8_t* input, size_t size, uint32_t argument);
/* Copy the initialized guest snapshot into exactly 16 caller-owned bytes. */
int w2w_resource64_export(const Win2WinResource64* object, uint8_t* output, size_t size);
void w2w_resource64_destroy(Win2WinResource64* object);

#ifdef __cplusplus
}
#endif

#endif
