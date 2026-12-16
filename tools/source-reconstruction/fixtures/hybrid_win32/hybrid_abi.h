#ifndef WIN2WIN_HYBRID_ABI_H
#define WIN2WIN_HYBRID_ABI_H

#if defined(W2W_HYBRID_EXPORTS)
#define W2W_API __declspec(dllexport)
#else
#define W2W_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned int w2w_word;
typedef char w2w_word_must_be_32_bits[sizeof(w2w_word) == 4 ? 1 : -1];
typedef struct w2w_context w2w_context;
typedef w2w_word (__stdcall *w2w_callback)(void* user, w2w_word checksum);

enum { W2W_PACKET_BYTES = 12 };

enum {
    W2W_OK = 0,
    W2W_BAD_ARGUMENT = 1,
    W2W_REJECTED = 2,
    W2W_FAILED = 3,
    W2W_ABI_ERROR = 4
};

/* The module owns the returned context. The caller keeps user alive until
   destroy. The callback runs synchronously and returns zero to accept. */
W2W_API w2w_context* __stdcall w2w_create(w2w_callback callback, void* user);
W2W_API void __stdcall w2w_destroy(w2w_context* context);

/* The caller owns output. Success writes W2W_PACKET_BYTES: little-endian
   32-bit encoded value and checksum, 16-bit input and 16 reserved bits.
   Failure is reported through the return value and leaves output intact. */
W2W_API w2w_word __stdcall w2w_run(w2w_context* context, w2w_word input,
                                 unsigned char* output, w2w_word size);
W2W_API w2w_word __stdcall w2w_active_work(const w2w_context* context);
W2W_API w2w_word __stdcall w2w_live_contexts(void);

#ifdef __cplusplus
}
#endif
#endif
