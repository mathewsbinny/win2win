using Word32 = unsigned int;
using NativeAddress = __UINTPTR_TYPE__;

struct BoundaryObject {};

[[clang::annotate("w2w.host-address"), clang::noinline]]
static Word32 capture_host_address(const BoundaryObject* object) {
    return reinterpret_cast<Word32>(object);
}

enum WidthEvidence {
    address_word_size = sizeof(NativeAddress),
};
