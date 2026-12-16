using Word32 = unsigned int;
using NativeAddress = __UINTPTR_TYPE__;

struct BoundaryObject {};

[[clang::annotate("w2w.guest-word")]]
static Word32 encode_guest_word(const BoundaryObject* object) {
    return reinterpret_cast<Word32>(object);
}
