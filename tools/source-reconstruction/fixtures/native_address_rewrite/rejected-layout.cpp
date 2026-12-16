using Word32 = unsigned int;
struct BoundaryObject {};

struct [[clang::annotate("w2w.guest-layout")]] GuestPacket {
    Word32 identifier;
    const BoundaryObject* link;
};

enum LayoutEvidence {
    packet_size = sizeof(GuestPacket),
    packet_link_offset = __builtin_offsetof(GuestPacket, link),
};
