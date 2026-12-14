#include "win2win/core.hpp"
#include "win2win/integer.hpp"
#include <algorithm>
#include <initializer_list>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#define CHECK(x) do { if(!(x))throw std::runtime_error("check failed: " #x); } while(0)
namespace {
constexpr wr::Address entry=0x401000, thunk=0x401040, iat=0x402000;
wr::Image image(const std::initializer_list<std::uint8_t>& code,std::string dll) {
    wr::Image img;
    img.base=0x400000;
    img.size=0x3000;
    img.entry=entry;
    img.sections.push_back({".text",0x1000,0x100,0x100,0x100,0x60000020u});
    img.sections.push_back({".rdata",0x2000,0x100,0x200,0x100,0x40000040u});
    img.bytes.assign(0x300,0xcc);
    std::copy(code.begin(),code.end(),img.bytes.begin()+0x100);
    const std::uint8_t stub[]={0xff,0x25,0x00,0x20,0x40,0x00};
    std::copy(std::begin(stub),std::end(stub),img.bytes.begin()+0x140);
    img.imports.push_back({std::move(dll),"_CxxThrowException",iat,{}});
    return img;
}
bool edge(const wr::Graph& graph,wr::Address from,std::optional<wr::Address> to,std::string_view kind) {
    return std::any_of(graph.edges.begin(),graph.edges.end(),[&](const wr::Edge& item){
        return item.from==from && item.to==to && item.kind==kind;
    });
}
void require(bool value,const char* message) {
    if(!value)throw std::runtime_error(message);
}
}

void check_noreturn_import_continuations() {
    const auto graph=[](const wr::Image& image){return wr::discover(image,entry,100,false);};
    const auto direct=graph(image({0xe8,0x3b,0,0,0,0xc3},"MSVCR80.dll"));
    require(direct.diagnostics.empty() && edge(direct,entry,thunk,"call_direct"),"direct throw lost its thunk");
    require(edge(direct,thunk,{},"jump_import"),"throw thunk lost its import boundary");
    require(!direct.instructions.contains(entry+5) && !edge(direct,entry,entry+5,"call_continuation"),"direct throw retained false continuation");

    const auto indirect=graph(image({0xff,0x15,0,0x20,0x40,0,0xc3},"msvcr80.dll"));
    require(indirect.diagnostics.empty() && edge(indirect,entry,{},"call_import"),"indirect throw lost its import boundary");
    require(!indirect.instructions.contains(entry+6),"indirect throw retained false continuation");

    const auto other_dll=graph(image({0xe8,0x3b,0,0,0,0xc3},"some_other.dll"));
    require(other_dll.instructions.contains(entry+5) && edge(other_dll,entry,entry+5,"call_continuation"),"foreign symbol lost its continuation");

    auto other_symbol=image({0xff,0x15,0,0x20,0x40,0,0xc3},"msvcr80.dll");
    other_symbol.imports.front().name="_other_symbol";
    require(edge(graph(other_symbol),entry,entry+6,"call_continuation"),"ordinary MSVC import lost its continuation");

    const auto independently_reached=graph(image({0x74,0x05,0xe8,0x39,0,0,0,0xc3},"msvcr80.dll"));
    require(independently_reached.instructions.contains(entry+7) &&
            edge(independently_reached,entry,entry+7,"branch_taken") &&
            !edge(independently_reached,entry+2,entry+7,"call_continuation"),"independent branch lost its target");
}

int main(){try{
    check_noreturn_import_continuations();
    wr::Cpu s;CHECK(wr::add(s,0xffffffffu,1,32)==0);CHECK((s.flags&(wr::CF|wr::ZF))==(wr::CF|wr::ZF));
    CHECK(wr::add(s,0x7fffffffu,1,32)==0x80000000u);CHECK(s.flags&wr::OF);
    CHECK(wr::sub(s,0,1,8)==255);CHECK(s.flags&wr::CF);
    CHECK(wr::sub(s,0x80000000u,1,32)==0x7fffffffu);CHECK(s.flags&wr::OF);
    s.flags|=wr::CF;CHECK(wr::incdec(s,255,8,false)==0);CHECK(s.flags&wr::CF);
    wr::set_reg(s,wr::EAX,0x12345678);wr::set_reg(s,wr::EAX,0xaa,8,8);CHECK(s.r[wr::EAX]==0x1234aa78);
    CHECK(wr::sign_extend(0x80,8)==0xffffff80u);
    wr::Memory m;m.map(0x1000,16,wr::Memory::Read|wr::Memory::Write);m.store(0x1001,0x89abcdef,32);CHECK(m.load(0x1001,32)==0x89abcdef);
    bool fault=false;try{m.store(0x100e,0xffffffff,32);}catch(const std::exception&){fault=true;}CHECK(fault);CHECK(m.load(0x100e,16)==0);
    s.r[wr::ESP]=0x1010;wr::push(s,m,0x12345678);CHECK(s.r[wr::ESP]==0x100c);CHECK(wr::pop(s,m)==0x12345678);CHECK(s.r[wr::ESP]==0x1010);
    {
        constexpr wr::U32 base=0x2000;
        constexpr auto page=wr::Memory::PAGE;
        std::array<std::uint8_t,page+4> backing{};
        m.map_external(base,std::span(backing).first(page+3),wr::Memory::Read|wr::Memory::Write);
        m.store(base+page-2,0x44332211,32);
        CHECK(backing[page-2]==0x11 && backing[page-1]==0x22 &&
            backing[page]==0x33 && backing[page+1]==0x44);
        backing[page+2]=0x55;
        CHECK(m.load(base+page+1,16)==0x5544);
        const auto rejects_memory=[&](auto operation) {
            try {operation();}
            catch(const wr::GuestFault& error) {return error.kind==wr::FaultKind::memory;}
            return false;
        };
        CHECK(rejects_memory([&]{m.store(base+page+2,0xffff,16);}));
        CHECK(backing[page+2]==0x55 && backing[page+3]==0);
        CHECK(rejects_memory([&]{m.decommit(base,page);}));
        CHECK(m.load(base+page-2,32)==0x44332211);
        m.release(base);
        CHECK(rejects_memory([&]{m.load(base,8);}));
    }
    // RCL/RCR count=9/17 is not count=0: hardware may change the undefined OF.
    // Test both directions, widths, incoming OF/CF and all encoded count bytes.
    for(unsigned width:{8u,16u,32u})for(unsigned kind:{5u,6u})
      for(unsigned count=0;count<256;++count)for(unsigned initial:{0u,wr::CF,wr::OF,wr::CF|wr::OF}) {
        wr::Cpu c;c.flags=initial|wr::ZF|2u;c.defined_flags=wr::STATUS_FLAGS;
        const auto before=c.flags;const auto value=wr::shift(c,0xa5a5a5a5u,count,width,kind);
        const auto masked=count&31u;
        CHECK(bool(c.defined_flags&wr::OF)==(masked<=1));
        CHECK((c.defined_flags&~wr::OF)==(wr::STATUS_FLAGS&~wr::OF));
        if(!masked || (width<32 && masked%(width+1)==0)) {
          CHECK(value==(0xa5a5a5a5u&wr::mask(width)));
          CHECK(c.flags==before);
        }
      }
    wr::Decoder d;std::array<std::uint8_t,5>b{0xe8,0xfb,0xff,0xff,0xff};auto i=d.decode(b,0x401000);CHECK(i && i->target==0x401000 && i->flow==wr::Flow::call);
    std::array<std::uint8_t,1>bad{0x0f};CHECK(!d.decode(bad,0x401000));
    {
        // Synthetic image testing enhanced CFG recovery:
        //  1. Switch table with 8-bit CMP + MOVZX + register copy (mov ecx, eax; jmp [ecx*4 + table])
        //  2. Subobject constructor vtable store (mov dword ptr [esi+8], vtable_va)
        wr::Image img;
        img.base=0x400000; img.size=0x3000; img.entry=0x401000; img.headers_size=0x200;
        img.sections.push_back({".text",0x1000,0x200,0x200,0x200,0x60000020u});
        img.sections.push_back({".rdata",0x2000,0x200,0x400,0x200,0x40000040u});
        img.bytes.assign(0x600,0x00);
        // .text @ 0x401000 (file 0x200):
        //   0x401000: c7 46 08 40 20 40 00   mov dword ptr [esi+8], 0x402040 (subobject vtable)
        //   0x401007: 3c 02                  cmp al, 2
        //   0x401009: 77 10                  ja 0x40101b (default)
        //   0x40100b: 0f b6 c0               movzx eax, al
        //   0x40100e: 8b c8                  mov ecx, eax
        //   0x401010: ff 24 8d 00 20 40 00   jmp dword ptr [ecx*4 + 0x402000]
        //   0x401017: 90 90 90 90
        //   0x40101b: c3                     ret (default)
        //   0x401020: c3                     ret (case 0)
        //   0x401024: c3                     ret (case 1)
        //   0x401028: c3                     ret (case 2)
        //   0x401030: c3                     ret (vtable[0])
        //   0x401034: c3                     ret (vtable[1])
        const std::uint8_t code[]={
            0xc7,0x46,0x08,0x40,0x20,0x40,0x00,
            0x3c,0x02,
            0x77,0x10,
            0x0f,0xb6,0xc0,
            0x8b,0xc8,
            0xff,0x24,0x8d,0x00,0x20,0x40,0x00
        };
        std::copy(std::begin(code),std::end(code),img.bytes.begin()+0x200);
        img.bytes[0x21b]=0xc3;
        img.bytes[0x220]=0xc3; img.bytes[0x224]=0xc3; img.bytes[0x228]=0xc3;
        img.bytes[0x230]=0xc3; img.bytes[0x234]=0xc3;
        auto put32=[&](std::size_t off,wr::U32 v){
            img.bytes[off]=v&0xff; img.bytes[off+1]=(v>>8)&0xff;
            img.bytes[off+2]=(v>>16)&0xff; img.bytes[off+3]=(v>>24)&0xff;
        };
        // Switch table @ 0x402000 (file 0x400)
        put32(0x400,0x401020); put32(0x404,0x401024); put32(0x408,0x401028);
        // Subobject vtable @ 0x402040 (file 0x440)
        put32(0x440,0x401030); put32(0x444,0x401034);
        const auto g=wr::discover(img,0x401000,1000,false,{},true);
        CHECK(g.recovered_tables.size()==1);
        CHECK(g.instructions.contains(0x401020) && g.instructions.contains(0x401024) && g.instructions.contains(0x401028));
        CHECK(g.instructions.contains(0x401030) && g.instructions.contains(0x401034));
    }
    {
        // A writable data pointer admits a callback that uses a byte-remapped switch.
        wr::Image img;
        img.base=0x400000; img.size=0x4000; img.entry=0x401000; img.headers_size=0x200;
        img.sections.push_back({".text",0x1000,0x200,0x200,0x200,0x60000020u});
        img.sections.push_back({".rdata",0x2000,0x200,0x400,0x200,0x40000040u});
        img.sections.push_back({".data",0x3000,0x200,0x600,0x200,0xc0000040u});
        img.bytes.assign(0x800,0);
        img.bytes[0x200]=0xc3; // Original entry returns.
        img.bytes[0x20f]=0xcc; // Alignment padding before the callback.
        const std::uint8_t callback[]={
            0x83,0xf8,0x02,                     // cmp eax, 2
            0x77,0x0f,                          // ja 0x401024
            0x0f,0xb6,0x80,0x0c,0x20,0x40,0x00, // movzx eax, byte [eax + 0x40200c]
            0xff,0x24,0x85,0x00,0x20,0x40,0x00  // jmp [eax * 4 + 0x402000]
        };
        std::copy(std::begin(callback),std::end(callback),img.bytes.begin()+0x210);
        img.bytes[0x224]=img.bytes[0x230]=img.bytes[0x234]=0xc3;
        const auto put32=[&](std::size_t offset,wr::U32 value) {
            for(unsigned i=0;i<4;++i)img.bytes[offset+i]=std::uint8_t(value>>(8*i));
        };
        put32(0x400,0x401030);
        put32(0x404,0x401034);
        img.bytes[0x40d]=img.bytes[0x40e]=1;
        put32(0x600,0x401010);
        const auto ordinary=wr::discover(img,img.entry,1000,false);
        CHECK(!ordinary.instructions.contains(0x401010));
        const auto graph=wr::discover(img,img.entry,1000,false,{},false,true);
        CHECK(graph.diagnostics.empty());
        CHECK(graph.recovered_tables.size()==1);
        const auto& table=graph.recovered_tables.front();
        CHECK(table.branch==0x40101c && table.guard==0x401013 && table.table==0x402000);
        CHECK((table.targets==std::vector<wr::Address>{0x401030,0x401034}));
        CHECK(graph.instructions.contains(0x401030) && graph.instructions.contains(0x401034));

        img.bytes[0x234]=0x0e; // The decoder accepts PUSH CS, but Win2Win cannot lift it.
        img.bytes[0x235]=0xc3;
        const auto rejected=wr::discover(img,img.entry,1000,false,{},false,true);
        CHECK(rejected.diagnostics.empty());
        CHECK(rejected.recovered_tables.empty());
        CHECK(!rejected.instructions.contains(0x401030) && !rejected.instructions.contains(0x401034));

        const std::uint8_t indirect_case[]={0xff,0x25,0x14,0x20,0x40,0x00};
        std::copy(std::begin(indirect_case),std::end(indirect_case),img.bytes.begin()+0x234);
        put32(0x414,0x401040);
        img.bytes[0x240]=0x0e;
        img.bytes[0x241]=0xc3;
        const auto indirect=wr::discover(img,img.entry,1000,false,{},false,true);
        CHECK(indirect.diagnostics.empty() && indirect.recovered_tables.size()==1);
        CHECK(indirect.instructions.contains(0x401034) && !indirect.instructions.contains(0x401040));
    }
    {
        // The compiler clears EDX before loading a byte remap into DL.
        // The remap begins on a boundary that the prologue scan would accept.
        wr::Image image;
        image.base=0x400000; image.size=0x3000; image.entry=0x401000; image.headers_size=0x200;
        image.sections.push_back({".text",0x1000,0x200,0x200,0x200,0x60000020u});
        image.sections.push_back({".rdata",0x2000,0x400,0x400,0x400,0x40000040u});
        image.bytes.assign(0x800,0);
        std::fill_n(image.bytes.begin()+0x200,0x200,0xcc);
        const std::uint8_t code[]{
            0x83,0xf8,0x01,                        // cmp eax,1
            0x77,0x0f,                             // ja default
            0x31,0xd2,                             // xor edx,edx
            0x8a,0x90,0x40,0x10,0x40,0x00,         // mov dl,[eax+0x401040]
            0xff,0x24,0x95,0x00,0x20,0x40,0x00,    // jmp [edx*4+0x402000]
            0xc3
        };
        std::copy(std::begin(code),std::end(code),image.bytes.begin()+0x200);
        image.bytes[0x240]=0x06;
        image.bytes[0x241]=0xc3;
        image.bytes[0x280]=image.bytes[0x290]=0xc3;
        const auto put32=[&](std::size_t offset,wr::U32 value){
            for(unsigned i=0;i<4;++i)image.bytes[offset+i]=std::uint8_t(value>>(8*i));
        };
        put32(0x400+6*4,0x401080);
        put32(0x400+0xc3*4,0x401090);
        const auto discover=[&](const std::set<wr::Address>& seeds){
            return wr::discover(image,image.entry,1000,false,seeds,false,false,false,true);
        };

        const auto recovered=discover({});
        CHECK(recovered.diagnostics.empty() && recovered.recovered_tables.size()==1);
        CHECK((recovered.recovered_tables.front().targets==std::vector<wr::Address>{0x401080,0x401090}));
        CHECK(!recovered.instructions.contains(0x401040) && !recovered.instructions.contains(0x401041));
        CHECK(recovered.instructions.contains(0x401080) && recovered.instructions.contains(0x401090));

        // An explicit code root wins when it conflicts with table storage.
        const auto explicit_code=discover({0x401040});
        CHECK(explicit_code.recovered_tables.size()==1);
        CHECK(explicit_code.instructions.contains(0x401040) && explicit_code.instructions.contains(0x401041));

        image.bytes[0x205]=image.bytes[0x206]=0x90;
        const auto unknown_upper_bits=discover({});
        CHECK(unknown_upper_bits.recovered_tables.empty());
        CHECK(unknown_upper_bits.instructions.contains(0x401040));

        // A three-byte alignment NOP lies between the remap and a pointer slot.
        image.sections.front().virtual_size=0x400;
        image.sections.front().raw_size=0x400;
        image.bytes[0x205]=0x31;
        image.bytes[0x206]=0xd2;
        image.bytes[0x209]=0x3f;
        image.bytes[0x210]=0x2c;
        image.bytes[0x211]=0x10;
        image.bytes[0x23f]=0x06;
        image.bytes[0x240]=0xc3;
        image.bytes[0x241]=0x8d;
        image.bytes[0x242]=0x49;
        image.bytes[0x243]=0x00;
        put32(0x244,0x401080);
        put32(0x538,0x401090);
        const auto records_alignment=[](const wr::Graph& graph){
            return graph.recovered_tables.size()==1 &&
                std::ranges::find(graph.recovered_tables.front().storage,
                                  std::pair<wr::Address,std::uint64_t>{0x401041,0x401044})
                    !=graph.recovered_tables.front().storage.end();
        };
        CHECK(records_alignment(discover({})));
        const auto explicit_padding=discover({0x401041});
        CHECK(records_alignment(explicit_padding));
        CHECK(explicit_padding.instructions.contains(0x401041));
        image.bytes[0x242]=0x41;
        CHECK(!records_alignment(discover({})));
    }
    {
        // Flat 4 GB virtual memory arena checks (ST + MT + protect/decommit/recommit)
        wr::Memory fm;
        CHECK(fm.enable_flat_arena() && fm.has_flat_arena());
        fm.set_single_threaded(true);
        fm.map(0x00400000, 2*wr::Memory::PAGE, wr::Memory::Read|wr::Memory::Write);
        fm.store(0x00400004, 0x11223344u, 32);
        fm.store(0x00400008, 0xaabbu, 16);
        fm.store(0x0040000a, 0xccu, 8);
        CHECK(fm.load(0x00400004, 32)==0x11223344u);
        CHECK(fm.load(0x00400008, 16)==0xaabbu);
        CHECK(fm.load(0x0040000a, 8)==0xccu);
        CHECK(*reinterpret_cast<const wr::U32*>(fm.pin_flat_arena().data()+0x00400004)==0x11223344u);
        fm.protect(0x00400000, wr::Memory::PAGE, wr::Memory::Read);
        bool write_fault=false;
        try { fm.store(0x00400004, 0x55667788u, 32); } catch(const wr::GuestFault& e) { write_fault=(e.kind==wr::FaultKind::memory); }
        CHECK(write_fault && fm.load(0x00400004, 32)==0x11223344u);
        fm.decommit(0x00400000, wr::Memory::PAGE);
        fm.commit(0x00400000, wr::Memory::PAGE, wr::Memory::Read|wr::Memory::Write);
        CHECK(fm.load(0x00400004, 32)==0u);
        fm.set_single_threaded(false);
        fm.set_multithreaded(true);
        fm.store(0x00400010, 0xdeadbeefu, 32);
        CHECK(fm.load(0x00400010, 32)==0xdeadbeefu);
        // Snapshot save & restore check
        const auto snap_path=std::filesystem::temp_directory_path()/"win2win_core_test.snap";
        fm.save_snapshot(snap_path);
        fm.store(0x00400010, 0x00000000u, 32);
        CHECK(fm.load(0x00400010, 32)==0u);
        fm.load_snapshot(snap_path);
        CHECK(fm.load(0x00400010, 32)==0xdeadbeefu);
        const auto sealed = [&] {
            std::ifstream input(snap_path, std::ios::binary);
            CHECK(input);
            return std::string(std::istreambuf_iterator<char>{input}, {});
        }();
        CHECK(sealed.starts_with("W2WSNAP2W2WSNAP1"));
        const auto write = [&](std::string_view bytes) {
            std::ofstream out(snap_path, std::ios::binary | std::ios::trunc);
            out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            CHECK(out);
        };
        const auto reject = [&](std::string_view bytes) {
            write(bytes);
            const auto epoch = fm.exec_epoch();
            bool rejected = false;
            try {
                fm.load_snapshot(snap_path);
            } catch (const std::runtime_error& error) {
                rejected = std::string_view(error.what()).find("checksum or trailer") != std::string_view::npos;
            }
            CHECK(rejected && fm.exec_epoch() == epoch);
            CHECK(fm.load(0x00400010, 32) == 0x10203040u);
        };
        fm.store(0x00400010, 0x10203040u, 32);
        auto corrupt = sealed;
        corrupt[corrupt.size() - sizeof(wr::U32) - 1] ^= 1;
        reject(corrupt);
        reject(std::string_view(sealed).substr(0, sealed.size() - 1));
        reject(sealed + 'x');
        write(std::string_view(sealed).substr(8, sealed.size() - 8 - sizeof(wr::U32)));
        fm.load_snapshot(snap_path);
        CHECK(fm.load(0x00400010, 32) == 0xdeadbeefu);
        std::filesystem::remove(snap_path);
        fm.release(0x00400000);
    }
    {
        constexpr wr::U32 base = 0x400000;
        constexpr wr::U32 partial_base = base + 3 * wr::Memory::PAGE;
        constexpr auto page = wr::Memory::PAGE;
        wr::Memory memory;
        memory.map(base, 2 * page, wr::Memory::Read | wr::Memory::Write);
        memory.store(base, 0x12345678, 32);
        memory.protect(base, page, wr::Memory::Read);
        std::array<std::uint8_t, 3> backing{0x11, 0x22, 0x33};
        memory.map_external(partial_base, backing, wr::Memory::Read);
        std::ostringstream snapshot;
        memory.save_snapshot(snapshot);
        const auto contents = snapshot.str();

        constexpr std::size_t region_count = 8;
        constexpr std::size_t first_region = region_count + 4;
        constexpr std::size_t first_page = first_region + 16;
        constexpr std::size_t second_page = first_page + 8 + page;
        constexpr std::size_t second_region = second_page + 8 + page;
        constexpr std::size_t partial_data = second_region + 16 + 8;
        CHECK(contents.size() == partial_data + page);
        CHECK(contents.substr(partial_data, 3) == "\x11\x22\x33");
        CHECK(contents.find_first_not_of('\0', partial_data + 3) == std::string::npos);

        const auto reject = [&](const std::string& malformed) {
            std::istringstream input(malformed);
            const auto epoch = memory.exec_epoch();
            bool rejected = false;
            try {
                memory.load_snapshot(input);
            } catch (const std::runtime_error&) {
                rejected = true;
            }
            CHECK(rejected && memory.exec_epoch() == epoch);
            CHECK(memory.load(base, 32) == 0x12345678);
            CHECK(memory.permissions(base) == wr::Memory::Read);
            CHECK(memory.load(partial_base + 2, 8) == 0x33);
        };
        const auto reject_word = [&](std::size_t offset, wr::U32 value) {
            auto malformed = contents;
            std::memcpy(malformed.data() + offset, &value, sizeof(value));
            reject(malformed);
        };

        reject(contents.substr(0, region_count));
        reject(contents.substr(0, contents.size() - 1));
        reject_word(region_count, 0xffffffffu);
        reject_word(first_region + 4, 0);
        reject_word(first_region + 12, 3);
        reject_word(first_page, 0x00100000);
        reject_word(second_page, 0);
        reject_word(second_region, base);
        reject_word(second_region, 0xffffffffu);

        // Process snapshots can embed this record within a larger stream.
        std::istringstream valid(contents + "trailer");
        memory.load_snapshot(valid);
        CHECK(valid.peek() == 't');
        CHECK(memory.load(base, 32) == 0x12345678);
        CHECK(memory.permissions(base) == wr::Memory::Read);
        CHECK(memory.allocation(partial_base).size == backing.size());
        CHECK(memory.load(partial_base + 2, 8) == 0x33);
    }
    {
        // PE .reloc pointer sweep in cfg.cpp
        wr::Image img;
        img.base=0x400000; img.size=0x4000; img.entry=0x401000; img.headers_size=0x200;
        img.sections.push_back({".text",0x1000,0x200,0x200,0x200,0x60000020u});
        img.sections.push_back({".rdata",0x2000,0x200,0x400,0x200,0x40000040u});
        img.sections.push_back({".reloc",0x3000,0x200,0x600,0x200,0x42000040u});
        img.directories[5]={0x3000, 12};
        img.bytes.assign(0x800, 0x00);
        img.bytes[0x200]=0xc3; // entry @ 0x401000
        img.bytes[0x210]=0xc3; // reloc target 0 @ 0x401010
        img.bytes[0x220]=0xc3; // reloc target 1 @ 0x401020
        auto put32=[&](std::size_t off,wr::U32 v){
            img.bytes[off]=v&0xff; img.bytes[off+1]=(v>>8)&0xff;
            img.bytes[off+2]=(v>>16)&0xff; img.bytes[off+3]=(v>>24)&0xff;
        };
        auto put16=[&](std::size_t off,std::uint16_t v){
            img.bytes[off]=v&0xff; img.bytes[off+1]=(v>>8)&0xff;
        };
        // .rdata @ 0x402000 (file 0x400): two code pointers
        put32(0x400, 0x401010); put32(0x404, 0x401020);
        // .reloc block @ 0x403000 (file 0x600): page_rva=0x2000, size=12, HIGHLOW(3) at +0x000 and +0x004
        put32(0x600, 0x2000); put32(0x604, 12);
        put16(0x608, (3u<<12)|0x000u); put16(0x60a, (3u<<12)|0x004u);
        const auto g=wr::discover(img,0x401000,1000,true,{},false);
        CHECK(g.instructions.contains(0x401010) && g.instructions.contains(0x401020));
    }
    std::cout<<"core checks passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
