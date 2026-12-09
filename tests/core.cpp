#include "win2win/core.hpp"
#include "win2win/integer.hpp"
#include <iostream>
#include <stdexcept>
#define CHECK(x) do { if(!(x))throw std::runtime_error("check failed: " #x); } while(0)
int main(){try{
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
        // Flat 4 GB virtual memory arena checks (ST + MT + protect/decommit/recommit)
        wr::Memory fm;
        CHECK(fm.enable_flat_arena() && fm.has_flat_arena() && fm.flat_base()!=nullptr);
        fm.set_single_threaded(true);
        fm.map(0x00400000, 2*wr::Memory::PAGE, wr::Memory::Read|wr::Memory::Write);
        fm.store(0x00400004, 0x11223344u, 32);
        fm.store(0x00400008, 0xaabbu, 16);
        fm.store(0x0040000a, 0xccu, 8);
        CHECK(fm.load(0x00400004, 32)==0x11223344u);
        CHECK(fm.load(0x00400008, 16)==0xaabbu);
        CHECK(fm.load(0x0040000a, 8)==0xccu);
        CHECK(*reinterpret_cast<const wr::U32*>(fm.flat_base()+0x00400004)==0x11223344u);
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
        std::filesystem::remove(snap_path);
        fm.release(0x00400000);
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
