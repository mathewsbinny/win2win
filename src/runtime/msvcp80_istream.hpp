namespace vc80_istream {
constexpr U32 streambuf_offset=0x08, ios_offset=0x50;
constexpr U32 object_bytes=0x81;
constexpr U32 get_begin=0x10, get_next=0x20, get_count=0x30, high_water=0x44;
constexpr U32 state_offset=0x58, exceptions_offset=0x5c, flags_offset=0x60;
constexpr U32 rdbuf_offset=0x78, tied_stream_offset=0x7c;
constexpr U32 eofbit=1, failbit=2;

struct Tables { U32 vbase, streambuf, ios; };

void verify_object(Process& process,U32 self,const Tables& tables) {
    auto& memory=process.memory;
    memory.check(self,object_bytes,Memory::Read);
    if(memory.load(self,32)!=tables.vbase || memory.load(self+rdbuf_offset,32)!=self+streambuf_offset)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 extraction requires a Win2Win istringstream");
    if(memory.load(self+tied_stream_offset,32))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 extraction on a tied istringstream is not implemented");
}

U32 construct(Process& process,U32 self,const Tables& tables) {
    const auto source=vc80_string::view(process,process.argument(0),1);
    const auto mode=process.argument(1);
    if(!process.argument(2))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 istringstream constructor with inherited virtual base is not implemented");
    auto& memory=process.memory;
    memory.check(self,object_bytes,Memory::Write);
    U32 storage=0,end=0;
    if(source.length) {
        storage=crt_allocate(process,source.length);
        if(!storage)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 istringstream allocation requires C++ exception delivery");
        try {
            end=crt_string_address(storage,source.length);
            memory.move_bytes(storage,source.data,source.length);
        }catch(...) {
            (void)heap_free(process,crt_heap(process),0,storage);
            throw;
        }
    }
    const bool output_enabled=(mode&2u)!=0;
    const bool at_end=(mode&4u)!=0;
    const auto write=[&](U32 offset,U32 value){memory.store(self+offset,value,32);};
    write(0,tables.vbase);
    write(4,0); // gcount
    write(streambuf_offset,tables.streambuf);
    write(0x0c,0); // streambuf locale operations are outside this bridge
    write(get_begin,storage);
    write(0x14,output_enabled?storage:0);
    write(0x18,self+get_begin);write(0x1c,self+0x14);
    write(get_next,storage);
    write(0x24,output_enabled?(at_end?end:storage):0);
    write(0x28,self+get_next);write(0x2c,self+0x24);
    write(get_count,source.length);
    write(0x34,output_enabled && !at_end?source.length:0);
    write(0x38,self+get_count);write(0x3c,self+0x34);
    write(0x40,0);
    write(high_water,end);
    write(0x48,(storage?1u:0u) | (output_enabled?0u:2u) |
        ((mode&8u)?8u:0u) | (at_end?16u:0u));
    write(ios_offset,tables.ios);
    write(0x54,0);write(state_offset,0);write(exceptions_offset,0);
    write(flags_offset,0x201); // classic decimal, skip leading whitespace
    write(0x64,6);write(0x68,0);write(0x6c,0);write(0x70,0);write(0x74,0);
    write(rdbuf_offset,self+streambuf_offset);write(tied_stream_offset,0);
    memory.store(self+0x80,' ',8);
    return self;
}

U32 destroy(Process& process,U32 self,const Tables& tables) {
    verify_object(process,self,tables);
    auto& memory=process.memory;
    memory.check(self,object_bytes,Memory::Write);
    const auto storage=memory.load(self+get_begin,32);
    if(storage && !heap_free(process,crt_heap(process),0,storage))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 istringstream does not own its CRT storage");
    memory.store(self+get_begin,0,32);
    memory.store(self+get_next,0,32);
    memory.store(self+get_count,0,32);
    memory.store(self+high_water,0,32);
    return 0;
}

bool classic_space(U32 character) {
    return character==32 || (character>=9 && character<=13);
}

unsigned digit_value(U32 character) {
    if(character>='0' && character<='9')return character-'0';
    if(character>='a' && character<='f')return character-'a'+10;
    if(character>='A' && character<='F')return character-'A'+10;
    return 16;
}

U32 extract(Process& process,U32 self,const Tables& tables,bool signed_64) {
    verify_object(process,self,tables);
    auto& memory=process.memory;
    const auto destination=process.argument(0);
    auto state=memory.load(self+state_offset,32);
    const auto flags=memory.load(self+flags_offset,32);
    const auto origin=memory.load(self+get_begin,32), end=memory.load(self+high_water,32);
    auto cursor=memory.load(self+get_next,32);
    auto remaining=memory.load(self+get_count,32);
    if(cursor<origin || end<cursor || end-cursor!=remaining || (!origin && end))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"invalid VC80 istringstream get area");
    memory.check(self+get_next,4,Memory::Write);
    memory.check(self+get_count,4,Memory::Write);
    memory.check(self+state_offset,4,Memory::Write);
    const auto read=[&]{return memory.load(cursor,8);};
    const auto advance=[&]{++cursor;--remaining;};

    if(!state) {
        if(flags&1u)while(remaining && classic_space(read()))advance();
        const bool negative=remaining && read()=='-';
        if(remaining && (negative || read()=='+'))advance();

        const auto base_flag=flags&0xe00u;
        unsigned base=base_flag==0x400 ? 8u : base_flag==0x800 ? 16u : 10u;
        bool have_digit=false;
        const bool autodetect=base_flag!=0x200 && base_flag!=0x400 && base_flag!=0x800;
        if(remaining && read()=='0') {
            have_digit=true;
            advance();
            if((autodetect || base==16) && remaining && (read()=='x' || read()=='X')) {
                advance();
                have_digit=false;
                base=16;
            } else if(autodetect)base=8;
        }
        const auto limit=signed_64?std::uint64_t(std::numeric_limits<std::int64_t>::max())+negative:
            std::uint64_t(std::numeric_limits<U32>::max());
        std::uint64_t value=0;
        bool overflow=false;
        while(remaining) {
            const auto digit=digit_value(read());
            if(digit>=base)break;
            have_digit=true;
            if(value>(limit-digit)/base) {
                value=limit;
                overflow=true;
            } else value=value*base+digit;
            advance();
        }
        if(!remaining)state|=eofbit;
        if(overflow)crt_stream_error(process,ERANGE);
        if(!have_digit || (overflow && !signed_64))state|=failbit;
        else {
            if(negative)value=std::uint64_t(0)-value;
            memory.check(destination,signed_64?8:4,Memory::Write);
            memory.store(destination,U32(value),32);
            if(signed_64)memory.store(destination+4,U32(value>>32),32);
        }
    } else state|=failbit;

    memory.store(self+get_next,cursor,32);
    memory.store(self+get_count,remaining,32);
    memory.store(self+state_offset,state,32);
    if(state&memory.load(self+exceptions_offset,32))
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"VC80 istringstream state requires C++ exception delivery");
    return self;
}

void install(Process& process) {
    constexpr auto dll="msvcp80.dll";
    constexpr auto unsupported="Win2Win::VC80IstreamUnsupportedVirtualMethod";
    process.register_api(dll,unsupported,0,[](auto& q)->U32 {
        throw GuestFault(FaultKind::unsupported,q.cpu.eip,"VC80 istringstream virtual method is not implemented");
    });
    const auto trap=process.resolve(dll,unsupported);
    std::array<std::uint8_t,96> vftable{};
    for(unsigned offset=0;offset<vftable.size();offset+=4)
        for(unsigned byte=0;byte<4;++byte)vftable[offset+byte]=std::uint8_t(trap>>(byte*8));
    constexpr std::array<std::uint8_t,8> vbtable{0,0,0,0,0x50,0,0,0};
    const Tables tables{
        process.register_data(dll,"Win2Win::VC80IstreamVbtable",vbtable),
        process.register_data(dll,"Win2Win::VC80StringbufVftable",vftable),
        process.register_data(dll,"Win2Win::VC80BasicIosVftable",vftable),
    };
    process.register_api(dll,
        "??0?$basic_istringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@1@H@Z",
        3,[tables](auto& q){return construct(q,q.cpu.r[ECX],tables);});
    process.register_api(dll,"??_D?$basic_istringstream@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEXXZ",
        0,[tables](auto& q){return destroy(q,q.cpu.r[ECX],tables);});
    process.register_api(dll,"??5?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV01@AA_J@Z",
        1,[tables](auto& q){return extract(q,q.cpu.r[ECX],tables,true);});
    process.register_api(dll,"??5?$basic_istream@DU?$char_traits@D@std@@@std@@QAEAAV01@AAI@Z",
        1,[tables](auto& q){return extract(q,q.cpu.r[ECX],tables,false);});
}
}
