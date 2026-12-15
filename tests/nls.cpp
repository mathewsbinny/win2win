#include "win2win/process.hpp"
#include "win2win/nls_reference.hpp"
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif
#define CHECK(x) do{if(!(x))throw std::runtime_error("NLS check failed: " #x);}while(0)
namespace {
bool step(wr::Cpu&,wr::Memory&,std::uint64_t&){return false;}
wr::U32 call(wr::Process& p,const char* name,std::initializer_list<wr::U32> args){
    const auto sp=p.cpu.r[wr::ESP],pc=p.cpu.eip;
    for(auto i=args.end();i!=args.begin();)wr::push(p.cpu,p.memory,*--i);
    wr::push(p.cpu,p.memory,pc);p.cpu.eip=p.resolve("kernel32.dll",name);
    CHECK(p.dispatch_api());CHECK(p.cpu.r[wr::ESP]==sp && p.cpu.eip==pc);
    return p.cpu.r[wr::EAX];
}
void equal(const char* api,unsigned code,unsigned flags,unsigned actual,unsigned expected){
    if(actual!=expected)throw std::runtime_error(std::string(api)+" U+"+wr::hex(code)+
        " flags="+wr::hex(flags)+" guest="+wr::hex(actual)+" oracle="+wr::hex(expected));
}
#ifdef _WIN32
template<class Char, class Formatter>
void check_local_format(wr::Process& process, const char* api, const Char* format, Formatter formatter) {
    constexpr wr::U32 locale = 0x409;
    const std::array<std::uint16_t,8> fields{2024,3,2,5,13,7,9,0};
    const SYSTEMTIME time{fields[0],fields[1],fields[2],fields[3],fields[4],fields[5],fields[6],fields[7]};
    const auto input = process.allocate_bytes(sizeof(fields));
    process.memory.copy_in(input, {reinterpret_cast<const std::uint8_t*>(fields.data()),sizeof(fields)});
    wr::U32 picture;
    if constexpr(sizeof(Char)==1) picture=process.put_string(format);
    else picture=process.put_wstring(std::u16string(format,format+std::char_traits<Char>::length(format)));

    std::array<Char,32> expected{};
    const auto native = formatter(locale,0,&time,format,expected.data(),int(expected.size()));
    CHECK(native>1);
    const auto output = process.allocate_bytes(sizeof(expected));
    process.memory.fill(output,sizeof(expected),0xa5);
    CHECK(call(process,api,{locale,0,input,picture,0,0})==wr::U32(native));
    CHECK(call(process,api,{locale,0,input,picture,output,wr::U32(native-1)})==0 && process.last_error==122);
    for(std::size_t i=0;i<sizeof(expected);++i)CHECK(process.memory.load(output+wr::U32(i),8)==0xa5);

    CHECK(call(process,api,{locale,0,input,picture,output,wr::U32(native)})==wr::U32(native));
    const auto bytes = reinterpret_cast<const std::uint8_t*>(expected.data());
    const auto written = std::size_t(native)*sizeof(Char);
    for(std::size_t i=0;i<written;++i)CHECK(process.memory.load(output+wr::U32(i),8)==bytes[i]);
    CHECK(process.memory.load(output+wr::U32(written),8)==0xa5);
}
unsigned snapshot_differences=0;
void drift(const char* api,unsigned code,unsigned flags,unsigned current,unsigned recorded){
    if(current==recorded)return;
    ++snapshot_differences;
    if(snapshot_differences<=16)std::cout<<"NLS snapshot drift: "<<api<<" code="<<wr::hex(code)
        <<" flags="<<wr::hex(flags)<<" current="<<wr::hex(current)<<" recorded="<<wr::hex(recorded)<<'\n';
}
#endif
}
int main(){try{
    wr::Process p(step);p.memory.map(0x100000,0x10000,3);p.cpu.r[wr::ESP]=0x10f000;p.cpu.eip=0x401000;
    const wr::U32 src=0x101000,dst=0x102000,used=0x103000;unsigned comparisons=0;
    // The Windows profile intentionally delegates to the current host NLS APIs.
    // Its oracle must be a separate direct call, not a different OS's frozen data.
    // Linux's bounded profile must match the recorded corpus exactly. nls_data
    // independently verifies that the generated header reproduces that corpus.
    for(const auto& row:wr::nls_rows){
        p.memory.store(src,row.code,16);
        for(unsigned i=0;i<3;++i){
            auto flag=1u<<i;const std::array recorded{row.ctype1,row.ctype2,row.ctype3};
            unsigned expected=recorded[i];
#ifdef _WIN32
            wchar_t ch=wchar_t(row.code);WORD native{};CHECK(::GetStringTypeW(flag,&ch,1,&native));
            expected=native;drift("GetStringTypeW",row.code,flag,expected,recorded[i]);
#endif
            CHECK(call(p,"GetStringTypeW",{flag,src,1,dst})==1);
            equal("GetStringTypeW",row.code,flag,p.memory.load(dst,16),expected);++comparisons;
        }
        for(unsigned flag:{0x100u,0x200u}){
            unsigned expected=flag==0x100?row.lower:row.upper;
#ifdef _WIN32
            wchar_t ch=wchar_t(row.code),native[8]{};CHECK(::LCMapStringW(0x409,flag,&ch,1,native,8)==1);
            drift("LCMapStringW",row.code,flag,unsigned(native[0]),expected);expected=unsigned(native[0]);
#endif
            CHECK(call(p,"LCMapStringW",{0x409,flag,src,1,0,0})==1);
            CHECK(call(p,"LCMapStringW",{0x409,flag,src,1,dst,1})==1);
            equal("LCMapStringW",row.code,flag,p.memory.load(dst,16),expected);++comparisons;
        }
    }
    const auto locale=p.put_wstring(u"en-US");
    const auto word=p.put_wstring(u"Abc");
    CHECK(call(p,"LCMapStringEx",{locale,0x200,word,0xffffffffu,0,0,0,0,0})==4);
    CHECK(call(p,"LCMapStringEx",{locale,0x200,word,0xffffffffu,dst,4,0,0,0})==4);
    CHECK(p.read_wstring(dst)==u"ABC");
    CHECK(call(p,"LCMapStringEx",{locale,0x200,word,0xffffffffu,dst,3,0,0,0})==0 && p.last_error==122);
#ifdef _WIN32
    check_local_format(p,"GetDateFormatA","yyyy-MM-dd",::GetDateFormatA);
    check_local_format(p,"GetDateFormatW",L"yyyy-MM-dd",::GetDateFormatW);
    check_local_format(p,"GetTimeFormatA","HH:mm:ss",::GetTimeFormatA);
    check_local_format(p,"GetTimeFormatW",L"HH:mm:ss",::GetTimeFormatW);
    wchar_t output[32]{};
    const int bytes=::LCMapStringEx(L"en-US",LCMAP_SORTKEY,L"Abc",-1,output,64,nullptr,nullptr,0);
    CHECK(bytes>0 && bytes<=64);
    CHECK(call(p,"LCMapStringEx",{locale,LCMAP_SORTKEY,word,0xffffffffu,word,64,0,0,0})==0);
    CHECK(p.last_error==87 && p.read_wstring(word)==u"Abc");
    p.memory.fill(dst,64,0xa5);
    CHECK(call(p,"LCMapStringEx",{locale,LCMAP_SORTKEY,word,0xffffffffu,dst,64,0,0,0})==wr::U32(bytes));
    const auto* native=reinterpret_cast<const unsigned char*>(output);
    for(int i=0;i<bytes;++i) CHECK(p.memory.load(dst+wr::U32(i),8)==native[i]);
    CHECK(p.memory.load(dst+wr::U32(bytes),8)==0xa5);
    const int hash=::LCMapStringEx(L"en-US",LCMAP_HASH,L"Abc",-1,output,4,nullptr,nullptr,0);
    CHECK(call(p,"LCMapStringEx",{locale,LCMAP_HASH,word,0xffffffffu,dst,4,0,0,0})==wr::U32(hash));
    CHECK(p.memory.load(dst,32)==wr::U32(hash));
#endif
    const std::array<wr::U32,4> flags{0,0x200,0x220,0x400};
    for(const auto& row:wr::nls_encodings){
        p.memory.store(src,row.code,16);
        for(unsigned i=0;i<4;++i){
            unsigned expected=row.value[i];bool substituted=row.substituted[i];
#ifdef _WIN32
            wchar_t ch=wchar_t(row.code);char result[8]{};BOOL native_used=FALSE;
            CHECK(::WideCharToMultiByte(1252,flags[i],&ch,1,result,8,nullptr,&native_used)==1);
            drift("WideCharToMultiByte",row.code,flags[i],static_cast<unsigned char>(result[0]),expected);
            drift("WideCharToMultiByte.used",row.code,flags[i],native_used!=FALSE,substituted);
            expected=static_cast<unsigned char>(result[0]);substituted=native_used!=FALSE;
#endif
            p.memory.store(used,0xcccccccc,32);
            CHECK(call(p,"WideCharToMultiByte",{1252,flags[i],src,1,dst,1,0,used})==1);
            equal("WideCharToMultiByte",row.code,flags[i],p.memory.load(dst,8),expected);
            equal("WideCharToMultiByte.used",row.code,flags[i],p.memory.load(used,32),unsigned(substituted));++comparisons;
        }
    }
    // Explicit-length bulk conversion includes embedded NULs; never use strlen.
    for(unsigned n=0;n<wr::nls_encodings.size();++n)p.memory.store(src+n*2,wr::nls_encodings[n].code,16);
    for(unsigned i=0;i<4;++i){
        auto count=wr::U32(wr::nls_encodings.size());std::vector<unsigned char> expected(count);bool any=false;
        for(unsigned n=0;n<count;++n){expected[n]=wr::nls_encodings[n].value[i];any|=wr::nls_encodings[n].substituted[i];}
#ifdef _WIN32
        std::wstring text;for(const auto& row:wr::nls_encodings)text.push_back(wchar_t(row.code));
        BOOL native_used=FALSE;
        CHECK(::WideCharToMultiByte(1252,flags[i],text.data(),int(count),
              reinterpret_cast<char*>(expected.data()),int(count),nullptr,&native_used)==int(count));
        any=native_used!=FALSE;
#endif
        CHECK(call(p,"WideCharToMultiByte",{1252,flags[i],src,count,dst,count,0,used})==count);
        for(unsigned n=0;n<count;++n)equal("WideCharToMultiByte.bulk",wr::nls_encodings[n].code,flags[i],p.memory.load(dst+n,8),expected[n]);
        equal("WideCharToMultiByte.bulk.used",0,flags[i],p.memory.load(used,32),unsigned(any));++comparisons;
    }
    std::cout<<comparisons<<" bounded NLS classification/casing/encoding checks passed";
#ifdef _WIN32
    std::cout<<" against direct Windows APIs; recorded-snapshot differences="<<snapshot_differences;
#else
    std::cout<<" against the immutable Windows-measured portable corpus";
#endif
    std::cout<<'\n';return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
