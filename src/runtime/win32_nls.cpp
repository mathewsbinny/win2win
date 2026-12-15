#include "win32_nls.hpp"
#include "win32_common.hpp"
#include "win2win/core.hpp"
#include <bit>
#include <iterator>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include "win2win/nls_reference.hpp"
#endif

namespace wr {

bool GuestOrdinalNameLess::operator()(std::u16string_view left,std::u16string_view right) const {
    if(left.empty() || right.empty())return left.size()<right.size();
#ifdef _WIN32
    const auto comparison=::CompareStringOrdinal(reinterpret_cast<const wchar_t*>(left.data()),int(left.size()),
        reinterpret_cast<const wchar_t*>(right.data()),int(right.size()),TRUE);
    if(!comparison)throw std::runtime_error("could not compare guest names");
    return comparison==CSTR_LESS_THAN;
#else
    const auto upper=[](char16_t ch) {
        const auto* row=nls_row(ch);
        return row?row->upper:U32(ch);
    };
    return std::lexicographical_compare(left.begin(),left.end(),right.begin(),right.end(),
        [&](char16_t a,char16_t b){return upper(a)<upper(b);});
#endif
}

namespace {

std::vector<std::uint8_t> narrow(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_string(pointer);s.push_back(0);return {s.begin(),s.end()};}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::vector<std::uint8_t> result(std::size_t(count),0);p.memory.copy_out(pointer,result);return result;
}
std::u16string wide(Process& p,U32 pointer,int count) {
    if(count==-1){auto s=p.read_wstring(pointer);s.push_back(0);return s;}
    if(count<=0 || count>1<<20)throw std::runtime_error("invalid conversion length");std::u16string result(std::size_t(count),u'\0');
    p.memory.check(pointer,std::size_t(count)*2,Memory::Read);for(int n=0;n<count;++n)result[std::size_t(n)]=char16_t(p.memory.load(pointer+U32(n*2),16));return result;
}

#ifdef _WIN32
template<class Char,class Formatter>
U32 format_local_date_time(Process& process,Formatter formatter) {
    const auto locale=arg(process,0),flags=arg(process,1),input=arg(process,2);
    const auto picture=arg(process,3),output=arg(process,4),capacity=arg(process,5);
    if(capacity&0x80000000u) {
        process.set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    SYSTEMTIME time{};
    if(input) {
        std::array<std::uint16_t,8> words{};
        process.memory.copy_out(input,std::span(reinterpret_cast<std::uint8_t*>(words.data()),sizeof(words)));
        time={words[0],words[1],words[2],words[3],words[4],words[5],words[6],words[7]};
    } else {
        ::GetLocalTime(&time);
    }
    std::basic_string<Char> format;
    if(picture) {
        if constexpr(sizeof(Char)==1)format=process.read_string(picture);
        else {
            const auto text=process.read_wstring(picture);
            format.assign(text.begin(),text.end());
        }
    }
    const auto* format_pointer=picture?format.c_str():nullptr;
    if(capacity && !output) {
        const auto result=formatter(locale,flags,&time,format_pointer,nullptr,int(capacity));
        if(!result)process.set_error(::GetLastError());
        return U32(result);
    }
    const auto required=formatter(locale,flags,&time,format_pointer,nullptr,0);
    if(!required) {
        process.set_error(::GetLastError());
        return 0;
    }
    if(!capacity)return U32(required);
    if(capacity<U32(required)) {
        process.set_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::vector<Char> result(static_cast<std::size_t>(required));
    const auto written=formatter(locale,flags,&time,format_pointer,result.data(),required);
    if(!written) {
        process.set_error(::GetLastError());
        return 0;
    }
    process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(result.data()),
        std::size_t(written)*sizeof(Char)));
    return U32(written);
}

U32 compare_legacy_strings(Process& process,bool unicode,bool ignore_case) {
    const auto left=arg(process,0),right=arg(process,1);
    if(unicode) {
        const auto a=left?process.read_wstring(left):std::u16string{};
        const auto b=right?process.read_wstring(right):std::u16string{};
        const auto* one=left?reinterpret_cast<const wchar_t*>(a.c_str()):nullptr;
        const auto* two=right?reinterpret_cast<const wchar_t*>(b.c_str()):nullptr;
        return U32(ignore_case ? ::lstrcmpiW(one,two) : ::lstrcmpW(one,two));
    }
    const auto a=left?process.read_string(left):std::string{};
    const auto b=right?process.read_string(right):std::string{};
    const auto* one=left?a.c_str():nullptr;
    const auto* two=right?b.c_str():nullptr;
    return U32(ignore_case ? ::lstrcmpiA(one,two) : ::lstrcmpA(one,two));
}
#endif

U32 multibyte_to_wide(Process& p) {
    const auto cp=arg(p,0)==0?1252u:arg(p,0)==1?437u:arg(p,0),flags=arg(p,1),source=arg(p,2),count=arg(p,3),dest=arg(p,4),capacity=arg(p,5);
    if(!count || ((count&0x80000000u) && count!=0xffffffffu) || (capacity&0x80000000u)){p.set_error(87);return 0;}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));std::u16string output;
#ifdef _WIN32
    const auto n=MultiByteToWideChar(cp,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),nullptr,0);
    if(!n){p.set_error(GetLastError());return 0;}std::vector<wchar_t> native(std::size_t(n),0);
    if(!MultiByteToWideChar(cp,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),native.data(),n)){p.set_error(GetLastError());return 0;}
    output.assign(native.begin(),native.end());
#else
    if(cp!=0 && cp!=1252)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable conversion supports CP_ACP/1252 only");
    if(flags&~1u)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable code-page flags not implemented");
    for(auto byte:input)output.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));
#endif
    if(!capacity)return U32(output.size());if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.check(dest,output.size()*2,Memory::Write);
    for(std::size_t index=0;index<output.size();++index)
        p.memory.store(dest+U32(index*2),U32(output[index]),16);
    return U32(output.size());
}
U32 wide_to_multibyte(Process& p) {
    const auto cp=arg(p,0)==0?1252u:arg(p,0)==1?437u:arg(p,0),flags=arg(p,1),source=arg(p,2),count=arg(p,3),dest=arg(p,4),capacity=arg(p,5),def=arg(p,6),used=arg(p,7);
    if(!count || ((count&0x80000000u) && count!=0xffffffffu) || (capacity&0x80000000u)){p.set_error(87);return 0;}
    const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<std::uint8_t> output;bool substituted=false;
    if(used)p.memory.check(used,4,Memory::Write);
#ifdef _WIN32
    static_assert(sizeof(wchar_t)==2);const auto* text=reinterpret_cast<const wchar_t*>(input.data());const char replacement=def?char(p.memory.load(def,8)):0;BOOL native_used=FALSE;
    const auto n=WideCharToMultiByte(cp,flags,text,int(input.size()),nullptr,0,def?&replacement:nullptr,used?&native_used:nullptr);
    if(!n){p.set_error(GetLastError());return 0;}output.resize(std::size_t(n));
    if(!WideCharToMultiByte(cp,flags,text,int(input.size()),reinterpret_cast<char*>(output.data()),n,def?&replacement:nullptr,used?&native_used:nullptr)){p.set_error(GetLastError());return 0;}substituted=native_used!=FALSE;
#else
    if(cp!=0 && cp!=1252)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable conversion supports CP_ACP/1252 only");
    const unsigned mode=flags==0?0:flags==0x200?1:flags==0x220?2:flags==0x400?3:4;
    if(mode==4)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable wide conversion flags not implemented: "+hex(flags));
    const auto replacement=def?std::uint8_t(p.memory.load(def,8)):std::uint8_t('?');
    for(auto ch:input){const auto* row=nls_encoding(ch);
        if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"wide conversion outside measured portable CP1252 corpus");
        const bool fallback=row->substituted[mode];output.push_back(fallback?replacement:row->value[mode]);substituted|=fallback;}

#endif
    if(!capacity){if(used)p.memory.store(used,substituted,32);return U32(output.size());}if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.copy_in(dest,output);if(used)p.memory.store(used,substituted,32);return U32(output.size());
}
U32 classify(Process& p,bool unicode) {
    const auto type=arg(p,unicode?0:1),source=arg(p,unicode?1:2),raw_count=arg(p,unicode?2:3),dest=arg(p,unicode?3:4);
    const auto count=(raw_count&0x80000000u)?0xffffffffu:raw_count;
    if(source==dest || !count){p.set_error(87);return 0;}
#ifdef _WIN32
    if(unicode){const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<WORD> result(input.size());
        if(!GetStringTypeW(type,reinterpret_cast<const wchar_t*>(input.data()),int(input.size()),result.data())){p.set_error(GetLastError());return 0;}
        p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));std::vector<WORD> result(input.size());
    if(!GetStringTypeA(arg(p,0),type,reinterpret_cast<const char*>(input.data()),int(input.size()),result.data())){p.set_error(GetLastError());return 0;}
    p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;
#else
    std::u16string input;if(unicode)input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));else{for(auto byte:narrow(p,source,int(std::bit_cast<std::int32_t>(count))))input.push_back(byte>=128 && byte<160?cp1252[byte-128]:char16_t(byte));}
    if(type!=1 && type!=2 && type!=4){p.set_error(1004);return 0;}
    std::vector<std::uint16_t> result;result.reserve(input.size());
    for(auto ch:input){const auto* row=nls_row(ch);if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"character outside measured portable NLS corpus");result.push_back(type==1?row->ctype1:type==2?row->ctype2:row->ctype3);}
    p.memory.check(dest,result.size()*2,Memory::Write);for(std::size_t n=0;n<result.size();++n)p.memory.store(dest+U32(n*2),result[n],16);return 1;
#endif
}
U32 map_string(Process& p,bool unicode,std::optional<U32> locale_override={}) {
    const auto requested_locale=locale_override.value_or(arg(p,0));
    const auto locale=(requested_locale==0x400 || requested_locale==0x800)?0x409u:requested_locale;
    const auto flags=arg(p,1),source=arg(p,2),raw_count=arg(p,3),dest=arg(p,4),capacity=arg(p,5);
    const auto count=(raw_count&0x80000000u)?0xffffffffu:raw_count;
#ifdef _WIN32
    if(unicode){const auto input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));const auto* text=reinterpret_cast<const wchar_t*>(input.data());const auto need=LCMapStringW(locale,flags,text,int(input.size()),nullptr,0);
        if(!need){p.set_error(GetLastError());return 0;}if(!capacity)return U32(need);if(capacity<U32(need)){p.set_error(122);return 0;}
        std::vector<wchar_t> result(std::size_t(need),0);if(!LCMapStringW(locale,flags,text,int(input.size()),result.data(),need)){p.set_error(GetLastError());return 0;}
        if(flags&0x400)p.memory.copy_in(dest,std::span(reinterpret_cast<const std::uint8_t*>(result.data()),std::size_t(need)));
        else{p.memory.check(dest,std::size_t(need)*2,Memory::Write);for(unsigned n=0;n<unsigned(need);++n)p.memory.store(dest+n*2,U32(result[n]),16);}return U32(need);}
    const auto input=narrow(p,source,int(std::bit_cast<std::int32_t>(count)));auto need=LCMapStringA(locale,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),nullptr,0);
    if(!need){p.set_error(GetLastError());return 0;}if(!capacity)return U32(need);if(capacity<U32(need)){p.set_error(122);return 0;}
    std::vector<std::uint8_t> result(std::size_t(need),0);if(!LCMapStringA(locale,flags,reinterpret_cast<const char*>(input.data()),int(input.size()),reinterpret_cast<char*>(result.data()),need)){p.set_error(GetLastError());return 0;}p.memory.copy_in(dest,result);return U32(need);
#else
    if(locale!=0x409 && locale!=0 && locale!=0x7f)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable NLS supports only measured en-US case mapping");
    if(flags!=0x100 && flags!=0x200)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable NLS sort keys/other transformations not implemented");
    std::u16string input;if(unicode)input=wide(p,source,int(std::bit_cast<std::int32_t>(count)));else for(auto ch:narrow(p,source,int(std::bit_cast<std::int32_t>(count))))input.push_back(ch>=128 && ch<160?cp1252[ch-128]:char16_t(ch));
    std::vector<U32> output;output.reserve(input.size());
    for(auto ch:input){const auto* row=nls_row(ch);if(!row)throw GuestFault(FaultKind::unsupported,p.cpu.eip,"case mapping outside measured portable NLS corpus");U32 mapped=flags==0x100?row->lower:row->upper;
        if(!unicode){auto it=std::find(cp1252.begin(),cp1252.end(),char16_t(mapped));if(it!=cp1252.end())mapped=128u+U32(std::distance(cp1252.begin(),it));else if(mapped>=128 && (mapped<160 || mapped>255))throw GuestFault(FaultKind::unsupported,p.cpu.eip,"case mapping requires unimplemented CP1252 best-fit conversion");}output.push_back(mapped);}
    if(!capacity)return U32(output.size());if(capacity<output.size()){p.set_error(122);return 0;}
    p.memory.check(dest,output.size()*(unicode?2:1),Memory::Write);for(unsigned n=0;n<output.size();++n)p.memory.store(dest+n*(unicode?2:1),output[n],unicode?16:8);return U32(output.size());
#endif
}
U32 map_string_ex(Process& p) {
    constexpr U32 sort_key_flag = 0x400;
    constexpr U32 hash_flag = 0x40000;
    constexpr U32 sort_handle_flag = 0x20000000;
    const auto locale_address=arg(p,0),flags=arg(p,1),source=arg(p,2),destination=arg(p,4);
    const auto source_count=std::bit_cast<std::int32_t>(arg(p,3));
    const auto capacity=std::bit_cast<std::int32_t>(arg(p,5));
    const auto version_address=arg(p,6),reserved=arg(p,7),sort_handle=arg(p,8);
    if (sort_handle || (flags&sort_handle_flag))
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"LCMapStringEx sort handles are unsupported");
    constexpr U32 case_flags = 0x300;
    const bool in_place = capacity && source == destination;
    const bool case_mapping = (flags&case_flags) && !(flags&(sort_key_flag|hash_flag));
    if (reserved || !source || !source_count || capacity<0 || (capacity && !destination) ||
        (in_place && !case_mapping)) {
        p.set_error(87);
        return 0;
    }
    const auto locale=locale_address?p.read_wstring(locale_address):std::u16string(u"en-US");
#ifdef _WIN32
    static_assert(sizeof(wchar_t)==2 && sizeof(NLSVERSIONINFOEX)==32);
    const auto text=wide(p,source,source_count<0?-1:source_count);
    const auto* locale_name=locale==u"!x-sys-default-locale"?L"en-US":reinterpret_cast<const wchar_t*>(locale.c_str());
    NLSVERSIONINFOEX version{};
    if (version_address) {
        const auto size=p.memory.load(version_address,32);
        if (size!=12 && size!=sizeof(version)) {
            p.set_error(87);
            return 0;
        }
        p.memory.copy_out(version_address,{reinterpret_cast<std::uint8_t*>(&version),size});
    }
    const auto map=[&](wchar_t* output,int length) {
        const auto host_error=::GetLastError();
        ::SetLastError(p.last_error);
        const auto count=::LCMapStringEx(locale_name,flags,reinterpret_cast<const wchar_t*>(text.data()),
            source_count<0?-1:source_count,output,length,
            version_address?reinterpret_cast<LPNLSVERSIONINFO>(&version):nullptr,nullptr,0);
        const auto guest_error=::GetLastError();
        ::SetLastError(host_error);
        return std::pair{count,guest_error};
    };
    if (flags&hash_flag) {
        // Hash mode returns the hash itself and has a fixed four-byte output.
        if (capacity!=4) {
            p.set_error(87);
            return 0;
        }
        std::array<wchar_t,2> output{wchar_t(0xffff),wchar_t(0xffff)};
        const auto [hash,error]=map(output.data(),capacity);
        p.set_error(error);
        if (hash || (output[0]==0 && output[1]==0))
            p.memory.copy_in(destination,{reinterpret_cast<const std::uint8_t*>(output.data()),4});
        return U32(hash);
    }
    const auto [required,query_error]=map(nullptr,0);
    if (!required || !capacity) {
        p.set_error(query_error);
        return U32(required);
    }
    if (capacity<required) {
        p.set_error(122);
        return 0;
    }
    const auto byte_units=(flags&sort_key_flag)!=0;
    std::vector<wchar_t> output(byte_units?(std::size_t(required)+1)/2:std::size_t(required));
    const auto [written,error]=map(output.data(),required);
    p.set_error(error);
    if (written) p.memory.copy_in(destination,{reinterpret_cast<const std::uint8_t*>(output.data()),
        std::size_t(written)*(byte_units?1:sizeof(wchar_t))});
    return U32(written);
#else
    if (version_address || !(locale.empty() || locale==u"en-US" || locale==u"en-us" || locale==u"!x-sys-default-locale"))
        throw GuestFault(FaultKind::unsupported,p.cpu.eip,"portable LCMapStringEx locale or version information is unsupported");
    return map_string(p,true,locale.empty()?0x7fu:0x409u);
#endif
}

} // namespace

void install_code_page_apis(Process& p) {
    kernel(p,"GetACP",0,[](auto&){return 1252;});kernel(p,"GetOEMCP",0,[](auto&){return 437;});
    kernel(p,"GetCPInfo",2,[](auto& q){auto cp=arg(q,0),at=arg(q,1);
#ifdef _WIN32
        CPINFO info{};if(!::GetCPInfo(cp,&info)){q.set_error(GetLastError());return 0;}q.memory.check(at,20,Memory::Write);q.memory.store(at,info.MaxCharSize,32);q.memory.copy_in(at+4,std::span(info.DefaultChar,2));q.memory.copy_in(at+6,std::span(info.LeadByte,12));zero(q.memory,at+18,2);return 1;
#else
        if(cp!=0 && cp!=1252 && cp!=437){q.set_error(87);return 0;}zero(q.memory,at,20);q.memory.store(at,1,32);q.memory.store(at+4,'?',8);return 1;
#endif
    });
    kernel(p,"MultiByteToWideChar",6,multibyte_to_wide);kernel(p,"WideCharToMultiByte",8,wide_to_multibyte);
    kernel(p,"GetStringTypeW",4,[](auto& q){return classify(q,true);});kernel(p,"GetStringTypeA",5,[](auto& q){return classify(q,false);});
    kernel(p,"LCMapStringW",6,[](auto& q){return map_string(q,true);});kernel(p,"LCMapStringA",6,[](auto& q){return map_string(q,false);});
}

void install_locale_apis(Process& p) {
#ifdef _WIN32
    kernel(p,"GetDateFormatA",6,[](auto& q){return format_local_date_time<char>(q,::GetDateFormatA);});
    kernel(p,"GetDateFormatW",6,[](auto& q){return format_local_date_time<wchar_t>(q,::GetDateFormatW);});
    kernel(p,"GetTimeFormatA",6,[](auto& q){return format_local_date_time<char>(q,::GetTimeFormatA);});
    kernel(p,"GetTimeFormatW",6,[](auto& q){return format_local_date_time<wchar_t>(q,::GetTimeFormatW);});
    kernel(p,"GetUserDefaultUILanguage",0,[](auto&){return U32(::GetUserDefaultUILanguage());});
    for(bool unicode:{false,true}) {
        kernel(p,unicode?"lstrcmpW":"lstrcmpA",2,[unicode](auto& q){return compare_legacy_strings(q,unicode,false);});
        kernel(p,unicode?"lstrcmpiW":"lstrcmpiA",2,[unicode](auto& q){return compare_legacy_strings(q,unicode,true);});
    }
#endif
    for(bool unicode:{false,true})kernel(p,unicode?"CompareStringW":"CompareStringA",6,[unicode](auto& q){
        const auto locale=arg(q,0),flags=arg(q,1),one=arg(q,2),two=arg(q,4);const auto n1=std::bit_cast<std::int32_t>(arg(q,3)),n2=std::bit_cast<std::int32_t>(arg(q,5));
        if(n1>(1<<20) || n2>(1<<20)){q.set_error(87);return 0u;}
#ifdef _WIN32
        int result{};
        if(unicode){auto a=n1<0?q.read_wstring(one):n1?wide(q,one,n1):std::u16string();auto b=n2<0?q.read_wstring(two):n2?wide(q,two,n2):std::u16string();result=::CompareStringW(locale,flags,reinterpret_cast<const wchar_t*>(a.c_str()),n1,reinterpret_cast<const wchar_t*>(b.c_str()),n2);}
        else {auto fetch=[&](U32 pointer,int count){if(count<0)return q.read_string(pointer);if(!count)return std::string();const auto bytes=narrow(q,pointer,count);return std::string(bytes.begin(),bytes.end());};auto a=fetch(one,n1),b=fetch(two,n2);result=::CompareStringA(locale,flags,a.c_str(),n1,b.c_str(),n2);}
        if(!result)q.set_error(::GetLastError());return U32(result);
#else
        (void)unicode;(void)locale;(void)flags;(void)one;(void)two;(void)n1;(void)n2;
        throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable Windows collation is not implemented; use the Windows host backend");return 0u;
#endif
    });
}

void install_nls_extension_apis(Process& p) {
    kernel(p,"LCMapStringEx",9,map_string_ex);
}

} // namespace wr
