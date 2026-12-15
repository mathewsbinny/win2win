#include "win32_crt_format.hpp"
#include "win32_crt.hpp"
#include "win32_crt_stream.hpp"
#include "win2win/win32_state.hpp"
#include "win2win/x87.hpp"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <clocale>
#include <cstdio>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

extern "C" void wr_x87_221_m0(void*, void*, wr::U32*);
#endif

namespace wr::detail {
namespace {

std::string unsigned_digits(std::uint64_t value,unsigned base,bool uppercase) {
    const char* digits=uppercase?"0123456789ABCDEF":"0123456789abcdef";
    std::string result;
    do { result.push_back(digits[value%base]);value/=base; } while(value);
    std::reverse(result.begin(),result.end());
    return result;
}

#ifdef _WIN32
struct LegacyFloatRuntime {
    using CreateLocale = void* (__cdecl*)(int, const char*);
    using FreeLocale = void (__cdecl*)(void*);
    using Format = int (__cdecl*)(char*, std::size_t, const char*, void*, ...);

    using Errno = int* (__cdecl*)();
    using Atof = double (__cdecl*)(const char*,void*);
    using Strtod = double (__cdecl*)(const char*,char**,void*);
    using Wcstod = double (__cdecl*)(const wchar_t*,wchar_t**,void*);
    using Convert = char* (__cdecl*)(double,int,int*,int*);

    HMODULE module = ::LoadLibraryExW(L"msvcrt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FreeLocale free_locale = nullptr;
    Format format = nullptr;
    Errno errno_address = nullptr;
    Atof atof = nullptr;
    Strtod strtod = nullptr;
    Wcstod wcstod = nullptr;
    Convert ecvt = nullptr, fcvt = nullptr;
    void* locale = nullptr;

    LegacyFloatRuntime() {
        if (!module) return;
        const auto create_locale = reinterpret_cast<CreateLocale>(::GetProcAddress(module, "_create_locale"));
        free_locale = reinterpret_cast<FreeLocale>(::GetProcAddress(module, "_free_locale"));
        format = reinterpret_cast<Format>(::GetProcAddress(module, "_snprintf_l"));
        errno_address = reinterpret_cast<Errno>(::GetProcAddress(module, "_errno"));
        atof = reinterpret_cast<Atof>(::GetProcAddress(module, "_atof_l"));
        strtod = reinterpret_cast<Strtod>(::GetProcAddress(module, "_strtod_l"));
        wcstod = reinterpret_cast<Wcstod>(::GetProcAddress(module, "_wcstod_l"));
        ecvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_ecvt"));
        fcvt = reinterpret_cast<Convert>(::GetProcAddress(module, "_fcvt"));
        if (create_locale && free_locale) locale = create_locale(LC_ALL, "C");
    }
    ~LegacyFloatRuntime() {
        if (locale) free_locale(locale);
        if (module) ::FreeLibrary(module);
    }
};

const LegacyFloatRuntime& legacy_float_runtime() {
    static const LegacyFloatRuntime legacy;
    return legacy;
}

U32 crt_decimal_conversion(Process& process, bool fixed) {
    const auto dec_address = process.argument(3), sign_address = process.argument(4);
    if (!dec_address || !sign_address) {
        (void)crt_invalid_parameter(process, EINVAL);
        return 0;
    }
    auto& memory = process.memory;
    memory.check(dec_address, 4, Memory::Write);
    memory.check(sign_address, 4, Memory::Write);
    const auto& legacy = legacy_float_runtime();
    const auto convert = fixed ? legacy.fcvt : legacy.ecvt;
    if (!convert || !legacy.errno_address)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "Windows legacy decimal conversion unavailable");

    const auto bits = (std::uint64_t(process.argument(1)) << 32) | process.argument(0);
    const auto count = std::bit_cast<std::int32_t>(process.argument(2));
    const bool aliased = dec_address == sign_address;
    int decimal = 0, sign = 0;
    auto& host_errno = *legacy.errno_address();
    const auto saved_errno = std::exchange(host_errno, 0);
    const auto result = convert(std::bit_cast<double>(bits), count, &decimal, aliased ? &decimal : &sign);
    const auto error = std::exchange(host_errno, saved_errno);
    if (!result) {
        if (error) crt_stream_error(process, error);
        return 0;
    }

    const auto length = std::char_traits<char>::length(result);
    if (length >= Process::guest_conversion_capacity)
        throw GuestFault(FaultKind::unsupported, process.cpu.eip, "legacy decimal result exceeds guest buffer");
    const auto buffer = process.guest_conversion_address();
    memory.copy_in(buffer, std::span(reinterpret_cast<const std::uint8_t*>(result), length + 1));
    if (!aliased) memory.store(sign_address, U32(sign), 32);
    memory.store(dec_address, U32(decimal), 32);
    return buffer;
}

enum class CrtFloatingText { atof, strtod, wcstod };

U32 crt_floating_text(Process& process,CrtFloatingText kind) {
    constexpr std::size_t max_input=32768;
    const U32 input=process.argument(0);
    const U32 end_output=kind==CrtFloatingText::atof?0:process.argument(1);
    if(end_output)process.memory.check(end_output,4,Memory::Write);
    alignas(16) double value=0;
    U32 guest_end=input;
    int error=0;

    if(!input) {
        if(end_output)process.memory.store(end_output,0,32);
        (void)crt_invalid_parameter(process,EINVAL);
        if(process.exited())return 0;
    } else {
        const auto& legacy=legacy_float_runtime();
        if(!legacy.locale || !legacy.errno_address)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        const auto convert=[&](auto operation) {
            int& host_errno=*legacy.errno_address();
            const int previous=host_errno;
            host_errno=0;
            const auto result=operation();
            error=host_errno;
            host_errno=previous;
            return result;
        };
        if(kind==CrtFloatingText::wcstod && legacy.wcstod) {
            const auto input16=process.read_wstring(input,max_input);
            const std::wstring text(input16.begin(),input16.end());
            wchar_t* end=nullptr;
            value=convert([&] { return legacy.wcstod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str())*2;
        } else if(kind==CrtFloatingText::strtod && legacy.strtod) {
            const auto text=process.read_string(input,max_input);
            char* end=nullptr;
            value=convert([&] { return legacy.strtod(text.c_str(),&end,legacy.locale); });
            guest_end+=U32(end-text.c_str());
        } else if(kind==CrtFloatingText::atof && legacy.atof) {
            const auto text=process.read_string(input,max_input);
            value=convert([&] { return legacy.atof(text.c_str(),legacy.locale); });
        } else {
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,
                "Windows legacy floating-point parser unavailable");
        }
    }

    auto cpu=process.cpu;
    x87_execute(cpu,wr_x87_221_m0,&value,0x500); // FLD m64real
    if(input && end_output)process.memory.store(end_output,guest_end,32);
    crt_stream_error(process,error);
    process.cpu.fp=cpu.fp;
    return 0;
}

#endif


// Marshals x86 cdecl varargs from guest DWORD stack slots. Supports text, PE32
// pointers, integers and legacy decimal floating point.
// The formatter buffers at most one million output code units.
template<bool Wide=false>
auto crt_printf_output(Process& process, unsigned format_arg, bool explicit_list) {
    using Char=std::conditional_t<Wide,char16_t,char>;
    using String=std::basic_string<Char>;
    using View=std::basic_string_view<Char>;
    constexpr std::size_t max_format=32768,max_output=1024*1024;
    const auto pointer=process.argument(format_arg);
    const auto format=[&] {
        if constexpr(Wide)return process.read_wstring(pointer,max_format);
        else return process.read_string(pointer,max_format);
    }();
    String output;
    const unsigned first_arg=format_arg+1;
    auto address=explicit_list ? std::uint64_t(process.argument(first_arg))
        : std::uint64_t(process.cpu.r[ESP])+4u*(first_arg+1);
    unsigned words=0;
    const auto take=[&] {
        if(words++>=62)throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT formatter exceeds 62 guest vararg words");
        if(address+4>UINT64_C(0x100000000))
            throw GuestFault(FaultKind::memory,U32(address),"CRT argument list wraps");
        const auto value=process.memory.load(U32(address),32);
        address+=4;
        return value;
    };
    const auto take_wide=[&]() {
        const auto low=take();
        return std::uint64_t(low)|(std::uint64_t(take())<<32);
    };
    const auto append=[&](View value){if(value.size()>max_output-output.size())throw GuestFault(FaultKind::unsupported,process.cpu.eip,"CRT print output exceeds code unit limit");output.append(value);};
    const auto unsupported=[&](std::string_view detail)->void{throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unsupported CRT print format: "+std::string(detail));};
    for(std::size_t cursor=0;cursor<format.size();) {
        if(format[cursor]!='%'){append(View(format).substr(cursor++,1));continue;}
        ++cursor;
        if(cursor<format.size() && format[cursor]=='%'){append(View(format).substr(cursor++,1));continue;}
        bool left=false,plus=false,space=false,alternate=false,zero=false;
        for(bool flags=true;flags && cursor<format.size();)switch(format[cursor]) {
            case '-':left=true;++cursor;break;case '+':plus=true;++cursor;break;case ' ':space=true;++cursor;break;
            case '#':alternate=true;++cursor;break;case '0':zero=true;++cursor;break;default:flags=false;break;
        }
        int width=0;
        if(cursor<format.size() && format[cursor]=='*') {
            const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
            if(raw<0){left=true;if(raw==std::numeric_limits<std::int32_t>::min())unsupported("width is INT_MIN");width=-raw;}else width=raw;
        } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
            if(width>int(max_output/10))unsupported("width exceeds safety bound");width=width*10+(format[cursor++]-'0');
        }
        bool precision_set=false;int precision=0;
        if(cursor<format.size() && format[cursor]=='.') {
            precision_set=true;++cursor;
            if(cursor<format.size() && format[cursor]=='*') {
                const auto raw=std::bit_cast<std::int32_t>(take());++cursor;
                if(raw<0)precision_set=false;else precision=raw;
            } else while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9') {
                if(precision>int(max_output/10))unsupported("precision exceeds safety bound");precision=precision*10+(format[cursor++]-'0');
            }
        }
        if(width>int(max_output) || (precision_set && precision>int(max_output)))unsupported("width or precision exceeds safety bound");
        enum class Length { plain,byte,word,dword,qword,long_double,wide_char } length=Length::plain;
        if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::word;if(cursor<format.size() && format[cursor]=='h'){++cursor;length=Length::byte;}}
        else if(cursor<format.size() && format[cursor]=='l') {
            ++cursor;
            length=Length::dword;
            if(cursor<format.size() && format[cursor]=='l') { ++cursor;length=Length::qword; }
        } else if(cursor<format.size() && format[cursor]=='I') {
            length=Length::dword;
            if(cursor+2<format.size() && format[cursor+1]=='6' && format[cursor+2]=='4') {
                cursor+=3;length=Length::qword;
            } else if(cursor+2<format.size() && format[cursor+1]=='3' && format[cursor+2]=='2') cursor+=3;
            else ++cursor;
        } else if(cursor<format.size() && format[cursor]=='L') {
            ++cursor;
            length=Length::long_double;
        } else if(cursor<format.size() && format[cursor]=='w') {
            ++cursor;
            length=Length::wide_char;
        } else if(cursor<format.size() && (format[cursor]=='z' || format[cursor]=='t' || format[cursor]=='j')) {
            unsupported("length modifier");
        }
        if(cursor>=format.size())unsupported("incomplete conversion");
        if(U32(format[cursor])>127)unsupported("non-ASCII conversion");
        const char conversion=char(format[cursor++]);
        String value,prefix;
        if(conversion=='s' || conversion=='S' || conversion=='c' || conversion=='C') {
            const bool character=conversion=='c' || conversion=='C';
            const bool uppercase=conversion=='S' || conversion=='C';
            const bool wide_input=length==Length::dword || length==Length::wide_char ||
                (length==Length::plain && Wide!=uppercase);
            if(length!=Length::plain && length!=Length::word &&
                length!=Length::dword && length!=Length::wide_char)unsupported("length modifier on text");
            if(!Wide && wide_input)unsupported("wide text in narrow output");
            if(plus || space || alternate || zero || (character && precision_set))unsupported("flags or precision on text");
            const auto argument=take();
            if(character) {
                value.push_back(Char(argument&(wide_input?0xffffu:0xffu)));
            } else if(!argument) {
                constexpr std::string_view null_string="(null)";
                const auto count=precision_set?std::min(std::size_t(precision),null_string.size()):null_string.size();
                value.assign(null_string.begin(),null_string.begin()+count);
            } else if(!precision_set) {
                if constexpr(Wide) {
                    if(wide_input)value=process.read_wstring(argument,max_format);
                    else {
                        const auto bytes=process.read_string(argument,max_format);
                        for(unsigned char byte:bytes)value.push_back(Char(byte));
                    }
                } else value=process.read_string(argument,max_format);
            } else {
                const unsigned unit_size=wide_input?2u:1u;
                const auto limit=std::size_t(precision);
                for(std::size_t i=0;i<limit;++i) {
                    const auto position=std::uint64_t(argument)+i*unit_size;
                    if(position+unit_size>UINT64_C(0x100000000))
                        throw GuestFault(FaultKind::memory,argument,"CRT format string argument wraps");
                    const auto unit=process.memory.load(U32(position),unit_size*8);
                    if(!unit)break;
                    value.push_back(Char(unit));
                }
            }
        } else if(conversion=='p') {
            if(length!=Length::plain || plus || space)unsupported("modifier on %p");
            const auto argument=take();
            const auto digits=unsigned_digits(argument,16,true);
            value.assign(digits.begin(),digits.end());
            value.insert(0,8-value.size(),'0');
            if(alternate && argument)prefix={Char('0'),Char('X')};
            // Legacy CRT fixes pointer precision at eight digits on x86.
            zero=false;
        } else if(std::string_view("feEgG").find(conversion)!=std::string_view::npos) {
#ifdef _WIN32
            if(length!=Length::plain && length!=Length::dword && length!=Length::long_double)
                unsupported("length modifier on decimal floating point");
            const auto& legacy=legacy_float_runtime();
            if(!legacy.locale || !legacy.format)unsupported("Windows legacy floating-point formatter unavailable");

            // Build one trusted conversion and pass a typed host double. Guest
            // stack storage and the original format never reach host varargs.
            std::string spec="%";
            if(left)spec+='-';
            if(plus)spec+='+';
            if(space)spec+=' ';
            if(alternate)spec+='#';
            if(zero)spec+='0';
            if(width)spec+=std::to_string(width);
            if(precision_set)spec+='.'+std::to_string(precision);
            spec+=conversion;
            const auto limit=std::min(max_output-output.size(),
                std::max(std::size_t(width),std::size_t(precision_set?precision:6)+320));
            std::string formatted(limit+1,'\0');
            const auto n=legacy.format(formatted.data(),formatted.size(),spec.c_str(),
                legacy.locale,std::bit_cast<double>(take_wide()));
            if(n<0 || std::size_t(n)>limit)unsupported("decimal floating-point output exceeds bound");
            if constexpr(Wide)append(String(formatted.begin(),formatted.begin()+n));
            else append(std::string_view(formatted.data(),std::size_t(n)));
            continue;
#else
            unsupported("decimal floating-point formatting requires the Windows legacy CRT");
#endif
        } else if(conversion=='d' || conversion=='i' || conversion=='u' || conversion=='o' || conversion=='x' || conversion=='X') {
            if(length==Length::long_double || length==Length::wide_char)unsupported("length modifier on integer");
            const bool wide_integer=length==Length::qword;
            std::uint64_t magnitude=wide_integer?take_wide():take();
            auto raw=std::uint32_t(magnitude);
            const bool signed_conversion=conversion=='d'||conversion=='i';
            if(length==Length::byte){raw&=0xffu;if(signed_conversion && (raw&0x80u))raw|=0xffffff00u;}
            else if(length==Length::word){raw&=0xffffu;if(signed_conversion && (raw&0x8000u))raw|=0xffff0000u;}
            if(!wide_integer)magnitude=raw;
            if(signed_conversion) {
                const auto number=wide_integer?std::bit_cast<std::int64_t>(magnitude):std::bit_cast<std::int32_t>(raw);
                if(number<0){prefix.push_back('-');magnitude=std::uint64_t{0}-std::uint64_t(number);}else if(plus)prefix.push_back('+');else if(space)prefix.push_back(' ');
            } else if(plus || space)unsupported("sign flag on unsigned conversion");
            const unsigned base=conversion=='o'?8:(conversion=='x'||conversion=='X'?16:10);
            if(!precision_set || precision!=0 || magnitude!=0) {
                const auto digits=unsigned_digits(magnitude,base,conversion=='X');
                value.assign(digits.begin(),digits.end());
            }
            if(precision_set && value.size()<std::size_t(precision))value.insert(0,std::size_t(precision)-value.size(),'0');
            if(alternate && base==8 && (value.empty() || value.front()!='0'))prefix+='0';
            if(alternate && base==16 && magnitude) {
                prefix.push_back('0');
                prefix.push_back(conversion);
            }
        } else unsupported(std::string("%")+conversion);
        const auto padding=width>int(prefix.size()+value.size())?std::size_t(width)-prefix.size()-value.size():0;
        if(!left && zero && !precision_set){append(prefix);append(String(padding,'0'));append(value);}
        else {if(!left)append(String(padding,' '));append(prefix);append(value);if(left)append(String(padding,' '));}
    }
    return output;
}

enum class CrtPrintBuffer { unbounded, legacy_limit, secure, secure_limit };

template<class Char>
void crt_store_print_output(Process& process, U32 destination, std::basic_string_view<Char> output, bool terminated) {
    const auto bytes=output.size()*sizeof(Char);
    process.memory.check(destination,bytes+std::size_t(terminated)*sizeof(Char),Memory::Write);
    process.memory.copy_in(destination,
        std::span(reinterpret_cast<const std::uint8_t*>(output.data()),bytes));
    if(terminated)process.memory.store(destination+U32(bytes),0,8*sizeof(Char));
}

template<bool Wide=false>
U32 crt_print_buffer(Process& process,CrtPrintBuffer mode,bool explicit_list) {
    const bool legacy=mode==CrtPrintBuffer::legacy_limit;
    const bool secure=mode==CrtPrintBuffer::secure || mode==CrtPrintBuffer::secure_limit;
    const bool counted=mode==CrtPrintBuffer::secure_limit;
    const unsigned format_arg=counted?3:mode==CrtPrintBuffer::unbounded?1:2;
    const U32 destination=process.argument(0);
    const U32 capacity=legacy || secure ? process.argument(1) : UINT32_MAX;
    const U32 count=counted ? process.argument(2) : UINT32_MAX;
    if(counted && !destination && !capacity && !count)return 0;
    const bool measure=legacy && !destination && !capacity;
    if(!process.argument(format_arg) || (!destination && !measure) || (secure && !capacity)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    using Char=std::conditional_t<Wide,char16_t,char>;
    const auto storage=crt_printf_output<Wide>(process,format_arg,explicit_list);
    const std::basic_string_view<Char> output(storage);
    if(measure)return U32(output.size());
    if(legacy && output.size()>=capacity) {
        if(capacity)crt_store_print_output(process,destination,output.substr(0,capacity),false);
        crt_stream_error(process,ERANGE);
        return output.size()==capacity?capacity:U32(-1);
    }
    if(secure) {
        const U32 limit=std::min(count,capacity-1);
        if(output.size()>limit) {
            crt_store_print_output(process,destination,output.substr(0,limit),true);
            const bool permitted=counted && (count<capacity || count==UINT32_MAX);
            if(!permitted) {
                process.memory.store(destination,0,8*sizeof(Char));
                (void)crt_invalid_parameter(process,ERANGE);
            }
            return U32(-1);
        }
    }
    crt_store_print_output(process,destination,output,true);
    return U32(output.size());
}

U32 crt_print_stream(Process& process,bool standard,bool explicit_list) {
    const U32 token=standard?process.state().crt_iob+crt_file_record_size:process.argument(0);
    auto* file=crt_stream(process,token);
    if(!file)return U32(-1);
    const unsigned format_arg=standard?0:1;
    if(!process.argument(format_arg)) {
        (void)crt_invalid_parameter(process,EINVAL);
        return U32(-1);
    }
    const auto output=crt_printf_output(process,format_arg,explicit_list);
    errno=0;
    const auto written=std::fwrite(output.data(),1,output.size(),file);
    if(written!=output.size())crt_stream_error(process,errno);
    crt_sync_stream_record(process,token,file);
    return written==output.size()?U32(written):U32(-1);
}

} // namespace

void install_crt_sprintf(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"sprintf",2,[](auto& q){
        return crt_print_buffer(q,CrtPrintBuffer::unbounded,false);
    },true);
}

#ifdef _WIN32
void install_crt_float_parsers(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"atof",1,[](auto& q){return crt_floating_text(q,CrtFloatingText::atof);},true);
    p.register_api(crt_dll,"strtod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::strtod);},true);
    p.register_api(crt_dll,"wcstod",2,[](auto& q){return crt_floating_text(q,CrtFloatingText::wcstod);},true);
}

void install_crt_decimal_converters(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"_ecvt",5,[](auto& q){return crt_decimal_conversion(q,false);},true);
    p.register_api(crt_dll,"_fcvt",5,[](auto& q){return crt_decimal_conversion(q,true);},true);
}
#endif

void install_crt_print_buffers(Process& p, const char* crt_dll) {
    const auto add_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api(crt_dll,name,arguments,[mode,list](auto& q) {
            return crt_print_buffer(q,mode,list);
        },true);
    };
    add_print_buffer("vsprintf",3,CrtPrintBuffer::unbounded,true);
    add_print_buffer("_snprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_print_buffer("_vsnprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_print_buffer("sprintf_s",3,CrtPrintBuffer::secure,false);
    add_print_buffer("vsprintf_s",4,CrtPrintBuffer::secure,true);
    add_print_buffer("_snprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_print_buffer("_vsnprintf_s",5,CrtPrintBuffer::secure_limit,true);
    const auto add_wide_print_buffer = [&](const char* name,unsigned arguments,CrtPrintBuffer mode,bool list) {
        p.register_api(crt_dll,name,arguments,[mode,list](auto& q) {
            return crt_print_buffer<true>(q,mode,list);
        },true);
    };
    add_wide_print_buffer("_snwprintf",3,CrtPrintBuffer::legacy_limit,false);
    add_wide_print_buffer("_vsnwprintf",4,CrtPrintBuffer::legacy_limit,true);
    add_wide_print_buffer("_snwprintf_s",4,CrtPrintBuffer::secure_limit,false);
    add_wide_print_buffer("_vsnwprintf_s",5,CrtPrintBuffer::secure_limit,true);
}

void install_crt_print_streams(Process& p, const char* crt_dll) {
    p.register_api(crt_dll,"printf",1,[](auto& q){return crt_print_stream(q,true,false);},true);
    p.register_api(crt_dll,"vprintf",2,[](auto& q){return crt_print_stream(q,true,true);},true);
    p.register_api(crt_dll,"fprintf",2,[](auto& q){return crt_print_stream(q,false,false);},true);
    p.register_api(crt_dll,"vfprintf",3,[](auto& q){return crt_print_stream(q,false,true);},true);
}

#ifdef _WIN32
std::uint64_t vc80_scan_decimal(Process& process,const std::string& token,bool wide) {
    // Work only with private host ASCII and a typed scalar scratch.
    using Float = int (__cdecl*)(float*,const char*,void*);
    using Double = int (__cdecl*)(double*,const char*,void*);
    const auto& legacy = legacy_float_runtime();
    static const auto float_read = legacy.module ?
        reinterpret_cast<Float>(::GetProcAddress(legacy.module,"_atoflt_l")) : nullptr;
    static const auto double_read = legacy.module ?
        reinterpret_cast<Double>(::GetProcAddress(legacy.module,"_atodbl_l")) : nullptr;
    if (!legacy.locale || !legacy.errno_address || !float_read || !double_read)
        throw GuestFault(FaultKind::unsupported,process.cpu.eip,"Windows legacy scanf decimal conversion unavailable");

    int& host_errno = *legacy.errno_address();
    const auto saved_errno = host_errno;
    if (wide) {
        double value = 0;
        (void)double_read(&value, token.c_str(), legacy.locale);
        host_errno = saved_errno;
        return std::bit_cast<std::uint64_t>(value);
    }
    float value = 0;
    (void)float_read(&value, token.c_str(), legacy.locale);
    host_errno = saved_errno;
    return std::bit_cast<U32>(value);
}
#endif

} // namespace wr::detail
