#ifdef _WIN32
U32 user32_wsprintf_ansi(Process& process) {
    constexpr std::size_t limit=1024;
    const auto destination=arg(process,0);
    const auto format=process.read_string(arg(process,1));
    const auto original_error=process.cpu.fs_valid
        ?process.memory.load(process.cpu.fs_base+0x34,32):process.last_error;
    auto guest_error=original_error;
    std::string output;
    output.reserve(limit);
    unsigned argument=2;
    // Leave room beyond USER32's limit for a bounded single conversion
    // even if a host variant does not enforce the documented output cap.
    std::array<char,limit*6+8> formatted{};
    for(std::size_t cursor=0;cursor<format.size() && output.size()<limit;) {
        if(format[cursor]!='%'){output+=format[cursor++];continue;}
        ++cursor;

        std::string spec(output.size(),'~');
        spec+='%';
        while(cursor<format.size() && (format[cursor]=='-' || format[cursor]=='#'))
            spec+=format[cursor++];
        if(cursor<format.size() && format[cursor]=='0')spec+=format[cursor++];
        const auto decimal_field=[&] {
            unsigned value=0;
            while(cursor<format.size() && format[cursor]>='0' && format[cursor]<='9')
                value=std::min(value*10+unsigned(format[cursor++]-'0'),unsigned(limit+1));
            return value;
        };
        if(const auto width=decimal_field())spec+=std::to_string(width);
        std::optional<unsigned> precision;
        if(cursor<format.size() && format[cursor]=='.') {
            ++cursor;
            precision=decimal_field();
            spec+='.'+std::to_string(*precision);
        }

        std::string_view length;
        if(cursor<format.size() && (format[cursor]=='h' || format[cursor]=='l' || format[cursor]=='w'))
            length=std::string_view(format).substr(cursor++,1);
        else if(cursor<format.size() && format[cursor]=='I') {
            length=std::string_view(format).substr(cursor++,1);
            const auto tail=std::string_view(format).substr(cursor);
            if(tail.starts_with("32") || tail.starts_with("64")) {
                length=std::string_view(format).substr(cursor-1,3);
                cursor+=2;
            }
        }

        if(cursor==format.size())break;
        const auto conversion=format[cursor++];
        const bool is_string=conversion=='s' || conversion=='S';
        const bool is_character=conversion=='c' || conversion=='C';
        const bool is_integer=std::string_view("diuxX").find(conversion)!=std::string_view::npos;
        if(!is_string && !is_character && !is_integer && conversion!='p') {
            // USER32 drops the percent sequence and prints the unknown type.
            output+=conversion;
            continue;
        }

        const auto emit=[&](auto value) {
            const auto previous=::GetLastError();
            ::SetLastError(guest_error);
            const auto count=::wsprintfA(formatted.data(),spec.c_str(),value);
            guest_error=::GetLastError();
            ::SetLastError(previous);
            if(count<0 || std::size_t(count)<output.size() || std::size_t(count)>limit)
                throw GuestFault(FaultKind::unsupported,process.cpu.eip,"unexpected native wsprintfA output length");
            output.append(formatted.data()+output.size(),std::size_t(count)-output.size());
        };

        const U32 low=arg(process,argument++);
        if(conversion=='p') {
            // Native x64 pointers use sixteen digits by default. Preserve PE32
            // width, precision, uppercase digits and alternate prefix.
            if(!precision)spec+=".8";
            spec+='X';
            emit(low);
        } else if(is_integer) {
            if(length=="h" || length=="I64")spec+=length;
            spec+=conversion;
            if(length=="I64") {
                const auto bits=std::uint64_t(low)|(std::uint64_t(arg(process,argument++))<<32);
                if(conversion=='d' || conversion=='i')emit(std::bit_cast<std::int64_t>(bits));
                else emit(bits);
            } else if(conversion=='d' || conversion=='i')emit(std::bit_cast<std::int32_t>(low));
            else emit(low);
        } else if(is_character) {
            if(length=="h" || length=="l" || length=="w")spec+=length;
            spec+=conversion;
            emit(low);
        } else {
            const bool wide=length=="l" || length=="w" || (length!="h" && conversion=='S');
            spec+=wide?"ls":"hs";
            const auto read=[&]<typename Char>() {
                std::basic_string<Char> text;
                const auto max_units=std::min(std::size_t(precision.value_or(limit+1)),limit+1);
                for(std::size_t i=0;i<max_units;++i) {
                    const auto value=process.memory.load(crt_string_address(low,i*sizeof(Char)),sizeof(Char)*8);
                    if(!value)break;
                    text+=Char(value);
                }
                return text;
            };
            if(!low) {
                if(wide)emit(static_cast<const wchar_t*>(nullptr));
                else emit(static_cast<const char*>(nullptr));
            } else if(wide)emit(read.template operator()<wchar_t>().c_str());
            else emit(read.template operator()<char>().c_str());
        }
    }
    process.memory.copy_in(destination,std::span(
        reinterpret_cast<const std::uint8_t*>(output.c_str()),output.size()+1));
    if(guest_error!=original_error)process.set_error(guest_error);
    return U32(output.size());
}
#endif
