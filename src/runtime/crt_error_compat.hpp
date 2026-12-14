// VC80's message indices are the guest ABI. Do not index a host errno table.
constexpr std::array crt_error_messages{
    "No error",
    "Operation not permitted",
    "No such file or directory",
    "No such process",
    "Interrupted function call",
    "Input/output error",
    "No such device or address",
    "Arg list too long",
    "Exec format error",
    "Bad file descriptor",
    "No child processes",
    "Resource temporarily unavailable",
    "Not enough space",
    "Permission denied",
    "Bad address",
    "Unknown error",
    "Resource device",
    "File exists",
    "Improper link",
    "No such device",
    "Not a directory",
    "Is a directory",
    "Invalid argument",
    "Too many open files in system",
    "Too many open files",
    "Inappropriate I/O control operation",
    "Unknown error",
    "File too large",
    "No space left on device",
    "Invalid seek",
    "Read-only file system",
    "Too many links",
    "Broken pipe",
    "Domain error",
    "Result too large",
    "Unknown error",
    "Resource deadlock avoided",
    "Unknown error",
    "Filename too long",
    "No locks available",
    "Function not implemented",
    "Directory not empty",
    "Illegal byte sequence",
    "Unknown error",
};
constexpr U32 crt_error_count=static_cast<U32>(crt_error_messages.size()-1);

std::string crt_error_text(Process& process,U32 table,U32 code) {
    const auto index=code<crt_error_count?code:crt_error_count;
    const auto entry=process.memory.load(table+index*4,32);
    return process.read_string(entry,Process::guest_strerror_capacity);
}

U32 crt_error_string(Process& process,U32 table) {
    const auto text=crt_error_text(process,table,arg(process,0));
    const auto buffer=process.guest_strerror_address();
    process.memory.copy_in(buffer,std::span(
        reinterpret_cast<const std::uint8_t*>(text.c_str()),text.size()+1));
    return buffer;
}

U32 crt_error_print(Process& process,U32 table) {
    const auto token=process.state().crt_iob+2*crt_file_record_size;
    auto* file=crt_stream(process,token);
    if(!file)return 0;
    const auto prefix=arg(process,0);
    auto line=prefix?process.read_string(prefix,32768):std::string{};
    if(!line.empty())line+=": ";
    line+=crt_error_text(process,table,process.memory.load(process.guest_errno_address(),32));
    line+='\n';

    // VC80 writes to stderr's descriptor ahead of pending stdio buffer bytes.
    const int saved_errno=errno;
#ifdef _WIN32
    const auto written=::_write(::_fileno(file),line.data(),unsigned(line.size()));
#else
    const auto written=::write(::fileno(file),line.data(),line.size());
#endif
    const int error=errno;
    errno=saved_errno;
    if(written<0)crt_stream_error(process,error);
    return 0;
}

void install_crt_error_apis(Process& p) {
    std::array<std::uint8_t,crt_error_messages.size()*4> data{};
    const auto table=p.register_data("msvcr80.dll","_sys_errlist",data);
    constexpr U32 count=crt_error_count;
    constexpr std::array<std::uint8_t,4> count_data{
        std::uint8_t(count),std::uint8_t(count>>8),std::uint8_t(count>>16),std::uint8_t(count>>24)};
    p.register_data("msvcr80.dll","_sys_nerr",count_data);

    U32 size=0;
    for(const std::string_view text:crt_error_messages)size+=U32(text.size()+1);
    auto address=p.allocate_bytes(size);
    std::map<std::string_view,U32> string_addresses;
    for(U32 i=0;i<crt_error_messages.size();++i) {
        const std::string_view text=crt_error_messages[i];
        const auto [entry,inserted]=string_addresses.try_emplace(text,address);
        if(inserted) {
            p.memory.copy_in(address,std::span(reinterpret_cast<const std::uint8_t*>(text.data()),text.size()+1));
            address+=U32(text.size()+1);
        }
        p.memory.store(table+i*4,entry->second,32);
    }

    p.register_api("msvcr80.dll","strerror",1,[table](auto& q){return crt_error_string(q,table);},true);
    p.register_api("msvcr80.dll","perror",1,[table](auto& q){return crt_error_print(q,table);},true);
}
