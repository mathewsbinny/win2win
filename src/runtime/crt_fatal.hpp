namespace crt_fatal {
void write_stderr(Process& process,std::string_view text) {
    const auto& state=process.state();
    const auto found=state.files.find(state.stderr_handle);
    if(found==state.files.end() || !found->second.write)return;
#ifdef _WIN32
    DWORD written=0;
    (void)::WriteFile(file_handle(found->second),text.data(),DWORD(text.size()),&written,nullptr);
#else
    if(found->second.stream)
        (void)::write(::fileno(found->second.stream.get()),text.data(),text.size());
#endif
}

std::string_view message(U32 code) {
    static constexpr std::pair<U32,std::string_view> messages[] = {
        {2,"R6002\r\n- floating point support not loaded\r\n"},
        {8,"R6008\r\n- not enough space for arguments\r\n"},
        {9,"R6009\r\n- not enough space for environment\r\n"},
        {10,"\r\nThis application has requested the Runtime to terminate it in an unusual way.\nPlease contact the application's support team for more information.\r\n"},
        {16,"R6016\r\n- not enough space for thread data\r\n"},
        {17,"R6017\r\n- unexpected multithread lock error\r\n"},
        {18,"R6018\r\n- unexpected heap error\r\n"},
        {19,"R6019\r\n- unable to open console device\r\n"},
        {24,"R6024\r\n- not enough space for _onexit/atexit table\r\n"},
        {25,"R6025\r\n- pure virtual function call\r\n"},
        {26,"R6026\r\n- not enough space for stdio initialization\r\n"},
        {27,"R6027\r\n- not enough space for lowio initialization\r\n"},
        {28,"R6028\r\n- unable to initialize heap\r\n"},
        {30,"R6030\r\n- CRT not initialized\r\n"},
        {31,"R6031\r\n- Attempt to initialize the CRT more than once.\nThis indicates a bug in your application.\r\n"},
        {32,"R6032\r\n- not enough space for locale information\r\n"},
        {33,"R6033\r\n- Attempt to use MSIL code from this assembly during native code initialization\nThis indicates a bug in your application. It is most likely the result of calling an MSIL-compiled (/clr) function from a native constructor or from DllMain.\r\n"},
        {34,"R6034\r\nAn application has made an attempt to load the C runtime library incorrectly.\nPlease contact the application's support team for more information.\r\n"},
        {120,"DOMAIN error\r\n"},
        {121,"SING error\r\n"},
        {122,"TLOSS error\r\n"},
        {252,"\r\n"},
        {255,"runtime error "},
    };
    for(const auto& [number,text]:messages)if(code==number)return text;
    return {};
}

U32 purecall(Process& process) {
    if(const auto handler=process.state().crt_purecall_handler)
        (void)process.callback(handler,{},false);
    if(!process.exited()) {
        write_stderr(process,message(25));
        process.exit(3,false);
    }
    return 0;
}

U32 amsg_exit(Process& process) {
    std::string diagnostic="\r\nruntime error ";
    diagnostic+=message(process.argument(0));
    write_stderr(process,diagnostic);
    process.exit(255,false);
    return 0;
}
}
