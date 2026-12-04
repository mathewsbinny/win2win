U32 file_device_metadata(Process& process) {
    const auto token=arg(process,0);
    const auto control=arg(process,1);
    const auto input=arg(process,2),input_size=arg(process,3);
    const auto output=arg(process,4),output_size=arg(process,5);
    const auto transferred=arg(process,6),overlap=arg(process,7);
    const auto fail=[&](U32 status){process.set_error(status);return 0u;};
    const auto& files=process.state().files;
    const auto file=files.find(token);
    if(file==files.end())return fail(6);
#ifdef _WIN32
    if(file->second.pipe || !file->second.owned || file->second.path.empty() ||
       file->second.overlapped || overlap)return fail(ERROR_NOT_SUPPORTED);
    switch(control) {
    case FSCTL_GET_COMPRESSION:
        if(input || input_size)return fail(ERROR_INVALID_PARAMETER);
        break;
    case FSCTL_QUERY_ALLOCATED_RANGES:
        if(!input || input_size!=sizeof(FILE_ALLOCATED_RANGE_BUFFER))
            return fail(ERROR_INVALID_PARAMETER);
        break;
    default:
        return fail(ERROR_NOT_SUPPORTED);
    }
    const auto native=file_handle(file->second);
    if(::GetFileType(native)!=FILE_TYPE_DISK)return fail(ERROR_NOT_SUPPORTED);
    BY_HANDLE_FILE_INFORMATION info{};
    if(!::GetFileInformationByHandle(native,&info))return fail(::GetLastError());
    if(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))
        return fail(ERROR_NOT_SUPPORTED);

    static_assert(sizeof(FILE_ALLOCATED_RANGE_BUFFER)==16);
    constexpr U32 max_output=1024*1024;
    if(!transferred || (!output && output_size) || output_size>max_output)
        return fail(ERROR_INVALID_PARAMETER);
    auto& memory=process.memory;
    memory.check(transferred,4,Memory::Write);
    if(output_size)memory.check(output,output_size,Memory::Write);

    FILE_ALLOCATED_RANGE_BUFFER range{};
    if(input_size) {
        memory.check(input,input_size,Memory::Read);
        range.FileOffset.QuadPart=std::bit_cast<std::int64_t>(
            (std::uint64_t(memory.load(input+4,32))<<32)|memory.load(input,32));
        range.Length.QuadPart=std::bit_cast<std::int64_t>(
            (std::uint64_t(memory.load(input+12,32))<<32)|memory.load(input+8,32));
    }
    std::vector<std::uint8_t> result(output_size);
    constexpr DWORD unwritten=0xffffffffu;
    DWORD bytes=unwritten;
    const auto success=::DeviceIoControl(native,control,input_size?&range:nullptr,input_size,
                                         result.data(),output_size,&bytes,nullptr);
    const auto status=success ? 0u : ::GetLastError();
    if(bytes!=unwritten) {
        if(bytes>output_size)
            throw GuestFault(FaultKind::unsupported,process.cpu.eip,"file metadata exceeded its checked buffer");
        if(bytes)memory.copy_in(output,std::span(result).first(bytes));
        memory.store(transferred,bytes,32);
    }
    return success?1u:fail(status);
#else
    (void)control;(void)input;(void)input_size;(void)output;(void)output_size;(void)transferred;(void)overlap;
    return fail(50);
#endif
}
