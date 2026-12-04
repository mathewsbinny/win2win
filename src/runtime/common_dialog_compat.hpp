// Included by win32.cpp after the guest path translators.
#ifdef _WIN32
namespace common_dialog {

constexpr U32 legacy_size=76, current_size=88, max_buffer=32768;

std::wstring wide(std::u16string_view text) {
    return {text.begin(),text.end()};
}

std::optional<std::wstring> read_filter(Process& process,U32 pointer) {
    if(!pointer)return std::wstring{};
    std::string bytes;
    for(U32 offset=0;offset<max_buffer;++offset) {
        if(pointer>std::numeric_limits<U32>::max()-offset)return {};
        const auto byte=char(process.memory.load(pointer+offset,8));
        if(byte=='\0' && !bytes.empty() && bytes.back()=='\0') {
            bytes.push_back(byte);
            return wide(guest_ansi_to_wide(bytes));
        }
        bytes.push_back(byte);
    }
    return {};
}

bool descendant(const std::filesystem::path& root,const std::filesystem::path& path) {
    const auto relative=path.lexically_relative(root);
    return !relative.empty() && relative!=L"." && *relative.begin()!=L"..";
}

void write_text(Process& process,U32 pointer,std::string_view text) {
    process.memory.copy_in(pointer,{reinterpret_cast<const std::uint8_t*>(text.data()),text.size()});
    process.memory.store(pointer+U32(text.size()),0,8);
}

U32 get_open_file_name(Process& process) {
    auto& error=process.guest_thread_settings(guest_thread_handle)->common_dialog_error;
    error=0;
    const auto fail=[&](U32 code) {error=code;return U32(0);};
    const U32 descriptor=arg(process,0);
    if(!descriptor)return fail(CDERR_INITIALIZATION);
    const auto size=process.memory.load(descriptor,32);
    if(size!=legacy_size && size!=current_size)return fail(CDERR_STRUCTSIZE);
    process.memory.check(descriptor,size,Memory::Read);
    const auto field=[&](U32 offset){return process.memory.load(descriptor+offset,32);};

    constexpr U32 unsupported_flags=OFN_ENABLEHOOK|OFN_ENABLETEMPLATE|OFN_ENABLETEMPLATEHANDLE|
        OFN_ENABLEINCLUDENOTIFY|OFN_ALLOWMULTISELECT|OFN_CREATEPROMPT;
    const U32 input_flags=field(52);
    if((input_flags&unsupported_flags) || field(16) ||
       (size==current_size && (field(76) || field(80) || (field(84)&~OFN_EX_NOPLACESBAR))))
        return fail(CDERR_INITIALIZATION);

    const U32 file_pointer=field(28), file_capacity=field(32);
    const U32 title_pointer=field(36), title_capacity=field(40);
    if(!file_pointer || !file_capacity || file_capacity>max_buffer ||
       (title_pointer && title_capacity>max_buffer))return fail(CDERR_INITIALIZATION);
    process.memory.check(file_pointer,file_capacity,Memory::Read|Memory::Write);
    if(title_pointer && title_capacity)
        process.memory.check(title_pointer,title_capacity,Memory::Write);
    process.memory.check(descriptor+24,4,Memory::Write);
    process.memory.check(descriptor+52,8,Memory::Write);

    HWND owner{};
    if(const auto token=field(4)) {
        const auto* gui=process.gui();
        if(!gui)return fail(CDERR_INITIALIZATION);
        owner=reinterpret_cast<HWND>(gui->owned_native_window(token));
        if(!owner)return fail(CDERR_INITIALIZATION);
    }

    const auto filter=read_filter(process,field(12));
    if(!filter)return fail(CDERR_INITIALIZATION);
    const auto text=[&](U32 offset) {
        const auto pointer=field(offset);
        return pointer?guest_text(process,pointer,false,max_buffer):std::u16string{};
    };
    auto initial_directory=process.options.data_root;
    if(const auto initial=text(44);!initial.empty()) {
        const auto path=path_under_data_root(process,initial);
        if(!path)return fail(FNERR_INVALIDFILENAME);
        std::error_code status_error;
        if(!std::filesystem::is_directory(*path,status_error) || status_error)
            return fail(FNERR_INVALIDFILENAME);
        initial_directory=*path;
    }

    const auto guest_seed=guest_text(process,file_pointer,false,file_capacity);
    std::wstring host_seed;
    if(guest_seed.find_first_of(u"\\/:")!=std::u16string::npos) {
        const auto path=path_under_data_root(process,guest_seed);
        if(!path || !descendant(process.options.data_root,*path))return fail(FNERR_INVALIDFILENAME);
        host_seed=path->native();
    } else if(!guest_seed.empty()) {
        host_seed=(initial_directory/std::filesystem::path(guest_seed)).native();
    }
    if(host_seed.size()>=max_buffer)return fail(FNERR_INVALIDFILENAME);
    const auto caption=wide(text(48)), extension=wide(text(60));
    std::vector<wchar_t> file(max_buffer);
    std::copy(host_seed.begin(),host_seed.end(),file.begin());

    OPENFILENAMEW native{};
    native.lStructSize=size==legacy_size?OPENFILENAME_SIZE_VERSION_400W:sizeof(native);
    native.hwndOwner=owner;
    native.lpstrFilter=field(12)?filter->c_str():nullptr;
    native.nFilterIndex=field(24);
    native.lpstrFile=file.data();
    native.nMaxFile=DWORD(file.size());
    native.lpstrInitialDir=initial_directory.c_str();
    native.lpstrTitle=field(48)?caption.c_str():nullptr;
    native.lpstrDefExt=field(60)?extension.c_str():nullptr;
    constexpr U32 private_flags=OFN_NOCHANGEDIR|OFN_DONTADDTORECENT;
    native.Flags=input_flags|private_flags;
    if(size==current_size)native.FlagsEx=field(84);
    // The legacy dialog may change the host process current directory.
    std::error_code directory_error;
    const auto previous_directory=std::filesystem::current_path(directory_error);
    if(directory_error)return fail(CDERR_INITIALIZATION);
    const auto accepted=::GetOpenFileNameW(&native);
    const U32 native_error=accepted?0u:U32(::CommDlgExtendedError());
    const auto during_dialog=std::filesystem::current_path(directory_error);
    if(directory_error || during_dialog!=previous_directory)
        std::filesystem::current_path(previous_directory,directory_error);
    if(directory_error)return fail(CDERR_INITIALIZATION);
    if(!accepted) {
        process.memory.store(descriptor+56,native.nFileOffset,16);
        process.memory.store(descriptor+58,native.nFileExtension,16);
        return fail(native_error);
    }

    // Resolve the actual selection to reject symlinks that leave the guest root.
    const auto selected=std::filesystem::path(file.data());
    std::error_code status_error;
    const auto canonical=std::filesystem::canonical(selected,status_error);
    if(status_error || !descendant(process.options.data_root,canonical) ||
       !std::filesystem::is_regular_file(canonical,status_error) || status_error)
        return fail(FNERR_INVALIDFILENAME);
    const auto virtual_path=guest_absolute_path(process,canonical);
    if(virtual_path.find(u':',2)!=std::u16string::npos)return fail(FNERR_INVALIDFILENAME);
    const auto encoded=environment_narrow(virtual_path,1252);
    if(guest_ansi_to_wide(encoded)!=virtual_path)return fail(FNERR_INVALIDFILENAME);
    if(encoded.size()+1>file_capacity) {
        if(file_capacity>=2)process.memory.store(file_pointer,U32(encoded.size()+1),16);
        return fail(FNERR_BUFFERTOOSMALL);
    }

    const auto filename_start=encoded.find_last_of('\\')+1;
    const auto file_title=std::string_view(encoded).substr(filename_start);
    const auto dot=file_title.find_last_of('.');
    const U32 extension_offset=dot==std::string_view::npos?0u:U32(filename_start+dot+1);
    write_text(process,file_pointer,encoded);
    if(title_pointer && title_capacity)
        write_text(process,title_pointer,file_title.substr(0,title_capacity-1));
    process.memory.store(descriptor+24,native.nFilterIndex,32);
    process.memory.store(descriptor+52,(native.Flags&~private_flags)|(input_flags&private_flags),32);
    process.memory.store(descriptor+56,U32(filename_start),16);
    process.memory.store(descriptor+58,extension_offset,16);
    return 1;
}

void install(Process& process) {
    process.register_api("comdlg32.dll","GetOpenFileNameA",1,get_open_file_name);
    process.register_api("comdlg32.dll","CommDlgExtendedError",0,[](auto& p) {
        return p.guest_thread_settings(guest_thread_handle)->common_dialog_error;
    });
}

}
#endif
