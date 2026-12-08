// Included by win32.cpp after the guest path and memory helpers.
U32 compat_user_name(Process& process, bool unicode) {
    const auto output = arg(process, 0), count = arg(process, 1);
    const auto capacity = process.memory.load(count, 32);
    process.memory.check(count, 4, Memory::Write);
    const auto& ansi = process.options.user_name;
    const auto name = unicode ? guest_ansi_to_wide(ansi) : std::u16string{};
    const auto length = unicode ? name.size() : ansi.size();
    const auto required = U32(length + 1);
    if (capacity < required) {
        process.memory.store(count, required, 32);
        process.set_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    if (unicode) copy_path_result(process, std::u16string_view(name), output, capacity);
    else copy_path_result(process, std::string_view(ansi), output, capacity);
    process.memory.store(count, required, 32);
    return 1;
}

#ifdef _WIN32
U32 convert_security_descriptor(Process& process) {
    const auto input = arg(process, 0), revision = arg(process, 1);
    const auto output = arg(process, 2), size_output = arg(process, 3);
    if (!input || !output) {
        process.set_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const auto text = process.read_string(input, 32768);
    process.memory.check(output, 4, Memory::Write);
    if (size_output) process.memory.check(size_output, 4, Memory::Write);

    PSECURITY_DESCRIPTOR raw{};
    ULONG size{};
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorA(text.c_str(), revision, &raw, &size)) {
        process.set_error(::GetLastError());
        return 0;
    }
    const std::unique_ptr<void, decltype(&::LocalFree)> descriptor(raw, ::LocalFree);
    const auto address = allocate_legacy_block(process, LMEM_FIXED, size);
    if (!address) return 0;
    const auto bytes = std::span(static_cast<const std::uint8_t*>(descriptor.get()), size);
    process.memory.copy_in(address, bytes);
    process.memory.store(output, address, 32);
    if (size_output) process.memory.store(size_output, size, 32);
    return 1;
}

U32 get_hardware_profile(Process& process) {
    HW_PROFILE_INFOA profile{};
    // The x86 layout contains 123 bytes of fields and one byte of padding.
    constexpr auto size = offsetof(HW_PROFILE_INFOA, szHwProfileName) + MAX_PROFILE_LEN;
    static_assert(size == 123 && sizeof(HW_PROFILE_INFOA) == 124);
    const auto output = arg(process, 0);
    process.memory.check(output, sizeof(profile), Memory::Write);
    if (!::GetCurrentHwProfileA(&profile)) {
        process.set_error(::GetLastError());
        return 0;
    }
    process.memory.store(output, profile.dwDockInfo, 32);
    const auto copy_name = [&](std::span<const char> field, U32 offset) {
        const auto end = std::find(field.begin(), field.end(), '\0');
        const auto count = std::size_t(end - field.begin()) + (end != field.end());
        process.memory.copy_in(output + offset,
            std::span(reinterpret_cast<const std::uint8_t*>(field.data()), count));
    };
    copy_name(profile.szHwProfileGuid, offsetof(HW_PROFILE_INFOA, szHwProfileGuid));
    copy_name(profile.szHwProfileName, offsetof(HW_PROFILE_INFOA, szHwProfileName));
    return 1;
}

std::optional<std::u16string_view> shell_folder_path(U32 folder) {
    switch (folder) {
    case CSIDL_DESKTOP:
    case CSIDL_DESKTOPDIRECTORY: return u"C:\\Win2Win\\Users\\Current\\Desktop";
    case CSIDL_PERSONAL: return u"C:\\Win2Win\\Users\\Current\\Documents";
    case CSIDL_FAVORITES: return u"C:\\Win2Win\\Users\\Current\\Favorites";
    case CSIDL_APPDATA: return u"C:\\Win2Win\\Users\\Current\\AppData\\Roaming";
    case CSIDL_LOCAL_APPDATA: return u"C:\\Win2Win\\Users\\Current\\AppData\\Local";
    case CSIDL_COMMON_APPDATA: return u"C:\\Win2Win\\ProgramData";
    case CSIDL_WINDOWS: return guest_windows_directory;
    case CSIDL_SYSTEM:
    case CSIDL_SYSTEMX86: return guest_system_directory;
    case CSIDL_PROGRAM_FILES:
    case CSIDL_PROGRAM_FILESX86: return u"C:\\Win2Win\\Program Files";
    case CSIDL_PROGRAM_FILES_COMMON:
    case CSIDL_PROGRAM_FILES_COMMONX86: return u"C:\\Win2Win\\Program Files\\Common Files";
    case CSIDL_PROFILE: return u"C:\\Win2Win\\Users\\Current";
    case CSIDL_MYPICTURES: return u"C:\\Win2Win\\Users\\Current\\Pictures";
    case CSIDL_MYMUSIC: return u"C:\\Win2Win\\Users\\Current\\Music";
    case CSIDL_MYVIDEO: return u"C:\\Win2Win\\Users\\Current\\Videos";
    case CSIDL_COMMON_DESKTOPDIRECTORY: return u"C:\\Win2Win\\Users\\Public\\Desktop";
    case CSIDL_COMMON_DOCUMENTS: return u"C:\\Win2Win\\Users\\Public\\Documents";
    case CSIDL_COMMON_MUSIC: return u"C:\\Win2Win\\Users\\Public\\Music";
    case CSIDL_COMMON_PICTURES: return u"C:\\Win2Win\\Users\\Public\\Pictures";
    case CSIDL_COMMON_VIDEO: return u"C:\\Win2Win\\Users\\Public\\Videos";
    default: return {};
    }
}

U32 shell_directory_error(const std::error_code& error) {
    if (error == std::errc::permission_denied) return ERROR_ACCESS_DENIED;
    if (error == std::errc::not_a_directory || error == std::errc::no_such_file_or_directory)
        return ERROR_PATH_NOT_FOUND;
    if (error == std::errc::file_exists) return ERROR_ALREADY_EXISTS;
    return error ? U32(error.value()) : ERROR_SUCCESS;
}

U32 create_shell_directory(Process& process, const std::filesystem::path& path) {
    std::error_code error;
    if (std::filesystem::exists(path, error)) {
        if (std::filesystem::is_directory(path, error)) return ERROR_ALREADY_EXISTS;
        return error ? shell_directory_error(error) : ERROR_FILE_EXISTS;
    }
    if (error) return shell_directory_error(error);
    if (!guest_path_writable(process, path)) return ERROR_ACCESS_DENIED;
    if (std::filesystem::create_directories(path, error)) return ERROR_SUCCESS;
    return error ? shell_directory_error(error) : ERROR_ALREADY_EXISTS;
}

U32 get_shell_folder(Process& process, bool special) {
    const auto output = arg(process, special ? 1 : 4);
    if (!output) return special ? 0 : U32(E_INVALIDARG);
    const auto requested = arg(process, special ? 2 : 1);
    constexpr U32 folder_mask = 0xff;
    constexpr U32 flags = CSIDL_FLAG_CREATE | CSIDL_FLAG_DONT_VERIFY;
    const auto path = shell_folder_path(requested & folder_mask);
    const auto type = special ? U32(SHGFP_TYPE_CURRENT) : arg(process, 3);
    const auto token = special ? 0u : arg(process, 2);
    if ((requested & ~(folder_mask | flags)) || type > SHGFP_TYPE_DEFAULT || token)
        return special ? 0 : U32(E_INVALIDARG);
    if (!path) {
        const U32 folder = requested & folder_mask;
        const bool virtual_folder = folder == CSIDL_INTERNET || folder == CSIDL_CONTROLS ||
            folder == CSIDL_PRINTERS || folder == CSIDL_BITBUCKET || folder == CSIDL_DRIVES ||
            folder == CSIDL_NETWORK || folder == CSIDL_CONNECTIONS;
        return special ? 0 : U32(virtual_folder ? E_FAIL : E_INVALIDARG);
    }

    const bool create = (requested & CSIDL_FLAG_CREATE) || (special && arg(process, 3));
    U32 status = ERROR_SUCCESS;
    if (create) {
        status = create_shell_directory(process, resolve_guest_path(process, std::u16string(*path)));
        if (status == ERROR_ALREADY_EXISTS) status = ERROR_SUCCESS;
    } else if (!(requested & CSIDL_FLAG_DONT_VERIFY)) {
        std::error_code error;
        if (!std::filesystem::is_directory(resolve_guest_path(process, std::u16string(*path)), error))
            status = error && error != std::errc::no_such_file_or_directory
                ? shell_directory_error(error) : ERROR_FILE_NOT_FOUND;
    }
    if (status) {
        process.memory.store(output, 0, special ? 8 : 16);
        return special ? 0 : U32(HRESULT_FROM_WIN32(status));
    }
    copy_guest_path(process, *path, !special, output, MAX_PATH);
    return special ? 1 : U32(S_OK);
}

U32 create_shell_directory_api(Process& process) {
    if (arg(process, 0) || arg(process, 2)) return ERROR_NOT_SUPPORTED;
    const auto pointer = arg(process, 1);
    if (!pointer) return ERROR_INVALID_PARAMETER;
    const auto text = guest_text(process, pointer, false, 32768);
    if (text.size() >= 248) return ERROR_FILENAME_EXCED_RANGE;
    if (text.size() < 3 || text[1] != u':' || (text[2] != u'\\' && text[2] != u'/'))
        return ERROR_BAD_PATHNAME;
    const auto path = path_under_data_root(process, text);
    if (!path) return ERROR_BAD_PATHNAME;
    return create_shell_directory(process, *path);
}
#endif

void install_shell_compat(Process& process) {
    process.register_api("advapi32.dll", "GetUserNameA", 2, [](auto& guest) { return compat_user_name(guest, false); });
    process.register_api("advapi32.dll", "GetUserNameW", 2, [](auto& guest) { return compat_user_name(guest, true); });
#ifdef _WIN32
    process.register_api("advapi32.dll", "GetCurrentHwProfileA", 1, get_hardware_profile);
    process.register_api("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorA", 4, convert_security_descriptor);
    process.register_api("shell32.dll", "SHGetFolderPathW", 5, [](auto& guest) { return get_shell_folder(guest, false); });
    process.register_api("shell32.dll", "SHGetSpecialFolderPathA", 4, [](auto& guest) { return get_shell_folder(guest, true); });
    process.register_api("shell32.dll", "SHCreateDirectoryExA", 3, create_shell_directory_api);
#endif
}
