#include "win32_files.hpp"
#include "win32_common.hpp"
#include "win2win/process.hpp"
#include "win2win/win32_state.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <filesystem>
#include <string_view>
#include <sys/stat.h>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace wr {
namespace {

U32 logical_drive_strings(Process& process,bool unicode) {
    constexpr std::array<char,5> ansi{'C',':','\\','\0','\0'};
    constexpr std::array<char16_t,5> wide{u'C',u':',u'\\',u'\0',u'\0'};
    if(arg(process,0)<ansi.size())return U32(ansi.size());
    const auto output=arg(process,1);
    if(unicode)process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(wide.data()),sizeof(wide)));
    else process.memory.copy_in(output,std::span(reinterpret_cast<const std::uint8_t*>(ansi.data()),ansi.size()));
    return U32(ansi.size()-1);
}

std::filesystem::path disk_directory(Process& process,U32 pointer,bool unicode) {
    if(!pointer)return process.options.data_root;
    auto name=guest_file_text(process,pointer,unicode);
    if(name.size()>=2 && name[1]==u':' && name[0]!=u'C' && name[0]!=u'c') {
        process.set_error(15);return {};
    }
    if(name.empty() || name.starts_with(u'/') || name.starts_with(u'\\')) {
        process.set_error(3);return {};
    }
    return resolve_guest_path(process,std::move(name),true);
}

U32 disk_free_space(Process& process,bool unicode,bool extended) {
    const auto directory=disk_directory(process,arg(process,0),unicode);
    if(directory.empty())return 0;
    std::array<std::uint64_t,4> values{};
#ifdef _WIN32
    if(extended) {
        ULARGE_INTEGER available{},capacity{},free{};
        if(!::GetDiskFreeSpaceExW(directory.c_str(),&available,&capacity,&free)) {process.set_error(::GetLastError());return 0;}
        values={available.QuadPart,capacity.QuadPart,free.QuadPart};
    } else {
        DWORD sectors{},bytes{},free_clusters{},clusters{};
        if(!::GetDiskFreeSpaceW(directory.c_str(),&sectors,&bytes,&free_clusters,&clusters)) {process.set_error(::GetLastError());return 0;}
        values={sectors,bytes,free_clusters,clusters};
    }
#else
    struct statvfs info{};if(::statvfs(directory.c_str(),&info)){process.set_error(file_error(errno));return 0;}
    if(extended)values={std::uint64_t(info.f_bavail)*info.f_frsize,std::uint64_t(info.f_blocks)*info.f_frsize,std::uint64_t(info.f_bfree)*info.f_frsize};
    else values={1,info.f_frsize,info.f_bavail,info.f_blocks};
#endif
    const auto count=extended?3u:4u;
    for(unsigned index=0;index<count;++index) {
        const auto output=arg(process,index+1);if(!output){process.set_error(87);return 0;}
        if(extended) {
            process.memory.store(output,U32(values[index]),32);process.memory.store(output+4,U32(values[index]>>32),32);
        } else process.memory.store(output,U32(std::min<std::uint64_t>(values[index],0xffffffffu)),32);
    }
    return 1;
}
}

void install_file_api_modes(Process& p) {
    kernel(p,"AreFileApisANSI",0,[](Process& q){return U32(q.state().file_apis_ansi);});
    kernel(p,"SetFileApisToANSI",0,[](Process& q){q.state().file_apis_ansi=true;return 0u;});
    kernel(p,"SetFileApisToOEM",0,[](Process& q){q.state().file_apis_ansi=false;return 0u;});
}

void install_file_path_apis(Process& p) {
    for(bool unicode:{false,true})kernel(p,unicode?"CreateDirectoryW":"CreateDirectoryA",2,[unicode](auto& q){auto path=guest_file_path(q,arg(q,0),unicode);if(arg(q,1))throw GuestFault(FaultKind::unsupported,q.cpu.eip,"directory security descriptors not implemented");
        if(!guest_path_writable(q,path)){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::CreateDirectoryW(path.c_str(),nullptr)){q.set_error(::GetLastError());return 0;}
#else
        std::error_code ec;const bool made=std::filesystem::create_directory(path,ec);if(!made){q.set_error(ec?file_error(ec.value()):183);return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"RemoveDirectoryW":"RemoveDirectoryA",1,[unicode](auto& q){auto path=guest_file_path(q,arg(q,0),unicode);if(!guest_path_writable(q,path) || is_guest_root_path(q,path)){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::RemoveDirectoryW(path.c_str())){q.set_error(::GetLastError());return 0;}
#else
        if(::rmdir(path.c_str())){q.set_error(errno==ENOTEMPTY?145:file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"DeleteFileW":"DeleteFileA",1,[unicode](auto& q){auto path=guest_file_path(q,arg(q,0),unicode);if(!guest_path_writable(q,path) || is_guest_root_path(q,path)){q.set_error(5);return 0;}
        for(const auto& [id,old]:q.state().files){(void)id;if(old.path==path && !(old.share&4)){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::DeleteFileW(path.c_str())){q.set_error(::GetLastError());return 0;}
#else
        if(::unlink(path.c_str())){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"CopyFileW":"CopyFileA",3,[unicode](auto& q){auto from=guest_file_path(q,arg(q,0),unicode),to=guest_file_path(q,arg(q,1),unicode);const bool fail_if_exists=arg(q,2)!=0;
        if(!guest_path_writable(q,to) || is_guest_root_path(q,from) || is_guest_root_path(q,to)){q.set_error(5);return 0;}
        for(const auto& [id,file]:q.state().files){(void)id;if((file.path==from && !(file.share&1)) || (file.path==to && !(file.share&2))){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::CopyFileW(from.c_str(),to.c_str(),fail_if_exists)){q.set_error(::GetLastError());return 0;}
#else
        std::error_code ec;const auto option=fail_if_exists?std::filesystem::copy_options::none:std::filesystem::copy_options::overwrite_existing;
        if(!std::filesystem::copy_file(from,to,option,ec)){q.set_error(ec?file_error(ec.value()):31);return 0;}
#endif
        return 1;});
    kernel(p,"GetFileAttributesA",1,[](auto& q){const auto path=guest_file_path(q,arg(q,0));
        if(skip_intro_movie_path(path)){q.set_error(2);return 0xffffffffu;}
#ifdef _WIN32
        const auto attrs=::GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES)q.set_error(::GetLastError());return U32(attrs);
#else
        struct stat st{};if(::stat(path.c_str(),&st)){q.set_error(file_error(errno));return 0xffffffffu;}
        U32 attrs=S_ISDIR(st.st_mode)?0x10u:0u;if(!(st.st_mode&0222))attrs|=1;return attrs?attrs:0x80u;
#endif
    });
    kernel(p,"SetFileAttributesA",2,[](auto& q){auto path=guest_file_path(q,arg(q,0));const auto flags=arg(q,1);
        if(!guest_path_writable(q,path) || is_guest_root_path(q,path)){q.set_error(5);return 0;}
#ifdef _WIN32
        if(!::SetFileAttributesW(path.c_str(),flags)){q.set_error(::GetLastError());return 0;}
#else
        if(flags&~0x81u)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable file attributes support READONLY/NORMAL only");
        struct stat st{};if(::stat(path.c_str(),&st)){q.set_error(file_error(errno));return 0;}
        const auto mode=(flags&1)?st.st_mode&~0222u:st.st_mode|0200u;if(::chmod(path.c_str(),mode)){q.set_error(file_error(errno));return 0;}
#endif
        return 1;});
    for(bool unicode:{false,true})kernel(p,unicode?"MoveFileW":"MoveFileA",2,[unicode](auto& q){auto from=guest_file_path(q,arg(q,0),unicode),to=guest_file_path(q,arg(q,1),unicode);
        if(!guest_path_writable(q,from) || !guest_path_writable(q,to) || is_guest_root_path(q,from) || is_guest_root_path(q,to)){q.set_error(5);return 0;}
        for(const auto& [id,file]:q.state().files){(void)id;if((file.path==from || file.path==to) && !(file.share&4)){q.set_error(32);return 0;}}
#ifdef _WIN32
        if(!::MoveFileW(from.c_str(),to.c_str())){q.set_error(::GetLastError());return 0;}
#else
        if(::syscall(SYS_renameat2,AT_FDCWD,from.c_str(),AT_FDCWD,to.c_str(),1)){
            if(errno==ENOSYS || errno==EXDEV)throw GuestFault(FaultKind::unsupported,q.cpu.eip,"portable atomic MoveFile is unavailable for this filesystem");
            q.set_error(errno==EEXIST?183:file_error(errno));return 0;
        }
#endif
        return 1;});
    kernel(p,"GetLogicalDrives",0,[](auto&){return 4u;});
    for(bool unicode:{false,true}) {
        kernel(p,unicode?"GetLogicalDriveStringsW":"GetLogicalDriveStringsA",2,[unicode](auto& q){return logical_drive_strings(q,unicode);});
        kernel(p,unicode?"GetDiskFreeSpaceW":"GetDiskFreeSpaceA",5,[unicode](auto& q){return disk_free_space(q,unicode,false);});
        kernel(p,unicode?"GetDiskFreeSpaceExW":"GetDiskFreeSpaceExA",4,[unicode](auto& q){return disk_free_space(q,unicode,true);});
        kernel(p,unicode?"GetDriveTypeW":"GetDriveTypeA",1,[unicode](auto& q){
            const auto pointer=arg(q,0);if(pointer){const auto name=guest_file_text(q,pointer,unicode);if(name!=u"C:\\" && name!=u"C:/" && name!=u"c:\\" && name!=u"c:/")return 1u;}
#ifdef _WIN32
            return U32(::GetDriveTypeW(q.options.data_root.root_path().c_str()));
#else
            return 3u;
#endif
        });
    }
    kernel(p,"GetVolumeInformationA",8,[](auto& q){auto pointer=arg(q,0);auto drive=pointer?q.read_string(pointer):"C:\\";for(auto& c:drive)c=char(std::tolower(static_cast<unsigned char>(c)));
        if(drive!="c:\\" && drive!="c:/"){q.set_error(3);return 0;}
        const auto label=arg(q,1),label_size=arg(q,2),serial=arg(q,3),length=arg(q,4),flags=arg(q,5),fs=arg(q,6),fs_size=arg(q,7);
        std::string volume="Win2Win",filesystem="POSIX";U32 number=0x57524350u,max_component=255,attributes=3;
#ifdef _WIN32
        char native_label[MAX_PATH+1]{},native_fs[MAX_PATH+1]{};DWORD native_serial{},native_max{},native_flags{};
        auto hostroot=q.options.data_root.root_path().string();if(!::GetVolumeInformationA(hostroot.c_str(),native_label,sizeof(native_label),&native_serial,&native_max,&native_flags,native_fs,sizeof(native_fs))){q.set_error(::GetLastError());return 0;}
        volume=native_label;filesystem=native_fs;number=native_serial;max_component=native_max;attributes=native_flags;
#else
        struct statvfs info{};if(::statvfs(q.options.data_root.c_str(),&info)){q.set_error(file_error(errno));return 0;}max_component=U32(std::min<unsigned long>(info.f_namemax,0xfffffffful));
#endif
        if((label && label_size<=volume.size()) || (fs && fs_size<=filesystem.size())){q.set_error(122);return 0;}
        if(label)q.memory.check(label,volume.size()+1,Memory::Write);if(fs)q.memory.check(fs,filesystem.size()+1,Memory::Write);for(auto out:{serial,length,flags})if(out)q.memory.check(out,4,Memory::Write);
        if(label)q.memory.copy_in(label,std::span(reinterpret_cast<const std::uint8_t*>(volume.c_str()),volume.size()+1));if(fs)q.memory.copy_in(fs,std::span(reinterpret_cast<const std::uint8_t*>(filesystem.c_str()),filesystem.size()+1));
        if(serial)q.memory.store(serial,number,32);if(length)q.memory.store(length,max_component,32);if(flags)q.memory.store(flags,attributes,32);return 1;
    });
}
}
