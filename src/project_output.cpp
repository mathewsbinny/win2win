#include "project_output.hpp"

#include "win2win/core.hpp"
#include "win2win/hash.hpp"
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace wr::project_output {
namespace fs = std::filesystem;
namespace {

std::string text_sha256(std::string_view contents) {
    return sha256({reinterpret_cast<const std::uint8_t*>(contents.data()),contents.size()});
}

std::string read_project_file(const fs::path& path) {
    if(!fs::is_regular_file(fs::symlink_status(path)))
        throw std::runtime_error("expected a regular generated file: "+path.string());
    std::ifstream input(path,std::ios::binary);
    if(!input)throw std::runtime_error("cannot read generated file: "+path.string());
    std::ostringstream contents;
    if(input.peek()!=std::char_traits<char>::eof())contents<<input.rdbuf();
    if(input.bad() || !contents)throw std::runtime_error("could not read generated file: "+path.string());
    return contents.str();
}

ProjectFiles parse_project_index(std::string contents,const std::string& identity) {
    std::istringstream input(std::move(contents));
    std::string line;
    if(!std::getline(input,line) || line!=identity)
        throw std::runtime_error("generated project belongs to a different executable, module set, or incremental range size");
    ProjectFiles index;
    while(std::getline(input,line)) {
        const auto name=line.size()>65?line.substr(65):std::string{};
        const std::string_view file=name;
        const bool known_file=file=="CMakeLists.txt" || file=="CMakePresets.json" || file=="manifest.json" || file=="README.md" ||
            file=="main.cpp" || file=="dispatch.cpp" || file=="hot_blocks.cpp" || file=="functions.hpp" || file=="guest-symbols.tsv" ||
            file=="llvm_register_runs.ll" || file=="llvm_register_runs.hpp" ||
            file=="llvm-backend-coverage.json" || file=="llvm-sites.u32le" ||
            (file.starts_with("llvm_range_") && file.ends_with(".ll")) ||
            ((file.starts_with("fn_range_") || file.starts_with("tu_")) &&
             (file.ends_with(".cpp") || file.ends_with(".hpp") || file.ends_with(".ll")));
        if(line.size()<=65 || line[64]!=' ' || line.find_first_not_of("0123456789abcdef")!=64 ||
           !known_file ||
           name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")!=std::string::npos ||
           !index.emplace(name,line.substr(0,64)).second)
            throw std::runtime_error("invalid generated-project file index");
    }
    if(!index.contains("CMakeLists.txt") || !index.contains("manifest.json"))
        throw std::runtime_error("incomplete generated-project file index");
    return index;
}

} // namespace

std::string build_project_index(const ProjectFiles& files, std::string_view identity) {
    std::ostringstream index;
    index << identity << '\n';
    for (const auto& [name, contents] : files) index << text_sha256(contents) << ' ' << name << '\n';
    return index.str();
}

void refresh_project_files(const fs::path& output,const ProjectFiles& files,const std::string& identity) {
    auto root=fs::absolute(output).lexically_normal();
    while(root.filename().empty() && root!=root.root_path())root=root.parent_path();
    if(!fs::is_directory(fs::symlink_status(root)) ||
       fs::canonical(root)!=fs::canonical(root.parent_path())/root.filename())
        throw std::runtime_error("--refresh-project requires a generated directory, without a link at its root");
    const auto staging=root/".win2win-refresh";
    if(!fs::create_directory(staging))
        throw std::runtime_error("generated project already has a refresh in progress: "+staging.string());

    struct Change {
        std::string name;
        bool had_old{};
        bool has_new{};
        bool saved{};
        bool installed{};
    };
    std::vector<Change> changes;
    try {
        const auto old_index=read_project_file(root/project_index_name);
        const auto old_files=parse_project_index(old_index,identity);
        for(const auto& [name,hash]:old_files) {
            const auto path=root/name;
            const bool exists=fs::exists(fs::symlink_status(path));
            const auto next=files.find(name);
            if(exists) {
                const auto previous=read_project_file(path);
                if(next!=files.end() && previous==next->second)continue;
                if(text_sha256(previous)!=hash)
                    throw std::runtime_error("generated file was modified: "+path.string());
            }
            if(exists || next!=files.end())changes.push_back({name,exists,next!=files.end()});
        }
        for(const auto& [name,contents]:files) {
            (void)contents;
            if(name==project_index_name || old_files.contains(name))continue;
            if(fs::exists(fs::symlink_status(root/name)))
                throw std::runtime_error("refresh would overwrite a file outside the generated set: "+(root/name).string());
            changes.push_back({name,false,true});
        }
        if(old_index!=files.at(project_index_name))changes.push_back({project_index_name,true,true});

        fs::create_directory(staging/"old");
        fs::create_directory(staging/"new");
        for(const auto& change:changes)
            if(change.has_new)write_file(staging/"new"/change.name,files.at(change.name));
        for(auto& change:changes) {
            if(change.had_old) {
                fs::rename(root/change.name,staging/"old"/change.name);
                change.saved=true;
            }
            if(change.has_new) {
                fs::rename(staging/"new"/change.name,root/change.name);
                change.installed=true;
            }
        }
    } catch(...) {
        bool recovered=true;
        for(auto it=changes.rbegin();it!=changes.rend();++it) {
            std::error_code error;
            if(it->installed)fs::remove(root/it->name,error);
            if(!error && it->saved)fs::rename(staging/"old"/it->name,root/it->name,error);
            if(error)recovered=false;
        }
        if(!recovered)
            throw std::runtime_error("refresh rollback requires recovery from: "+staging.string());
        std::error_code error;
        fs::remove_all(staging,error);
        throw;
    }
    fs::remove_all(staging);
}

void write_new_project(const fs::path& output, const ProjectFiles& files) {
    // Remove only the directory created here if writing fails.
    if (!fs::create_directories(output)) throw std::runtime_error("cannot create new project directory");
    try {
        for (const auto& [path, content] : files) write_file(output / path, content);
    } catch (...) {
        fs::remove_all(output);
        throw;
    }
}

} // namespace wr::project_output
