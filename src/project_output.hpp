#pragma once

#include <filesystem>
#include <map>
#include <string>
#include <string_view>

namespace wr::project_output {

using ProjectFiles = std::map<std::string, std::string>;
inline constexpr auto project_index_name = ".win2win-generated";

std::string build_project_index(const ProjectFiles& files, std::string_view identity);
void refresh_project_files(const std::filesystem::path& output, const ProjectFiles& files,
                           const std::string& identity);
void write_new_project(const std::filesystem::path& output, const ProjectFiles& files);

} // namespace wr::project_output
