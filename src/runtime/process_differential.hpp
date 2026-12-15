#pragma once

#include "win2win/process.hpp"
#include <filesystem>
#include <span>

namespace wr::detail {

void run_process_differential(Process& process, const Image& image, std::span<const LiftedImage> modules,
                              StepFunction step, PageSliceFunction slice_step,
                              const std::filesystem::path& spec_path, const std::filesystem::path& output_path);

} // namespace wr::detail
