#include "win2win/process.hpp"

#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: generate_import_catalog OUTPUT\n";
        return 1;
    }
    try {
        const wr::Process registry([](wr::Cpu&, wr::Memory&, std::uint64_t&) { return false; });
        std::ostringstream source;
        for (const auto& [key, metadata] : registry.registered_bridge_imports()) {
            source << "    {" << std::quoted(key) << ", {ImportSupport::";
            if (metadata.signature) {
                const auto& abi = *metadata.signature;
                source << "function, ImportStackSignature{" << abi.argument_slots << ", "
                       << std::boolalpha << abi.caller_cleans_stack << '}';
            } else {
                source << "data, std::nullopt";
            }
            source << "}},\n";
        }
        const std::filesystem::path output(argv[1]);
        if (!output.parent_path().empty()) {
            std::filesystem::create_directories(output.parent_path());
        }
        wr::write_file(output, source.str());
    } catch (const std::exception& error) {
        std::cerr << "generate_import_catalog: " << error.what() << '\n';
        return 1;
    }
}
