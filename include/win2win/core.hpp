#pragma once
#include <Zydis/Zydis.h>
#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace wr {
using Address = std::uint32_t;
constexpr std::size_t tls_callback_limit=4096;
struct Section {
    std::string name;
    std::uint32_t rva{}, virtual_size{}, raw_offset{}, raw_size{}, characteristics{};
    std::uint64_t span() const;
};
struct Directory { std::uint32_t rva{}, size{}; };
struct TlsDirectory {
    Address raw_start{},raw_end{},index{},callbacks{};
    std::uint32_t zero_fill{},characteristics{};
};
struct Import { std::string dll, name; Address iat{}; std::optional<std::uint16_t> ordinal; };
struct DelayImport { Import symbol; Address initial_target{}; bool unloadable{}; };
struct Export { Address address{}; bool executable{}; std::string forwarder; };
struct Image {
    std::vector<std::uint8_t> bytes;
    Address base{}, entry{};
    std::uint32_t size{}, headers_size{};
    bool large_address_aware{}, dll{};
    std::array<Directory,16> directories{};
    std::vector<Section> sections;
    std::vector<Import> imports;
    std::vector<DelayImport> delay_imports;
    std::optional<TlsDirectory> tls;
    std::set<Address> exports;
    std::map<std::string,Export> export_symbols;
    std::vector<Address> tls_callbacks;
    static Image parse(std::vector<std::uint8_t> bytes);
    static Image load(const std::filesystem::path& path);
    Image rebase(Address target) &&;
    std::optional<std::size_t> offset(Address address, std::size_t count=1) const;
    std::span<const std::uint8_t> code(Address address) const;
    const Import* import_at(Address address) const;
    std::vector<std::uint8_t> mapped() const;
    std::string json() const;
};
struct LiftedImage {
    std::string name, sha256;
    Image image;
};
struct ModuleExpectation { const char* name; const char* sha256; Address base; };
struct LinkedExport {
    Export target;
    std::vector<std::string> modules;
};
std::string pe_module_name(const std::filesystem::path& file);
LinkedExport resolve_lifted_export(std::span<const LiftedImage> modules,std::string name,std::string symbol);
std::vector<LiftedImage> plan_module_images(const Image& primary,
                                            std::span<const std::filesystem::path> paths,bool validate_bindings=true);
enum class Flow { normal, call, jump, conditional, ret, stop };
struct InstructionBytes {
    static constexpr std::size_t max_length = 15;
    std::array<std::uint8_t, max_length> storage{};
    std::uint8_t count{};

    std::size_t size() const noexcept { return count; }
    bool empty() const noexcept { return count == 0; }
    const std::uint8_t* data() const noexcept { return storage.data(); }
    const std::uint8_t* begin() const noexcept { return storage.data(); }
    const std::uint8_t* end() const noexcept { return storage.data() + count; }
    std::uint8_t operator[](std::size_t index) const noexcept { return storage[index]; }
    std::uint8_t at(std::size_t index) const {
        if (index >= count) throw std::out_of_range("instruction byte index out of range");
        return storage[index];
    }
    void assign(const std::uint8_t* first, std::size_t length) {
        if (length > max_length) throw std::out_of_range("x86 instruction exceeds 15 bytes");
        count = static_cast<std::uint8_t>(length);
        for (std::size_t i = 0; i < length; ++i) storage[i] = first[i];
    }
    operator std::span<const std::uint8_t>() const noexcept { return {storage.data(), count}; }
};
struct Instruction {
    Address address{};
    ZydisDecodedInstruction decoded{};
    std::array<ZydisDecodedOperand,ZYDIS_MAX_OPERAND_COUNT> operands{};
    InstructionBytes bytes;
    Flow flow{Flow::normal};
    std::optional<Address> target, absolute_slot;
    Address next() const { return address + decoded.length; }
    std::string format() const;
};
class Decoder {
    ZydisDecoder decoder_{};
public:
    Decoder();
    std::optional<Instruction> decode(std::span<const std::uint8_t> bytes, Address address) const;
    // A short buffer may still contain a complete or invalid instruction.
    std::optional<Instruction> decode(std::span<const std::uint8_t> bytes, Address address,
                                      bool* needs_more_bytes) const;
};
struct Edge { Address from{}; std::optional<Address> to; std::string kind, detail; };
struct Block { Address start{}, end{}; std::vector<Address> instructions; };
struct JumpTable {
    Address branch{}, guard{}, table{};
    std::vector<Address> targets;
    // Selector slots corresponding to targets when the guarded table is read-only.
    std::vector<unsigned> read_only_slots;
    // File-backed storage established by a bounded switch, with exclusive ends.
    std::vector<std::pair<Address,std::uint64_t>> storage;
};
struct DecodeConflict {
    Address candidate{}, incumbent{};
    std::uint64_t candidate_end{}, incumbent_end{};
    bool incumbent_is_trial{};
    std::vector<Address> candidate_path, incumbent_trial_path;
};
struct InstructionBoundary {
    Address pc{};
    unsigned size{};
};
struct LayoutConflict {
    InstructionBoundary attempted, baseline;
};
struct Graph {
    Address entry{};
    std::map<Address,Instruction> instructions;
    std::map<Address,Block> blocks;
    std::set<Address> function_candidates, roots;
    std::vector<Edge> edges;
    std::vector<std::string> diagnostics;
    std::vector<Address> jump_table_candidates;
    std::vector<JumpTable> recovered_tables;
    std::map<Address,DecodeConflict> switch_conflicts;
    std::set<Address> skipped_prologue_guesses;
    std::map<Address,LayoutConflict> layout_conflicts;
    bool budget_exhausted{};
    std::string json(const Image& image) const;
};
Graph discover(const Image& image, Address entry, std::size_t budget=1000000, bool include_image_roots=true,const std::set<Address>& extra_roots={},bool discover_object_tables=false,bool discover_data_tables=false,bool discover_rtti=false,bool discover_prologues=false,
               const std::set<Address>* explain_switches=nullptr,
               const std::set<Address>* defer_prologues=nullptr,
               const std::set<Address>* exclude_prologues=nullptr,
               std::span<const InstructionBoundary> baseline_layout={});
std::string emit_cpp(const Graph& graph, const std::string& name="recompiled",bool partial=false);
struct CoverageImage {
    std::string name,sha256;
    Address base{},size{};
    bool dll{},scanned{},budget_exhausted{};
};
struct SemanticFunctionInfo {
    std::string name;
    std::string class_name;
    std::string source_file;
};
struct EmitProjectOptions {
    bool function_lift{false};
    bool fast_codegen{false};
    bool llvm_register_runs{false};
    bool llvm_mixed_register_runs{false};
    bool deferred_cpp_stack{false};
    bool llvm_memory_moves{false};
    bool llvm_terminal_returns{false};
    bool llvm_terminal_calls{false};
    bool llvm_terminal_jcc{false};
    bool fast_x87{false};
    std::set<Address> fast_x87_entries;
    std::string output_name;
    std::map<Address, SemanticFunctionInfo> semantic_index;
    bool incremental_layout{false};
    bool refresh_project{false};
    bool guest_symbols{false};
    std::optional<std::uint32_t> incremental_range_kib;
    bool llvm_exact_aliases{false};
    bool shared_retirement_tails{false};
    bool llvm_terminal_jumps{false};
    bool llvm_fold_defined_null{false};
    bool llvm_terminal_register_jcc{false};
    bool llvm_shared_terminal_flags{false};
    bool unity_standalone_ranges{false};
    bool llvm_coverage_pcs{false};
    bool fast_x87_register_groups{false};
    bool llvm_packed_memory_runs{false};
};
std::string coverage_json(const Graph& graph,std::span<const CoverageImage> images={});
void emit_project(const Image& image,const Graph& graph,const std::filesystem::path& output,bool partial=false,
                  std::span<const LiftedImage> modules={},const std::set<Address>& hot_entries={},
                  const EmitProjectOptions& project_options={});
std::string hex(std::uint64_t value);
std::string quote(const std::string& value);
void write_file(const std::filesystem::path& path, const std::string& content);
}
