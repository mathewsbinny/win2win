#include <array>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
enum class Format { gas, gas_win64, masm };
using Bytes = std::vector<unsigned>;
struct MmxRecipe {
    unsigned opcode;
    bool register_forms;
    bool dispatch;
};

constexpr MmxRecipe mmx_recipes[] = {
#define WR_FP_SSE(...)
#define WR_FP_MMX(opcode, register_forms, dispatch) {opcode, register_forms, dispatch},
#include "fp_recipes.def"
#undef WR_FP_MMX
#undef WR_FP_SSE
};

std::string helper_name(std::string_view family, unsigned opcode, char form, unsigned operand) {
    return "wr_" + std::string(family) + "_" + std::to_string(opcode) + "_" + form +
           std::to_string(operand);
}

std::string hex_byte(unsigned value, bool upper = false) {
    const std::string_view digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    return {digits[value >> 4], digits[value & 15]};
}

void write_bytes(std::ostream& out, const Bytes& bytes, bool masm) {
    out << (masm ? "db " : ".byte ");
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i)
            out << ", ";
        const auto hex = hex_byte(bytes[i], masm);
        if (masm)
            out << '0' << hex << 'h';
        else
            out << "0x" << (bytes[i] < 16 ? hex.substr(1) : hex);
    }
    out << '\n';
}

std::string helper_wrapper(Format format) {
    std::ostringstream text;
    const bool masm = format == Format::masm;
#define WR_FP_FORMAT(sysv, win64, masm_text) \
    text << (masm ? masm_text : format == Format::gas_win64 ? win64 : sysv);
#define WR_FP_COMMON(line) text << line;
#define WR_FP_BYTES(...) write_bytes(text, {__VA_ARGS__}, masm);
#include "fp_helper_wrapper.def"
#undef WR_FP_BYTES
#undef WR_FP_COMMON
#undef WR_FP_FORMAT
    return std::move(text).str();
}

void write_helper(std::ostream& out, Format format, std::string_view wrapper,
                  const std::string& name, const Bytes& code) {
    while (!wrapper.empty()) {
        const auto next = wrapper.find('{');
        out << wrapper.substr(0, next);
        if (next == std::string_view::npos)
            return;
        wrapper.remove_prefix(next);
        if (wrapper.starts_with("{symbol}")) {
            out << name;
            wrapper.remove_prefix(std::string_view("{symbol}").size());
        } else if (wrapper.starts_with("{instruction}")) {
            write_bytes(out, code, format == Format::masm);
            wrapper.remove_prefix(std::string_view("{instruction}").size());
        } else {
            throw std::runtime_error("unknown floating-point helper placeholder");
        }
    }
}

auto sse_recipes() {
    std::set<std::pair<unsigned, unsigned>> recipes;
    const auto add = [&](unsigned prefix, std::initializer_list<unsigned> opcodes) {
        for (auto opcode : opcodes)
            recipes.emplace(prefix, opcode);
    };
#define WR_FP_SSE(prefix, ...) add(prefix, {__VA_ARGS__});
#define WR_FP_MMX(...)
#include "fp_recipes.def"
#undef WR_FP_MMX
#undef WR_FP_SSE
    return recipes;
}

void write_assembly(std::ostream& out, Format format) {
    out << (format == Format::masm ? "option casemap:none\n.code\n"
                                   : ".intel_syntax noprefix\n.text\n");
    const auto wrapper = helper_wrapper(format);
    const auto helper = [&](const std::string& name, const Bytes& code) {
        write_helper(out, format, wrapper, name, code);
    };
    for (unsigned opcode = 0xd8; opcode < 0xe0; ++opcode) {
        for (unsigned digit = 0; digit < 8; ++digit)
            helper(helper_name("x87", opcode, 'm', digit), {0x41, opcode, digit * 8 + 3});
        for (unsigned modrm = 0xc0; modrm < 0x100; ++modrm)
            helper(helper_name("x87", opcode, 'r', modrm), {opcode, modrm});
    }
    for (const auto& [prefix, opcode] : sse_recipes()) {
        const auto family = "sse_" + std::to_string(prefix);
        const Bytes lead = prefix ? Bytes{prefix} : Bytes{};
        for (unsigned dest = 0; dest < 8; ++dest) {
            for (unsigned source = 0; source < 8; ++source) {
                auto code = lead;
                const auto reg = dest * 8 + source;
                code.insert(code.end(), {0x0f, opcode, 0xc0 + reg});
                helper(helper_name(family, opcode, 'r', reg), code);
            }
            auto code = lead;
            code.insert(code.end(), {0x41, 0x0f, opcode, dest * 8 + 3});
            helper(helper_name(family, opcode, 'm', dest), code);
        }
    }
    for (unsigned predicate = 0; predicate < 8; ++predicate)
        helper("wr_cmpps_" + std::to_string(predicate), {0x41, 0x0f, 0xc2, 0x03, predicate});

    helper("wr_mmx_emms", {0x0f, 0x77});
    for (const auto& [opcode, register_forms, dispatch] : mmx_recipes) {
        (void)dispatch;
        for (unsigned reg = 0; reg < 8; ++reg) {
            if (register_forms)
                for (unsigned operand = 0; operand < 8; ++operand) {
                    const auto modrm = reg * 8 + operand;
                    helper(helper_name("mmx", opcode, 'r', modrm), {0x0f, opcode, 0xc0 + modrm});
                }
            helper(helper_name("mmx", opcode, 'm', reg), {0x41, 0x0f, opcode, reg * 8 + 3});
        }
    }
    helper("wr_cvtsi2ss", {0xf3, 0x41, 0x0f, 0x2a, 0x03});
    helper("wr_cvttss2si", {0xf3, 0x41, 0x0f, 0x2c, 0x03, 0x41, 0x89, 0x03});
    helper("wr_cvttsd2si", {0xf2, 0x41, 0x0f, 0x2c, 0x03, 0x41, 0x89, 0x03});
    if (format == Format::masm)
        out << "END\n";
    if (format == Format::gas)
        out << ".section .note.GNU-stack,\"\",@progbits\n";
}

void write_symbols(std::ostream& out, std::string_view family, unsigned opcode, char form,
                   unsigned first, unsigned count) {
    for (unsigned i = 0; i < count; ++i) {
        if (i)
            out << ',';
        out << helper_name(family, opcode, form, first + i);
    }
}

void write_header(std::ostream& out) {
    out << "#pragma once\n#include \"win2win/x87.hpp\"\nextern \"C\" {\n";
    const auto declaration = [&](const std::string& name) {
        out << "void " << name << "(void*,void*,wr::U32*);\n";
    };
    for (unsigned opcode = 0xd8; opcode < 0xe0; ++opcode) {
        for (unsigned digit = 0; digit < 8; ++digit)
            declaration(helper_name("x87", opcode, 'm', digit));
        for (unsigned modrm = 0xc0; modrm < 0x100; ++modrm)
            declaration(helper_name("x87", opcode, 'r', modrm));
    }
    declaration("wr_mmx_emms");
    for (const auto& [opcode, register_forms, dispatch] : mmx_recipes) {
        if (!dispatch)
            continue;
        for (unsigned reg = 0; reg < 8; ++reg) {
            if (register_forms)
                for (unsigned operand = 0; operand < 8; ++operand)
                    declaration(helper_name("mmx", opcode, 'r', reg * 8 + operand));
            declaration(helper_name("mmx", opcode, 'm', reg));
        }
    }

    out << "}\nnamespace wr {\n"
           "inline X87Native x87_lookup_mem(unsigned opcode,unsigned digit) noexcept {\n"
           "static constexpr X87Native tbl[8][8]={\n";
    for (unsigned opcode = 0xd8; opcode < 0xe0; ++opcode) {
        out << '{';
        write_symbols(out, "x87", opcode, 'm', 0, 8);
        out << "},\n";
    }
    out << "};\nreturn (opcode>=0xd8 && opcode<=0xdf && "
           "digit<8)?tbl[opcode-0xd8][digit]:nullptr;\n}\n"
           "inline X87Native x87_lookup_reg(unsigned opcode,unsigned modrm) noexcept {\n"
           "static constexpr X87Native tbl[8][64]={\n";
    for (unsigned opcode = 0xd8; opcode < 0xe0; ++opcode) {
        out << '{';
        write_symbols(out, "x87", opcode, 'r', 0xc0, 64);
        out << "},\n";
    }
    out << "};\nreturn (opcode>=0xd8 && opcode<=0xdf && modrm>=0xc0 && "
           "modrm<=0xff)?tbl[opcode-0xd8][modrm-0xc0]:nullptr;\n}\n"
           "inline X87Native mmx_lookup_mem(unsigned opcode,unsigned reg) noexcept {\n"
           "if(reg>=8)return nullptr; switch(opcode){\n";
    for (const auto& recipe : mmx_recipes) {
        if (!recipe.dispatch)
            continue;
        const auto opcode = recipe.opcode;
        out << "case 0x" << hex_byte(opcode) << ":{static constexpr X87Native t[8]={";
        write_symbols(out, "mmx", opcode, 'm', 0, 8);
        out << "};return t[reg];}\n";
    }
    out << "default:return nullptr;}}\n"
           "inline X87Native mmx_lookup_reg(unsigned opcode,unsigned modrm) noexcept {\n"
           "if(modrm<0xc0||modrm>0xff)return nullptr; const unsigned k=modrm-0xc0; "
           "switch(opcode){\n";
    for (const auto& [opcode, register_forms, dispatch] : mmx_recipes) {
        if (!dispatch || !register_forms)
            continue;
        out << "case 0x" << hex_byte(opcode) << ":{static constexpr X87Native t[64]={";
        write_symbols(out, "mmx", opcode, 'r', 0, 64);
        out << "};return t[k];}\n";
    }
    out << "default:return nullptr;}}\n}\n";
}

template <class Writer> void emit_file(const std::filesystem::path& path, Writer write) {
    std::ofstream out;
    out.exceptions(std::ios::failbit | std::ios::badbit);
    out.open(path);
    write(out);
    out.close();
}
} // namespace

int main(int argc, char** argv) {
    try {
        std::filesystem::path output;
        auto gas = Format::gas;
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (i + 1 == argc)
                throw std::runtime_error("missing value for " + std::string(option));
            const std::string_view value(argv[++i]);
            if (option == "--out")
                output = value;
            else if (option == "--gas-abi" && value == "win64")
                gas = Format::gas_win64;
            else if (option == "--gas-abi" && value == "sysv")
                gas = Format::gas;
            else
                throw std::runtime_error("invalid option: " + std::string(option));
        }
        if (output.empty())
            throw std::runtime_error("usage: generate_fp_asm --out DIR [--gas-abi sysv|win64]");
        std::filesystem::create_directories(output);
        emit_file(output / "x87_helpers.S", [gas](auto& out) { write_assembly(out, gas); });
        emit_file(output / "x87_helpers.asm", [](auto& out) { write_assembly(out, Format::masm); });
        emit_file(output / "x87_dispatch.hpp", write_header);
    } catch (const std::exception& error) {
        std::cerr << "generate_fp_asm: " << error.what() << '\n';
        return 1;
    }
}
