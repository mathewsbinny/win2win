#include <array>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
enum class Format { gas, gas_win64, masm };
using Bytes = std::vector<unsigned>;
constexpr std::array mmx_ops{0x60u, 0x61u, 0x62u, 0x65u, 0x67u, 0x68u, 0x69u, 0x6au, 0x6bu,
                             0x6eu, 0x6fu, 0x7eu, 0x7fu, 0xd1u, 0xd2u, 0xd3u, 0xd5u, 0xd8u,
                             0xd9u, 0xdbu, 0xe1u, 0xe2u, 0xe5u, 0xebu, 0xedu, 0xefu, 0xf1u,
                             0xf2u, 0xf3u, 0xf9u, 0xfau, 0xfdu, 0xfeu};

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

void write_helper(std::ostream& out, Format format, const std::string& name, const Bytes& code) {
    const bool masm = format == Format::masm;
    const bool win64 = format != Format::gas;
    if (masm)
        out << "PUBLIC " << name << '\n' << name << " PROC FRAME\n";
    else {
        out << ".globl " << name << '\n';
        if (win64)
            out << ".seh_proc " << name << '\n';
        else
            out << ".type " << name << ", @function\n";
        out << name << ":\n";
    }
    // R10, R11, and R9 are volatile under both x64 calling conventions.
    out << (win64 ? "mov r10, rcx\nmov r11, rdx\nmov r9, r8\n"
                  : "mov r10, rdi\nmov r11, rsi\nmov r9, rdx\n")
        << "sub rsp, 520\n";
    if (masm)
        out << ".allocstack 520\n.endprolog\n";
    else if (win64)
        out << ".seh_stackalloc 520\n.seh_endprologue\n";

    write_bytes(out, {0x48, 0x0f, 0xae, 0x04, 0x24}, masm); // FXSAVE64 [RSP]
    write_bytes(out, {0x49, 0x0f, 0xae, 0x0a}, masm);       // FXRSTOR64 [R10]
    out << "pushfq\npop rax\n"
        << (masm ? "and eax, 0FFFFF72Ah\n" : "and eax, 0xfffff72a\n") << "mov ecx, DWORD PTR [r9]\n"
        << (masm ? "and ecx, 08D5h\n" : "and ecx, 0x8d5\n") << "or eax, ecx\npush rax\npopfq\n";
    write_bytes(out, code, masm);
    out << "pushfq\npop rax\nmov DWORD PTR [r9], eax\n";
    write_bytes(out, {0x49, 0x0f, 0xae, 0x02}, masm);       // FXSAVE64 [R10]
    write_bytes(out, {0x48, 0x0f, 0xae, 0x0c, 0x24}, masm); // FXRSTOR64 [RSP]
    out << "add rsp, 520\nret\n";
    if (masm)
        out << name << " ENDP\n";
    else if (win64)
        out << ".seh_endproc\n";
    else
        out << ".size " << name << ", .-" << name << '\n';
}

auto sse_recipes() {
    std::set<std::pair<unsigned, unsigned>> recipes;
    const auto add = [&](unsigned prefix, std::initializer_list<unsigned> opcodes) {
        for (auto opcode : opcodes)
            recipes.emplace(prefix, opcode);
    };
    for (unsigned prefix : {0u, 0x66u, 0xf2u, 0xf3u})
        add(prefix, {0x10, 0x11, 0x51, 0x58, 0x59, 0x5a, 0x5c, 0x5d, 0x5e, 0x5f});
    for (unsigned prefix : {0u, 0x66u})
        add(prefix, {0x28, 0x29, 0x2e, 0x2f, 0x54, 0x55, 0x56, 0x57, 0x5b});
    add(0xf3, {0x52, 0x53, 0x5b, 0x6f, 0x7f, 0xe6});
    add(0, {0x14, 0x15, 0x52, 0x53});
    add(0x66,
        {0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6f,
         0x74, 0x75, 0x76, 0x7f, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd,
         0xde, 0xdf, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed,
         0xee, 0xef, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe});
    add(0xf2, {0xe6});
    return recipes;
}

void write_assembly(std::ostream& out, Format format) {
    out << (format == Format::masm ? "option casemap:none\n.code\n"
                                   : ".intel_syntax noprefix\n.text\n");
    const auto helper = [&](const std::string& name, const Bytes& code) {
        write_helper(out, format, name, code);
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
    const auto mmx = [&](unsigned opcode) {
        for (unsigned reg = 0; reg < 8; ++reg) {
            if (opcode != 0x6e && opcode != 0x7e)
                for (unsigned operand = 0; operand < 8; ++operand) {
                    const auto modrm = reg * 8 + operand;
                    helper(helper_name("mmx", opcode, 'r', modrm), {0x0f, opcode, 0xc0 + modrm});
                }
            helper(helper_name("mmx", opcode, 'm', reg), {0x41, 0x0f, opcode, reg * 8 + 3});
        }
    };
    mmx(0x2a);
    mmx(0x2d);
    for (auto opcode : mmx_ops)
        mmx(opcode);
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
    for (auto opcode : mmx_ops)
        for (unsigned reg = 0; reg < 8; ++reg) {
            if (opcode != 0x6e && opcode != 0x7e)
                for (unsigned operand = 0; operand < 8; ++operand)
                    declaration(helper_name("mmx", opcode, 'r', reg * 8 + operand));
            declaration(helper_name("mmx", opcode, 'm', reg));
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
    for (auto opcode : mmx_ops) {
        out << "case 0x" << hex_byte(opcode) << ":{static constexpr X87Native t[8]={";
        write_symbols(out, "mmx", opcode, 'm', 0, 8);
        out << "};return t[reg];}\n";
    }
    out << "default:return nullptr;}}\n"
           "inline X87Native mmx_lookup_reg(unsigned opcode,unsigned modrm) noexcept {\n"
           "if(modrm<0xc0||modrm>0xff)return nullptr; const unsigned k=modrm-0xc0; "
           "switch(opcode){\n";
    for (auto opcode : mmx_ops) {
        if (opcode == 0x6e || opcode == 0x7e)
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
