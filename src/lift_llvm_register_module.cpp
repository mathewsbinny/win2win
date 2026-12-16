#include "lift_llvm_registers_internal.hpp"

#include <algorithm>

namespace wr::lift_llvm_registers {
namespace {

using detail::Run;
using detail::flag_bits_helper_name;

std::string render_flag_bits_helper(FlagBitsHelper helper) {
    Run run;
    const auto result=run.flag_bits("%result","%left","%right",helper.width,helper.compare,helper.compare,
                                    helper.compare?"%carry":"");
    std::ostringstream body;
    body<<"define internal i32 @"<<flag_bits_helper_name(helper)<<"(i32 %result"
        <<(helper.compare?", i32 %left, i32 %right, i32 %carry":"")
        <<") nounwind alwaysinline memory(none) {\nentry:\n"<<run.ir.view()<<"  ret i32 "<<result<<"\n}\n";
    return std::move(body).str();
}

std::map<FlagBitsHelper,std::string> choose_flag_bits_helpers(std::span<const Definition> definitions,
                                                             bool exact_aliases) {
    std::map<FlagBitsHelper,std::string> helpers;
    if(std::ranges::none_of(definitions,[](const Definition& def){return def.shared_flags.has_value();}))
        return helpers;

    std::set<std::pair<Signature,std::string_view>> unique_bodies;
    std::map<FlagBitsHelper,std::size_t> savings;
    for(const auto& def:definitions) {
        if(exact_aliases && !unique_bodies.emplace(def.signature,std::string_view(def.body)).second)continue;
        if(def.shared_flags && def.shared_flags->body.size()<def.body.size())
            savings[def.shared_flags->helper]+=def.body.size()-def.shared_flags->body.size();
    }
    for(const auto& [helper,saved]:savings) {
        auto body=render_flag_bits_helper(helper);
        if(saved>body.size())helpers.emplace(helper,std::move(body));
    }
    return helpers;
}
} // namespace

std::string render_module(std::span<const Definition> definitions,bool exact_aliases,
                          std::size_t& alias_count) {
    static constexpr std::array names={"regs","memory","flags","defined","next_eip","xmm"};
    // The keys borrow bodies from this module's immutable definitions.
    std::map<std::pair<Signature,std::string_view>,std::string_view> canonical;
    const auto helpers=choose_flag_bits_helpers(definitions,exact_aliases);
    std::ostringstream out;
    for(const auto& definition:definitions) {
        const auto& signature=definition.signature;
        const auto type=signature.result==ReturnType::none?"void":"i32";
        const auto parameters=std::span(signature.parameters).first(signature.parameter_count);
        if(exact_aliases) {
            const auto key=std::pair{signature,std::string_view(definition.body)};
            const auto [it,inserted]=canonical.try_emplace(key,definition.symbol);
            if(!inserted) {
                out<<'@'<<definition.symbol<<" = alias "<<type<<" (";
                for(std::size_t n=0;n<parameters.size();++n)
                    out<<(n?", ptr":"ptr");
                out<<"), ptr @"<<it->second<<'\n';
                ++alias_count;
                continue;
            }
        }
        out<<"define "<<type<<" @"<<definition.symbol<<'(';
        for(std::size_t n=0;n<parameters.size();++n) {
            const auto& parameter=parameters[n];
            if(n)out<<", ";
            out<<"ptr";
            if(parameter.noalias)out<<" noalias";
            if(parameter.nonnull)out<<" nonnull";
            if(parameter.alignment)out<<" align "<<parameter.alignment;
            out<<" %"<<names.at(static_cast<std::size_t>(parameter.slot));
        }
        const auto& shared=definition.shared_flags;
        const bool compact=shared && helpers.contains(shared->helper) && shared->body.size()<definition.body.size();
        out<<") nounwind {\nentry:\n"<<(compact?shared->body:definition.body)<<"}\n";
    }
    for(const auto& [helper,body]:helpers)out<<body;
    if(out.view().find("call i32 @llvm.bswap.i32(")!=std::string_view::npos)
        out<<"declare i32 @llvm.bswap.i32(i32)\n";
    return std::move(out).str();
}

} // namespace wr::lift_llvm_registers
