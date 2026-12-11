#include "win2win/core.hpp"
#include "win2win/hash.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <stdexcept>
#include <utility>

namespace wr {
std::string pe_module_name(const std::filesystem::path& file) {
    auto name=file.filename().string();
    for(auto& c:name)c=char(std::tolower(static_cast<unsigned char>(c)));
    return name;
}

LinkedExport resolve_lifted_export(std::span<const LiftedImage> modules,std::string name,std::string symbol) {
    LinkedExport result{};
    std::set<std::pair<std::string,std::string>> seen;
    for(unsigned hop=0;hop<256;++hop) {
        name=pe_module_name(name);
        if(!name.ends_with(".dll"))name+=".dll";
        if(!seen.emplace(name,symbol).second)
            throw std::runtime_error("forwarding cycle at "+name+"!"+symbol);
        const auto module=std::find_if(modules.begin(),modules.end(),[&](const auto& m){return m.name==name;});
        if(module==modules.end())throw std::runtime_error("untracked forwarder module: "+name);
        if(result.modules.empty() || result.modules.back()!=name)result.modules.push_back(name);
        const auto export_entry=module->image.export_symbols.find(symbol);
        if(export_entry==module->image.export_symbols.end())
            throw std::runtime_error("missing lifted export: "+name+"!"+symbol);
        const auto& entry=export_entry->second;
        if(entry.forwarder.empty()) {
            result.target=entry;
            return result;
        }
        const auto split=entry.forwarder.rfind('.');
        if(split==std::string::npos || !split || split+1==entry.forwarder.size() ||
           entry.forwarder.find_first_of("\\/:")!=std::string::npos)
            throw std::runtime_error("invalid lifted export forwarder: "+entry.forwarder);
        name=entry.forwarder.substr(0,split);
        symbol=entry.forwarder.substr(split+1);
        if(symbol.starts_with('#')) {
            unsigned ordinal{};
            const auto end=symbol.data()+symbol.size();
            const auto parsed=std::from_chars(symbol.data()+1,end,ordinal);
            if(parsed.ec!=std::errc{} || parsed.ptr!=end || !ordinal || ordinal>65535)
                throw std::runtime_error("invalid lifted forwarder ordinal: "+entry.forwarder);
            symbol="#"+std::to_string(ordinal);
        }
    }
    throw std::runtime_error("lifted export forwarding depth exceeded");
}


std::vector<LiftedImage> plan_module_images(const Image& primary,
                                            std::span<const std::filesystem::path> paths,bool validate_bindings) {
    if(paths.empty())return {};
    if(primary.dll)throw std::runtime_error("the primary image must be a PE32 executable");
    if(paths.size()>16)throw std::runtime_error("too many statically lifted modules");
    std::vector<LiftedImage> modules;
    std::map<std::string,std::size_t> names;
    std::vector<std::pair<std::uint64_t,std::uint64_t>> ranges{
        {primary.base,std::uint64_t(primary.base)+primary.size},
        {0x07000000,0x07100000},
    };
    // The guest runtime uses addresses from 0x10000000 for preallocated API data.
    const auto available=[&](Address address,Address size) {
        const auto end=std::uint64_t(address)+size;
        if(address<0x10000 || address%65536 || size%4096 || end>0x10000000)return false;
        return std::none_of(ranges.begin(),ranges.end(),[&](const auto& range){
            return address<range.second && end>range.first;
        });
    };
    for(const auto& path:paths) {
        const auto name=pe_module_name(path);
        if(!name.ends_with(".dll") || !names.emplace(name,modules.size()).second)
            throw std::runtime_error("expected a unique module DLL basename: "+name);
        auto module=Image::load(path);
        if(!module.dll || module.directories[14].rva)
            throw std::runtime_error("module requires a native PE32 DLL: "+name);
        if(module.entry==module.base && module.export_symbols.empty())
            throw std::runtime_error("module has neither an export nor a DLL entry point: "+name);
        const auto digest=sha256(module.bytes);
        auto base=module.base;
        if(!available(base,module.size)) {
            base=0x08000000;
            for(;base<0x10000000 && !available(base,module.size);base+=65536) {}
            if(base==0x10000000)throw std::runtime_error("no disjoint guest module range");
        }
        ranges.emplace_back(base,std::uint64_t(base)+module.size);
        modules.push_back({name,digest,std::move(module).rebase(base)});
    }
    if(!validate_bindings)return modules;
    const auto validate_delays=[&](const Image& image) {
        for(const auto& item:image.delay_imports) {
            const auto target=pe_module_name(item.symbol.dll);
            if(!names.contains(target))continue; // A delay import may never be used.
            if(item.unloadable)throw std::runtime_error("unloading a delay-loaded lifted module is unsupported: "+target);
            resolve_lifted_export(modules,target,item.symbol.name);
        }
    };
    validate_delays(primary);
    for(const auto& item:primary.imports) {
        const auto target=pe_module_name(item.dll);
        if(names.contains(target))resolve_lifted_export(modules,target,item.name);
    }
    for(const auto& module:modules) {
        validate_delays(module.image);
        for(const auto& [symbol,target]:module.image.export_symbols) {
            if(!target.forwarder.empty())resolve_lifted_export(modules,module.name,symbol);
        }
    }
    std::vector<LiftedImage> result;
    std::vector<unsigned> state(modules.size());
    std::vector<std::size_t> order;
    const auto order_module=[&](const auto& self,std::size_t index)->void {
        if(state[index]==2)return;
        if(state[index]==1)throw std::runtime_error("circular lifted DLL dependency");
        state[index]=1;
        for(const auto& item:modules[index].image.imports) {
            const auto target=pe_module_name(item.dll);
            if(!names.contains(target))continue;
            const auto resolved=resolve_lifted_export(modules,target,item.name);
            for(auto dependency=resolved.modules.rbegin();dependency!=resolved.modules.rend();++dependency) {
                if(names.at(*dependency)!=index)self(self,names.at(*dependency));
            }
        }
        state[index]=2;
        order.push_back(index);
    };
    for(std::size_t i=0;i<modules.size();++i)order_module(order_module,i);
    for(auto index:order)result.push_back(std::move(modules[index]));

    return result;
}
}
