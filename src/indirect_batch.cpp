#include "win2win/indirect_batch.hpp"

#include <algorithm>
#include <sstream>

namespace wr {
bool can_lift_instruction(const Instruction& instruction);

namespace {
unsigned intern(BatchStrings& strings,const std::string& text) {
    return strings.try_emplace(text,unsigned(strings.size())).first->second;
}

bool unresolved(std::string_view kind) {
    return kind=="call_indirect" || kind=="jump_indirect";
}

bool resolved(const Edge& edge) {
    const std::string_view kind=edge.kind;
    if(kind=="call_import" || kind=="jump_import" || kind=="call_delay_import" || kind=="jump_delay_import")
        return true;
    return edge.to && (kind=="call_register_constant" || kind=="jump_register_constant" ||
        kind=="call_readonly_pointer" || kind=="jump_readonly_pointer" ||
        kind=="call_object_method" || kind=="jump_object_method" ||
        kind=="jump_table_static" || kind=="jump_table_incode" || kind=="register_static");
}

auto position(const BatchLedger& ledger,Address pc) {
    return std::lower_bound(ledger.instructions.begin(),ledger.instructions.end(),pc,
        [](const auto& entry,Address value){return entry.pc<value;});
}

bool admitted(const BatchLedger& ledger,Address pc) {
    const auto it=position(ledger,pc);
    return it!=ledger.instructions.end() && it->pc==pc;
}

bool has_new_overlap(const BatchLedger& before,const BatchLedger& after,const BatchInstruction& old) {
    auto it=position(after,old.pc);
    if(it!=after.instructions.begin())--it;
    for(;it!=after.instructions.end() && it->pc<std::uint64_t(old.pc)+old.size;++it)
        if(std::uint64_t(it->pc)+it->size>old.pc && !admitted(before,it->pc))return true;
    return false;
}

template<class T>
std::vector<T> difference(const std::set<T>& a,const std::set<T>& b) {
    std::vector<T> result;
    std::set_difference(a.begin(),a.end(),b.begin(),b.end(),std::back_inserter(result));
    return result;
}

template<class T>
std::set<Address> descendants(const T& edges,std::set<Address> reached) {
    std::vector<Address> work(reached.begin(),reached.end());
    for(std::size_t i=0;i<work.size();++i) {
        const auto next=edges.find(work[i]);
        if(next==edges.end())continue;
        for(const auto target:next->second)
            if(reached.insert(target).second)work.push_back(target);
    }
    return reached;
}

template<class T>
void addresses(std::ostream& out,const T& pcs) {
    out<<'[';
    bool first=true;
    for(const auto pc:pcs) {
        if(!first)out<<',';
        first=false;
        out<<pc;
    }
    out<<']';
}

std::string instruction_bytes(const Instruction& instruction) {
    constexpr char digits[]="0123456789abcdef";
    std::string result;
    result.reserve(instruction.bytes.size()*2);
    for(const auto byte:instruction.bytes) {
        result.push_back(digits[byte>>4]);
        result.push_back(digits[byte&15]);
    }
    return result;
}
}

BatchLedger capture_indirect_ledger(const Graph& graph,BatchStrings& strings) {
    BatchLedger result;
    result.roots=graph.roots;
    result.diagnostics=graph.diagnostics;
    result.budget_exhausted=graph.budget_exhausted;
    result.instructions.reserve(graph.instructions.size());
    for(const auto& [pc,ins]:graph.instructions)
        result.instructions.push_back({pc,ins.decoded.length});
    result.edges.reserve(graph.edges.size());
    for(const auto& edge:graph.edges) {
        result.edges.push_back({edge.from,edge.to,intern(strings,edge.kind),intern(strings,edge.detail)});
        if(unresolved(edge.kind))result.open.insert(edge.from);
        if(resolved(edge))result.resolved.insert(edge.from);
    }
    std::sort(result.edges.begin(),result.edges.end());
    result.edges.erase(std::unique(result.edges.begin(),result.edges.end()),result.edges.end());
    for(const auto address:result.resolved)result.open.erase(address);
    for(const auto& table:graph.recovered_tables)
        for(const auto to:table.targets)result.switch_pairs.emplace(table.branch,to);
    return result;
}

BatchVerification verify_indirect_batch(const BatchLedger& before,const Graph& trial,
                                       BatchStrings& strings,const std::set<Address>& protected_pcs,
                                       const std::set<Address>& requested_roots,std::string_view input_sha256) {
    const auto after=capture_indirect_ledger(trial,strings);
    const auto prologue=intern(strings,"linear_prologue_candidate");
    const auto call_indirect=intern(strings,"call_indirect");
    const auto jump_indirect=intern(strings,"jump_indirect");
    std::set<Address> missing, independently_supported, weak_roots;
    for(const auto& ins:before.instructions) {
        const auto it=position(after,ins.pc);
        if(it!=after.instructions.end() && it->pc==ins.pc && it->size==ins.size)continue;
        missing.insert(ins.pc);
        if(before.roots.contains(ins.pc) || protected_pcs.contains(ins.pc) || !has_new_overlap(before,after,ins))
            independently_supported.insert(ins.pc);
    }

    std::map<Address,std::vector<Address>> missing_successors;
    for(const auto& edge:before.edges) {
        if(!edge.to || !missing.contains(*edge.to))continue;
        if(edge.kind==prologue)weak_roots.insert(*edge.to);
        else if(missing.contains(edge.from))missing_successors[edge.from].push_back(*edge.to);
        else independently_supported.insert(*edge.to);
    }
    const auto from_weak=descendants(missing_successors,std::move(weak_roots));
    independently_supported=descendants(missing_successors,std::move(independently_supported));

    std::set<Address> retired, lost_boundaries;
    for(const auto pc:missing) {
        if(from_weak.contains(pc) && !independently_supported.contains(pc) && !admitted(after,pc))
            retired.insert(pc);
        else lost_boundaries.insert(pc);
    }
    const auto lost_roots=difference(before.roots,after.roots);
    std::set<Address> unadmitted_roots;
    for(const auto root:requested_roots)
        if(!admitted(after,root))unadmitted_roots.insert(root);
    for(const auto root:after.roots)
        if(!admitted(after,root) && (!before.roots.contains(root) || admitted(before,root)))
            unadmitted_roots.insert(root);
    const auto lost_switches=difference(before.switch_pairs,after.switch_pairs);
    const auto added_switches=difference(after.switch_pairs,before.switch_pairs);
    std::vector<BatchEdge> lost_edges;
    auto current=after.edges.begin();
    for(const auto& edge:before.edges) {
        while(current!=after.edges.end() && *current<edge)++current;
        if(current!=after.edges.end() && *current==edge)continue;
        if(retired.contains(edge.from) || (edge.to && edge.kind==prologue && retired.contains(*edge.to)))continue;
        if((edge.kind==call_indirect || edge.kind==jump_indirect) && after.resolved.contains(edge.from))continue;
        lost_edges.push_back(edge);
    }
    std::size_t added_boundaries=0;
    std::vector<Address> unsupported;
    for(const auto& entry:after.instructions) {
        if(admitted(before,entry.pc))continue;
        ++added_boundaries;
        if(!can_lift_instruction(trial.instructions.at(entry.pc)))unsupported.push_back(entry.pc);
    }
    bool new_diagnostics=false;
    auto remaining=before.diagnostics;
    for(const auto& diagnostic:after.diagnostics) {
        const auto match=std::find(remaining.begin(),remaining.end(),diagnostic);
        if(match==remaining.end())new_diagnostics=true;
        else remaining.erase(match);
    }

    std::vector<Address> resolved_open;
    for(const auto pc:before.open)
        if(after.resolved.contains(pc))resolved_open.push_back(pc);
    const auto new_open=difference(after.open,before.open);
    const bool accepted=!before.budget_exhausted && !after.budget_exhausted && !new_diagnostics &&
        lost_roots.empty() && lost_switches.empty() && lost_boundaries.empty() && lost_edges.empty() &&
        unsupported.empty() && unadmitted_roots.empty();
    std::ostringstream out;
    out<<"{\"schema\":\"win2win.indirect-batch.v1\",\"accepted\":"<<(accepted?"true":"false")
       <<",\"input_sha256\":"<<quote(std::string(input_sha256))
       <<",\"prior_boundaries\":"<<before.instructions.size()<<",\"trial_boundaries\":"<<after.instructions.size()
       <<",\"added_boundaries\":"<<added_boundaries<<",\"added_switch_pairs\":"<<added_switches.size()
       <<",\"lost_switch_pairs\":"<<lost_switches.size()<<",\"lost_edges\":"<<lost_edges.size()
       <<",\"budget_exhausted\":"<<(before.budget_exhausted || after.budget_exhausted?"true":"false")
       <<",\"new_diagnostics\":"<<(new_diagnostics?"true":"false")
       <<",\"prior_open_count\":"<<before.open.size()<<",\"trial_open_count\":"<<after.open.size()
       <<",\"resolved_previous_sites\":";
    addresses(out,resolved_open);
    out<<",\"new_open_sites\":";
    addresses(out,new_open);
    out<<",\"retired_prologue_artifacts\":";
    addresses(out,retired);
    out<<",\"lost_boundaries\":";
    addresses(out,lost_boundaries);
    out<<",\"lost_roots\":";
    addresses(out,lost_roots);
    out<<",\"unadmitted_trial_roots\":";
    addresses(out,unadmitted_roots);
    out<<",\"unliftable_new_boundaries\":";
    addresses(out,unsupported);
    out<<",\"unliftable_new_instructions\":[";
    bool first_unsupported=true;
    for(const auto pc:unsupported) {
        if(!first_unsupported)out<<',';
        first_unsupported=false;
        const auto& instruction=trial.instructions.at(pc);
        out<<"{\"address\":"<<pc<<",\"bytes\":"<<quote(instruction_bytes(instruction))
           <<",\"instruction\":"<<quote(instruction.text)<<'}';
    }
    out<<']';
    out<<"}\n";
    return {accepted,out.str()};
}
}
