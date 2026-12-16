#include "win2win/indirect_batch.hpp"
#include "lift_instruction.hpp"

#include <algorithm>
#include <array>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace wr {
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

auto outgoing(const BatchLedger& ledger,Address pc) {
    return std::lower_bound(ledger.edges.begin(),ledger.edges.end(),pc,
        [](const BatchEdge& edge,Address from){return edge.from<from;});
}

std::set<Address> reached_by_direct_flow(const BatchLedger& ledger,BatchStrings& strings,
                                        const std::set<Address>& roots,std::set<Address> targets) {
    if(targets.empty() || roots.empty())return {};
    const std::array kinds{intern(strings,"fallthrough"),intern(strings,"call_direct"),
        intern(strings,"call_continuation"),intern(strings,"branch_taken"),
        intern(strings,"branch_not_taken"),intern(strings,"jump_direct")};
    std::vector<Address> work(roots.begin(),roots.end());
    std::unordered_set<Address> seen(roots.begin(),roots.end());
    std::set<Address> reached;
    for(std::size_t i=0;i<work.size() && !targets.empty();++i) {
        const auto pc=work[i];
        if(!admitted(ledger,pc))continue;
        if(targets.erase(pc))reached.insert(pc);
        for(auto edge=outgoing(ledger,pc);edge!=ledger.edges.end() && edge->from==pc;++edge)
            if(edge->to && std::ranges::find(kinds,edge->kind)!=kinds.end() &&
               seen.insert(*edge->to).second)work.push_back(*edge->to);
    }
    return reached;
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

std::optional<unsigned> jcc_condition(const Instruction& instruction) {
    if(instruction.flow!=Flow::conditional || !instruction.target)return {};
    const auto& decoded=instruction.decoded;
    if(decoded.encoding!=ZYDIS_INSTRUCTION_ENCODING_LEGACY)return {};
    // Classic short and near Jcc use the same condition nibble. LOOP and
    // JCXZ are separate encodings and can depend on register state.
    if((decoded.opcode_map==ZYDIS_OPCODE_MAP_DEFAULT && (decoded.opcode&0xf0u)==0x70u) ||
       (decoded.opcode_map==ZYDIS_OPCODE_MAP_0F && (decoded.opcode&0xf0u)==0x80u))
        return decoded.opcode&0xfu;
    return {};
}

void write_flag_branch_audit(std::ostream& out,const BatchLedger& before,const BatchLedger& after,
                            const Graph& graph,BatchStrings& strings,const std::set<Address>& protected_pcs,
                            const std::set<Address>& roots,std::span<const Address> unsupported,
                            std::span<const Address> new_open,
                            std::span<const std::string_view> labels) {
    struct Ingress {
        const BatchEdge* sole_edge{};
        const BatchEdge* baseline_source_edge{};
        const BatchEdge* other_outside_edge{};
        std::size_t baseline_source_count{},other_outside_count{};
        bool multiple{};
    };
    std::map<Address,Ingress> incoming;
    for(const auto& ins:after.instructions)
        if(!admitted(before,ins.pc))incoming.try_emplace(ins.pc);
    for(const auto& edge:after.edges) {
        if(!edge.to)continue;
        const auto destination=incoming.find(*edge.to);
        if(destination==incoming.end())continue;
        auto& row=destination->second;
        row.multiple|=row.sole_edge!=nullptr;
        row.sole_edge=&edge;
        if(incoming.contains(edge.from))continue;
        if(admitted(before,edge.from)) {
            if(!row.baseline_source_edge)row.baseline_source_edge=&edge;
            ++row.baseline_source_count;
        } else {
            if(!row.other_outside_edge)row.other_outside_edge=&edge;
            ++row.other_outside_count;
        }
    }

    const auto fallthrough=intern(strings,"fallthrough");
    const auto taken_kind=intern(strings,"branch_taken");
    const auto not_taken_kind=intern(strings,"branch_not_taken");
    struct Witness {
        Address producer{}, rejected_target{};
        unsigned rejected_kind{};
        std::string_view flag;
        std::optional<bool> predecessor_taken;
    };
    std::map<Address,Witness> witnesses;
    std::set<Address> entries;
    for(const auto& [pc,source]:incoming) {
        if(source.baseline_source_edge || source.other_outside_edge || graph.roots.contains(pc) ||
           roots.contains(pc) || protected_pcs.contains(pc)) {
            entries.insert(pc);
            continue;
        }
        if(graph.function_candidates.contains(pc) || source.multiple || !source.sole_edge)continue;
        const auto& branch=graph.instructions.at(pc);
        const auto condition=jcc_condition(branch);
        if(!condition)continue;
        const auto producer=graph.instructions.find(source.sole_edge->from);
        if(producer==graph.instructions.end())continue;
        const auto& previous=producer->second;
        const auto edge_kind=source.sole_edge->kind;
        const bool previous_taken=edge_kind==taken_kind;
        if(previous_taken || edge_kind==not_taken_kind) {
            const auto previous_condition=jcc_condition(previous);
            if(!previous_condition || (*previous_condition>>1)!=(*condition>>1) ||
               (previous_taken?*previous.target:previous.next())!=pc)continue;
            // No instruction executes between these two transfers. The
            // predecessor's chosen edge fixes the result of this predicate.
            const bool taken=previous_taken==(*previous_condition==*condition);
            witnesses.emplace(pc,Witness{producer->first,taken?branch.next():*branch.target,
                                         taken?not_taken_kind:taken_kind,{},previous_taken});
            continue;
        }
        if(edge_kind!=fallthrough || previous.flow!=Flow::normal || previous.next()!=pc)continue;
        const auto mnemonic=producer->second.decoded.mnemonic;
        if(mnemonic!=ZYDIS_MNEMONIC_TEST && mnemonic!=ZYDIS_MNEMONIC_AND &&
           mnemonic!=ZYDIS_MNEMONIC_OR && mnemonic!=ZYDIS_MNEMONIC_XOR)continue;
        switch(branch.decoded.mnemonic) {
        case ZYDIS_MNEMONIC_JB:
            witnesses.emplace(pc,Witness{producer->first,*branch.target,taken_kind,"CF",{}});
            break;
        case ZYDIS_MNEMONIC_JNB:
            witnesses.emplace(pc,Witness{producer->first,branch.next(),not_taken_kind,"CF",{}});
            break;
        case ZYDIS_MNEMONIC_JO:
            witnesses.emplace(pc,Witness{producer->first,*branch.target,taken_kind,"OF",{}});
            break;
        case ZYDIS_MNEMONIC_JNO:
            witnesses.emplace(pc,Witness{producer->first,branch.next(),not_taken_kind,"OF",{}});
            break;
        default:break;
        }
    }

    enum class Exclusions { none, flags, flags_and_conditions };
    using PathParents=std::unordered_map<Address,const BatchEdge*>;
    const auto project=[&](Exclusions exclusions,PathParents* parents=nullptr) {
        std::vector<Address> work(entries.begin(),entries.end());
        std::unordered_set<Address> reached(entries.begin(),entries.end());
        for(std::size_t n=0;n<work.size();++n) {
            const auto pc=work[n];
            const auto witness=witnesses.find(pc);
            for(auto edge=outgoing(after,pc);edge!=after.edges.end() && edge->from==pc;++edge) {
                if(!edge->to || !incoming.contains(*edge->to))continue;
                if(exclusions!=Exclusions::none && witness!=witnesses.end() &&
                   (!witness->second.predecessor_taken.has_value() || exclusions==Exclusions::flags_and_conditions) &&
                   edge->kind==witness->second.rejected_kind &&
                   *edge->to==witness->second.rejected_target)continue;
                if(reached.insert(*edge->to).second) {
                    work.push_back(*edge->to);
                    if(parents)parents->emplace(*edge->to,&*edge);
                }
            }
        }
        return reached;
    };
    const auto original=project(Exclusions::none);
    const auto flags_only=project(Exclusions::flags);
    PathParents parents;
    const auto projected=project(Exclusions::flags_and_conditions,&parents);
    const auto removed=[&](std::span<const Address> sites,const auto& reached) {
        std::vector<Address> result;
        for(const auto pc:sites)
            if(reached.contains(pc) && !projected.contains(pc))result.push_back(pc);
        return result;
    };
    out<<R"(,"flag_branch_audit":{"scope":"projection over recorded trial ingress","reachable_new_before":)"
       <<original.size()<<R"(,"reachable_new_after_flag_witnesses":)"<<flags_only.size()
       <<R"(,"reachable_new_after":)"<<projected.size()
       <<R"(,"unsupported_removed_in_projection":)";
    addresses(out,removed(unsupported,original));
    out<<R"(,"unsupported_removed_by_condition_witnesses":)";
    addresses(out,removed(unsupported,flags_only));
    out<<R"(,"open_sites_removed_in_projection":)";
    addresses(out,removed(new_open,original));
    out<<R"(,"open_sites_removed_by_condition_witnesses":)";
    addresses(out,removed(new_open,flags_only));
    std::vector<Address> previously_admitted_open,open_outside_recorded_reach;
    for(const auto pc:new_open) {
        if(admitted(before,pc))previously_admitted_open.push_back(pc);
        else if(!original.contains(pc))open_outside_recorded_reach.push_back(pc);
    }
    out<<R"(,"previously_admitted_new_open_sites":)";
    addresses(out,previously_admitted_open);
    out<<R"(,"new_open_sites_outside_recorded_reach":)";
    addresses(out,open_outside_recorded_reach);
    out<<R"(,"witnesses":[)";
    bool first=true;
    for(const auto& [pc,witness]:witnesses) {
        if(witness.predecessor_taken.has_value())continue;
        if(!first)out<<',';
        first=false;
        out<<R"({"branch":)"<<pc<<R"(,"producer":)"<<witness.producer
           <<R"(,"flag":")"<<witness.flag<<R"(","value":0,"excluded_target":)"<<witness.rejected_target<<'}';
    }
    out<<R"(],"condition_witnesses":[)";
    first=true;
    for(const auto& [pc,witness]:witnesses) {
        if(!witness.predecessor_taken.has_value())continue;
        if(!first)out<<',';
        first=false;
        out<<R"({"branch":)"<<pc<<R"(,"predecessor":)"<<witness.producer
           <<R"(,"predecessor_taken":)"<<(*witness.predecessor_taken?"true":"false")
           <<R"(,"excluded_target":)"<<witness.rejected_target<<'}';
    }

    // Record one shortest path per sampled reachable site. Keep the
    // transfers nearest each site if the full path exceeds the report bound.
    constexpr std::size_t max_paths=64,max_transfers=128;
    std::set<Address> sampled_entries;
    const auto write_paths=[&](std::span<const Address> sites) {
        std::size_t reachable=0;
        for(const auto pc:sites) {
            if(!projected.contains(pc))continue;
            if(reachable++>=max_paths)continue;
            if(reachable>1)out<<',';
            Address entry=pc;
            std::size_t path_edges=0,omitted=0;
            std::vector<const BatchEdge*> transfers;
            for(auto parent=parents.find(entry);parent!=parents.end();parent=parents.find(entry)) {
                const auto* edge=parent->second;
                entry=edge->from;
                ++path_edges;
                if(edge->kind==fallthrough)continue;
                if(transfers.size()<max_transfers)transfers.push_back(edge);
                else ++omitted;
            }
            sampled_entries.insert(entry);
            out<<R"({"pc":)"<<pc<<R"(,"entry":)"<<entry<<R"(,"path_edges":)"<<path_edges
               <<R"(,"omitted_transfers":)"<<omitted<<R"(,"transfers":[)";
            bool first_transfer=true;
            for(auto it=transfers.rbegin();it!=transfers.rend();++it) {
                if(!first_transfer)out<<',';
                first_transfer=false;
                const auto& edge=**it;
                out<<R"({"from":)"<<edge.from<<R"(,"to":)"<<*edge.to
                   <<R"(,"kind":)"<<quote(std::string(labels[edge.kind]))<<'}';
            }
            out<<"]}";
        }
        return reachable;
    };
    out<<R"(],"residual_paths":[)";
    const auto reachable_unsupported=write_paths(unsupported);
    out<<R"(],"reachable_unsupported":)"<<reachable_unsupported
       <<R"(,"residual_paths_truncated":)"<<(reachable_unsupported>max_paths?"true":"false")
       <<R"(,"residual_open_paths":[)";
    const auto reachable_open=write_paths(new_open);
    out<<R"(],"reachable_new_open":)"<<reachable_open
       <<R"(,"residual_open_paths_truncated":)"<<(reachable_open>max_paths?"true":"false")
       <<R"(,"reachable_new_open_sites":)";
    std::vector<Address> reachable_open_sites;
    for(const auto pc:new_open)
        if(projected.contains(pc))reachable_open_sites.push_back(pc);
    addresses(out,reachable_open_sites);
    const auto write_predecessor=[&](const BatchEdge* edge) {
        if(!edge)out<<"null";
        else out<<R"({"from":)"<<edge->from
                <<R"(,"kind":)"<<quote(std::string(labels[edge->kind]))<<'}';
    };
    out<<R"(,"residual_ingress":[)";
    first=true;
    for(const auto pc:sampled_entries) {
        if(!first)out<<',';
        first=false;
        const auto& source=incoming.at(pc);
        out<<R"({"pc":)"<<pc<<R"(,"requested_root":)"<<(roots.contains(pc)?"true":"false")
           <<R"(,"graph_root":)"<<(graph.roots.contains(pc)?"true":"false")
           <<R"(,"protected_pc":)"<<(protected_pcs.contains(pc)?"true":"false")
           <<R"(,"function_candidate":)"<<(graph.function_candidates.contains(pc)?"true":"false")
           <<R"(,"baseline_source_edge_count":)"<<source.baseline_source_count
           <<R"(,"other_outside_edge_count":)"<<source.other_outside_count
           <<R"(,"sample_baseline_source_edge":)";
        write_predecessor(source.baseline_source_edge);
        out<<R"(,"sample_other_outside_edge":)";
        write_predecessor(source.other_outside_edge);
        out<<'}';
    }
    out<<"]}";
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
                                       const std::set<Address>& requested_roots,std::string_view input_sha256,
                                       const std::set<Address>& excluded_prologues,bool preserve_layout,
                                       bool audit_flag_branches,std::string_view baseline_graph_sha256) {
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
        if(!preserve_layout && from_weak.contains(pc) && !independently_supported.contains(pc) && !admitted(after,pc))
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
    std::set<Address> missing_prologue_targets;
    auto current=after.edges.begin();
    for(const auto& edge:before.edges) {
        while(current!=after.edges.end() && *current<edge)++current;
        if(current!=after.edges.end() && *current==edge)continue;
        if(retired.contains(edge.from) || (edge.to && edge.kind==prologue && retired.contains(*edge.to)))continue;
        if((edge.kind==call_indirect || edge.kind==jump_indirect) && after.resolved.contains(edge.from))continue;
        if(edge.kind==prologue && edge.to && admitted(before,*edge.to) && !missing.contains(*edge.to))
            missing_prologue_targets.insert(*edge.to);
        lost_edges.push_back(edge);
    }
    const auto superseded_prologues=reached_by_direct_flow(after,strings,requested_roots,
                                                          std::move(missing_prologue_targets));
    std::erase_if(lost_edges,[&](const auto& edge){
        return edge.kind==prologue && edge.to && superseded_prologues.contains(*edge.to);
    });
    std::size_t added_boundaries=0;
    std::vector<Address> unsupported;
    for(const auto& entry:after.instructions) {
        if(admitted(before,entry.pc))continue;
        ++added_boundaries;
        if(!lift_instruction::can_lower(trial.instructions.at(entry.pc)))unsupported.push_back(entry.pc);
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
       <<",\"input_sha256\":"<<quote(std::string(input_sha256));
    if(!baseline_graph_sha256.empty())out<<",\"baseline_graph_sha256\":"<<quote(std::string(baseline_graph_sha256));
    out<<",\"prior_boundaries\":"<<before.instructions.size()<<",\"trial_boundaries\":"<<after.instructions.size()
       <<",\"added_boundaries\":"<<added_boundaries<<",\"added_switch_pairs\":"<<added_switches.size()
       <<",\"lost_switch_pairs\":"<<lost_switches.size()<<",\"lost_edges\":"<<lost_edges.size()
       <<",\"budget_exhausted\":"<<(before.budget_exhausted || after.budget_exhausted?"true":"false")
       <<",\"new_diagnostics\":"<<(new_diagnostics?"true":"false")
       <<",\"prior_open_count\":"<<before.open.size()<<",\"trial_open_count\":"<<after.open.size()
       <<",\"lost_edge_details\":[";
    std::vector<std::string_view> labels(strings.size());
    for(const auto& [label,id]:strings)labels[id]=label;
    const auto write_edge=[&](const BatchEdge& edge) {
        out<<"\"from\":"<<edge.from<<",\"to\":";
        if(edge.to)out<<*edge.to;
        else out<<"null";
        out<<",\"kind\":"<<quote(std::string(labels[edge.kind]))
           <<",\"detail\":"<<quote(std::string(labels[edge.detail]));
    };
    bool first_lost=true;
    for(const auto& edge:lost_edges) {
        if(!first_lost)out<<',';
        first_lost=false;
        out<<'{';
        write_edge(edge);
        out<<",\"trial_edges\":[";
        auto replacement=outgoing(after,edge.from);
        bool first_replacement=true;
        unsigned replacements=0;
        for(;replacement!=after.edges.end() && replacement->from==edge.from;++replacement) {
            if(std::binary_search(before.edges.begin(),before.edges.end(),*replacement))continue;
            if(replacements==32)break;
            ++replacements;
            if(!first_replacement)out<<',';
            first_replacement=false;
            out<<'{';
            write_edge(*replacement);
            out<<'}';
        }
        out<<"],\"trial_edges_truncated\":"
           <<(replacement!=after.edges.end() && replacement->from==edge.from?"true":"false")<<'}';
    }
    out<<"],\"superseded_prologue_sites\":";
    addresses(out,superseded_prologues);
    out<<",\"resolved_previous_sites\":";
    addresses(out,resolved_open);
    out<<",\"new_open_sites\":";
    addresses(out,new_open);
    out<<",\"retired_prologue_artifacts\":";
    addresses(out,retired);
    out<<",\"lost_boundaries\":";
    addresses(out,lost_boundaries);
    out<<",\"lost_roots\":";
    addresses(out,lost_roots);
    out<<",\"requested_trial_roots\":";
    addresses(out,requested_roots);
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
           <<",\"instruction\":"<<quote(instruction.format())<<'}';
    }
    out<<']';
    if(!excluded_prologues.empty()) {
        out<<",\"trial_prologue_exclusions\":[";
        bool first=true;
        for(const auto pc:excluded_prologues) {
            if(!first)out<<',';
            first=false;
            out<<"{\"pc\":"<<pc<<",\"skipped_guess\":"
               <<(trial.skipped_prologue_guesses.contains(pc)?"true":"false")
               <<",\"admitted\":"<<(admitted(after,pc)?"true":"false")<<'}';
        }
        out<<']';
    }
    if(preserve_layout) {
        std::map<Address,std::vector<const BatchEdge*>> trial_sources,baseline_sources;
        for(const auto& [pc,conflict]:trial.layout_conflicts) {
            trial_sources.try_emplace(pc);
            baseline_sources.try_emplace(conflict.baseline.pc);
        }
        const auto collect_sources=[](const auto& edges,auto& destinations) {
            if(destinations.empty())return;
            for(const auto& edge:edges) {
                if(!edge.to)continue;
                if(const auto it=destinations.find(*edge.to);it!=destinations.end())
                    it->second.push_back(&edge);
            }
        };
        collect_sources(after.edges,trial_sources);
        collect_sources(before.edges,baseline_sources);
        const auto write_sources=[&](const auto& sources) {
            out<<'[';
            bool first_source=true;
            for(const auto* source:sources) {
                if(!first_source)out<<',';
                first_source=false;
                out<<'{';
                write_edge(*source);
                out<<'}';
            }
            out<<']';
        };
        out<<R"(,"preserve_baseline_layout":true,"layout_conflicts":[)";
        bool first=true;
        for(const auto& [pc,conflict]:trial.layout_conflicts) {
            if(!first)out<<',';
            first=false;
            out<<R"({"attempted_pc":)"<<pc<<R"(,"attempted_size":)"<<conflict.attempted.size
               <<R"(,"baseline_pc":)"<<conflict.baseline.pc<<R"(,"baseline_size":)"
               <<conflict.baseline.size
               <<R"(,"attempted_root":)"<<(after.roots.contains(pc)?"true":"false")
               <<R"(,"baseline_root":)"<<(before.roots.contains(conflict.baseline.pc)?"true":"false")
               <<R"(,"trial_incoming":)";
            write_sources(trial_sources.at(pc));
            out<<R"(,"baseline_incoming":)";
            write_sources(baseline_sources.at(conflict.baseline.pc));
            out<<'}';
        }
        out<<']';
    }
    if(audit_flag_branches)
        write_flag_branch_audit(out,before,after,trial,strings,protected_pcs,requested_roots,unsupported,new_open,labels);
    out<<"}\n";
    return {accepted,out.str()};
}
}
