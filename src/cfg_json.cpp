#include "win2win/core.hpp"

#include <sstream>

namespace wr {

std::string Graph::json(const Image& image) const {
    std::ostringstream o;
    o<<"{\"schema\":\"win2win.cfg.v1\",\"decoder\":\"Zydis 4.1.1\",\"guest_bits\":32,\"entry\":"<<entry
     <<",\"budget_exhausted\":"<<(budget_exhausted?"true":"false")<<",\"whole_program_complete\":false,\"image\":"<<image.json();
    o<<",\"roots\":[";bool first=true;for(auto a:roots){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"function_candidates\":[";first=true;for(auto a:function_candidates){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"blocks\":[";first=true;
    for(const auto& [a,b]:blocks){if(!first)o<<',';first=false;o<<"{\"start\":"<<a<<",\"end\":"<<b.end<<",\"instructions\":[";bool f=true;for(auto pc:b.instructions){if(!f)o<<',';f=false;o<<pc;}o<<"]}";}
    o<<"],\"instructions\":[";first=true;
    for(const auto& [a,i]:instructions){
        if(!first)o<<',';
        first=false;
        o<<"{\"address\":"<<a<<",\"size\":"<<unsigned(i.decoded.length)<<",\"text\":"<<quote(i.format())<<",\"mnemonic\":"<<quote(ZydisMnemonicGetString(i.decoded.mnemonic))<<",\"bytes\":";
        std::string bs;constexpr char digits[]="0123456789abcdef";for(auto b:i.bytes){bs+=digits[b>>4];bs+=digits[b&15];}o<<quote(bs)<<",\"operands\":[";
        for(unsigned n=0;n<i.decoded.operand_count_visible;++n){
            if(n)o<<',';
            const auto& op=i.operands[n];o<<"{\"width\":"<<op.size;
            if(op.type==ZYDIS_OPERAND_TYPE_REGISTER)o<<",\"kind\":\"register\",\"register\":"<<quote(ZydisRegisterGetString(op.reg.value));
            else if(op.type==ZYDIS_OPERAND_TYPE_IMMEDIATE)o<<",\"kind\":\"immediate\",\"value_hex\":"<<quote(hex(op.imm.value.u))<<",\"signed\":"<<(op.imm.is_signed?"true":"false")<<",\"relative\":"<<(op.imm.is_relative?"true":"false");
            else if(op.type==ZYDIS_OPERAND_TYPE_MEMORY)o<<",\"kind\":\"memory\",\"base\":"<<quote(ZydisRegisterGetString(op.mem.base))<<",\"index\":"<<quote(ZydisRegisterGetString(op.mem.index))<<",\"scale\":"<<unsigned(op.mem.scale)<<",\"displacement\":"<<op.mem.disp.value<<",\"segment\":"<<quote(ZydisRegisterGetString(op.mem.segment))<<",\"address_width\":"<<unsigned(i.decoded.address_width);
            else o<<",\"kind\":\"unsupported\"";
            o<<'}';
        }
        o<<"]}";
    }
    o<<"],\"edges\":[";first=true;for(const auto& e:edges){if(!first)o<<',';first=false;o<<"{\"from\":"<<e.from<<",\"to\":";if(e.to)o<<*e.to;else o<<"null";o<<",\"kind\":"<<quote(e.kind)<<",\"detail\":"<<quote(e.detail)<<'}';}
    o<<"],\"jump_table_candidates\":[";first=true;for(auto a:jump_table_candidates){if(!first)o<<',';first=false;o<<a;}
    o<<"],\"recovered_tables\":[";first=true;
    for(const auto& t:recovered_tables){if(!first)o<<',';first=false;o<<"{\"branch\":"<<t.branch<<",\"guard\":"<<t.guard<<",\"table\":"<<t.table<<",\"runtime_target_still_checked\":true,\"targets\":[";bool f=true;for(auto a:t.targets){if(!f)o<<',';f=false;o<<a;}o<<"]}";}
    o<<"],\"diagnostics\":[";first=true;for(const auto& d:diagnostics){if(!first)o<<',';first=false;o<<quote(d);}o<<"]}\n";return o.str();
}

} // namespace wr
