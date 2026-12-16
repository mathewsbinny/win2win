#pragma once
#include "win2win/runtime.hpp"
namespace wr {
enum class DivisionStatus : std::uint8_t { none,zero_divisor,quotient_overflow,signed_overflow };
namespace detail {
[[noreturn]] void raise_guest_fault(FaultKind kind,U32 pc,const char* message);
[[noreturn]] void raise_divide_fault(DivideError error,U32 pc,const char* message);
[[noreturn]] void raise_division_status(DivisionStatus status,U32 pc);
}
inline void tick(std::uint64_t& budget,U32 pc) {
    if(!budget)detail::raise_guest_fault(FaultKind::budget,pc,"execution budget exhausted");
    --budget;
}
inline U32 crc32c(U32 crc,U32 value,unsigned width) noexcept {
    crc^=value&mask(width);
    for(unsigned bit=0;bit<width;++bit)
        crc=(crc>>1)^((0u-(crc&1u))&0x82f63b78u);
    return crc;
}
inline std::int64_t signed_value(U32 v,unsigned w) {return std::bit_cast<std::int32_t>(sign_extend(v,w));}
// kind: SHL=0 SHR=1 SAR=2 ROL=3 ROR=4 RCL=5 RCR=6.
template<class State>
inline U32 shift(State& s,U32 a,U32 count,unsigned w,unsigned kind) {
    a&=mask(w);const U32 sign=U32(1)<<(w-1);const unsigned masked=count&31u;
    if(!masked)return a;
    unsigned n=masked;U32 carry=s.flags&CF;
    if(kind>=5 && w<32)n%=w+1;
    if(!n) {
        // Only a zero MASKED count preserves OF. A nonzero count that becomes
        // zero modulo 9/17 still leaves OF undefined (RCL/RCR full cycles).
        // Preserve CF and all other flags and the destination in this case.
        update_flag_definitions(s,0,OF);
        return a;
    }
    const U32 old=a;
    for(unsigned k=0;k<n;++k) {
        if(kind==0 || kind==3 || kind==5){const U32 next=(a&sign)?1u:0u;a=((a<<1)|(kind==3?next:kind==5?carry:0u))&mask(w);carry=next;}
        else {const U32 next=a&1u;a=(a>>1)|(kind==2?(a&sign):kind==4?(next?sign:0u):kind==6?(carry?sign:0u):0u);carry=next;}
    }
    if(kind<3) {
        s.flags=(s.flags&~(SF|ZF|PF|CF))|szp(a,w)|(carry?CF:0u);
        update_flag_definitions(s,SF|ZF|PF|CF,AF);
        if(kind<2 && masked>=w)update_flag_definitions(s,0,CF);
    } else {s.flags=(s.flags&~CF)|(carry?CF:0u);update_flag_definitions(s,CF);}
    if(masked==1) {
        U32 of=0;
        if(kind==0 || kind==3 || kind==5)of=bool(a&sign)!=bool(carry)?OF:0u;
        else if(kind==1)of=(old&sign)?OF:0u;
        else if(kind==4 || kind==6)of=bool(a&sign)!=bool(a&(sign>>1))?OF:0u;
        s.flags=(s.flags&~OF)|of;update_flag_definitions(s,OF);
    }else update_flag_definitions(s,0,OF);
    return a;
}
template<class State>
inline U32 double_shift_at(State& s,U32 eip,U32 a,U32 b,U32 count,unsigned w,bool right) {
    const unsigned n=count&31u;a&=mask(w);b&=mask(w);if(!n)return a;
    if(n>w)detail::raise_guest_fault(FaultKind::unsupported,eip,"undefined SHLD/SHRD destination");
    const std::uint64_t wide=right?(std::uint64_t(b)<<w)|a:(std::uint64_t(a)<<w)|b;
    const U32 result=right?U32(wide>>n)&mask(w):U32((wide<<n)>>w)&mask(w);
    const U32 carry=right?((a>>(n-1))&1u):((a>>(w-n))&1u);
    s.flags=(s.flags&~(SF|ZF|PF|CF))|szp(result,w)|(carry?CF:0u);
    update_flag_definitions(s,SF|ZF|PF|CF,AF);
    if(n==1){const auto of=((a^result)&(U32(1)<<(w-1)))?OF:0u;s.flags=(s.flags&~OF)|of;update_flag_definitions(s,OF);}
    else update_flag_definitions(s,0,OF);
    return result;
}
template<class State>
inline U32 double_shift(State& s,U32 a,U32 b,U32 count,unsigned w,bool right) {
    return double_shift_at(s,s.eip,a,b,count,w,right);
}
template<class State>
inline void multiply_flags(State& s,bool overflow) {
    s.flags=(s.flags&~(CF|OF))|(overflow?(CF|OF):0u);
    update_flag_definitions(s,CF|OF,STATUS_FLAGS);
}
template<class State>
inline U32 imul(State& s,U32 a,U32 b,unsigned w) {
    const auto product=signed_value(a,w)*signed_value(b,w);const U32 low=U32(product)&mask(w);
    multiply_flags(s,product!=signed_value(low,w));return low;
}
template<class State>
inline void multiply(State& s,U32 b,unsigned w,bool is_signed) {
    const U32 a=reg(s,EAX,w);
    const std::uint64_t product=is_signed?std::uint64_t(signed_value(a,w)*signed_value(b,w)):std::uint64_t(a)*(b&mask(w));
    const U32 low=U32(product)&mask(w),high=U32(product>>w)&mask(w);
    const bool overflow=is_signed?(high!=(low&(U32(1)<<(w-1))?mask(w):0u)):(high!=0);
    if(w==8)set_reg(s,EAX,U32(product),16);else {set_reg(s,EAX,low,w);set_reg(s,EDX,high,w);}
    multiply_flags(s,overflow);
}
template<unsigned Width,bool Signed,class State>
DivisionStatus try_divide(State& s,U32 divisor) noexcept {
    static_assert(Width==8 || Width==16 || Width==32);
    constexpr U32 part_mask=U32((std::uint64_t{1}<<Width)-1);
    divisor&=part_mask;
    if(!divisor)return DivisionStatus::zero_divisor;
    const std::uint64_t dividend=Width==8?s.r[EAX]&0xffffu:
        (std::uint64_t(s.r[EDX]&part_mask)<<Width)|(s.r[EAX]&part_mask);

    U32 quotient{},remainder{};
    if constexpr(Signed) {
        const auto a=Width==32?std::bit_cast<std::int64_t>(dividend):signed_value(U32(dividend),Width*2);
        const auto b=signed_value(divisor,Width);
        if(a==std::numeric_limits<std::int64_t>::min() && b==-1)return DivisionStatus::signed_overflow;
        const auto q=a/b;
        constexpr auto limit=std::int64_t{1}<<(Width-1);
        if(q < -limit || q>=limit)return DivisionStatus::quotient_overflow;
        quotient=U32(q);remainder=U32(a%b);
    } else {
        const auto q=dividend/divisor;
        if(q>part_mask)return DivisionStatus::quotient_overflow;
        quotient=U32(q);remainder=U32(dividend%divisor);
    }

    if constexpr(Width==8) {
        s.r[EAX]=(s.r[EAX]&0xffff0000u)|((remainder&0xffu)<<8)|(quotient&0xffu);
    } else {
        s.r[EAX]=(s.r[EAX]&~part_mask)|(quotient&part_mask);
        s.r[EDX]=(s.r[EDX]&~part_mask)|(remainder&part_mask);
    }
    update_flag_definitions(s,0,STATUS_FLAGS);
    return DivisionStatus::none;
}

template<class State>
inline void divide(State& s,U32 divisor,unsigned w,bool is_signed) {
    DivisionStatus status{};
    switch(w) {
    case 8: status=is_signed?try_divide<8,true>(s,divisor):try_divide<8,false>(s,divisor);break;
    case 16:status=is_signed?try_divide<16,true>(s,divisor):try_divide<16,false>(s,divisor);break;
    case 32:status=is_signed?try_divide<32,true>(s,divisor):try_divide<32,false>(s,divisor);break;
    default:throw std::runtime_error("unsupported integer width");
    }
    if(status!=DivisionStatus::none)detail::raise_division_status(status,s.eip);
}
template<class State>
inline bool test_condition(const State& s,unsigned cc) {
    const bool c=s.flags&CF,z=s.flags&ZF,o=s.flags&OF,sign=s.flags&SF,p=s.flags&PF;
    switch(cc&15){case 0:return o;case 1:return !o;case 2:return c;case 3:return !c;
    case 4:return z;case 5:return !z;case 6:return c||z;case 7:return !(c||z);
    case 8:return sign;case 9:return !sign;case 10:return p;case 11:return !p;
    case 12:return sign!=o;case 13:return sign==o;case 14:return z||sign!=o;default:return !z&&sign==o;}
}
template<class State>
inline U32 scan(State& s,U32 source,U32 old,unsigned w,bool reverse) {
    source&=mask(w);update_flag_definitions(s,ZF,STATUS_FLAGS);
    if(!source){s.flags|=ZF;return old;}// Architecturally undefined destination retained.
    s.flags&=~ZF;return reverse?31u-unsigned(std::countl_zero(source)):unsigned(std::countr_zero(source));
}
template<class State>
inline U32 bit_op(State& s,U32 value,U32 bit,unsigned w,unsigned kind) {
    bit%=w;const U32 m=U32(1)<<bit;
    s.flags=(s.flags&~CF)|((value&m)?CF:0u);
    update_flag_definitions(s,CF,(OF|SF|AF|PF));
    if(kind==1)return value|m;if(kind==2)return value&~m;if(kind==3)return value^m;return value;
}
template<class MemoryView>
inline void cmpxchg8b(Cpu& cpu, MemoryView& memory, U32 address) {
    std::uint64_t expected = std::uint64_t(cpu.r[EAX]) | (std::uint64_t(cpu.r[EDX]) << 32);
    const std::uint64_t desired = std::uint64_t(cpu.r[EBX]) | (std::uint64_t(cpu.r[ECX]) << 32);
    const bool equal = memory.atomic_cmpxchg64(address, expected, desired);
    if (!equal) {
        cpu.r[EAX] = U32(expected);
        cpu.r[EDX] = U32(expected >> 32);
    }
    cpu.flags = (cpu.flags & ~ZF) | (equal ? ZF : 0u);
    update_flag_definitions(cpu,ZF);
}

inline U32 bit_address(U32 base,U32 bit,unsigned w) {
    const auto b=signed_value(bit,w);
    const auto words=b>=0?b/std::int64_t(w):-((-b+std::int64_t(w)-1)/std::int64_t(w));
    return base+U32(words*std::int64_t(w/8));
}
// kind MOVS=0 STOS=1 LODS=2 CMPS=3 SCAS=4. repeat 0=none 1=REP/REPE 2=REPNE.
inline void string_op(Cpu& s,Memory& m,unsigned kind,unsigned w,unsigned address_width,unsigned repeat,unsigned segment,std::uint64_t& budget) {
    const U32 am=mask(address_width),step=w/8;
    if(kind==0 && w==32 && address_width==32 && repeat==1 && !segment && !(s.flags&DF)) {
        const auto count=s.r[ECX];
        if(count>=4 && count<=Memory::PAGE/4 && count<=budget) {
            const auto bytes=count*4;
            if(m.try_copy_disjoint_owned_pages(s.r[EDI],s.r[ESI],bytes)) {
                s.r[ESI]+=bytes;
                s.r[EDI]+=bytes;
                s.r[ECX]=0;
                budget-=count;
                return;
            }
        }
    }
    for(;;) {
        if(repeat && !reg(s,ECX,address_width))return;
        tick(budget,s.eip);
        const U32 si=reg(s,ESI,address_width),di=reg(s,EDI,address_width);
        const U32 source=segment_address(s,si,segment);
        if(kind==0){auto v=m.load(source,w);m.store(di,v,w);}
        else if(kind==1)m.store(di,reg(s,EAX,w),w);
        else if(kind==2)set_reg(s,EAX,m.load(source,w),w);
        else {auto a=kind==3?m.load(source,w):reg(s,EAX,w);auto b=m.load(di,w);(void)sub(s,a,b,w);}
        const U32 delta=(s.flags&DF)?0u-step:step;
        if(kind==0 || kind==2 || kind==3)set_reg(s,ESI,(si+delta)&am,address_width);
        if(kind==0 || kind==1 || kind==3 || kind==4)set_reg(s,EDI,(di+delta)&am,address_width);
        if(!repeat)return;
        set_reg(s,ECX,(reg(s,ECX,address_width)-1)&am,address_width);
        if(kind>=3 && ((repeat==1 && !(s.flags&ZF)) || (repeat==2 && (s.flags&ZF))))return;
    }
}
}
