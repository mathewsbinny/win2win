#include "win2win/fp_fast.hpp"
#include "win2win/sse.hpp"
#include <iostream>
#include <stdexcept>
extern "C" void wr_x87_217_m0(void*,void*,wr::U32*); // FLD m32
extern "C" void wr_x87_217_r224(void*,void*,wr::U32*); // FCHS
extern "C" void wr_x87_217_r225(void*,void*,wr::U32*); // FABS
extern "C" void wr_x87_217_r193(void*,void*,wr::U32*); // FLD ST(1)
extern "C" void wr_x87_217_r201(void*,void*,wr::U32*); // FXCH ST(1)
extern "C" void wr_x87_221_r209(void*,void*,wr::U32*); // FST ST(1)
extern "C" void wr_x87_221_r216(void*,void*,wr::U32*); // FSTP ST(0)
extern "C" void wr_x87_221_r217(void*,void*,wr::U32*); // FSTP ST(1)
extern "C" void wr_x87_216_r193(void*,void*,wr::U32*); // FADD ST(0), ST(1)
extern "C" void wr_x87_216_r201(void*,void*,wr::U32*); // FMUL ST(0), ST(1)
extern "C" void wr_x87_216_r225(void*,void*,wr::U32*); // FSUB ST(0), ST(1)
extern "C" void wr_x87_216_r233(void*,void*,wr::U32*); // FSUBR ST(0), ST(1)
extern "C" void wr_x87_216_r241(void*,void*,wr::U32*); // FDIV ST(0), ST(1)
extern "C" void wr_x87_216_r249(void*,void*,wr::U32*); // FDIVR ST(0), ST(1)
extern "C" void wr_x87_222_r193(void*,void*,wr::U32*); // FADDP ST(1), ST(0)
extern "C" void wr_x87_216_r209(void*, void*, wr::U32*); // FCOM ST(1)
extern "C" void wr_x87_216_r217(void*, void*, wr::U32*); // FCOMP ST(1)
extern "C" void wr_x87_218_r233(void*, void*, wr::U32*); // FUCOMPP
extern "C" void wr_x87_222_r217(void*, void*, wr::U32*); // FCOMPP
extern "C" void wr_x87_219_r233(void*, void*, wr::U32*); // FUCOMI ST(1)
extern "C" void wr_x87_219_r241(void*, void*, wr::U32*); // FCOMI ST(1)
extern "C" void wr_x87_223_r233(void*, void*, wr::U32*); // FUCOMIP ST(1)
extern "C" void wr_x87_223_r241(void*, void*, wr::U32*); // FCOMIP ST(1)
extern "C" void wr_x87_216_m2(void*, void*, wr::U32*); // FCOM m32
extern "C" void wr_x87_216_m3(void*, void*, wr::U32*); // FCOMP m32
extern "C" void wr_x87_220_m2(void*, void*, wr::U32*); // FCOM m64
extern "C" void wr_x87_220_m3(void*, void*, wr::U32*); // FCOMP m64
extern "C" void wr_x87_222_m2(void*, void*, wr::U32*); // FICOM m16
extern "C" void wr_x87_222_m3(void*, void*, wr::U32*); // FICOMP m16
extern "C" void wr_x87_218_m2(void*, void*, wr::U32*); // FICOM m32
extern "C" void wr_x87_218_m3(void*, void*, wr::U32*); // FICOMP m32
extern "C" void wr_x87_217_r232(void*, void*, wr::U32*); // FLD1
extern "C" void wr_x87_217_r238(void*, void*, wr::U32*); // FLDZ
extern "C" void wr_x87_221_m0(void*, void*, wr::U32*); // FLD m64
extern "C" void wr_x87_219_m5(void*, void*, wr::U32*); // FLD m80
extern "C" void wr_x87_223_m0(void*, void*, wr::U32*); // FILD m16
extern "C" void wr_x87_219_m0(void*, void*, wr::U32*); // FILD m32
extern "C" void wr_x87_223_m5(void*, void*, wr::U32*); // FILD m64
extern "C" void wr_x87_217_m2(void*, void*, wr::U32*); // FST m32
extern "C" void wr_x87_217_m3(void*, void*, wr::U32*); // FSTP m32
extern "C" void wr_x87_221_m2(void*, void*, wr::U32*); // FST m64
extern "C" void wr_x87_221_m3(void*, void*, wr::U32*); // FSTP m64
extern "C" void wr_x87_219_m7(void*, void*, wr::U32*); // FSTP m80
extern "C" void wr_x87_223_m2(void*, void*, wr::U32*); // FIST m16
extern "C" void wr_x87_223_m3(void*, void*, wr::U32*); // FISTP m16
extern "C" void wr_x87_219_m2(void*, void*, wr::U32*); // FIST m32
extern "C" void wr_x87_219_m3(void*, void*, wr::U32*); // FISTP m32
extern "C" void wr_x87_223_m7(void*, void*, wr::U32*); // FISTP m64
extern "C" void wr_x87_216_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_216_m1(void*, void*, wr::U32*);
extern "C" void wr_x87_216_m4(void*, void*, wr::U32*);
extern "C" void wr_x87_216_m5(void*, void*, wr::U32*);
extern "C" void wr_x87_216_m6(void*, void*, wr::U32*);
extern "C" void wr_x87_216_m7(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m1(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m4(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m5(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m6(void*, void*, wr::U32*);
extern "C" void wr_x87_220_m7(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m1(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m4(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m5(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m6(void*, void*, wr::U32*);
extern "C" void wr_x87_222_m7(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m0(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m1(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m4(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m5(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m6(void*, void*, wr::U32*);
extern "C" void wr_x87_218_m7(void*, void*, wr::U32*);
extern "C" void wr_x87_217_r250(void*, void*, wr::U32*); // FSQRT
extern "C" void wr_sse_243_94_r1(void*,void*,wr::U32*); // DIVSS xmm0,xmm1
extern "C" void wr_cmpps_0(void*,void*,wr::U32*);
extern "C" void wr_cmpps_1(void*,void*,wr::U32*);
extern "C" void wr_cmpps_2(void*,void*,wr::U32*);
extern "C" void wr_cmpps_3(void*,void*,wr::U32*);
extern "C" void wr_cmpps_4(void*,void*,wr::U32*);
extern "C" void wr_cmpps_5(void*,void*,wr::U32*);
extern "C" void wr_cmpps_6(void*,void*,wr::U32*);
extern "C" void wr_cmpps_7(void*,void*,wr::U32*);
extern "C" void wr_mmx_42_r1(void*,void*,wr::U32*); // CVTPI2PS xmm0,mm1
extern "C" void wr_mmx_42_m0(void*,void*,wr::U32*); // CVTPI2PS xmm0,m64
extern "C" void wr_mmx_45_r1(void*,void*,wr::U32*); // CVTPS2PI mm0,xmm1
extern "C" void wr_mmx_45_m0(void*,void*,wr::U32*); // CVTPS2PI mm0,m64
extern "C" void wr_mmx_96_m2(void*,void*,wr::U32*); // PUNPCKLBW mm2,m32
extern "C" void wr_mmx_127_m2(void*,void*,wr::U32*); // MOVQ m64,mm2
extern "C" void wr_mmx_242_m2(void*,void*,wr::U32*); // PSLLD mm2,m64
#define CHECK(x) do{if(!(x))throw std::runtime_error("FP fault check failed: " #x);}while(0)
template<class F> void fault(F&& f,wr::FaultKind kind){bool seen=false;try{f();}catch(const wr::GuestFault& e){seen=true;CHECK(e.kind==kind);}CHECK(seen);}
static void exact_x87_sign() {
    struct Value { std::uint64_t significand; std::uint16_t sign_exponent; };
    constexpr Value values[]{
        {0x8000000000000001ull,0x3fffu}, // 1 + 2^-63.
        {0xfedcba9876543210ull,0x8001u}, // Below the double exponent range.
        {0x8000000000000001ull,0x7ffeu}, // Above the double exponent range.
        {0,0x8000u},                    // Negative zero.
        {0x8000000000000000ull,0xffffu}, // Negative infinity.
        {0x8000000000000001ull,0x7fffu}, // Signaling NaN.
        {1,0},                         // Extended subnormal.
        {0,0x3fffu},                   // Unsupported encoding.
    };
    for(const bool absolute:{false,true}) {
        const auto native=absolute?wr_x87_217_r225:wr_x87_217_r224;
        const unsigned opcode=absolute?0x1e1u:0x1e0u;
        for(const unsigned top:{0u,5u}) {
            for(const auto value:values) {
                wr::Cpu cpu;
                cpu.fp.put16(2,std::uint16_t((top<<11)|0x0200u));
                cpu.fp.bytes[4]=std::uint8_t(1u<<top);
                cpu.fp.put64(32,value.significand);
                cpu.fp.put16(40,value.sign_exponent);
                cpu.fp.put64(16,0x12345u);
                auto exact=cpu;
                exact.eip=0x401007;
                wr::x87_execute(exact,native,nullptr,opcode);
                wr::FastCpu fast(cpu);
                fast.eip=exact.eip;
                wr::f87_change_sign(fast,cpu,native,opcode,absolute);
                CHECK(cpu.fp.get64(32)==exact.fp.get64(32));
                CHECK(cpu.fp.get16(40)==exact.fp.get16(40));
                CHECK(cpu.fp.get16(2)==exact.fp.get16(2) && cpu.fp.bytes[4]==exact.fp.bytes[4]);
                CHECK(cpu.fp.get16(6)==exact.fp.get16(6) && cpu.fp.get64(8)==exact.fp.get64(8));
                CHECK(cpu.fp.get64(16)==exact.fp.get64(16));
            }
        }
    }
    wr::Cpu cpu;
    wr::FastCpu fast(cpu);
    fast.eip=0x401007;
    auto exact=cpu;
    exact.eip=fast.eip;
    wr::x87_execute(exact,wr_x87_217_r224,nullptr,0x1e0u);
    wr::f87_change_sign(fast,cpu,wr_x87_217_r224,0x1e0u,false);
    CHECK(cpu.fp.bytes==exact.fp.bytes); // Masked stack fault uses the native result.
    cpu.fp.put16(0,0x037e);
    cpu.fp.put16(2,1);
    const auto before=cpu.fp.bytes;
    fault([&]{wr::f87_change_sign(fast,cpu,wr_x87_217_r224,0x1e0u,false);},wr::FaultKind::floating);
    CHECK(cpu.fp.bytes==before);
}

static void exact_x87_register_group() {
    using Edit=wr::X87RegisterEdit;
    constexpr auto exchange=wr::f87_exchange_edit(1);
    constexpr wr::U32 start=0x401010;
    constexpr unsigned fchs=0x1e0u,fxch=0x1c9u,fabs=0x1e1u;
    for(const unsigned top:{0u,5u,7u}) {
        for(const bool zero:{false,true}) {
            wr::Cpu reference;
            reference.fp.put16(2,std::uint16_t((top<<11)|0x0220u)); // masked sticky precision
            reference.fp.bytes[4]=std::uint8_t(wr::f87_tag(top,0)|wr::f87_tag(top,1));
            wr::f87_write_value(reference.fp,0,zero?wr::X87Value{0,0x8000u}
                :wr::X87Value{0x8000000000000001ull,0x8001u});
            wr::f87_write_value(reference.fp,1,{0xfedcba9876543210ull,0xfffeu});
            reference.fp.bytes[42]=0x12; // Distinguish slot padding during FXCH.
            reference.fp.bytes[58]=0x34;
            reference.fp.put64(16,0x402000);
            auto grouped=reference;
            auto exact=reference;
            reference.eip=exact.eip=start;
            wr::f87_change_sign(reference,reference,wr_x87_217_r224,fchs,false);
            wr::x87_execute(exact,wr_x87_217_r224,nullptr,fchs);
            reference.eip+=2;
            exact.eip+=2;
            wr::f87_move_register(reference,reference,wr_x87_217_r201,fxch,1,wr::X87RegisterMove::exchange);
            wr::x87_execute(exact,wr_x87_217_r201,nullptr,fxch);
            reference.eip+=2;
            exact.eip+=2;
            wr::f87_change_sign(reference,reference,wr_x87_217_r225,fabs,true);
            wr::x87_execute(exact,wr_x87_217_r225,nullptr,fabs);
            const bool used=wr::f87_try_register_group<Edit::negate,exchange,Edit::absolute>(
                grouped.fp,start+4,fabs);
            CHECK(used && grouped.fp.bytes==reference.fp.bytes);
            CHECK(grouped.fp.get16(2)==exact.fp.get16(2) && grouped.fp.bytes[4]==exact.fp.bytes[4]);
            CHECK(grouped.fp.get16(6)==exact.fp.get16(6) && grouped.fp.get64(8)==exact.fp.get64(8));
            CHECK(grouped.fp.get64(16)==exact.fp.get64(16));
            for(unsigned index=0;index<8;++index) {
                const auto slot=wr::f87_slot(index);
                CHECK(grouped.fp.get64(slot)==exact.fp.get64(slot));
                CHECK(grouped.fp.get16(slot+8)==exact.fp.get16(slot+8));
            }

            auto no_exchange=grouped;
            no_exchange.fp.bytes[4]=std::uint8_t(wr::f87_tag(top,0));
            const auto lane0=wr::f87_value(no_exchange.fp,0);
            const bool used_self=wr::f87_try_register_group<wr::f87_exchange_edit(0),Edit::negate>(
                no_exchange.fp,start+2,fchs);
            CHECK(used_self && no_exchange.fp.get64(wr::f87_slot(0))==lane0.significand);
            CHECK(no_exchange.fp.get16(wr::f87_slot(0)+8)==(lane0.sign_exponent^0x8000u));

            for(unsigned failure=0;failure<4;++failure) {
                auto refused=grouped.fp;
                if(failure==0)refused.bytes[4]&=std::uint8_t(~wr::f87_tag(top,1));
                if(failure==1)wr::f87_write_value(refused,1,{0x8000000000000001ull,0x7fffu});
                if(failure==2)wr::f87_write_value(refused,1,{1,0});
                if(failure==3)refused.put16(0,0x035fu); // unmask the pending precision bit
                const auto before=refused.bytes;
                const bool used_failed=wr::f87_try_register_group<Edit::negate,exchange,Edit::absolute>(
                    refused,start+4,fabs);
                CHECK(!used_failed && refused.bytes==before);
            }
        }
    }

    wr::Cpu input;
    constexpr unsigned top=7;
    input.fp.put16(2,std::uint16_t((top<<11)|0x0200u));
    input.fp.bytes[4]=0xff;
    for(unsigned index=0;index<8;++index) {
        wr::f87_write_value(input.fp,index,{0x8000000000000000ull+index,std::uint16_t(0x3fffu+index)});
        input.fp.bytes[wr::f87_slot(index)+10]=std::uint8_t(0xf0u+index);
    }
    constexpr auto last_pc=start+6;
    auto expected=input.fp;
    for(const auto& [destination,source]:std::array<std::pair<unsigned,unsigned>,4>{
        std::pair{0u,4u},{2u,5u},{4u,0u},{5u,2u}}) {
        wr::f87_write_value(expected,destination,wr::f87_value(input.fp,source));
    }
    wr::f87_record_register(expected,last_pc,0x1ccu,top);
    auto moved=input.fp;
    const bool used_cycles=wr::f87_try_register_group<
        wr::f87_exchange_edit(2),wr::f87_exchange_edit(5),
        wr::f87_exchange_edit(2),wr::f87_exchange_edit(4)>(moved,last_pc,0x1ccu);
    CHECK(used_cycles && moved.bytes==expected.bytes);

    expected=input.fp;
    wr::f87_record_register(expected,last_pc,fchs,top);
    auto cancelled=input.fp;
    const bool used_cancelled=wr::f87_try_register_group<
        exchange,exchange,Edit::negate,Edit::negate>(cancelled,last_pc,fchs);
    CHECK(used_cancelled && cancelled.bytes==expected.bytes);

}


static void x87_stack_slot_layout() {
    constexpr unsigned slot_size = 16;
    constexpr wr::X87Value value{0x8000000000000001ull, 0x3fffu};
    for (unsigned top = 0; top < 8; ++top) {
        wr::FpState original;
        for (unsigned index = 0; index < original.bytes.size(); ++index)
            original.bytes[index] = std::uint8_t(index * 117u);
        original.put16(2, std::uint16_t((top << 11) | 0x0200u));
        original.bytes[4] = std::uint8_t(wr::f87_tag(top, 0) | wr::f87_tag(top, 2));

        const auto next_top = (top + 7u) & 7u;
        auto expected = original;
        auto* slots = expected.bytes.data() + wr::f87_slot(0);
        std::memmove(slots + slot_size, slots, 7 * slot_size);
        wr::f87_write_value(expected, 0, value);
        expected.bytes[4] |= std::uint8_t(wr::f87_tag(next_top, 0));
        auto actual = original;
        wr::f87_push_value(actual, next_top, value);
        CHECK(actual.bytes == expected.bytes);

        expected.put64(wr::f87_slot(0), 0x8000000000000000ull);
        expected.put16(2, std::uint16_t((next_top << 11) | 0x0200u));
        actual = original;
        wr::f87_push(actual, 1.0);
        CHECK(actual.bytes == expected.bytes);

        expected = original;
        const auto* old_slots = original.bytes.data() + wr::f87_slot(0);
        std::memcpy(slots, old_slots + slot_size, 7 * slot_size);
        std::memcpy(slots + 7 * slot_size, old_slots, slot_size);
        expected.bytes[4] &= std::uint8_t(~wr::f87_tag(top, 0));
        actual = original;
        CHECK(wr::f87_pop_register(actual, top) == ((top + 1u) & 7u));
        CHECK(actual.bytes == expected.bytes);

        // Old generated code leaves the final slot unchanged on pop.
        std::memcpy(slots + 7 * slot_size, old_slots + 7 * slot_size, slot_size);
        expected.put16(2, std::uint16_t((((top + 1u) & 7u) << 11) | 0x0200u));
        actual = original;
        wr::f87_pop(actual);
        CHECK(actual.bytes == expected.bytes);
    }
}

static void exact_x87_register_moves() {
    using wr::X87RegisterMove;
    struct Transfer {
        wr::X87Native native;
        unsigned opcode,index;
        X87RegisterMove move;
    };
    constexpr Transfer transfers[]{
        {wr_x87_217_r193,0x1c1u,1u,X87RegisterMove::duplicate},
        {wr_x87_217_r201,0x1c9u,1u,X87RegisterMove::exchange},
        {wr_x87_221_r209,0x5d1u,1u,X87RegisterMove::store},
        {wr_x87_221_r216,0x5d8u,0u,X87RegisterMove::store_pop},
        {wr_x87_221_r217,0x5d9u,1u,X87RegisterMove::store_pop},
    };
    for(const auto& transfer:transfers) {
        for(const unsigned top:{0u,5u,7u}) {
            for(const unsigned layout:{0x01u,0x02u,0x03u,0x83u,0xffu}) {
                wr::Cpu cpu;
                cpu.fp.put16(2,std::uint16_t((top<<11)|0x0200u));
                for(unsigned index=0;index<8;++index) {
                    if(layout&(1u<<index))cpu.fp.bytes[4]|=std::uint8_t(1u<<((top+index)&7u));
                    const unsigned offset=32+16*index;
                    cpu.fp.put64(offset,0x8000000000000001ull+index);
                    cpu.fp.put16(offset+8,std::uint16_t(0x3fffu+index));
                }
                cpu.fp.put64(16,0x12345u);
                auto exact=cpu;
                exact.eip=0x401007;
                wr::x87_execute(exact,transfer.native,nullptr,transfer.opcode);
                wr::FastCpu fast(cpu);
                fast.eip=exact.eip;
                wr::f87_move_register(fast,cpu,transfer.native,transfer.opcode,transfer.index,transfer.move);
                CHECK(cpu.fp.get16(2)==exact.fp.get16(2) && cpu.fp.bytes[4]==exact.fp.bytes[4]);
                CHECK(cpu.fp.get16(6)==exact.fp.get16(6) && cpu.fp.get64(8)==exact.fp.get64(8));
                CHECK(cpu.fp.get64(16)==exact.fp.get64(16));
                for(unsigned index=0;index<8;++index) {
                    const unsigned offset=32+16*index;
                    CHECK(cpu.fp.get64(offset)==exact.fp.get64(offset));
                    CHECK(cpu.fp.get16(offset+8)==exact.fp.get16(offset+8));
                }
            }
        }
    }
}

static void verified_x87_arithmetic() {
    using wr::X87BinaryOperation;
    struct Form {
        wr::X87Native native;
        unsigned opcode,destination,source;
        X87BinaryOperation op;
        bool pop;
    };
    constexpr Form forms[]{
        {wr_x87_216_r193,0x0c1u,0u,1u,X87BinaryOperation::add,false},
        {wr_x87_216_r201,0x0c9u,0u,1u,X87BinaryOperation::multiply,false},
        {wr_x87_216_r225,0x0e1u,0u,1u,X87BinaryOperation::subtract,false},
        {wr_x87_216_r233,0x0e9u,0u,1u,X87BinaryOperation::reverse_subtract,false},
        {wr_x87_216_r241,0x0f1u,0u,1u,X87BinaryOperation::divide,false},
        {wr_x87_216_r249,0x0f9u,0u,1u,X87BinaryOperation::reverse_divide,false},
        {wr_x87_222_r193,0x6c1u,1u,0u,X87BinaryOperation::add,true},
    };
    constexpr double inputs[][2]{{6,3},{-9,3},{3,6},{67108863,2},{3,0},{8,-8},{0.5,3},
        {-0.0,3},{-0.0,-3},{3,-0.0},{-3,-0.0},{0,-0.0},{-0.0,-0.0},
        {0x1.000002p0,-0.0},{0x1.0000000000001p0,0},{0,0x1.0000000000001p0},
        {1.5,2.5},{-0.375,0.5},{0.75,0.125},{1.5,0.75},{0.125,-0.125},
        {1.0,0x1p-27},{1.0,0x1p-25},{0x1.fffffep0,0x1p-24},
        {0x1p1000,0x1p1000},{0x1p-1000,0x1p-1000}};
    for(const auto& form:forms) {
        for(const unsigned precision:{0u,2u,3u}) {
            for(const unsigned rounding:{0u,1u,2u,3u}) {
                for(const auto& operands:inputs) {
                    wr::Cpu cpu;
                    cpu.fp.put16(0,std::uint16_t(0x007fu|(precision<<8)|(rounding<<10)));
                    cpu.fp.put16(2,0x3a00u); // Start at TOP 7 with C1 set.
                    cpu.fp.bytes[4]=0x81;
                    wr::f87_set(cpu.fp,0,operands[0]);
                    wr::f87_set(cpu.fp,1,operands[1]);
                    cpu.fp.put64(16,0x12345u);
                    auto exact=cpu;
                    exact.eip=0x401007;
                    wr::x87_execute(exact,form.native,nullptr,form.opcode);
                    wr::FastCpu fast(cpu);
                    fast.eip=exact.eip;
                    wr::f87_arithmetic_register(fast,cpu,form.native,form.opcode,form.destination,
                                                form.source,form.op,form.pop);
                    CHECK(cpu.fp.get16(2)==exact.fp.get16(2) && cpu.fp.bytes[4]==exact.fp.bytes[4]);
                    CHECK(cpu.fp.get16(6)==exact.fp.get16(6) && cpu.fp.get64(8)==exact.fp.get64(8));
                    CHECK(cpu.fp.get64(16)==exact.fp.get64(16));
                    for(unsigned index=0;index<8;++index) {
                        const unsigned offset=32+16*index;
                        CHECK(cpu.fp.get64(offset)==exact.fp.get64(offset));
                        CHECK(cpu.fp.get16(offset+8)==exact.fp.get16(offset+8));
                    }
                }
            }
        }
    }

    // An exact fractional result must stay in the fast path at every precision.
    const auto unexpected_native = +[](void*, void*, wr::U32*) {
        throw std::runtime_error("exact fractional arithmetic used native fallback");
    };
    for (const auto& form : forms) {
        wr::Cpu cpu;
        cpu.eip = 0x401007;
        cpu.fp.put16(0,0x007fu); // 24-bit precision.
        cpu.fp.bytes[4] = 3;
        wr::f87_set(cpu.fp,0,0.5);
        wr::f87_set(cpu.fp,1,2);
        auto exact = cpu;
        wr::x87_execute(exact,form.native,nullptr,form.opcode);
        wr::FastCpu fast(cpu);
        wr::f87_arithmetic_register(fast,cpu,unexpected_native,form.opcode,form.destination,
                                    form.source,form.op,form.pop);
        exact.fp.put32(28,cpu.fp.get32(28));
        CHECK(cpu.fp.bytes == exact.fp.bytes && fast.flags == exact.flags);
    }

    const auto unexpected_zero_fallback = +[](void*, void*, wr::U32*) {
        throw std::runtime_error("exact zero-operand arithmetic used native fallback");
    };
    for (const auto& form : forms) {
        for (unsigned zero_slot : {0u, 1u}) {
            if ((form.op == X87BinaryOperation::divide && zero_slot != form.destination) ||
                (form.op == X87BinaryOperation::reverse_divide && zero_slot != form.source)) continue;
            wr::Cpu cpu;
            cpu.eip = 0x401007;
            cpu.fp.bytes[4] = 3;
            wr::f87_set(cpu.fp,0,-3);
            wr::f87_set(cpu.fp,1,3);
            wr::f87_set(cpu.fp,zero_slot,-0.0);
            auto exact = cpu;
            wr::x87_execute(exact,form.native,nullptr,form.opcode);
            wr::FastCpu fast(cpu);
            wr::f87_arithmetic_register(fast,cpu,unexpected_zero_fallback,form.opcode,form.destination,
                                        form.source,form.op,form.pop);
            exact.fp.put32(28,cpu.fp.get32(28));
            CHECK(cpu.fp.bytes == exact.fp.bytes && fast.flags == exact.flags);
        }
    }

    // Include true extended-range operands beyond what a binary64 can express.
    constexpr std::uint16_t large_exponents[][2]{
        {1,1},{1,0x3ffe},{0x7ffd,0x4000},{0x7ffe,0x7ffe},{0x7ffe,0x3fff},
    };
    for (const auto& form : forms) {
        for (const auto& exponents : large_exponents) {
            wr::Cpu cpu;
            cpu.eip = 0x401007;
            cpu.fp.bytes[4] = 3;
            wr::f87_write_value(cpu.fp,0,{0x8000000000000000ull,exponents[0]});
            wr::f87_write_value(cpu.fp,1,{0x8000000000000000ull,exponents[1]});
            auto exact = cpu;
            wr::x87_execute(exact,form.native,nullptr,form.opcode);
            wr::FastCpu fast(cpu);
            wr::f87_arithmetic_register(fast,cpu,form.native,form.opcode,form.destination,
                                        form.source,form.op,form.pop);
            exact.fp.put32(28,cpu.fp.get32(28));
            CHECK(cpu.fp.bytes == exact.fp.bytes && fast.flags == exact.flags);
        }
    }

    wr::Cpu narrow;
    narrow.fp.bytes[4]=3;
    narrow.fp.put64(32,0x8000000000000000ull);
    narrow.fp.put16(40,0x3fc0u); // 2^-63.
    wr::f87_set(narrow.fp,1,1);
    wr::FastCpu fast(narrow);
    wr::f87_arithmetic_register(fast,narrow,wr_x87_222_r193,0x6c1,1,0,X87BinaryOperation::add,true);
    CHECK(narrow.fp.get64(32)==0x8000000000000001ull);
}

static void exact_x87_register_comparison() {
    struct Form {
        wr::X87Native native;
        unsigned opcode, pops;
        bool integer_flags;
    };
    constexpr Form forms[] {
        {wr_x87_216_r209, 0x0d1u, 0, false},
        {wr_x87_216_r217, 0x0d9u, 1, false},
        {wr_x87_218_r233, 0x2e9u, 2, false},
        {wr_x87_222_r217, 0x6d9u, 2, false},
        {wr_x87_219_r233, 0x3e9u, 0, true},
        {wr_x87_219_r241, 0x3f1u, 0, true},
        {wr_x87_223_r233, 0x7e9u, 1, true},
        {wr_x87_223_r241, 0x7f1u, 1, true},
    };
    struct Value { std::uint64_t significand; std::uint16_t sign_exponent; };
    constexpr Value values[] {
        {0x8000000000000000ull, 0x3fffu}, // 1
        {0x8000000000000001ull, 0x3fffu}, // 1 + 2^-63
        {0x8000000000000000ull, 0xbfffu},
        {0x8000000000000001ull, 0xbfffu},
        {0, 0}, {0, 0x8000u},
        {0x8000000000000000ull, 1},
        {0x8000000000000000ull, 0x7ffeu},
        {0x8000000000000000ull, 0x7fffu}, // Infinity
        {0xc000000000000000ull, 0x7fffu}, // Quiet NaN
        {0x8000000000000001ull, 0x7fffu}, // Signaling NaN
        {1, 0}, // Extended subnormal
    };
    for (const auto& form : forms) {
        for (unsigned top : {0u, 7u}) {
            for (const auto& left : values) {
                for (const auto& right : values) {
                    for (bool mask_invalid : {true, false}) {
                        wr::Cpu cpu;
                        cpu.eip = 0x401007u;
                        cpu.flags |= wr::DF | wr::STATUS_FLAGS;
                        cpu.defined_flags = wr::DF;
                        cpu.fp.put16(0, mask_invalid ? 0x037fu : 0x037eu);
                        cpu.fp.put16(2, std::uint16_t((top << 11) | 0x4700u));
                        cpu.fp.bytes[4] = std::uint8_t((1u << top) | (1u << ((top+1u)&7u)));
                        cpu.fp.put64(32, left.significand);
                        cpu.fp.put16(40, left.sign_exponent);
                        cpu.fp.put64(48, right.significand);
                        cpu.fp.put16(56, right.sign_exponent);
                        cpu.fp.put64(16, 0x12345u);
                        auto exact = cpu;
                        wr::FastCpu fast(cpu);
                        bool raised = false;
                        try {
                            wr::x87_execute(exact, form.native, nullptr, form.opcode, false, form.integer_flags);
                        } catch (const wr::GuestFault& ex) {
                            CHECK(ex.kind == wr::FaultKind::floating);
                            raised = true;
                        }
                        const auto compare = [&] {
                            wr::f87_compare_register(fast, cpu, form.native, form.opcode, 1, form.pops, form.integer_flags);
                        };
                        if (raised) fault(compare, wr::FaultKind::floating);
                        else compare();
                        // FXSAVE reports the host's MXCSR capability mask at offset 28.
                        // It is not guest register or control state.
                        exact.fp.put32(28, cpu.fp.get32(28));
                        if (cpu.fp.bytes != exact.fp.bytes) {
                            std::cerr << std::hex << "x87 compare opcode=" << form.opcode
                                      << " top=" << top << " lhs=" << left.sign_exponent
                                      << '/' << left.significand << " rhs=" << right.sign_exponent
                                      << '/' << right.significand << " invalid_masked=" << mask_invalid;
                            for (unsigned offset = 0; offset < cpu.fp.bytes.size(); ++offset) {
                                const auto actual = cpu.fp.bytes[offset];
                                const auto expected = exact.fp.bytes[offset];
                                if (actual != expected)
                                    std::cerr << " [" << offset << "]=" << unsigned(actual)
                                              << "/" << unsigned(expected);
                            }
                            std::cerr << '\n';
                        }
                        CHECK(cpu.fp.bytes == exact.fp.bytes);
                        CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
                    }
                }
            }
        }
    }
}

template<class Read>
static void verify_x87_memory_read_faults(wr::Memory& memory, Read read) {
    wr::Cpu cpu;
    cpu.eip = 0x401007u;
    cpu.fp.put16(2, 0x3800u);
    cpu.fp.bytes[4] = 0x80;
    cpu.fp.put64(32, 0x8000000000000000ull);
    cpu.fp.put16(40, 0x3fffu);
    wr::FastCpu fast(cpu);
    const auto before = cpu.fp.bytes;
    const auto check = [&](wr::U32 address, wr::U32 first_invalid_byte) {
        bool raised = false;
        try {
            read(fast, cpu, address);
        } catch (const wr::GuestFault& ex) {
            CHECK(ex.kind == wr::FaultKind::memory && ex.address == first_invalid_byte);
            CHECK(ex.memory_access == wr::Memory::Read);
            raised = true;
        }
        CHECK(raised && cpu.fp.bytes == before);
    };
    check(0x11fffu, 0x12000u);
    const auto permissions = memory.protect(0x11000u, 4096, wr::Memory::Write);
    check(0x10fffu, 0x11000u);

    cpu.fp.put16(0, 0x037eu);
    cpu.fp.put16(2, 0x3801u);
    const auto pending = cpu.fp.bytes;
    for (auto address : {0x10fffu, 0x11fffu}) {
        bool raised = false;
        try {
            read(fast, cpu, address);
        } catch (const wr::GuestFault& ex) {
            CHECK(ex.kind == wr::FaultKind::floating && ex.address == cpu.eip);
            CHECK(ex.x87_pending_status == 1u);
            raised = true;
        }
        CHECK(raised && cpu.fp.bytes == pending);
    }
    memory.protect(0x11000u, 4096, permissions);
}

template<wr::X87CompareOperand Format, std::size_t Count>
static void verify_x87_memory_comparison(wr::X87Native compare, wr::X87Native compare_pop,
                                          unsigned opcode, unsigned size,
                                          const std::uint64_t (&values)[Count]) {
    wr::Memory memory;
    memory.map(0x10000, 8192, wr::Memory::Read | wr::Memory::Write);
    // Most of the operand is in the next page.
    constexpr wr::U32 address = 0x10fffu;
    for (bool pop : {false, true}) {
        const auto native = pop ? compare_pop : compare;
        const auto operation = opcode | (pop ? 0x18u : 0x10u);
        for (const auto operand : values) {
            for (unsigned i = 0; i < size; ++i)
                memory.store(address + i, wr::U32(operand >> (8u * i)) & 0xffu, 8);
            for (const auto left : {0ull, 0x8000000000000000ull, 0x8000000000000001ull}) {
                for (const unsigned exponent : {0u, 0x3fffu, 0x8000u, 0xbfffu, 0x7fffu}) {
                    for (const auto control : {0x037fu, 0x037cu}) {
                        wr::Cpu cpu;
                        cpu.eip = 0x401007u;
                        cpu.fp.put16(0, std::uint16_t(control));
                        cpu.fp.put16(2, 0x7f00u);
                        cpu.fp.bytes[4] = 0x80u;
                        cpu.fp.put64(32, left);
                        cpu.fp.put16(40, std::uint16_t(exponent));
                        cpu.fp.put64(16, 0x12345u);
                        auto exact = cpu;
                        wr::FastCpu fast(cpu);
                        bool raised = false;
                        try {
                            wr::x87_memory(exact, memory, native, address, size, false, operation);
                        } catch (const wr::GuestFault& ex) {
                            CHECK(ex.kind == wr::FaultKind::floating);
                            raised = true;
                        }
                        const auto invoke = [&] {
                            wr::f87_compare_memory<Format>(fast, cpu, memory, native, operation, address, pop);
                        };
                        if (raised) fault(invoke, wr::FaultKind::floating);
                        else invoke();
                        exact.fp.put32(28, cpu.fp.get32(28)); // Host FXSAVE capability mask.
                        CHECK(cpu.fp.bytes == exact.fp.bytes);
                        CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
                    }
                }
            }
        }

        verify_x87_memory_read_faults(memory, [&](wr::FastCpu& fast, wr::Cpu& cpu, wr::U32 address) {
            wr::f87_compare_memory<Format>(fast, cpu, memory, native, operation, address, pop);
        });
    }
}

static void exact_x87_memory_comparison() {
    constexpr std::uint64_t floats[]{
        0, 0x80000000u, 0x3f800000u, 0x3f800001u, 0xbf800000u, 0x00800000u,
        1, 0x7f800000u, 0x7fc00000u, 0x7f800001u,
    };
    constexpr std::uint64_t doubles[]{
        0, 0x8000000000000000ull, 0x3ff0000000000000ull, 0x3ff0000000000001ull,
        0xbff0000000000000ull, 0x0010000000000000ull, 1,
        0x7ff0000000000000ull, 0x7ff8000000000000ull, 0x7ff0000000000001ull,
    };
    constexpr std::uint64_t words[]{0, 1, 0x7fffu, 0x8000u, 0xffffu};
    constexpr std::uint64_t dwords[]{0, 1, 0x7fffffffu, 0x80000000u, 0xffffffffu};

    using wr::X87CompareOperand;
    verify_x87_memory_comparison<X87CompareOperand::float32>(wr_x87_216_m2, wr_x87_216_m3, 0, 4, floats);
    verify_x87_memory_comparison<X87CompareOperand::float64>(wr_x87_220_m2, wr_x87_220_m3, 0x400, 8, doubles);
    verify_x87_memory_comparison<X87CompareOperand::int16>(wr_x87_222_m2, wr_x87_222_m3, 0x600, 2, words);
    verify_x87_memory_comparison<X87CompareOperand::int32>(wr_x87_218_m2, wr_x87_218_m3, 0x200, 4, dwords);
}

template<class Exact, class Fast>
static void verify_x87_load(Exact native, Fast translate) {
    for (unsigned top : {0u, 5u, 7u}) {
        for (const unsigned tags : {0u, 0x7fu, 0xffu}) {
            for (const unsigned control : {0x037fu, 0x037cu, 0x007fu}) {
                wr::Cpu cpu;
                cpu.eip = 0x401007u;
                cpu.fp.put16(0, std::uint16_t(control));
                cpu.fp.put16(2, std::uint16_t((top << 11) | 0x4700u));
                cpu.fp.put64(16, 0x12345u);
                for (unsigned i = 0; i < 8; ++i) {
                    if (tags & (1u << i)) cpu.fp.bytes[4] |= std::uint8_t(1u << ((top + i) & 7u));
                    cpu.fp.put64(32 + 16 * i, 0x8000000000000001ull + i);
                    cpu.fp.put16(40 + 16 * i, std::uint16_t(0x3fffu + i));
                }

                auto exact = cpu;
                wr::FastCpu fast(cpu);
                bool raised = false;
                try {
                    native(exact);
                } catch (const wr::GuestFault& ex) {
                    CHECK(ex.kind == wr::FaultKind::floating);
                    raised = true;
                }
                const auto invoke = [&] { translate(fast, cpu); };
                if (raised) fault(invoke, wr::FaultKind::floating);
                else invoke();
                exact.fp.put32(28, cpu.fp.get32(28)); // Host FXSAVE capability mask.
                CHECK(cpu.fp.bytes == exact.fp.bytes);
                CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
            }
        }
    }
}

template<wr::X87MemoryFormat Format, std::size_t Count>
static void verify_x87_memory_load(wr::X87Native native, unsigned opcode,
                                   const wr::X87Value (&values)[Count]) {
    constexpr unsigned size = wr::f87_operand_size<Format>;
    constexpr wr::U32 address = 0x10fffu;
    wr::Memory memory;
    memory.map(0x10000, 8192, wr::Memory::Read | wr::Memory::Write);
    for (const auto value : values) {
        std::array<std::uint8_t, size> operand{};
        std::memcpy(operand.data(), &value.significand, std::min(size, 8u));
        if constexpr (size == 10) std::memcpy(operand.data() + 8, &value.sign_exponent, 2);
        memory.copy_in(address, operand);
        verify_x87_load(
            [&](wr::Cpu& exact) { wr::x87_memory(exact, memory, native, address, size, false, opcode); },
            [&](wr::FastCpu& fast, wr::Cpu& cpu) {
                wr::f87_load_memory<Format>(fast, cpu, memory, native, opcode, address);
            });
    }

    wr::Cpu cpu;
    cpu.eip = 0x401007u;
    wr::FastCpu fast(cpu);
    const auto read = [&] { wr::f87_load_memory<Format>(fast, cpu, memory, native, opcode, 0x11fffu); };
    auto before = cpu.fp.bytes;
    fault(read, wr::FaultKind::memory);
    CHECK(cpu.fp.bytes == before);

    memory.protect(0x11000, 4096, wr::Memory::Write);
    bool denied = false;
    try {
        wr::f87_load_memory<Format>(fast, cpu, memory, native, opcode, address);
    } catch (const wr::GuestFault& ex) {
        CHECK(ex.kind == wr::FaultKind::memory && ex.address == 0x11000u);
        CHECK(ex.memory_access == wr::Memory::Read);
        denied = true;
    }
    CHECK(denied && cpu.fp.bytes == before);

    cpu.fp.put16(0, 0x037eu);
    cpu.fp.put16(2, 1u);
    before = cpu.fp.bytes;
    fault(read, wr::FaultKind::floating);
    CHECK(cpu.fp.bytes == before);
}

static void exact_x87_loads() {
    using wr::X87MemoryFormat;
    constexpr wr::X87Value f32[]{
        {0, 0}, {0x80000000u, 0}, {0x3f800001u, 0}, {0x00800000u, 0},
        {1, 0}, {0x7f800000u, 0}, {0x7fc00001u, 0}, {0x7f800001u, 0},
    };
    constexpr wr::X87Value f64[]{
        {0, 0}, {0x8000000000000000ull, 0}, {0x3ff0000000000001ull, 0}, {0x0010000000000000ull, 0},
        {1, 0}, {0x7ff0000000000000ull, 0}, {0x7ff8000000000001ull, 0}, {0x7ff0000000000001ull, 0},
    };
    constexpr wr::X87Value f80[]{
        {0, 0}, {0, 0x8000u}, {0x8000000000000001ull, 0x3fffu}, {0x8000000000000001ull, 0x7ffeu},
        {1, 0}, {0x8000000000000000ull, 0x7fffu}, {0xc000000000000001ull, 0x7fffu},
        {0x8000000000000001ull, 0x7fffu}, {0, 0x3fffu},
    };
    constexpr wr::X87Value i16[]{{0, 0}, {1, 0}, {0x7fffu, 0}, {0x8000u, 0}, {0xffffu, 0}};
    constexpr wr::X87Value i32[]{{0, 0}, {1, 0}, {0x7fffffffu, 0}, {0x80000000u, 0}, {0xffffffffu, 0}};
    constexpr wr::X87Value i64[]{
        {0, 0}, {1, 0}, {0x0020000000000001ull, 0}, {0x7fffffffffffffffull, 0},
        {0x8000000000000000ull, 0}, {0xffffffffffffffffull, 0},
    };
    verify_x87_memory_load<X87MemoryFormat::float32>(wr_x87_217_m0, 0x100u, f32);
    verify_x87_memory_load<X87MemoryFormat::float64>(wr_x87_221_m0, 0x500u, f64);
    verify_x87_memory_load<X87MemoryFormat::float80>(wr_x87_219_m5, 0x328u, f80);
    verify_x87_memory_load<X87MemoryFormat::int16>(wr_x87_223_m0, 0x700u, i16);
    verify_x87_memory_load<X87MemoryFormat::int32>(wr_x87_219_m0, 0x300u, i32);
    verify_x87_memory_load<X87MemoryFormat::int64>(wr_x87_223_m5, 0x728u, i64);
    for (bool one : {true, false}) {
        const auto native = one ? wr_x87_217_r232 : wr_x87_217_r238;
        const auto opcode = one ? 0x1e8u : 0x1eeu;
        verify_x87_load(
            [&](wr::Cpu& exact) { wr::x87_execute(exact, native, nullptr, opcode); },
            [&](wr::FastCpu& fast, wr::Cpu& cpu) {
                wr::f87_push_constant(fast, cpu, native, opcode, one);
            });
    }
}

template<wr::X87MemoryFormat Format>
static void verify_x87_memory_store(wr::X87Native native, unsigned opcode, bool pop) {
    constexpr auto size = wr::f87_operand_size<Format>;
    constexpr wr::U32 address = 0x10fffu;
    wr::Memory memory;
    memory.map(0x10000, 8192, wr::Memory::Read | wr::Memory::Write);
    memory.map(0x12000, 4096, wr::Memory::Read);
    std::array<std::uint8_t, size + 2> sentinel{};
    sentinel.fill(0x6a);
    constexpr wr::X87Value values[]{
        {0, 0}, {0, 0x8000u}, {0x8000000000000000ull, 0x3fffu}, {0x8000000000000001ull, 0x3fffu},
        {0xc000000000000000ull, 0x3fffu}, {0xc000000000000000ull, 0xbfffu}, // 1.5 and -1.5
        {0xfffe000000000000ull, 0x400du}, {0x8000000000000000ull, 0x400eu}, // i16 max and max+1
        {0x8000000000000000ull, 0xc00eu}, // i16 min
        {0xfffffffe00000000ull, 0x401du}, {0x8000000000000000ull, 0x401eu}, // i32 max and max+1
        {0x8000000000000000ull, 0xc01eu}, // i32 min
        {0xfffffffffffffffeull, 0x403du}, {0x8000000000000000ull, 0x403eu}, // i64 max and max+1
        {0x8000000000000000ull, 0xc03eu}, // i64 min
        {0x8000000000000000ull, 0x3f81u}, {0x8000000000000000ull, 0x3f80u}, // f32 normal and tiny
        {0x8000000000000000ull, 0x3c01u}, {0x8000000000000000ull, 0x3c00u}, // f64 normal and tiny
        {0x8000000000000000ull, 0x7ffeu}, {0x8000000000000000ull, 0x7fffu},
        {0x8000000000000001ull, 0x7fffu}, {0, 0x3fffu}, {1, 0},
    };
    for (const auto value : values) {
        for (const unsigned rc : {0u, 1u, 2u, 3u}) {
            for (const auto masks : {0x037fu, 0x0340u}) {
                for (const bool occupied : {true, false}) {
                    wr::Cpu cpu;
                    cpu.eip = 0x401007u;
                    cpu.fp.put16(0, std::uint16_t(masks | (rc << 10)));
                    cpu.fp.put16(2, 0x7f00u);
                    cpu.fp.bytes[4] = occupied ? 0x80u : 0;
                    cpu.fp.put64(32, value.significand);
                    cpu.fp.put16(40, value.sign_exponent);
                    cpu.fp.put64(48, 0x8000000000000001ull);
                    cpu.fp.put16(56, 0x4000u);
                    cpu.fp.put64(16, 0x12345u);
                    auto exact = cpu;
                    wr::FastCpu fast(cpu);
                    memory.copy_in(address - 1, sentinel);
                    bool raised = false;
                    try {
                        wr::x87_memory(exact, memory, native, address, size, true, opcode);
                    } catch (const wr::GuestFault& ex) {
                        CHECK(ex.kind == wr::FaultKind::floating);
                        raised = true;
                    }
                    std::array<std::uint8_t, size + 2> expected{};
                    memory.copy_out(address - 1, expected);
                    memory.copy_in(address - 1, sentinel);
                    const auto run = [&] {
                        wr::f87_store_memory<Format>(fast, cpu, memory, native, opcode, address, pop);
                    };
                    if (raised) fault(run, wr::FaultKind::floating);
                    else run();
                    std::array<std::uint8_t, size + 2> actual{};
                    memory.copy_out(address - 1, actual);
                    exact.fp.put32(28, cpu.fp.get32(28)); // Host FXSAVE capability mask.
                    CHECK(cpu.fp.bytes == exact.fp.bytes);
                    CHECK(actual == expected && actual.front() == sentinel.front() && actual.back() == sentinel.back());
                    if (raised) CHECK(actual == sentinel);
                    CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
                }
            }
        }
    }

    wr::Cpu cpu;
    cpu.eip = 0x401007u;
    wr::FastCpu fast(cpu);
    constexpr wr::U32 protected_boundary = 0x11fffu;
    memory.initialize(protected_boundary - 1, sentinel);
    const auto blocked = [&] {
        wr::f87_store_memory<Format>(fast, cpu, memory, native, opcode, protected_boundary, pop);
    };
    const auto check_unchanged = [&](const auto& before) {
        std::array<std::uint8_t, size + 2> actual{};
        memory.copy_out(protected_boundary - 1, actual);
        CHECK(cpu.fp.bytes == before && actual == sentinel);
    };
    cpu.fp.put16(0, 0x037eu);
    cpu.fp.put16(2, 0x3800u);
    cpu.fp.bytes[4] = 0x80;
    cpu.fp.put64(32, 0x8000000000000000ull);
    for (const auto exponent : {0x3fffu, 0x7fffu}) { // Exact 1 or native fallback for infinity.
        cpu.fp.put16(40, std::uint16_t(exponent));
        const auto before = cpu.fp.bytes;
        bool denied = false;
        try {
            blocked();
        } catch (const wr::GuestFault& ex) {
            CHECK(ex.kind == wr::FaultKind::memory && ex.address == 0x12000u);
            CHECK(ex.memory_access == wr::Memory::Write);
            denied = true;
        }
        CHECK(denied);
        check_unchanged(before);
    }
    cpu.fp.put16(2, 0x3801u);
    const auto pending = cpu.fp.bytes;
    fault(blocked, wr::FaultKind::floating);
    check_unchanged(pending);

    if constexpr (Format == wr::X87MemoryFormat::int16 || Format == wr::X87MemoryFormat::int32 ||
                  Format == wr::X87MemoryFormat::int64) {
        cpu.fp.put16(2, 0x3800u);
        memory.copy_in(address - 1, sentinel);
        wr::f87_store_memory<Format>(fast, cpu, memory, native, opcode, address, pop);
        std::array<std::uint8_t, size + 2> actual{};
        memory.copy_out(address - 1, actual);
        CHECK(actual == sentinel && cpu.fp.top() == 7 && cpu.fp.bytes[4] == 0x80u);
        CHECK(wr::x87_pending_flags(cpu.fp) == 1u);
        fault([&] { wr::x87_wait(cpu.fp, cpu.eip); }, wr::FaultKind::floating);
    }
}

static void exact_x87_stores() {
    using wr::X87MemoryFormat;
    verify_x87_memory_store<X87MemoryFormat::float32>(wr_x87_217_m2, 0x110u, false);
    verify_x87_memory_store<X87MemoryFormat::float32>(wr_x87_217_m3, 0x118u, true);
    verify_x87_memory_store<X87MemoryFormat::float64>(wr_x87_221_m2, 0x510u, false);
    verify_x87_memory_store<X87MemoryFormat::float64>(wr_x87_221_m3, 0x518u, true);
    verify_x87_memory_store<X87MemoryFormat::float80>(wr_x87_219_m7, 0x338u, true);
    verify_x87_memory_store<X87MemoryFormat::int16>(wr_x87_223_m2, 0x710u, false);
    verify_x87_memory_store<X87MemoryFormat::int16>(wr_x87_223_m3, 0x718u, true);
    verify_x87_memory_store<X87MemoryFormat::int32>(wr_x87_219_m2, 0x310u, false);
    verify_x87_memory_store<X87MemoryFormat::int32>(wr_x87_219_m3, 0x318u, true);
    verify_x87_memory_store<X87MemoryFormat::int64>(wr_x87_223_m7, 0x738u, true);
}

template<wr::X87MemoryFormat Format, std::size_t Count>
static void verify_x87_memory_arithmetic(const std::array<wr::X87Native, 6>& helpers,
                                         unsigned opcode, const std::uint64_t (&values)[Count]) {
    using wr::X87BinaryOperation;
    constexpr X87BinaryOperation operations[]{
        X87BinaryOperation::add, X87BinaryOperation::multiply, X87BinaryOperation::subtract,
        X87BinaryOperation::reverse_subtract, X87BinaryOperation::divide, X87BinaryOperation::reverse_divide,
    };
    constexpr unsigned groups[]{0, 1, 4, 5, 6, 7};
    constexpr wr::X87Value registers[]{
        {0, 0}, {0, 0x8000u}, {0x8000000000000000ull, 0x3fffu},
        {0x8000000000000001ull, 0x3fffu}, {0x8000000000000000ull, 0xbfffu},
        {0xc000000000000000ull, 0x4001u}, {0xffffffc000000000ull, 0x4018u},
        {0x8000000000000000ull, 0x7fffu}, {0x8000000000000001ull, 0x7fffu},
    };
    constexpr unsigned size = wr::f87_operand_size<Format>;
    constexpr wr::U32 address = 0x10fffu;
    wr::Memory memory;
    memory.map(0x10000, 8192, wr::Memory::Read | wr::Memory::Write);
    for (unsigned op = 0; op < helpers.size(); ++op) {
        const auto full_opcode = opcode | (groups[op] << 3);
        for (const auto memory_value : values) {
            std::array<std::uint8_t, size> operand{};
            std::memcpy(operand.data(), &memory_value, size);
            memory.copy_in(address, operand);
            for (const auto reg : registers) {
                for (const unsigned control : {0x007fu, 0x027fu, 0x037fu, 0x0f40u}) {
                    wr::Cpu cpu;
                    cpu.eip = 0x401007u;
                    cpu.fp.put16(0, std::uint16_t(control));
                    cpu.fp.put16(2, 0x7f00u);
                    cpu.fp.bytes[4] = 0x80u;
                    cpu.fp.put64(32, reg.significand);
                    cpu.fp.put16(40, reg.sign_exponent);
                    cpu.fp.put64(16, 0x12345u);
                    auto exact = cpu;
                    wr::FastCpu fast(cpu);
                    bool raised = false;
                    try {
                        wr::x87_memory(exact, memory, helpers[op], address, size, false, full_opcode);
                    } catch (const wr::GuestFault& ex) {
                        CHECK(ex.kind == wr::FaultKind::floating);
                        raised = true;
                    }
                    const auto run = [&] {
                        wr::f87_arithmetic_memory<Format>(fast, cpu, memory, helpers[op], full_opcode, address, operations[op]);
                    };
                    if (raised) fault(run, wr::FaultKind::floating);
                    else run();
                    exact.fp.put32(28, cpu.fp.get32(28)); // Host FXSAVE capability mask.
                    CHECK(cpu.fp.bytes == exact.fp.bytes);
                    CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
                }
            }
        }
    }

    verify_x87_memory_read_faults(memory, [&](wr::FastCpu& fast, wr::Cpu& cpu, wr::U32 address) {
        wr::f87_arithmetic_memory<Format>(fast, cpu, memory, helpers[0], opcode, address, X87BinaryOperation::add);
    });
}

static void exact_x87_memory_arithmetic() {
    using wr::X87MemoryFormat;
    constexpr std::uint64_t f32[]{0, 0x80000000, 1, 0x3f800000, 0x3fc00000, 0xbf800000, 0x40000000, 0x4b800001, 0x7f800000};
    constexpr std::uint64_t f64[]{
        0, 0x8000000000000000ull, 1, 0x3ff0000000000000ull, 0x3ff8000000000000ull, 0xbff0000000000000ull,
        0x4000000000000000ull, 0x4170000010000000ull, 0x7ff8000000000000ull,
    };
    constexpr std::uint64_t i16[]{0, 1, 3, 4, 0x7fff, 0x8000, 0xffff};
    constexpr std::uint64_t i32[]{0, 1, 3, 4, 0x00ffffff, 0x7fffffff, 0x80000000, 0xffffffff};
    verify_x87_memory_arithmetic<X87MemoryFormat::float32>(
        {wr_x87_216_m0, wr_x87_216_m1, wr_x87_216_m4, wr_x87_216_m5, wr_x87_216_m6, wr_x87_216_m7}, 0x000, f32);
    verify_x87_memory_arithmetic<X87MemoryFormat::float64>(
        {wr_x87_220_m0, wr_x87_220_m1, wr_x87_220_m4, wr_x87_220_m5, wr_x87_220_m6, wr_x87_220_m7}, 0x400, f64);
    verify_x87_memory_arithmetic<X87MemoryFormat::int16>(
        {wr_x87_222_m0, wr_x87_222_m1, wr_x87_222_m4, wr_x87_222_m5, wr_x87_222_m6, wr_x87_222_m7}, 0x600, i16);
    verify_x87_memory_arithmetic<X87MemoryFormat::int32>(
        {wr_x87_218_m0, wr_x87_218_m1, wr_x87_218_m4, wr_x87_218_m5, wr_x87_218_m6, wr_x87_218_m7}, 0x200, i32);
}

static void exact_x87_square_root() {
    constexpr wr::X87Value values[]{
        {0, 0}, {0, 0x8000u}, {0x8000000000000000ull, 0x3fffu}, {0x8000000000000000ull, 0x4000u},
        {0x8000000000000000ull, 0x4001u}, {0x8000000000000000ull, 0x3ffdu},
        {0x8000000000000000ull, 1u}, {0x8000000000000000ull, 0x7ffdu},
        {0x8000000000000000ull, 0xbfffu}, {0x8000000000000000ull, 0x7fffu},
        {0x8000000000000001ull, 0x7fffu}, {1, 0}, {0, 0x3fffu},
    };
    for (const auto value : values) {
        for (const unsigned control : {0x007fu, 0x027fu, 0x037fu, 0x0b7fu, 0x0f40u}) {
            for (bool occupied : {true, false}) {
                wr::Cpu cpu;
                cpu.eip = 0x401007u;
                cpu.fp.put16(0, std::uint16_t(control));
                cpu.fp.put16(2, 0x7f00u);
                cpu.fp.bytes[4] = occupied ? 0x80u : 0u;
                cpu.fp.put64(32, value.significand);
                cpu.fp.put16(40, value.sign_exponent);
                cpu.fp.put64(16, 0x12345u);
                auto exact = cpu;
                wr::FastCpu fast(cpu);
                bool raised = false;
                try {
                    wr::x87_execute(exact, wr_x87_217_r250, nullptr, 0x1fau);
                } catch (const wr::GuestFault& ex) {
                    CHECK(ex.kind == wr::FaultKind::floating);
                    raised = true;
                }
                const auto run = [&] { wr::f87_square_root(fast, cpu, wr_x87_217_r250, 0x1fau); };
                if (raised) fault(run, wr::FaultKind::floating);
                else run();
                exact.fp.put32(28, cpu.fp.get32(28));
                CHECK(cpu.fp.bytes == exact.fp.bytes);
                CHECK(fast.flags == exact.flags && fast.defined_flags == exact.defined_flags);
            }
        }
    }
}

static void mixed_mmx_sse() {
    wr::Memory memory;
    memory.map(0x10000,4096,wr::Memory::Read|wr::Memory::Write);
    memory.map(0x12000,4096,wr::Memory::Read);
    wr::Cpu cpu;
    const auto xmm0=wr::xmm_offset(0);
    const auto xmm1=wr::xmm_offset(1);
    constexpr unsigned mm0=32,mm1=48,mm2=64;
    constexpr auto packed_ints=0xfffffffe01000001ull; // 16777217, -2
    constexpr auto packed_floats=0xc02000003fc00000ull; // 1.5, -2.5

    // Only the MMX-register source switches the x87 register file to MMX state.
    memory.store(0x10ff8,0x01000001,32);
    memory.store(0x10ffc,0xfffffffe,32);
    cpu.fp.put64(xmm0+8,0x8765432112345678ull);
    cpu.fp.put32(24,0x5f80); // Round toward positive infinity.
    cpu.fp.put16(2,3u<<11);
    wr::sse_memory(cpu,memory,wr_mmx_42_m0,0x10ff8,8,false,0);
    CHECK(cpu.fp.get64(xmm0)==0xc00000004b800001ull);
    CHECK(cpu.fp.get64(xmm0+8)==0x8765432112345678ull);
    CHECK(cpu.fp.get32(24)==0x5fa0 && cpu.fp.bytes[4]==0 && cpu.fp.get16(2)==(3u<<11));
    auto before=cpu;
    fault([&]{wr::sse_memory(cpu,memory,wr_mmx_42_m0,0x10ffc,8,false,0);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes);

    cpu.fp.put16(2,0);
    cpu.fp.put32(24,0x1f80);
    cpu.fp.put64(mm1,packed_ints);
    wr::sse_execute(cpu,wr_mmx_42_r1,nullptr);
    CHECK(cpu.fp.get64(xmm0)==0xc00000004b800000ull);
    CHECK(cpu.fp.get64(xmm0+8)==0x8765432112345678ull);
    CHECK(cpu.fp.get32(24)==0x1fa0 && cpu.fp.bytes[4]==0xff);

    cpu.fp.put64(xmm1,packed_floats);
    cpu.fp.put32(24,0x1f80);
    wr::sse_execute(cpu,wr_mmx_45_r1,nullptr);
    CHECK(cpu.fp.get64(mm0)==0xfffffffe00000002ull && cpu.fp.bytes[4]==0xff);
    CHECK(cpu.fp.get32(24)==0x1fa0 && cpu.fp.get64(xmm1)==packed_floats);
    memory.store(0x10ff8,0x3fc00000,32);
    memory.store(0x10ffc,0xc0200000,32);
    wr::x87_init(cpu);
    cpu.fp.put32(24,0x3f80); // Round toward negative infinity.
    wr::sse_memory(cpu,memory,wr_mmx_45_m0,0x10ff8,8,false,0);
    CHECK(cpu.fp.get64(mm0)==0xfffffffd00000001ull && cpu.fp.bytes[4]==0xff);
    CHECK(cpu.fp.get32(24)==0x3fa0);
    wr::x87_init(cpu);
    cpu.fp.put32(xmm1,0x7fc00000);
    cpu.fp.put32(24,0x1f00);
    before=cpu;
    fault([&]{wr::sse_execute(cpu,wr_mmx_45_r1,nullptr);},wr::FaultKind::floating);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);

    // The unpack form reads the last four bytes without touching the next page.
    cpu.fp.put64(mm2,0x44332211);
    memory.store(0x10ffc,0xddccbbaa,32);
    wr::x87_memory(cpu,memory,wr_mmx_96_m2,0x10ffc,4,false,0,true);
    CHECK(cpu.fp.get64(mm2)==0xdd44cc33bb22aa11ull);
    wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x1000c,8,true,0,true);
    CHECK(memory.load(0x1000c,32)==0xbb22aa11 && memory.load(0x10010,32)==0xdd44cc33);
    before=cpu;
    fault([&]{wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x10ffc,8,true,0,true);},wr::FaultKind::memory);
    fault([&]{wr::x87_memory(cpu,memory,wr_mmx_127_m2,0x12000,8,true,0,true);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes && memory.load(0x10ffc,32)==0xddccbbaa);
    wr::mmx_shift_count(cpu,wr_mmx_242_m2,1);
    CHECK(cpu.fp.get64(mm2)==0xba89986676455422ull);
    wr::mmx_shift_count(cpu,wr_mmx_242_m2,32);
    CHECK(cpu.fp.get64(mm2)==0 && cpu.fp.bytes[4]==0xff);
}
int main(){try{
    mixed_mmx_sse();
    exact_x87_sign();
    x87_stack_slot_layout();
    exact_x87_register_moves();
    exact_x87_register_group();
    verified_x87_arithmetic();
    exact_x87_register_comparison();
    exact_x87_memory_comparison();
    exact_x87_loads();
    exact_x87_stores();
    exact_x87_memory_arithmetic();
    exact_x87_square_root();
    wr::Memory memory;memory.map(0x10000,4096,3);wr::Cpu cpu;cpu.eip=0x401000;
    // An unmasked signaling NaN leaves a pending fault without pushing onto
    // the x87 stack. The next waiting instruction observes it.
    memory.store(0x10000,0x7fa12345,32);cpu.fp.put16(0,0x37e);auto before=cpu;
    wr::x87_memory(cpu,memory,wr_x87_217_m0,0x10000,4,false,0x100);
    CHECK(wr::x87_pending_flags(cpu.fp)==1 && cpu.fp.top()==before.fp.top());
    CHECK(cpu.fp.bytes[4]==before.fp.bytes[4] && cpu.flags==before.flags);
    CHECK(memory.load(0x10000,32)==0x7fa12345);
    CHECK(cpu.fp.get64(8)==cpu.eip && cpu.fp.get64(16)==0x10000);
    before=cpu;fault([&]{wr::x87_wait(cpu);},wr::FaultKind::floating);CHECK(cpu.fp.bytes==before.fp.bytes);
    wr::x87_clear(cpu);wr::x87_wait(cpu);
    cpu.fp.put16(0,0x37f);wr::x87_memory(cpu,memory,wr_x87_217_m0,0x10000,4,false,0x100);
    CHECK((cpu.fp.get16(2)&1u) && !wr::x87_pending_flags(cpu.fp));
    wr::x87_init(cpu);
    // Unmasked SSE divide by zero likewise faults without committing XMM/MXCSR.
    cpu.fp.put32(160,0x3f800000);cpu.fp.put32(176,0);cpu.fp.put32(24,0x1d80);before=cpu;
    wr::U32 dummy{};
    const auto host_mxcsr=_mm_getcsr();
    bool trapped=false;
    try {
        wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);
    } catch(const wr::GuestFault& error) {
        CHECK(error.kind==wr::FaultKind::floating);
#if defined(_MSC_VER) && defined(_WIN32)
        CHECK(error.simd_fault_mxcsr==0x1d84u);
#endif
        trapped=true;
    }
    CHECK(trapped && _mm_getcsr()==host_mxcsr);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);
    cpu.fp.put32(24,0x1f80);wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);CHECK(cpu.fp.get32(160)==0x7f800000 && (cpu.fp.get32(24)&4u));
    // Reserved MXCSR and incorrectly aligned operands are rejected before native execution.
    cpu.fp.put32(24,0x10000);fault([&]{wr::sse_execute(cpu,wr_sse_243_94_r1,&dummy);},wr::FaultKind::unsupported);
    fault([&]{wr::sse_memory(cpu,memory,wr_sse_243_94_r1,0x10001,16,false,16);},wr::FaultKind::memory);

    // Conversion results commit only after checking the operation's MXCSR status.
    const auto xmm3=wr::xmm_offset(3);
    cpu.fp.put32(wr::xmm_offset(0),0xdeadbeef);
    cpu.fp.put32(xmm3+4,0x12345678);
    cpu.fp.put64(xmm3+8,0x8765432112345678ull);
    const auto conversion_flags=cpu.flags;
    constexpr wr::U32 rounded[]{0x4b800000,0x4b800000,0x4b800001,0x4b800000};
    for(unsigned mode=0;mode<4;++mode) {
        cpu.fp.put32(24,0x1f80u|(mode<<13));
        wr::cvtsi2ss(cpu,3,16777217u);
        CHECK(cpu.fp.get32(xmm3)==rounded[mode] && (cpu.fp.get32(24)&0x20u));
        CHECK(cpu.fp.get32(xmm3+4)==0x12345678 && cpu.fp.get64(xmm3+8)==0x8765432112345678ull);
        CHECK(cpu.fp.get32(wr::xmm_offset(0))==0xdeadbeef);
        wr::cvtt_to_i32(cpu,wr::EBX,0xbff8000000000000ull,true); // -1.5
        CHECK(cpu.r[wr::EBX]==0xffffffffu && cpu.flags==conversion_flags);
    }
    cpu.fp.put32(24,0x1f80);
    memory.store(0x10001,0x7fc00000,32);
    wr::cvtt_to_i32(cpu,wr::EBX,wr::sse_scalar_load(memory,0x10001,4),false);
    CHECK(cpu.r[wr::EBX]==0x80000000u && (cpu.fp.get32(24)&1u));
    cpu.fp.put32(24,0x1f00);before=cpu;
    fault([&]{wr::cvtt_to_i32(cpu,wr::EBX,0x7f800000,false);},wr::FaultKind::floating);
    CHECK(cpu.r==before.r && cpu.fp.bytes==before.fp.bytes);
    cpu.fp.put32(24,0x0f80);before=cpu;
    fault([&]{wr::cvtsi2ss(cpu,3,16777217u);},wr::FaultKind::floating);
    fault([&]{wr::cvtt_to_i32(cpu,wr::EBX,wr::sse_scalar_load(memory,0x10ffc,8),true);},wr::FaultKind::memory);
    CHECK(cpu.r==before.r && cpu.fp.bytes==before.fp.bytes);
    // SHUFPS copies raw lane bits even with invalid FP exceptions unmasked.
    const std::array<wr::U32,4> left{0x7fa12345,0x80000000,1,0x7f800000};
    const std::array<wr::U32,4> right{0x12345678,0x7fc00123,0xff800000,0xdeadbeef};
    for(unsigned lane=0;lane<4;++lane) {
        cpu.fp.put32(wr::xmm_offset(1)+lane*4,right[lane]);
        memory.store(0x10000+lane*4,right[lane],32);
    }
    for(unsigned control=0;control<256;++control) {
        for(unsigned mode=0;mode<3;++mode) {
            for(unsigned lane=0;lane<4;++lane)cpu.fp.put32(wr::xmm_offset(0)+lane*4,left[lane]);
            before=cpu;
            if(mode==2)wr::shufps(cpu,memory,0,0x10000,control);
            else wr::shufps(cpu,0,mode,control);
            for(unsigned lane=0;lane<4;++lane) {
                const auto& source=(lane<2 || mode==0)?left:right;
                CHECK(cpu.fp.get32(wr::xmm_offset(0)+lane*4)==source[(control>>(lane*2))&3u]);
                CHECK(cpu.fp.get32(wr::xmm_offset(1)+lane*4)==right[lane]);
            }
            CHECK(cpu.fp.get32(24)==before.fp.get32(24) && cpu.flags==before.flags &&
                  cpu.defined_flags==before.defined_flags);
        }
    }
    before=cpu;
    fault([&]{wr::shufps(cpu,memory,0,0x10001,0);},wr::FaultKind::memory);
    fault([&]{wr::shufps(cpu,memory,0,0x11000,0);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes);
    {
        const auto xmm7=wr::xmm_offset(7);
        for(const auto shift:{0u,16u,31u,255u}) {
            cpu.fp.put32(xmm7,0x80008000u);
            cpu.fp.put32(xmm7+4,0x12345u);
            cpu.fp.put32(xmm7+8,0xffffffffu);
            cpu.fp.put32(xmm7+12,0);
            before=cpu;
            wr::psrad(cpu.fp,7,shift);
            CHECK(cpu.fp.get32(xmm7)==(shift==0?0x80008000u:shift==16?0xffff8000u:0xffffffffu));
            CHECK(cpu.fp.get32(xmm7+4)==(shift==0?0x12345u:shift==16?1u:0u));
            CHECK(cpu.fp.get32(xmm7+8)==0xffffffffu && cpu.fp.get32(xmm7+12)==0);
            CHECK(cpu.flags==before.flags && cpu.fp.get32(24)==before.fp.get32(24));
        }
    }
    // Legacy packed compare predicates produce all-ones lanes and retain XMM0.
    const std::array<wr::X87Native,8> compares{wr_cmpps_0,wr_cmpps_1,wr_cmpps_2,wr_cmpps_3,
                                             wr_cmpps_4,wr_cmpps_5,wr_cmpps_6,wr_cmpps_7};
    constexpr wr::U32 expected_masks[]{2,9,11,0,13,6,4,15};
    constexpr wr::U32 lhs[]{0xbf800000,0x40000000,0x40400000,0x40800000};
    constexpr wr::U32 rhs[]{0,0x40000000,0x40000000,0x40a00000};
    const auto xmm2=wr::xmm_offset(2);
    for(unsigned lane=0;lane<4;++lane) {
        cpu.fp.put32(xmm2+lane*4,rhs[lane]);
        memory.store(0x10000+lane*4,rhs[lane],32);
    }
    for(unsigned predicate=0;predicate<compares.size();++predicate) {
        for(unsigned lane=0;lane<4;++lane)cpu.fp.put32(xmm3+lane*4,lhs[lane]);
        cpu.fp.put32(24,0x1f80);
        before=cpu;
        if(predicate%2)wr::cmpps(cpu,memory,compares[predicate],3,0x10000);
        else wr::cmpps(cpu,compares[predicate],3,2);
        CHECK(wr::movmskps(cpu.fp,3)==expected_masks[predicate]);
        for(unsigned lane=0;lane<4;++lane) {
            CHECK(cpu.fp.get32(xmm3+lane*4)==(expected_masks[predicate]&(1u<<lane)?0xffffffffu:0u));
            CHECK(cpu.fp.get32(xmm2+lane*4)==rhs[lane]);
        }
        CHECK(cpu.fp.get64(wr::xmm_offset(0))==before.fp.get64(wr::xmm_offset(0)));
        CHECK(cpu.fp.get32(24)==before.fp.get32(24) && cpu.flags==before.flags &&
              cpu.defined_flags==before.defined_flags);
    }
    cpu.fp.put32(xmm3,0x7fc12345);
    cpu.fp.put32(24,0x1f00);
    before=cpu;
    fault([&]{wr::cmpps(cpu,wr_cmpps_1,3,2);},wr::FaultKind::floating);
    fault([&]{wr::cmpps(cpu,memory,wr_cmpps_1,3,0x10001);},wr::FaultKind::memory);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags);
    cpu.fp.put32(24,0x1f80);
    wr::cmpps(cpu,wr_cmpps_1,3,2);
    CHECK((cpu.fp.get32(24)&1u) && cpu.fp.get32(xmm3)==0);
    before=cpu;
    // Streaming XMM stores require alignment and writable guest memory.
    memory.map(0x12000,4096,wr::Memory::Read);
    memory.store(0x1000c,0x11223344,32);
    memory.store(0x10020,0x55667788,32);
    wr::stream_xmm_store(cpu,memory,0x10010,1);
    for(unsigned lane=0;lane<4;++lane)CHECK(memory.load(0x10010+lane*4,32)==right[lane]);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x10011,1);},wr::FaultKind::memory);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x11000,1);},wr::FaultKind::memory);
    fault([&]{wr::stream_xmm_store(cpu,memory,0x12000,1);},wr::FaultKind::memory);
    CHECK(memory.load(0x1000c,32)==0x11223344 && memory.load(0x10020,32)==0x55667788);
    CHECK(cpu.fp.bytes==before.fp.bytes && cpu.flags==before.flags && cpu.defined_flags==before.defined_flags);
    // Legacy environment pointers are guest addresses; host selector values
    // must not leak in or be silently discarded on restore.
    wr::x87_init(cpu);cpu.fp.put64(8,0x412345);cpu.fp.put64(16,0x501234);cpu.fp.put16(6,0x321);
    wr::x87_env(cpu,memory,0x10100,false,false);
    CHECK(memory.load(0x1010c,32)==0x412345 && memory.load(0x10114,32)==0x501234);
    CHECK(memory.load(0x10110,16)==0 && memory.load(0x10118,16)==0);
    CHECK(memory.load(0x10112,16)==0x321 && memory.load(0x1011a,16)==0xffff);
    for(auto offset:{16u,24u}) {
        before=cpu;memory.store(0x10100+offset,0x2b,16);
        fault([&]{wr::x87_env(cpu,memory,0x10100,true,false);},wr::FaultKind::unsupported);
        CHECK(cpu.fp.bytes==before.fp.bytes);memory.store(0x10100+offset,0,16);
    }
    wr::x87_env(cpu,memory,0x10100,true,false);
    CHECK(cpu.fp.get64(8)==0x412345 && cpu.fp.get64(16)==0x501234 && cpu.fp.get16(6)==0x321);
    std::cout<<"unmasked/pending FP faults, masked recovery, state preservation and alignment checks passed\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
