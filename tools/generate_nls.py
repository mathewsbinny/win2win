"""Regenerate the bounded NLS tables from measured, versioned Windows results."""
from pathlib import Path
import argparse
import json

ROOT = Path(__file__).resolve().parents[1]

def generate(data):
    if data['schema'] != 'win2win.windows-nls-observations.v2':
        raise ValueError('unsupported measurement schema')
    rows = data['rows']; encodings = data['encodings']
    for values in (rows, encodings):
        codes = [row['codepoint'] for row in values]
        if codes != sorted(set(codes)):
            raise ValueError('measurement codepoints must be sorted and unique')
    header = f'''#pragma once
#include <array>
#include <cstdint>

namespace wr {{
struct NlsRow {{ std::uint16_t code,ctype1,ctype2,ctype3,lower,upper; }};
struct NlsEncoding {{
    std::uint16_t code;
    std::array<std::uint8_t,4> value;
    std::array<bool,4> substituted;
}};
extern const std::array<NlsRow,{len(rows)}> nls_rows;
extern const std::array<NlsEncoding,{len(encodings)}> nls_encodings;
const NlsRow* nls_row(std::uint32_t value);
const NlsEncoding* nls_encoding(std::uint32_t value);
}}
'''
    source = '''#include "win2win/nls_reference.hpp"

#include <algorithm>

// Observed GetStringTypeW/LCMapStringW results, Windows Server 2022.
// Probe: tests/windows_nls_probe.py; Actions run 36962189827.
// These tables cover only the measured codepoints.
namespace wr {
'''
    source += 'const std::array<NlsRow,'+str(len(rows))+'> nls_rows{{\n'
    for row in rows:
        if len(row['lower']) != 1 or len(row['upper']) != 1:
            raise ValueError('multi-codepoint case mapping cannot use this bounded table')
        values = [row['codepoint'], *(row['types'][str(n)] for n in (1,2,4)), row['lower'][0],row['upper'][0]]
        source += '{'+','.join(map(str,values))+'},\n'
    source += '}};\n'
    source += 'const std::array<NlsEncoding,'+str(len(encodings))+'> nls_encodings{{\n'
    for row in encodings:
        values = [row['flags'][str(n)] for n in (0,0x200,0x220,0x400)]
        if any(len(v['bytes'])!=1 for v in values):
            raise ValueError('non-single-byte conversion cannot use this bounded table')
        source += '{'+str(row['codepoint'])+', {'+','.join(str(v['bytes'][0]) for v in values)+'}, {'+','.join(str(v['used_default']).lower() for v in values)+'}},\n'
    source += '''}};

const NlsRow* nls_row(std::uint32_t value) {
    const auto row = std::ranges::lower_bound(nls_rows, value, {}, &NlsRow::code);
    return row != nls_rows.end() && row->code == value ? &*row : nullptr;
}

const NlsEncoding* nls_encoding(std::uint32_t value) {
    const auto row = std::ranges::lower_bound(nls_encodings, value, {}, &NlsEncoding::code);
    return row != nls_encodings.end() && row->code == value ? &*row : nullptr;
}

} // namespace wr
'''
    return header, source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    header, source = generate(json.loads((ROOT/'verification/windows-nls-observations.json').read_text()))
    outputs = {
        ROOT/'include/win2win/nls_reference.hpp': header,
        ROOT/'src/runtime/nls_reference.cpp': source,
    }
    for path, content in outputs.items():
        if args.check:
            if path.read_text() != content:
                raise SystemExit(f'{path.relative_to(ROOT)} differs from measured data; regenerate it')
        else:
            path.write_text(content, newline='\n')
    if args.check:
        print('Bounded NLS declarations and tables reproduce the measured data')


if __name__ == '__main__':
    main()
