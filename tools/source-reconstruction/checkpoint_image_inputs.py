"""Bind verified file-backed checkpoint inputs during a local x86 build."""

from hashlib import sha256
from pathlib import Path

import pefile


def read_image_inputs(image: Path, expected_digest, ranges):
    data = image.read_bytes()
    if sha256(data).hexdigest() != expected_digest:
        raise ValueError("checkpoint input image digest differs from recovery evidence")
    result = {}
    with pefile.PE(data=data, fast_load=True) as pe:
        for name, binding in ranges.items():
            rva = binding["va"] - pe.OPTIONAL_HEADER.ImageBase
            section = pe.get_section_by_rva(rva)
            size = binding["size"]
            if (section is None or section.Characteristics & 0x20000000 or
                    section.Name.rstrip(b"\0").decode("ascii") != binding["section"] or
                    rva + size > section.VirtualAddress + section.SizeOfRawData):
                raise ValueError(f"checkpoint input is outside its verified data section: {name}")
            offset = pe.get_offset_from_rva(rva)
            payload = data[offset:offset + size]
            if (offset != binding["file_offset"] or len(payload) != size or
                    sha256(payload).hexdigest() != binding["sha256"]):
                raise ValueError(f"checkpoint input differs from the verified data: {name}")
            result[name] = payload
    return data, result


def application_manifest(pe):
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if resource_type.id != 24:
            continue
        for entry in resource_type.directory.entries:
            if entry.id == 1:
                languages = entry.directory.entries
                if len(languages) != 1:
                    raise ValueError("expected one original Win32 application manifest")
                resource = languages[0].data.struct
                return pe.get_data(resource.OffsetToData, resource.Size)
    raise ValueError("the original Win32 VC80 activation manifest is missing")


def embed_image_inputs(shim, image, expected_digest, ranges, vc80):
    image_bytes, payloads = read_image_inputs(image, expected_digest, ranges)
    with pefile.PE(data=image_bytes, fast_load=True) as pe:
        relocations = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]
        pe.parse_data_directories(directories=[relocations])
        locations = sorted(entry.rva + pe.OPTIONAL_HEADER.ImageBase
                           for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ())
                           for entry in block.entries if entry.type != 0)
        for name, binding in ranges.items():
            start, size = binding["va"], binding["size"]
            if any(start - 3 <= location < start + size for location in locations):
                raise ValueError(f"checkpoint input overlaps a PE relocation: {name}")
        if vc80:
            (shim / "checkpoint_activation.manifest").write_bytes(application_manifest(pe))
            (shim / "checkpoint_activation.rc").write_text('1 24 "checkpoint_activation.manifest"\n', encoding="ascii")
    header = ["#pragma once", "", "namespace win2win::checkpoint_inputs {"]
    for name, payload in payloads.items():
        header.append(f"inline constexpr unsigned char {name}[] = {{")
        for i in range(0, len(payload), 16):
            header.append("    " + ", ".join(f"0x{byte:02x}" for byte in payload[i:i + 16]) + ",")
        header.append("};")
    header.extend((
        "",
        "struct Range {",
        "    unsigned long long offset;",
        "    const unsigned char* data;",
        "    unsigned size;",
        "};",
        "",
        "inline constexpr Range ranges[] = {",
    ))
    header.extend(f"    {{{ranges[name]['file_offset']}ull, {name}, sizeof({name})}}," for name in payloads)
    if not payloads:
        header.append("    {0, nullptr, 0},")
    header.extend(("};", "", "}  // namespace win2win::checkpoint_inputs"))
    (shim / "checkpoint_image_inputs.hpp").write_text("\n".join(header) + "\n", encoding="ascii")
    return ["checkpoint_image_inputs.hpp", *(("checkpoint_activation.manifest", "checkpoint_activation.rc") if vc80 else ())]
