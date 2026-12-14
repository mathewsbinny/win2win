"""Compare complete PE32 files, including sections and base relocations."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

import pefile


def differences(left, right):
    if left == right:
        return {"exact": True, "different_file_bytes": 0, "first_difference": None}
    count = abs(len(left) - len(right))
    first = min(len(left), len(right)) if count else None
    for offset, (a, b) in enumerate(zip(left, right)):
        if a != b:
            if first is None or offset < first:
                first = offset
            count += 1
    return {"exact": count == 0, "different_file_bytes": count, "first_difference": first}


def base_relocations(pe):
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    return Counter((entry.rva, entry.type) for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ())
                   for entry in block.entries if entry.type)


def compare_relocations(original, candidate):
    return {
        "original_count": original.total(),
        "candidate_count": candidate.total(),
        "removed": sorted((offset, kind, count) for (offset, kind), count in (original - candidate).items()),
        "added": sorted((offset, kind, count) for (offset, kind), count in (candidate - original).items()),
    }


def inspect(image):
    with pefile.PE(data=image, fast_load=True) as pe:
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x14c, 0x10b):
            raise ValueError("expected i386 PE32")
        relocations = base_relocations(pe)
        sections = []
        for section in pe.sections:
            offset, size = section.PointerToRawData, section.SizeOfRawData
            if size and offset + size > len(image):
                raise ValueError("section extends beyond the file")
            data = image[offset:offset + size]
            sections.append({"name": section.Name.rstrip(b"\0").decode("ascii", "replace"),
                             "rva": section.VirtualAddress, "virtual_size": section.Misc_VirtualSize,
                             "file_offset": offset, "raw_size": size, "sha256": sha256(data).hexdigest()})
        return ({
            "sha256": sha256(image).hexdigest(), "file_size": len(image),
            "image_base": pe.OPTIONAL_HEADER.ImageBase, "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
            "headers_size": pe.OPTIONAL_HEADER.SizeOfHeaders, "coff_timestamp": pe.FILE_HEADER.TimeDateStamp,
            "directories": [{"rva_or_file_offset": row.VirtualAddress, "size": row.Size}
                            for row in pe.OPTIONAL_HEADER.DATA_DIRECTORY],
            "overlay_offset": pe.get_overlay_data_start_offset(), "sections": sections,
        }, relocations)


def compare(original, candidate):
    before, old_relocs = inspect(original)
    after, new_relocs = inspect(candidate)
    sections = []
    for i in range(max(len(before["sections"]), len(after["sections"]))):
        old = before["sections"][i] if i < len(before["sections"]) else None
        new = after["sections"][i] if i < len(after["sections"]) else None
        old_bytes = original[old["file_offset"]:old["file_offset"] + old["raw_size"]] if old else b""
        new_bytes = candidate[new["file_offset"]:new["file_offset"] + new["raw_size"]] if new else b""
        sections.append({"original": old, "candidate": new, "raw_comparison": differences(old_bytes, new_bytes)})
    return {"schema": "win2win.pe-file-comparison.v1", "file": differences(original, candidate),
            "original": before, "candidate": after, "sections_by_index": sections,
            "headers": differences(original[:before["headers_size"]], candidate[:after["headers_size"]]),
            "overlay": differences(original[before["overlay_offset"] or len(original):],
                                   candidate[after["overlay_offset"] or len(candidate):]),
            "base_relocations": compare_relocations(old_relocs, new_relocs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = compare(args.original.read_bytes(), args.candidate.read_bytes())
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError, pefile.PEFormatError) as error:
        parser.exit(2, f"{error}\n")
    return int(not result["file"]["exact"])


if __name__ == "__main__":
    raise SystemExit(main())
