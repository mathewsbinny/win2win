"""Replay selected source routines against BFBC2 x86 and Win2Win x64."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

from build_win32 import pe_kind
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diff_unicorn as du

IMAGE_SHA = "c603f686b2ea9cc7ec84e8548fddf3b2e8e0be5a62f3f4860148e543906b0162"
ENTRIES = (0x875550, 0x40edb0, 0xc80130)
OUTPUT = du.SCRATCH_BASE + 0x500
OUTPUT_SIZE = 17 * 16


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_lift_image(game, lift_image):
    original = bytearray(game.read_bytes())
    optional_header = struct.unpack_from("<I", original, 0x3c)[0] + 24
    image_base = struct.unpack_from("<I", original, optional_header + 28)[0]
    struct.pack_into("<I", original, optional_header + 16, ENTRIES[0] - image_base)
    if lift_image.read_bytes() != original:
        raise ValueError("lift image must differ only in the declared entry point")


def make_vector(rng, entry, count, seed, field):
    vector = du.build_vector(rng, entry, 1024, True)
    scratch = bytearray(du.SCRATCH_SIZE)
    if entry == ENTRIES[1]:
        struct.pack_into("<I", scratch, 0x38, field)
    if entry == ENTRIES[2]:
        scratch[:640] = bytes(((i * 73) ^ (seed >> (i & 7))) & 255 for i in range(640))
        struct.pack_into("<16H", scratch, 0x300, *[((i * 13 + seed) & 31) * 16 for i in range(16)])
        scratch[0x500:0x500 + OUTPUT_SIZE] = b"\xa5" * OUTPUT_SIZE
        address, saved = vector["mem"][0]
        stack = bytearray(saved)
        struct.pack_into("<IiI", stack, vector["regs"][4] - address + 4,
                         du.SCRATCH_BASE + 0x300, count, OUTPUT)
        vector["mem"][0] = (address, bytes(stack))
    vector["mem"][1] = (du.SCRATCH_BASE, bytes(scratch))
    return vector


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("game", "lift-image", "win32", "lifted", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    game, win32, lifted = (getattr(args, name).resolve(strict=True) for name in ("game", "win32", "lifted"))
    if digest(game) != IMAGE_SHA or pe_kind(game) != (0x14c, 0x10b):
        raise ValueError("BFBC2 image does not match the verified input")
    lift_image = args.lift_image.resolve(strict=True)
    check_lift_image(game, lift_image)
    if pe_kind(win32) != (0x14c, 0x10b) or pe_kind(lifted) != (0x8664, 0x20b):
        raise ValueError("expected a PE32/i386 reconstruction and a PE32+/AMD64 lift")
    args.out.mkdir(parents=True, exist_ok=False)
    out = args.out.resolve()
    rng = random.Random(1783)
    oracle = du.UnicornOracle([du.parse_pe32_mapped(game)])
    vectors, expected, results = [], [], []
    for count in [-2, -1, 0, 1, 2, 3, 7, 15, 16] * 3:
        seed, field = rng.getrandbits(32), rng.getrandbits(32)
        result = subprocess.run([win32, str(count), hex(seed), hex(field)],
                                capture_output=True, text=True, timeout=10, check=True)
        constant, getter, memory = result.stdout.split()
        observations = (int(constant, 16), int(getter, 16), bytes.fromhex(memory))
        for entry, reconstructed in zip(ENTRIES, observations, strict=True):
            vector = make_vector(rng, entry, count, seed, field)
            original = oracle.run_vector(vector)
            if not original["ok"] or original["eip"] != du.SENTINEL:
                raise ValueError(f"original x86 oracle did not return at {entry:#x}")
            expected_esp = vector["regs"][4] + (16 if entry == ENTRIES[2] else 4)
            if original["regs"][4] != expected_esp:
                raise ValueError(f"original x86 stack delta differs at {entry:#x}")
            if entry == ENTRIES[2]:
                scratch = next(bytes.fromhex(d["hex"]) for d in original["dumps"]
                               if d["address"] == du.SCRATCH_BASE)
                observed = scratch[0x500:0x500 + OUTPUT_SIZE]
            else:
                observed = original["regs"][0]
            vectors.append(vector)
            expected.append(original)
            results.append({"entry": hex(entry), "count": count, "seed": seed,
                            "field": field, "win32_matches_x86": observed == reconstructed})
    spec = out / "vectors.spec"
    raw = out / "lifted.json"
    du.write_diff_spec(spec, vectors)
    subprocess.run([lifted, lift_image, "--diff-function", spec, raw], cwd=out, check=True, timeout=180)
    translated = json.loads(raw.read_bytes())["cases"]
    for row, original, actual in zip(results, expected, translated, strict=True):
        row["x64_differences"] = du.compare_states(original, actual)
    passed = sum(row["win32_matches_x86"] and not row["x64_differences"] for row in results)
    proof = {"schema": "win2win.source-leaf-replay.v1", "game_sha256": IMAGE_SHA,
             "lift_image_sha256": digest(lift_image),
             "win32_sha256": digest(win32), "lifted_sha256": digest(lifted),
             "matched": passed, "total": len(results), "cases": results}
    (out / "verification.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print(f"{passed}/{len(results)} original x86 / reconstructed Win32 / lifted x64 matches")
    return int(passed != len(results))


if __name__ == "__main__":
    raise SystemExit(main())
