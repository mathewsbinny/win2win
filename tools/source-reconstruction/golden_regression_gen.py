"""Automatic Golden Regression Suite Generator for Win2Win.

Freezes deterministic traces from an original binary run into a standalone,
zero-game-required CI regression suite covering:
  - I/O traces (file reads/writes, stdin/stdout byte streams, SHA-256 digests)
  - Framebuffer captures (per-frame RGBA/RGB SHA-256 + optional bounded
    per-channel perceptual tolerance `max_channel_delta`)
  - Audio ring-buffer traces (PCM buffer SHA-256 checksums + strict
    `underrun_count == 0` assertion)
  - API call sequences (ordered Win32/D3D11/DirectInput/XAudio2 call logs
    with arguments and return codes)

Schema:
  - Golden manifest: win2win.golden-regression.v1
  - Comparison report: win2win.golden-regression-report.v1
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence
import zlib

GOLDEN_MANIFEST_SCHEMA = "win2win.golden-regression.v1"
COMPARE_REPORT_SCHEMA = "win2win.golden-regression-report.v1"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
SUPPORTED_PIXEL_FORMATS = {"RGBA": 4, "RGB": 3}


def sha256_hex(data: bytes | bytearray | memoryview | str) -> str:
    """Return lowercase SHA-256 hex digest for raw bytes or UTF-8 string."""
    if isinstance(data, str):
        return hashlib.sha256(data.encode("utf-8")).hexdigest()
    return hashlib.sha256(bytes(data)).hexdigest()


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdefABCDEF" for c in value)
    )


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _extract_raw_bytes(
    raw: Any,
    *,
    field_name: str,
    b64_key: str = "data_b64",
    zlib_b64_key: str = "data_zlib_b64",
    bytes_key: str = "data",
) -> bytes | None:
    """Extract raw bytes from bytes, list[int], or a mapping with data/b64/zlib_b64."""
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    if isinstance(raw, list) and all(isinstance(v, int) and 0 <= v <= 255 for v in raw):
        return bytes(raw)
    if isinstance(raw, Mapping):
        if raw.get(zlib_b64_key) is not None:
            return zlib.decompress(base64.b64decode(str(raw[zlib_b64_key])))
        if raw.get(b64_key) is not None:
            return base64.b64decode(str(raw[b64_key]))
        if raw.get(bytes_key) is not None:
            val = raw[bytes_key]
            if isinstance(val, (bytes, bytearray, memoryview)):
                return bytes(val)
            if isinstance(val, str):
                return val.encode("utf-8")
            if isinstance(val, list):
                return bytes(int(v) & 0xFF for v in val)
        if raw.get("text") is not None:
            return str(raw["text"]).encode("utf-8")
        return None
    if isinstance(raw, str):
        return raw.encode("utf-8")
    raise ValueError(f"{field_name}: unsupported binary representation {type(raw).__name__}")


def _normalize_stream(raw: Any, field_name: str) -> dict[str, Any]:
    if raw is None:
        return {"length": 0, "sha256": EMPTY_SHA256}
    if isinstance(raw, Mapping):
        raw_bytes = _extract_raw_bytes(raw, field_name=field_name)
        if raw_bytes is not None:
            return {
                "length": int(raw.get("length", len(raw_bytes))),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
        digest = raw.get("sha256")
        if not _is_sha256_hex(digest):
            raise ValueError(f"{field_name}.sha256 must be a 64-char hex digest")
        return {
            "length": int(raw.get("length", 0)),
            "sha256": str(digest).lower(),
        }
    raw_bytes = _extract_raw_bytes(raw, field_name=field_name)
    assert raw_bytes is not None
    return {"length": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()}


def _normalize_file_io_entries(entries: Sequence[Mapping[str, Any]], field_name: str) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(entries):
        raw_bytes = _extract_raw_bytes(item, field_name=f"{field_name}[{idx}]")
        if raw_bytes is not None:
            digest = hashlib.sha256(raw_bytes).hexdigest()
            length = int(item.get("length", len(raw_bytes)))
        else:
            raw_digest = item.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name}[{idx}].sha256 must be a 64-char hex digest or raw data")
            digest = str(raw_digest).lower()
            length = int(item.get("length", 0))
        normalized.append(
            {
                "path": str(item.get("path", "")),
                "offset": int(item.get("offset", 0)),
                "length": length,
                "sha256": digest,
            }
        )
    return normalized


def _normalize_io_traces(raw_io: Mapping[str, Any] | None) -> dict[str, Any]:
    io_map = raw_io if isinstance(raw_io, Mapping) else {}
    return {
        "file_reads": _normalize_file_io_entries(io_map.get("file_reads", []), "io_traces.file_reads"),
        "file_writes": _normalize_file_io_entries(io_map.get("file_writes", []), "io_traces.file_writes"),
        "stdin": _normalize_stream(io_map.get("stdin"), "io_traces.stdin"),
        "stdout": _normalize_stream(io_map.get("stdout"), "io_traces.stdout"),
    }


def _extract_framebuffer_pixels(raw_fb: Mapping[str, Any], field_name: str) -> bytes | None:
    if raw_fb.get("pixels_zlib_b64") is not None:
        return zlib.decompress(base64.b64decode(str(raw_fb["pixels_zlib_b64"])))
    if raw_fb.get("pixels_b64") is not None:
        return base64.b64decode(str(raw_fb["pixels_b64"]))
    if raw_fb.get("pixels") is not None:
        val = raw_fb["pixels"]
        if isinstance(val, (bytes, bytearray, memoryview)):
            return bytes(val)
        if isinstance(val, list):
            if any(not isinstance(v, int) or v < 0 or v > 255 for v in val):
                raise ValueError(f"{field_name}.pixels values must be integers in 0..255")
            return bytes(val)
        raise ValueError(f"{field_name}.pixels must be bytes or list[int]")
    return None


def _normalize_framebuffers(
    raw_fbs: Sequence[Mapping[str, Any]] | None,
    *,
    embed_reference_pixels: bool = True,
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for idx, fb in enumerate(raw_fbs or []):
        field_name = f"framebuffers[{idx}]"
        frame_index = int(fb.get("frame_index", idx))
        width = int(fb.get("width", 0))
        height = int(fb.get("height", 0))
        fmt = str(fb.get("format", "RGBA")).upper()
        if fmt not in SUPPORTED_PIXEL_FORMATS:
            raise ValueError(f"{field_name}.format must be one of {sorted(SUPPORTED_PIXEL_FORMATS)}, got {fmt!r}")
        channels = SUPPORTED_PIXEL_FORMATS[fmt]

        raw_pixels = _extract_framebuffer_pixels(fb, field_name)
        if raw_pixels is not None:
            if width > 0 and height > 0:
                expected_len = width * height * channels
                if len(raw_pixels) != expected_len:
                    raise ValueError(
                        f"{field_name}: pixel buffer length {len(raw_pixels)} != "
                        f"{width}x{height}x{channels} ({expected_len})"
                    )
            digest = hashlib.sha256(raw_pixels).hexdigest()
        else:
            raw_digest = fb.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name} must supply pixels or a valid 64-char sha256")
            digest = str(raw_digest).lower()

        entry: dict[str, Any] = {
            "frame_index": frame_index,
            "width": width,
            "height": height,
            "format": fmt,
            "channels": channels,
            "sha256": digest,
        }
        if raw_pixels is not None and embed_reference_pixels:
            entry["pixels_zlib_b64"] = base64.b64encode(zlib.compress(raw_pixels, level=6)).decode("ascii")
        result.append(entry)
    return result


def _normalize_audio_traces(
    raw_audio: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
    *,
    require_zero_underruns: bool = False,
) -> dict[str, Any]:
    if raw_audio is None:
        return {
            "sample_rate": 48000,
            "channels": 2,
            "sample_format": "pcm_s16le",
            "underrun_count": 0,
            "strict_underrun_zero": True,
            "buffers": [],
        }

    if isinstance(raw_audio, Mapping):
        sample_rate = int(raw_audio.get("sample_rate", 48000))
        channels = int(raw_audio.get("channels", 2))
        sample_format = str(raw_audio.get("sample_format", "pcm_s16le"))
        raw_buffers = list(raw_audio.get("buffers", []))
        top_underrun = int(raw_audio.get("underrun_count", 0))
    else:
        sample_rate = 48000
        channels = 2
        sample_format = "pcm_s16le"
        raw_buffers = list(raw_audio)
        top_underrun = 0

    buffers: list[dict[str, Any]] = []
    buffer_underrun_sum = 0
    for idx, buf in enumerate(raw_buffers):
        field_name = f"audio_traces.buffers[{idx}]"
        raw_pcm = _extract_raw_bytes(
            buf,
            field_name=field_name,
            b64_key="pcm_b64",
            zlib_b64_key="pcm_zlib_b64",
            bytes_key="pcm_bytes",
        )
        if raw_pcm is not None:
            digest = hashlib.sha256(raw_pcm).hexdigest()
            byte_length = int(buf.get("byte_length", len(raw_pcm)))
        else:
            raw_digest = buf.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name} must supply pcm_bytes/pcm_b64 or a valid 64-char sha256")
            digest = str(raw_digest).lower()
            byte_length = int(buf.get("byte_length", 0))

        buf_underruns = int(buf.get("underrun_count", 0))
        buffer_underrun_sum += buf_underruns
        buffers.append(
            {
                "index": int(buf.get("index", idx)),
                "byte_length": byte_length,
                "sha256": digest,
                "underrun_count": buf_underruns,
            }
        )

    total_underruns = max(top_underrun, buffer_underrun_sum)
    if require_zero_underruns and total_underruns != 0:
        raise ValueError(
            f"Golden audio trace must have underrun_count == 0 (got {total_underruns})"
        )

    return {
        "sample_rate": sample_rate,
        "channels": channels,
        "sample_format": sample_format,
        "underrun_count": total_underruns,
        "strict_underrun_zero": True,
        "buffers": buffers,
    }


def _normalize_api_calls(raw_calls: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for idx, call in enumerate(raw_calls or []):
        calls.append(
            {
                "index": int(call.get("index", idx)),
                "subsystem": str(call.get("subsystem", "Win32")),
                "api": str(call.get("api", "")),
                "args": call.get("args", {}),
                "return_code": call.get("return_code", 0),
            }
        )
    return calls


def freeze_golden_trace(
    trace: Mapping[str, Any],
    *,
    project_name: str = "win2win-target",
    max_channel_delta: int = 0,
    provenance: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Freeze a deterministic original-binary trace into a win2win.golden-regression.v1 manifest."""
    if max_channel_delta < 0 or max_channel_delta > 255:
        raise ValueError(f"max_channel_delta must be in 0..255, got {max_channel_delta}")

    io_traces = _normalize_io_traces(trace.get("io_traces"))
    framebuffers = _normalize_framebuffers(
        trace.get("framebuffers"),
        embed_reference_pixels=True,
    )
    audio_traces = _normalize_audio_traces(
        trace.get("audio_traces"),
        require_zero_underruns=True,
    )
    api_calls = _normalize_api_calls(trace.get("api_calls"))

    api_sequence_sha256 = hashlib.sha256(_canonical_json_bytes(api_calls)).hexdigest()
    io_summary_sha256 = hashlib.sha256(_canonical_json_bytes(io_traces)).hexdigest()
    audio_summary_sha256 = hashlib.sha256(_canonical_json_bytes(audio_traces)).hexdigest()

    prov: dict[str, Any] = {
        "project_name": str(project_name),
        "generator": "win2win.golden_regression_gen",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if isinstance(trace.get("provenance"), Mapping):
        for k, v in trace["provenance"].items():
            prov[str(k)] = v
    if provenance:
        for k, v in provenance.items():
            prov[str(k)] = v

    manifest: dict[str, Any] = {
        "schema": GOLDEN_MANIFEST_SCHEMA,
        "project_name": str(project_name),
        "provenance": prov,
        "tolerances": {
            "max_channel_delta": int(max_channel_delta),
            "strict_audio_underrun_zero": True,
            "strict_io_sha256": True,
            "strict_api_order": True,
        },
        "digests": {
            "io_sha256": io_summary_sha256,
            "audio_sha256": audio_summary_sha256,
            "api_sequence_sha256": api_sequence_sha256,
        },
        "io_traces": io_traces,
        "framebuffers": framebuffers,
        "audio_traces": audio_traces,
        "api_calls": api_calls,
    }
    return manifest


def validate_golden_manifest(manifest: Mapping[str, Any]) -> list[str]:
    """Validate a win2win.golden-regression.v1 manifest and return a list of errors."""
    errors: list[str] = []
    if not isinstance(manifest, Mapping):
        return ["manifest must be a JSON object"]
    if manifest.get("schema") != GOLDEN_MANIFEST_SCHEMA:
        errors.append(
            f"schema mismatch: expected {GOLDEN_MANIFEST_SCHEMA!r}, got {manifest.get('schema')!r}"
        )
    if not manifest.get("project_name"):
        errors.append("project_name must be a non-empty string")

    tolerances = manifest.get("tolerances")
    if not isinstance(tolerances, Mapping):
        errors.append("tolerances must be an object")
    else:
        mcd = tolerances.get("max_channel_delta")
        if not isinstance(mcd, int) or mcd < 0 or mcd > 255:
            errors.append(f"tolerances.max_channel_delta must be int in 0..255, got {mcd!r}")
        if tolerances.get("strict_audio_underrun_zero") is not True:
            errors.append("tolerances.strict_audio_underrun_zero must be true")

    io_traces = manifest.get("io_traces")
    if not isinstance(io_traces, Mapping):
        errors.append("io_traces must be an object")
    else:
        for stream_key in ("stdin", "stdout"):
            stream = io_traces.get(stream_key)
            if not isinstance(stream, Mapping) or not _is_sha256_hex(stream.get("sha256")):
                errors.append(f"io_traces.{stream_key}.sha256 must be a valid SHA-256 hex digest")

    fbs = manifest.get("framebuffers")
    if not isinstance(fbs, list):
        errors.append("framebuffers must be a list")
    else:
        for idx, fb in enumerate(fbs):
            if not isinstance(fb, Mapping) or not _is_sha256_hex(fb.get("sha256")):
                errors.append(f"framebuffers[{idx}].sha256 must be a valid SHA-256 hex digest")

    audio = manifest.get("audio_traces")
    if not isinstance(audio, Mapping):
        errors.append("audio_traces must be an object")
    else:
        if int(audio.get("underrun_count", -1)) != 0:
            errors.append(f"audio_traces.underrun_count must be 0, got {audio.get('underrun_count')!r}")
        for idx, buf in enumerate(audio.get("buffers", [])):
            if not isinstance(buf, Mapping) or not _is_sha256_hex(buf.get("sha256")):
                errors.append(f"audio_traces.buffers[{idx}].sha256 must be a valid SHA-256 hex digest")
            if int(buf.get("underrun_count", -1)) != 0:
                errors.append(f"audio_traces.buffers[{idx}].underrun_count must be 0")

    api_calls = manifest.get("api_calls")
    if not isinstance(api_calls, list):
        errors.append("api_calls must be a list")

    return errors


def _compare_pixel_buffers(
    expected_bytes: bytes,
    actual_bytes: bytes,
    width: int,
    height: int,
    channels: int,
) -> dict[str, Any]:
    max_delta = 0
    mismatched_pixels = 0
    first_mismatch: dict[str, Any] | None = None
    total_pixels = len(expected_bytes) // channels

    for pixel_idx in range(total_pixels):
        base = pixel_idx * channels
        pixel_diff = False
        for ch in range(channels):
            ev = expected_bytes[base + ch]
            av = actual_bytes[base + ch]
            delta = abs(ev - av)
            if delta > 0:
                pixel_diff = True
                if delta > max_delta:
                    max_delta = delta
                if first_mismatch is None or delta > first_mismatch["delta"]:
                    x = pixel_idx % width if width > 0 else pixel_idx
                    y = pixel_idx // width if width > 0 else 0
                    first_mismatch = {
                        "pixel_index": pixel_idx,
                        "x": x,
                        "y": y,
                        "channel": ch,
                        "expected": ev,
                        "actual": av,
                        "delta": delta,
                    }
        if pixel_diff:
            mismatched_pixels += 1

    return {
        "max_observed_channel_delta": max_delta,
        "mismatched_pixels": mismatched_pixels,
        "first_mismatch": first_mismatch,
    }


def compare_replay_against_golden(
    golden_manifest: Mapping[str, Any],
    candidate_trace: Mapping[str, Any],
    *,
    max_channel_delta: int | None = None,
) -> dict[str, Any]:
    """Compare a candidate replay trace against a frozen golden manifest.

    Fail-closed on any I/O digest mismatch, framebuffer mismatch beyond
    `max_channel_delta`, any audio underrun (`underrun_count != 0`) or PCM
    checksum mismatch, or any missing/extra/reordered/mutated API call.
    """
    manifest_errors = validate_golden_manifest(golden_manifest)
    if manifest_errors:
        raise ValueError("Invalid golden manifest: " + "; ".join(manifest_errors))

    effective_delta = (
        int(max_channel_delta)
        if max_channel_delta is not None
        else int(golden_manifest["tolerances"]["max_channel_delta"])
    )

    cand_io = _normalize_io_traces(candidate_trace.get("io_traces"))
    cand_fbs = _normalize_framebuffers(
        candidate_trace.get("framebuffers"),
        embed_reference_pixels=True,
    )
    cand_audio = _normalize_audio_traces(
        candidate_trace.get("audio_traces"),
        require_zero_underruns=False,
    )
    cand_api = _normalize_api_calls(candidate_trace.get("api_calls"))

    io_diffs: list[dict[str, Any]] = []
    fb_diffs: list[dict[str, Any]] = []
    fb_results: list[dict[str, Any]] = []
    audio_diffs: list[dict[str, Any]] = []
    api_diffs: list[dict[str, Any]] = []

    # 1. I/O traces comparison
    exp_io = golden_manifest["io_traces"]
    for stream_name in ("stdin", "stdout"):
        exp_s = exp_io[stream_name]
        act_s = cand_io[stream_name]
        if exp_s["sha256"] != act_s["sha256"] or exp_s["length"] != act_s["length"]:
            io_diffs.append(
                {
                    "category": stream_name,
                    "reason": "stream_mismatch",
                    "expected": exp_s,
                    "actual": act_s,
                }
            )

    for list_name in ("file_reads", "file_writes"):
        exp_list = exp_io.get(list_name, [])
        act_list = cand_io.get(list_name, [])
        if len(exp_list) != len(act_list):
            io_diffs.append(
                {
                    "category": list_name,
                    "reason": "count_mismatch",
                    "expected_count": len(exp_list),
                    "actual_count": len(act_list),
                }
            )
        for idx in range(min(len(exp_list), len(act_list))):
            if exp_list[idx] != act_list[idx]:
                io_diffs.append(
                    {
                        "category": list_name,
                        "index": idx,
                        "reason": "entry_mismatch",
                        "expected": exp_list[idx],
                        "actual": act_list[idx],
                    }
                )

    # 2. Framebuffer captures comparison
    exp_fbs = golden_manifest["framebuffers"]
    if len(exp_fbs) != len(cand_fbs):
        fb_diffs.append(
            {
                "reason": "frame_count_mismatch",
                "expected_count": len(exp_fbs),
                "actual_count": len(cand_fbs),
            }
        )
    for idx in range(min(len(exp_fbs), len(cand_fbs))):
        ef = exp_fbs[idx]
        af = cand_fbs[idx]
        frame_index = ef["frame_index"]
        if (
            ef["frame_index"] != af["frame_index"]
            or ef["width"] != af["width"]
            or ef["height"] != af["height"]
            or ef["format"] != af["format"]
        ):
            fb_diffs.append(
                {
                    "frame_index": frame_index,
                    "reason": "metadata_mismatch",
                    "expected": {
                        "frame_index": ef["frame_index"],
                        "width": ef["width"],
                        "height": ef["height"],
                        "format": ef["format"],
                    },
                    "actual": {
                        "frame_index": af["frame_index"],
                        "width": af["width"],
                        "height": af["height"],
                        "format": af["format"],
                    },
                }
            )
            continue

        if ef["sha256"] == af["sha256"]:
            fb_results.append(
                {
                    "frame_index": frame_index,
                    "status": "pass",
                    "match_mode": "exact_sha256",
                    "max_observed_channel_delta": 0,
                }
            )
            continue

        exp_px = _extract_framebuffer_pixels(ef, f"golden.framebuffers[{idx}]")
        act_px = _extract_framebuffer_pixels(af, f"candidate.framebuffers[{idx}]")
        if exp_px is not None and act_px is not None and len(exp_px) == len(act_px):
            px_stats = _compare_pixel_buffers(
                exp_px,
                act_px,
                int(ef["width"]),
                int(ef["height"]),
                int(ef["channels"]),
            )
            if px_stats["max_observed_channel_delta"] <= effective_delta:
                fb_results.append(
                    {
                        "frame_index": frame_index,
                        "status": "pass",
                        "match_mode": "bounded_tolerance",
                        "max_channel_delta": effective_delta,
                        "max_observed_channel_delta": px_stats["max_observed_channel_delta"],
                        "mismatched_pixels": px_stats["mismatched_pixels"],
                    }
                )
            else:
                fb_diffs.append(
                    {
                        "frame_index": frame_index,
                        "reason": "pixel_delta_exceeded",
                        "max_channel_delta": effective_delta,
                        "max_observed_channel_delta": px_stats["max_observed_channel_delta"],
                        "mismatched_pixels": px_stats["mismatched_pixels"],
                        "first_mismatch": px_stats["first_mismatch"],
                        "expected_sha256": ef["sha256"],
                        "actual_sha256": af["sha256"],
                    }
                )
        else:
            fb_diffs.append(
                {
                    "frame_index": frame_index,
                    "reason": "sha256_mismatch",
                    "max_channel_delta": effective_delta,
                    "expected_sha256": ef["sha256"],
                    "actual_sha256": af["sha256"],
                }
            )

    # 3. Audio ring-buffer traces comparison
    exp_audio = golden_manifest["audio_traces"]
    if cand_audio["underrun_count"] != 0:
        audio_diffs.append(
            {
                "reason": "audio_underrun",
                "expected_underrun_count": 0,
                "actual_underrun_count": cand_audio["underrun_count"],
            }
        )
    for field in ("sample_rate", "channels", "sample_format"):
        if exp_audio[field] != cand_audio[field]:
            audio_diffs.append(
                {
                    "reason": "audio_format_mismatch",
                    "field": field,
                    "expected": exp_audio[field],
                    "actual": cand_audio[field],
                }
            )
    exp_bufs = exp_audio["buffers"]
    act_bufs = cand_audio["buffers"]
    if len(exp_bufs) != len(act_bufs):
        audio_diffs.append(
            {
                "reason": "buffer_count_mismatch",
                "expected_count": len(exp_bufs),
                "actual_count": len(act_bufs),
            }
        )
    for idx in range(min(len(exp_bufs), len(act_bufs))):
        eb = exp_bufs[idx]
        ab = act_bufs[idx]
        if ab["underrun_count"] != 0:
            audio_diffs.append(
                {
                    "buffer_index": eb["index"],
                    "reason": "buffer_audio_underrun",
                    "expected_underrun_count": 0,
                    "actual_underrun_count": ab["underrun_count"],
                }
            )
        if eb["sha256"] != ab["sha256"] or eb["byte_length"] != ab["byte_length"]:
            audio_diffs.append(
                {
                    "buffer_index": eb["index"],
                    "reason": "pcm_checksum_mismatch",
                    "expected": {"byte_length": eb["byte_length"], "sha256": eb["sha256"]},
                    "actual": {"byte_length": ab["byte_length"], "sha256": ab["sha256"]},
                }
            )

    # 4. API call sequences comparison
    exp_api = golden_manifest["api_calls"]
    if len(exp_api) != len(cand_api):
        api_diffs.append(
            {
                "reason": "api_count_mismatch",
                "expected_count": len(exp_api),
                "actual_count": len(cand_api),
            }
        )
    for idx in range(min(len(exp_api), len(cand_api))):
        ec = exp_api[idx]
        ac = cand_api[idx]
        if ec != ac:
            if ec["subsystem"] != ac["subsystem"] or ec["api"] != ac["api"]:
                reason = "api_order_or_call_mismatch"
            elif ec["args"] != ac["args"]:
                reason = "api_args_mismatch"
            elif ec["return_code"] != ac["return_code"]:
                reason = "api_return_code_mismatch"
            else:
                reason = "api_entry_mismatch"
            api_diffs.append(
                {
                    "index": idx,
                    "reason": reason,
                    "expected": ec,
                    "actual": ac,
                }
            )

    passed = not (io_diffs or fb_diffs or audio_diffs or api_diffs)
    return {
        "schema": COMPARE_REPORT_SCHEMA,
        "manifest_schema": GOLDEN_MANIFEST_SCHEMA,
        "project_name": golden_manifest["project_name"],
        "passed": passed,
        "max_channel_delta": effective_delta,
        "summary": {
            "io_diff_count": len(io_diffs),
            "framebuffer_diff_count": len(fb_diffs),
            "audio_diff_count": len(audio_diffs),
            "api_diff_count": len(api_diffs),
            "framebuffers_checked": len(exp_fbs),
            "audio_buffers_checked": len(exp_bufs),
            "api_calls_checked": len(exp_api),
        },
        "framebuffer_results": fb_results,
        "diffs": {
            "io": io_diffs,
            "framebuffers": fb_diffs,
            "audio": audio_diffs,
            "api_calls": api_diffs,
        },
    }


def _render_standalone_runner() -> str:
    """Return the self-contained, stdlib-only run_golden_regression.py source."""
    return '''#!/usr/bin/env python3
"""Standalone Golden Regression Runner (zero game / zero repo dependency).

Compares a candidate replay trace JSON against golden_manifest.json
(`win2win.golden-regression.v1`), exiting 0 on 100% parity (within configured
bounded perceptual tolerance) or 1 with an exact structured diff JSON on any
I/O, framebuffer, audio underrun, or API call sequence mismatch.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence
import zlib

GOLDEN_MANIFEST_SCHEMA = "win2win.golden-regression.v1"
COMPARE_REPORT_SCHEMA = "win2win.golden-regression-report.v1"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
SUPPORTED_PIXEL_FORMATS = {"RGBA": 4, "RGB": 3}


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdefABCDEF" for c in value)
    )


def _extract_raw_bytes(
    raw: Any,
    *,
    field_name: str,
    b64_key: str = "data_b64",
    zlib_b64_key: str = "data_zlib_b64",
    bytes_key: str = "data",
) -> bytes | None:
    if raw is None:
        return None
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    if isinstance(raw, list) and all(isinstance(v, int) and 0 <= v <= 255 for v in raw):
        return bytes(raw)
    if isinstance(raw, Mapping):
        if raw.get(zlib_b64_key) is not None:
            return zlib.decompress(base64.b64decode(str(raw[zlib_b64_key])))
        if raw.get(b64_key) is not None:
            return base64.b64decode(str(raw[b64_key]))
        if raw.get(bytes_key) is not None:
            val = raw[bytes_key]
            if isinstance(val, (bytes, bytearray, memoryview)):
                return bytes(val)
            if isinstance(val, str):
                return val.encode("utf-8")
            if isinstance(val, list):
                return bytes(int(v) & 0xFF for v in val)
        if raw.get("text") is not None:
            return str(raw["text"]).encode("utf-8")
        return None
    if isinstance(raw, str):
        return raw.encode("utf-8")
    raise ValueError(f"{field_name}: unsupported binary representation {type(raw).__name__}")


def _normalize_stream(raw: Any, field_name: str) -> dict[str, Any]:
    if raw is None:
        return {"length": 0, "sha256": EMPTY_SHA256}
    if isinstance(raw, Mapping):
        raw_bytes = _extract_raw_bytes(raw, field_name=field_name)
        if raw_bytes is not None:
            return {
                "length": int(raw.get("length", len(raw_bytes))),
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
        digest = raw.get("sha256")
        if not _is_sha256_hex(digest):
            raise ValueError(f"{field_name}.sha256 must be a 64-char hex digest")
        return {"length": int(raw.get("length", 0)), "sha256": str(digest).lower()}
    raw_bytes = _extract_raw_bytes(raw, field_name=field_name)
    assert raw_bytes is not None
    return {"length": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()}


def _normalize_file_io_entries(entries: Sequence[Mapping[str, Any]], field_name: str) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for idx, item in enumerate(entries):
        raw_bytes = _extract_raw_bytes(item, field_name=f"{field_name}[{idx}]")
        if raw_bytes is not None:
            digest = hashlib.sha256(raw_bytes).hexdigest()
            length = int(item.get("length", len(raw_bytes)))
        else:
            raw_digest = item.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name}[{idx}].sha256 must be a 64-char hex digest or raw data")
            digest = str(raw_digest).lower()
            length = int(item.get("length", 0))
        normalized.append(
            {
                "path": str(item.get("path", "")),
                "offset": int(item.get("offset", 0)),
                "length": length,
                "sha256": digest,
            }
        )
    return normalized


def _normalize_io_traces(raw_io: Mapping[str, Any] | None) -> dict[str, Any]:
    io_map = raw_io if isinstance(raw_io, Mapping) else {}
    return {
        "file_reads": _normalize_file_io_entries(io_map.get("file_reads", []), "io_traces.file_reads"),
        "file_writes": _normalize_file_io_entries(io_map.get("file_writes", []), "io_traces.file_writes"),
        "stdin": _normalize_stream(io_map.get("stdin"), "io_traces.stdin"),
        "stdout": _normalize_stream(io_map.get("stdout"), "io_traces.stdout"),
    }


def _extract_framebuffer_pixels(raw_fb: Mapping[str, Any], field_name: str) -> bytes | None:
    if raw_fb.get("pixels_zlib_b64") is not None:
        return zlib.decompress(base64.b64decode(str(raw_fb["pixels_zlib_b64"])))
    if raw_fb.get("pixels_b64") is not None:
        return base64.b64decode(str(raw_fb["pixels_b64"]))
    if raw_fb.get("pixels") is not None:
        val = raw_fb["pixels"]
        if isinstance(val, (bytes, bytearray, memoryview)):
            return bytes(val)
        if isinstance(val, list):
            if any(not isinstance(v, int) or v < 0 or v > 255 for v in val):
                raise ValueError(f"{field_name}.pixels values must be integers in 0..255")
            return bytes(val)
        raise ValueError(f"{field_name}.pixels must be bytes or list[int]")
    return None


def _normalize_framebuffers(raw_fbs: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for idx, fb in enumerate(raw_fbs or []):
        field_name = f"framebuffers[{idx}]"
        frame_index = int(fb.get("frame_index", idx))
        width = int(fb.get("width", 0))
        height = int(fb.get("height", 0))
        fmt = str(fb.get("format", "RGBA")).upper()
        if fmt not in SUPPORTED_PIXEL_FORMATS:
            raise ValueError(f"{field_name}.format must be one of {sorted(SUPPORTED_PIXEL_FORMATS)}")
        channels = SUPPORTED_PIXEL_FORMATS[fmt]
        raw_pixels = _extract_framebuffer_pixels(fb, field_name)
        if raw_pixels is not None:
            if width > 0 and height > 0 and len(raw_pixels) != width * height * channels:
                raise ValueError(f"{field_name}: pixel length mismatch")
            digest = hashlib.sha256(raw_pixels).hexdigest()
        else:
            raw_digest = fb.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name} must supply pixels or valid sha256")
            digest = str(raw_digest).lower()
        entry: dict[str, Any] = {
            "frame_index": frame_index,
            "width": width,
            "height": height,
            "format": fmt,
            "channels": channels,
            "sha256": digest,
        }
        if raw_pixels is not None:
            entry["pixels_zlib_b64"] = base64.b64encode(zlib.compress(raw_pixels, level=6)).decode("ascii")
        result.append(entry)
    return result


def _normalize_audio_traces(raw_audio: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None) -> dict[str, Any]:
    if raw_audio is None:
        return {
            "sample_rate": 48000,
            "channels": 2,
            "sample_format": "pcm_s16le",
            "underrun_count": 0,
            "strict_underrun_zero": True,
            "buffers": [],
        }
    if isinstance(raw_audio, Mapping):
        sample_rate = int(raw_audio.get("sample_rate", 48000))
        channels = int(raw_audio.get("channels", 2))
        sample_format = str(raw_audio.get("sample_format", "pcm_s16le"))
        raw_buffers = list(raw_audio.get("buffers", []))
        top_underrun = int(raw_audio.get("underrun_count", 0))
    else:
        sample_rate = 48000
        channels = 2
        sample_format = "pcm_s16le"
        raw_buffers = list(raw_audio)
        top_underrun = 0

    buffers: list[dict[str, Any]] = []
    buffer_underrun_sum = 0
    for idx, buf in enumerate(raw_buffers):
        field_name = f"audio_traces.buffers[{idx}]"
        raw_pcm = _extract_raw_bytes(
            buf,
            field_name=field_name,
            b64_key="pcm_b64",
            zlib_b64_key="pcm_zlib_b64",
            bytes_key="pcm_bytes",
        )
        if raw_pcm is not None:
            digest = hashlib.sha256(raw_pcm).hexdigest()
            byte_length = int(buf.get("byte_length", len(raw_pcm)))
        else:
            raw_digest = buf.get("sha256")
            if not _is_sha256_hex(raw_digest):
                raise ValueError(f"{field_name} must supply pcm_bytes/pcm_b64 or valid sha256")
            digest = str(raw_digest).lower()
            byte_length = int(buf.get("byte_length", 0))
        buf_underruns = int(buf.get("underrun_count", 0))
        buffer_underrun_sum += buf_underruns
        buffers.append(
            {
                "index": int(buf.get("index", idx)),
                "byte_length": byte_length,
                "sha256": digest,
                "underrun_count": buf_underruns,
            }
        )
    return {
        "sample_rate": sample_rate,
        "channels": channels,
        "sample_format": sample_format,
        "underrun_count": max(top_underrun, buffer_underrun_sum),
        "strict_underrun_zero": True,
        "buffers": buffers,
    }


def _normalize_api_calls(raw_calls: Sequence[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    return [
        {
            "index": int(call.get("index", idx)),
            "subsystem": str(call.get("subsystem", "Win32")),
            "api": str(call.get("api", "")),
            "args": call.get("args", {}),
            "return_code": call.get("return_code", 0),
        }
        for idx, call in enumerate(raw_calls or [])
    ]


def _compare_pixel_buffers(
    expected_bytes: bytes,
    actual_bytes: bytes,
    width: int,
    height: int,
    channels: int,
) -> dict[str, Any]:
    max_delta = 0
    mismatched_pixels = 0
    first_mismatch: dict[str, Any] | None = None
    total_pixels = len(expected_bytes) // channels
    for pixel_idx in range(total_pixels):
        base = pixel_idx * channels
        pixel_diff = False
        for ch in range(channels):
            ev = expected_bytes[base + ch]
            av = actual_bytes[base + ch]
            delta = abs(ev - av)
            if delta > 0:
                pixel_diff = True
                if delta > max_delta:
                    max_delta = delta
                if first_mismatch is None or delta > first_mismatch["delta"]:
                    x = pixel_idx % width if width > 0 else pixel_idx
                    y = pixel_idx // width if width > 0 else 0
                    first_mismatch = {
                        "pixel_index": pixel_idx,
                        "x": x,
                        "y": y,
                        "channel": ch,
                        "expected": ev,
                        "actual": av,
                        "delta": delta,
                    }
        if pixel_diff:
            mismatched_pixels += 1
    return {
        "max_observed_channel_delta": max_delta,
        "mismatched_pixels": mismatched_pixels,
        "first_mismatch": first_mismatch,
    }


def compare_replay_against_golden(
    golden_manifest: Mapping[str, Any],
    candidate_trace: Mapping[str, Any],
    *,
    max_channel_delta: int | None = None,
) -> dict[str, Any]:
    if golden_manifest.get("schema") != GOLDEN_MANIFEST_SCHEMA:
        raise ValueError(f"Unsupported golden manifest schema: {golden_manifest.get('schema')!r}")

    effective_delta = (
        int(max_channel_delta)
        if max_channel_delta is not None
        else int(golden_manifest["tolerances"]["max_channel_delta"])
    )

    cand_io = _normalize_io_traces(candidate_trace.get("io_traces"))
    cand_fbs = _normalize_framebuffers(candidate_trace.get("framebuffers"))
    cand_audio = _normalize_audio_traces(candidate_trace.get("audio_traces"))
    cand_api = _normalize_api_calls(candidate_trace.get("api_calls"))

    io_diffs: list[dict[str, Any]] = []
    fb_diffs: list[dict[str, Any]] = []
    fb_results: list[dict[str, Any]] = []
    audio_diffs: list[dict[str, Any]] = []
    api_diffs: list[dict[str, Any]] = []

    exp_io = golden_manifest["io_traces"]
    for stream_name in ("stdin", "stdout"):
        if exp_io[stream_name] != cand_io[stream_name]:
            io_diffs.append(
                {
                    "category": stream_name,
                    "reason": "stream_mismatch",
                    "expected": exp_io[stream_name],
                    "actual": cand_io[stream_name],
                }
            )
    for list_name in ("file_reads", "file_writes"):
        exp_list = exp_io.get(list_name, [])
        act_list = cand_io.get(list_name, [])
        if len(exp_list) != len(act_list):
            io_diffs.append(
                {
                    "category": list_name,
                    "reason": "count_mismatch",
                    "expected_count": len(exp_list),
                    "actual_count": len(act_list),
                }
            )
        for idx in range(min(len(exp_list), len(act_list))):
            if exp_list[idx] != act_list[idx]:
                io_diffs.append(
                    {
                        "category": list_name,
                        "index": idx,
                        "reason": "entry_mismatch",
                        "expected": exp_list[idx],
                        "actual": act_list[idx],
                    }
                )

    exp_fbs = golden_manifest["framebuffers"]
    if len(exp_fbs) != len(cand_fbs):
        fb_diffs.append(
            {
                "reason": "frame_count_mismatch",
                "expected_count": len(exp_fbs),
                "actual_count": len(cand_fbs),
            }
        )
    for idx in range(min(len(exp_fbs), len(cand_fbs))):
        ef = exp_fbs[idx]
        af = cand_fbs[idx]
        frame_index = ef["frame_index"]
        if (
            ef["frame_index"] != af["frame_index"]
            or ef["width"] != af["width"]
            or ef["height"] != af["height"]
            or ef["format"] != af["format"]
        ):
            fb_diffs.append(
                {
                    "frame_index": frame_index,
                    "reason": "metadata_mismatch",
                    "expected": {
                        "frame_index": ef["frame_index"],
                        "width": ef["width"],
                        "height": ef["height"],
                        "format": ef["format"],
                    },
                    "actual": {
                        "frame_index": af["frame_index"],
                        "width": af["width"],
                        "height": af["height"],
                        "format": af["format"],
                    },
                }
            )
            continue
        if ef["sha256"] == af["sha256"]:
            fb_results.append(
                {
                    "frame_index": frame_index,
                    "status": "pass",
                    "match_mode": "exact_sha256",
                    "max_observed_channel_delta": 0,
                }
            )
            continue
        exp_px = _extract_framebuffer_pixels(ef, f"golden.framebuffers[{idx}]")
        act_px = _extract_framebuffer_pixels(af, f"candidate.framebuffers[{idx}]")
        if exp_px is not None and act_px is not None and len(exp_px) == len(act_px):
            px_stats = _compare_pixel_buffers(
                exp_px, act_px, int(ef["width"]), int(ef["height"]), int(ef["channels"])
            )
            if px_stats["max_observed_channel_delta"] <= effective_delta:
                fb_results.append(
                    {
                        "frame_index": frame_index,
                        "status": "pass",
                        "match_mode": "bounded_tolerance",
                        "max_channel_delta": effective_delta,
                        "max_observed_channel_delta": px_stats["max_observed_channel_delta"],
                        "mismatched_pixels": px_stats["mismatched_pixels"],
                    }
                )
            else:
                fb_diffs.append(
                    {
                        "frame_index": frame_index,
                        "reason": "pixel_delta_exceeded",
                        "max_channel_delta": effective_delta,
                        "max_observed_channel_delta": px_stats["max_observed_channel_delta"],
                        "mismatched_pixels": px_stats["mismatched_pixels"],
                        "first_mismatch": px_stats["first_mismatch"],
                        "expected_sha256": ef["sha256"],
                        "actual_sha256": af["sha256"],
                    }
                )
        else:
            fb_diffs.append(
                {
                    "frame_index": frame_index,
                    "reason": "sha256_mismatch",
                    "max_channel_delta": effective_delta,
                    "expected_sha256": ef["sha256"],
                    "actual_sha256": af["sha256"],
                }
            )

    exp_audio = golden_manifest["audio_traces"]
    if cand_audio["underrun_count"] != 0:
        audio_diffs.append(
            {
                "reason": "audio_underrun",
                "expected_underrun_count": 0,
                "actual_underrun_count": cand_audio["underrun_count"],
            }
        )
    for field in ("sample_rate", "channels", "sample_format"):
        if exp_audio[field] != cand_audio[field]:
            audio_diffs.append(
                {
                    "reason": "audio_format_mismatch",
                    "field": field,
                    "expected": exp_audio[field],
                    "actual": cand_audio[field],
                }
            )
    exp_bufs = exp_audio["buffers"]
    act_bufs = cand_audio["buffers"]
    if len(exp_bufs) != len(act_bufs):
        audio_diffs.append(
            {
                "reason": "buffer_count_mismatch",
                "expected_count": len(exp_bufs),
                "actual_count": len(act_bufs),
            }
        )
    for idx in range(min(len(exp_bufs), len(act_bufs))):
        eb = exp_bufs[idx]
        ab = act_bufs[idx]
        if ab["underrun_count"] != 0:
            audio_diffs.append(
                {
                    "buffer_index": eb["index"],
                    "reason": "buffer_audio_underrun",
                    "expected_underrun_count": 0,
                    "actual_underrun_count": ab["underrun_count"],
                }
            )
        if eb["sha256"] != ab["sha256"] or eb["byte_length"] != ab["byte_length"]:
            audio_diffs.append(
                {
                    "buffer_index": eb["index"],
                    "reason": "pcm_checksum_mismatch",
                    "expected": {"byte_length": eb["byte_length"], "sha256": eb["sha256"]},
                    "actual": {"byte_length": ab["byte_length"], "sha256": ab["sha256"]},
                }
            )

    exp_api = golden_manifest["api_calls"]
    if len(exp_api) != len(cand_api):
        api_diffs.append(
            {
                "reason": "api_count_mismatch",
                "expected_count": len(exp_api),
                "actual_count": len(cand_api),
            }
        )
    for idx in range(min(len(exp_api), len(cand_api))):
        ec = exp_api[idx]
        ac = cand_api[idx]
        if ec != ac:
            if ec["subsystem"] != ac["subsystem"] or ec["api"] != ac["api"]:
                reason = "api_order_or_call_mismatch"
            elif ec["args"] != ac["args"]:
                reason = "api_args_mismatch"
            elif ec["return_code"] != ac["return_code"]:
                reason = "api_return_code_mismatch"
            else:
                reason = "api_entry_mismatch"
            api_diffs.append({"index": idx, "reason": reason, "expected": ec, "actual": ac})

    passed = not (io_diffs or fb_diffs or audio_diffs or api_diffs)
    return {
        "schema": COMPARE_REPORT_SCHEMA,
        "manifest_schema": GOLDEN_MANIFEST_SCHEMA,
        "project_name": golden_manifest["project_name"],
        "passed": passed,
        "max_channel_delta": effective_delta,
        "summary": {
            "io_diff_count": len(io_diffs),
            "framebuffer_diff_count": len(fb_diffs),
            "audio_diff_count": len(audio_diffs),
            "api_diff_count": len(api_diffs),
            "framebuffers_checked": len(exp_fbs),
            "audio_buffers_checked": len(exp_bufs),
            "api_calls_checked": len(exp_api),
        },
        "framebuffer_results": fb_results,
        "diffs": {
            "io": io_diffs,
            "framebuffers": fb_diffs,
            "audio": audio_diffs,
            "api_calls": api_diffs,
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare a candidate replay trace JSON against golden_manifest.json."
    )
    parser.add_argument(
        "replay_positional",
        nargs="?",
        help="Path to candidate replay trace JSON (alternative to --replay).",
    )
    parser.add_argument(
        "--replay",
        dest="replay_flag",
        help="Path to candidate replay trace JSON.",
    )
    parser.add_argument(
        "--manifest",
        default=str(Path(__file__).resolve().parent / "golden_manifest.json"),
        help="Path to golden_manifest.json (default: alongside this script).",
    )
    parser.add_argument(
        "--max-channel-delta",
        type=int,
        default=None,
        help="Optional override for per-channel perceptual pixel tolerance (0..255).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional output path for the structured comparison report JSON.",
    )
    args = parser.parse_args(argv)

    replay_path = args.replay_flag or args.replay_positional
    if not replay_path:
        parser.error("A candidate replay trace JSON path is required (positional or --replay).")

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    candidate = json.loads(Path(replay_path).read_text(encoding="utf-8"))
    report = compare_replay_against_golden(
        manifest,
        candidate,
        max_channel_delta=args.max_channel_delta,
    )
    report_text = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_text + "\\n", encoding="utf-8")
    print(report_text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_unittest_wrapper() -> str:
    """Return the standalone unittest wrapper discoverable by `python -m unittest`."""
    return '''"""Standalone unittest suite for Win2Win Golden Regression Suite.

Discoverable via `python -m unittest`. Runs with zero game binaries required.
Set `WIN2WIN_GOLDEN_REPLAY_JSON` in CI to verify an external candidate replay
trace against `golden_manifest.json`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import unittest

SUITE_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = SUITE_DIR / "golden_manifest.json"
RUNNER_PATH = SUITE_DIR / "run_golden_regression.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("run_golden_regression", RUNNER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load runner from {RUNNER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GoldenRegressionSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = _load_runner()
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_manifest_schema_and_invariants(self) -> None:
        self.assertEqual(self.manifest.get("schema"), "win2win.golden-regression.v1")
        self.assertTrue(self.manifest.get("project_name"))
        self.assertTrue(self.manifest["tolerances"]["strict_audio_underrun_zero"])
        self.assertEqual(self.manifest["audio_traces"]["underrun_count"], 0)
        for buf in self.manifest["audio_traces"]["buffers"]:
            self.assertEqual(buf["underrun_count"], 0)

    def test_golden_self_parity(self) -> None:
        report = self.runner.compare_replay_against_golden(self.manifest, self.manifest)
        self.assertTrue(report["passed"], msg=json.dumps(report, indent=2))

    def test_fail_closed_on_audio_underrun(self) -> None:
        mutated = copy.deepcopy(self.manifest)
        mutated["audio_traces"]["underrun_count"] = 1
        report = self.runner.compare_replay_against_golden(self.manifest, mutated)
        self.assertFalse(report["passed"])
        self.assertTrue(report["diffs"]["audio"])

    def test_external_candidate_replay_if_configured(self) -> None:
        replay_env = os.environ.get("WIN2WIN_GOLDEN_REPLAY_JSON")
        if not replay_env:
            return
        candidate = json.loads(Path(replay_env).read_text(encoding="utf-8"))
        report = self.runner.compare_replay_against_golden(self.manifest, candidate)
        self.assertTrue(report["passed"], msg=json.dumps(report, indent=2))


if __name__ == "__main__":
    unittest.main()
'''


def _render_github_actions_workflow(project_name: str, suite_rel_dir: str = "golden-suite") -> str:
    """Return a ready-to-drop GitHub Actions CI workflow snippet."""
    return f"""# Ready-to-drop GitHub Actions CI workflow for {project_name}
# Zero original game binaries required.
name: Golden Regression Suite ({project_name})

on:
  push:
  pull_request:
  workflow_dispatch:
    inputs:
      replay_trace_json:
        description: "Optional path to candidate replay trace JSON"
        required: false
        default: ""

jobs:
  golden-regression:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Run Golden Regression unittest suite
        run: |
          python -B -m unittest discover -s {suite_rel_dir} -p "test_golden_suite.py" -v

      - name: Compare candidate replay trace (when provided)
        if: ${{{{ github.event.inputs.replay_trace_json != '' }}}}
        run: |
          python {suite_rel_dir}/run_golden_regression.py \\
            --manifest {suite_rel_dir}/golden_manifest.json \\
            --replay "${{{{ github.event.inputs.replay_trace_json }}}}" \\
            --report-out golden-regression-report.json

      - name: Upload diff report on failure
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: golden-regression-report
          path: golden-regression-report.json
          if-no-files-found: ignore
"""


def generate_golden_suite(
    trace: Mapping[str, Any],
    out_dir: str | Path,
    *,
    project_name: str = "win2win-target",
    max_channel_delta: int = 0,
    provenance: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a self-contained golden regression CI suite directory."""
    manifest = freeze_golden_trace(
        trace,
        project_name=project_name,
        max_channel_delta=max_channel_delta,
        provenance=provenance,
    )
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    manifest_path = out_path / "golden_manifest.json"
    runner_path = out_path / "run_golden_regression.py"
    unittest_path = out_path / "test_golden_suite.py"
    workflow_path = out_path / "golden-ci.yml"

    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    runner_path.write_text(_render_standalone_runner(), encoding="utf-8")
    unittest_path.write_text(_render_unittest_wrapper(), encoding="utf-8")
    workflow_path.write_text(
        _render_github_actions_workflow(project_name, suite_rel_dir=out_path.name),
        encoding="utf-8",
    )

    return {
        "schema": GOLDEN_MANIFEST_SCHEMA,
        "project_name": project_name,
        "out_dir": str(out_path),
        "files": {
            "manifest": str(manifest_path),
            "runner": str(runner_path),
            "unittest": str(unittest_path),
            "ci_workflow": str(workflow_path),
        },
        "manifest": manifest,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate a standalone, zero-game-required Win2Win golden regression CI suite "
            "(schema win2win.golden-regression.v1) and/or verify a candidate replay trace."
        )
    )
    parser.add_argument(
        "--project-name",
        default="win2win-target",
        help="Target project name recorded in golden_manifest.json and golden-ci.yml.",
    )
    parser.add_argument(
        "--trace-json",
        required=True,
        help="Path to the deterministic original-binary trace JSON (or existing golden_manifest.json).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for the generated standalone golden regression suite.",
    )
    parser.add_argument(
        "--max-channel-delta",
        type=int,
        default=0,
        help="Bounded per-channel perceptual tolerance (0..255, default: 0 for bit-exact).",
    )
    parser.add_argument(
        "--verify-replay",
        default=None,
        help="Optional candidate replay trace JSON to verify against the frozen golden manifest.",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional output path for the structured JSON result/comparison report.",
    )
    args = parser.parse_args(argv)

    trace_data = json.loads(Path(args.trace_json).read_text(encoding="utf-8"))
    is_existing_manifest = trace_data.get("schema") == GOLDEN_MANIFEST_SCHEMA

    if args.out_dir:
        suite_result = generate_golden_suite(
            trace_data,
            args.out_dir,
            project_name=args.project_name,
            max_channel_delta=args.max_channel_delta,
        )
        manifest = suite_result["manifest"]
    elif is_existing_manifest:
        manifest = trace_data
    else:
        manifest = freeze_golden_trace(
            trace_data,
            project_name=args.project_name,
            max_channel_delta=args.max_channel_delta,
        )

    if args.verify_replay:
        candidate = json.loads(Path(args.verify_replay).read_text(encoding="utf-8"))
        report = compare_replay_against_golden(
            manifest,
            candidate,
            max_channel_delta=args.max_channel_delta,
        )
        output_payload: dict[str, Any] = report
        exit_code = 0 if report["passed"] else 1
    else:
        output_payload = {
            "schema": GOLDEN_MANIFEST_SCHEMA,
            "project_name": manifest["project_name"],
            "out_dir": args.out_dir,
            "tolerances": manifest["tolerances"],
            "digests": manifest["digests"],
        }
        exit_code = 0

    rendered = json.dumps(output_payload, indent=2, sort_keys=True)
    if args.report_out:
        report_path = Path(args.report_out)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
