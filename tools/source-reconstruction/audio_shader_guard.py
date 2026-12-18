"""Audio Ring-Buffer Underrun Guard & D3D11 Disk Shader Cache Pre-Warmer (Safeguard 4).

Provides two real-time game-feel parity guards:
  1. `AudioRingBufferMonitor`: tracks DirectSound / XAudio2 play-cursor vs write-cursor
     ring-buffer health (latency ms, headroom samples, underrun events) and fails closed
     if ANY underrun occurs (`underrun_count > 0`).
  2. `ShaderDiskCache`: SHA-256-keyed on-disk D3D11 DXBC shader bytecode cache with
     atomic temp-file rename (`os.replace`), magic/version/SHA-256/DXBC verification,
     automatic corruption recovery, and pre-warm hit/miss/stutter-saved telemetry.

Emits a structured `win2win.audio-shader-guard.v1` JSON report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import struct
import tempfile
from pathlib import Path
from typing import Any, Callable, Sequence

REPORT_SCHEMA = "win2win.audio-shader-guard.v1"

CACHE_MAGIC = b"W2WSHDR1"
CACHE_VERSION = 1
CACHE_HEADER_STRUCT = struct.Struct("<8sII32s")  # magic(8), version(4), payload_len(4), sha256(32)
DXBC_MAGIC = b"DXBC"


class AudioUnderrunError(RuntimeError):
    """Raised (fail-closed) when an audio ring-buffer underrun is detected."""


class AudioRingBufferMonitor:
    """Tracks DirectSound / XAudio2 play-cursor vs write-cursor ring-buffer health.

    Enforces a strict 0-underrun invariant.
    """

    def __init__(
        self,
        *,
        sample_rate_hz: int = 48000,
        channels: int = 2,
        bits_per_sample: int = 16,
        buffer_frames: int = 4096,
        low_water_frames: int = 256,
        backend: str = "XAudio2",
    ) -> None:
        if sample_rate_hz <= 0 or channels <= 0 or bits_per_sample <= 0 or buffer_frames <= 0:
            raise ValueError("Audio ring-buffer parameters must be positive integers")
        self.sample_rate_hz = int(sample_rate_hz)
        self.channels = int(channels)
        self.bits_per_sample = int(bits_per_sample)
        self.block_align = (self.channels * self.bits_per_sample) // 8
        self.buffer_frames = int(buffer_frames)
        self.buffer_bytes = self.buffer_frames * self.block_align
        self.low_water_frames = int(low_water_frames)
        self.backend = backend

        self.play_cursor_frames: int = 0
        self.write_cursor_frames: int = 0
        self.underrun_events: list[dict[str, Any]] = []
        self.overflow_events: list[dict[str, Any]] = []
        self.low_water_warnings: int = 0
        self._headroom_samples: list[int] = []
        self._latency_ms_samples: list[float] = []
        self._tick_index: int = 0

    @property
    def headroom_frames(self) -> int:
        return self.write_cursor_frames - self.play_cursor_frames

    @property
    def play_cursor_bytes(self) -> int:
        return (self.play_cursor_frames % self.buffer_frames) * self.block_align

    @property
    def write_cursor_bytes(self) -> int:
        return (self.write_cursor_frames % self.buffer_frames) * self.block_align

    def frames_to_ms(self, frames: int) -> float:
        return (float(frames) / float(self.sample_rate_hz)) * 1000.0

    def write_frames(self, num_frames: int) -> int:
        """Producer writes `num_frames` PCM frames into the ring buffer."""
        if num_frames < 0:
            raise ValueError("num_frames must be non-negative")
        self.write_cursor_frames += int(num_frames)
        buffered = self.headroom_frames
        if buffered > self.buffer_frames:
            excess = buffered - self.buffer_frames
            self.overflow_events.append(
                {
                    "tick": self._tick_index,
                    "excess_frames": excess,
                    "excess_ms": round(self.frames_to_ms(excess), 3),
                }
            )
            self.write_cursor_frames = self.play_cursor_frames + self.buffer_frames
        return self.headroom_frames

    def advance_play_cursor(
        self, num_frames: int, *, timestamp_ms: float | None = None
    ) -> int:
        """Consumer (audio hardware) advances play cursor by `num_frames`.

        Records an underrun event whenever play_cursor overtakes write_cursor.
        """
        if num_frames < 0:
            raise ValueError("num_frames must be non-negative")
        self._tick_index += 1
        self.play_cursor_frames += int(num_frames)
        headroom = self.headroom_frames

        if headroom < 0:
            deficit = -headroom
            self.underrun_events.append(
                {
                    "tick": self._tick_index,
                    "timestamp_ms": round(timestamp_ms, 3) if timestamp_ms is not None else None,
                    "deficit_frames": deficit,
                    "deficit_ms": round(self.frames_to_ms(deficit), 3),
                    "play_cursor_frames": self.play_cursor_frames,
                    "write_cursor_frames": self.write_cursor_frames,
                }
            )
            # Hardware outputs silence and write cursor catches up to play cursor
            self.write_cursor_frames = self.play_cursor_frames
            headroom = 0
        elif headroom < self.low_water_frames:
            self.low_water_warnings += 1

        self._headroom_samples.append(headroom)
        self._latency_ms_samples.append(self.frames_to_ms(headroom))
        return headroom

    def simulate_stream(
        self,
        frame_intervals_ms: Sequence[float],
        *,
        initial_preroll_frames: int = 2048,
        target_buffer_frames: int = 2048,
    ) -> dict[str, Any]:
        """Simulate audio ring-buffer consumption & producer refill over host frame intervals.

        Models a game audio thread pumping PCM on each host tick (or callback cadence)
        while the hardware DMA play cursor drains continuously at `sample_rate_hz`.
        """
        self.write_frames(min(initial_preroll_frames, self.buffer_frames))
        elapsed_ms = 0.0
        for dt_ms in frame_intervals_ms:
            dt = max(0.0, float(dt_ms))
            elapsed_ms += dt
            consumed_frames = int(round((dt / 1000.0) * self.sample_rate_hz))
            self.advance_play_cursor(consumed_frames, timestamp_ms=elapsed_ms)
            # Producer tops up buffer to target_buffer_frames after tick completes
            needed = max(0, min(target_buffer_frames, self.buffer_frames) - self.headroom_frames)
            if needed > 0:
                self.write_frames(needed)
        return self.report()

    def report(self, *, fail_closed: bool = False) -> dict[str, Any]:
        """Return structured audio ring-buffer health telemetry."""
        underrun_count = len(self.underrun_events)
        passed = underrun_count == 0
        min_hr = min(self._headroom_samples) if self._headroom_samples else self.headroom_frames
        max_hr = max(self._headroom_samples) if self._headroom_samples else self.headroom_frames
        avg_lat = (
            statistics.fmean(self._latency_ms_samples)
            if self._latency_ms_samples
            else self.frames_to_ms(self.headroom_frames)
        )
        max_lat = (
            max(self._latency_ms_samples)
            if self._latency_ms_samples
            else self.frames_to_ms(self.headroom_frames)
        )
        min_lat = (
            min(self._latency_ms_samples)
            if self._latency_ms_samples
            else self.frames_to_ms(self.headroom_frames)
        )

        res = {
            "passed": passed,
            "backend": self.backend,
            "sample_rate_hz": self.sample_rate_hz,
            "channels": self.channels,
            "bits_per_sample": self.bits_per_sample,
            "buffer_frames": self.buffer_frames,
            "buffer_capacity_ms": round(self.frames_to_ms(self.buffer_frames), 3),
            "ticks_observed": self._tick_index,
            "underrun_count": underrun_count,
            "overflow_count": len(self.overflow_events),
            "low_water_warnings": self.low_water_warnings,
            "min_headroom_frames": min_hr,
            "max_headroom_frames": max_hr,
            "min_latency_ms": round(min_lat, 3),
            "avg_latency_ms": round(avg_lat, 3),
            "max_latency_ms": round(max_lat, 3),
            "underrun_events": list(self.underrun_events),
        }
        if fail_closed and not passed:
            raise AudioUnderrunError(
                f"Audio ring-buffer fail-closed: detected {underrun_count} underrun(s) "
                f"(first deficit: {self.underrun_events[0]['deficit_frames']} frames / "
                f"{self.underrun_events[0]['deficit_ms']} ms)."
            )
        return res


class ShaderDiskCache:
    """SHA-256-keyed on-disk D3D11 DXBC shader bytecode cache with atomic rename & integrity checks."""

    def __init__(self, cache_dir: Path, *, require_dxbc_magic: bool = True) -> None:
        self.cache_dir = Path(cache_dir).resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.require_dxbc_magic = bool(require_dxbc_magic)
        self.hits = 0
        self.misses = 0
        self.corrupted_recovered = 0
        self.writes = 0

    @staticmethod
    def compute_key(
        shader_source: bytes | str,
        *,
        stage: str = "ps_5_0",
        entry_point: str = "main",
        compile_flags: int = 0,
    ) -> str:
        """Compute deterministic SHA-256 cache key for a D3D11 shader."""
        h = hashlib.sha256()
        h.update(CACHE_MAGIC)
        h.update(b"\0")
        h.update(stage.encode("utf-8"))
        h.update(b"\0")
        h.update(entry_point.encode("utf-8"))
        h.update(b"\0")
        h.update(str(int(compile_flags)).encode("ascii"))
        h.update(b"\0")
        if isinstance(shader_source, str):
            h.update(shader_source.encode("utf-8"))
        else:
            h.update(shader_source)
        return h.hexdigest()

    def entry_path(self, key: str) -> Path:
        return self.cache_dir / f"{key}.w2wbc"

    def put(self, key: str, bytecode: bytes) -> Path:
        """Atomically store a verified shader bytecode blob on disk."""
        if not isinstance(bytecode, (bytes, bytearray)) or len(bytecode) == 0:
            raise ValueError("Shader bytecode must be non-empty bytes")
        blob = bytes(bytecode)
        if self.require_dxbc_magic and not blob.startswith(DXBC_MAGIC):
            raise ValueError("Shader bytecode missing DXBC magic header")

        digest = hashlib.sha256(blob).digest()
        header = CACHE_HEADER_STRUCT.pack(CACHE_MAGIC, CACHE_VERSION, len(blob), digest)
        target = self.entry_path(key)
        target.parent.mkdir(parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(
            prefix=".tmp_w2w_shdr_", suffix=".part", dir=str(self.cache_dir)
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(header)
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, target)
            self.writes += 1
            return target
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def get(self, key: str) -> bytes | None:
        """Load and verify a cached shader bytecode blob; auto-evict on corruption."""
        path = self.entry_path(key)
        if not path.is_file():
            self.misses += 1
            return None

        try:
            raw = path.read_bytes()
            if len(raw) < CACHE_HEADER_STRUCT.size:
                raise ValueError("Truncated cache header")
            magic, version, payload_len, expected_digest = CACHE_HEADER_STRUCT.unpack_from(raw, 0)
            if magic != CACHE_MAGIC:
                raise ValueError("Invalid cache magic")
            if version != CACHE_VERSION:
                raise ValueError(f"Unsupported cache version: {version}")
            payload = raw[CACHE_HEADER_STRUCT.size :]
            if len(payload) != payload_len:
                raise ValueError("Payload length mismatch")
            if hashlib.sha256(payload).digest() != expected_digest:
                raise ValueError("SHA-256 checksum mismatch")
            if self.require_dxbc_magic and not payload.startswith(DXBC_MAGIC):
                raise ValueError("Payload missing DXBC magic")
        except Exception:
            # Corruption recovery: remove corrupt entry and return cache miss
            self.corrupted_recovered += 1
            self.misses += 1
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            return None

        self.hits += 1
        return payload

    def prewarm(
        self,
        shader_specs: Sequence[dict[str, Any]],
        compile_fn: Callable[[dict[str, Any]], bytes],
        *,
        estimated_compile_ms_per_shader: float = 14.5,
    ) -> dict[str, Any]:
        """Pre-warm a batch of shaders from disk cache, compiling & caching misses."""
        start_hits = self.hits
        start_misses = self.misses
        start_corrupted = self.corrupted_recovered

        blobs: dict[str, bytes] = {}
        for spec in shader_specs:
            key = self.compute_key(
                spec["source"],
                stage=spec.get("stage", "ps_5_0"),
                entry_point=spec.get("entry_point", "main"),
                compile_flags=int(spec.get("compile_flags", 0)),
            )
            cached = self.get(key)
            if cached is None:
                compiled = compile_fn(spec)
                self.put(key, compiled)
                blobs[key] = compiled
            else:
                blobs[key] = cached

        batch_hits = self.hits - start_hits
        batch_misses = self.misses - start_misses
        batch_corrupted = self.corrupted_recovered - start_corrupted
        total = len(shader_specs)
        hit_rate = (batch_hits / total * 100.0) if total > 0 else 100.0
        stutter_saved_ms = batch_hits * float(estimated_compile_ms_per_shader)

        return {
            "passed": True,
            "cache_dir": self.cache_dir.as_posix(),
            "total_shaders": total,
            "hits": batch_hits,
            "misses": batch_misses,
            "corrupted_recovered": batch_corrupted,
            "hit_rate_pct": round(hit_rate, 2),
            "estimated_stutter_saved_ms": round(stutter_saved_ms, 2),
            "cached_keys": list(blobs.keys()),
        }


def make_synthetic_dxbc_blob(seed: bytes | str) -> bytes:
    """Create a deterministic synthetic DXBC-prefixed bytecode blob for CI testing."""
    data = seed.encode("utf-8") if isinstance(seed, str) else bytes(seed)
    digest = hashlib.sha256(data).digest()
    # DXBC container header: FourCC 'DXBC' + 16-byte hash + version(1) + total_size + chunk_count(1)
    payload = b"SHDR" + digest + data
    total_size = 32 + len(payload)
    header = struct.pack("<4s16sIII", DXBC_MAGIC, digest[:16], 1, total_size, 1)
    return header + payload


def build_audio_shader_guard_report(
    audio_report: dict[str, Any],
    shader_report: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the unified win2win.audio-shader-guard.v1 JSON report."""
    failures: list[str] = []
    if not audio_report.get("passed", False):
        failures.append(
            f"Audio ring-buffer underrun gate failed: {audio_report.get('underrun_count', -1)} underrun(s)"
        )
    if not shader_report.get("passed", False):
        failures.append("D3D11 disk shader cache pre-warmer failed")

    return {
        "schema": REPORT_SCHEMA,
        "passed": len(failures) == 0,
        "failures": failures,
        "audio_ring_buffer": audio_report,
        "shader_disk_cache": shader_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audio Ring-Buffer Underrun Guard & D3D11 Disk Shader Cache Pre-Warmer."
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Directory for SHA-256 D3D11 shader disk cache.",
    )
    parser.add_argument(
        "--sim-frames",
        type=int,
        default=300,
        help="Number of 60Hz frames for built-in self-check simulation.",
    )
    parser.add_argument(
        "-o", "--out", type=Path, default=None, help="Output path for win2win.audio-shader-guard.v1 JSON."
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report to stdout.")
    args = parser.parse_args(argv)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="w2w_shdr_cache_") if args.cache_dir is None else None
    try:
        cache_dir = Path(tmp_ctx.name) if tmp_ctx is not None else args.cache_dir
        monitor = AudioRingBufferMonitor()
        audio_rep = monitor.simulate_stream([16.6667] * args.sim_frames)

        cache = ShaderDiskCache(cache_dir)
        sample_specs = [
            {"source": f"float4 main_{i}(float4 p : SV_Position) : SV_Target {{ return p; }}", "stage": "ps_5_0"}
            for i in range(8)
        ]
        # Cold pass + warm pass
        cache.prewarm(sample_specs, lambda sp: make_synthetic_dxbc_blob(sp["source"]))
        shader_rep = cache.prewarm(sample_specs, lambda sp: make_synthetic_dxbc_blob(sp["source"]))

        report = build_audio_shader_guard_report(audio_rep, shader_rep)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(
                f"audio_shader_guard: passed={report['passed']} "
                f"underruns={audio_rep['underrun_count']} "
                f"shader_hits={shader_rep['hits']}/{shader_rep['total_shaders']} "
                f"stutter_saved_ms={shader_rep['estimated_stutter_saved_ms']}"
            )
        return 0 if report["passed"] else 1
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
