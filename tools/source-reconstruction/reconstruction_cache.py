"""Content-addressed reuse of successful reconstruction verifier artifacts."""

import ast
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory


def digest(path):
    with path.open("rb") as handle:
        result = sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(chunk)
        return result.hexdigest()


def tree(root):
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
            raise ValueError(f"cache inputs cannot contain linked paths: {path}")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = digest(path)
    return files


LOCAL_INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"\r\n]+)"', re.MULTILINE)
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx", ".inl", ".inc"}
VERIFIER_SUFFIXES = SOURCE_SUFFIXES | {".py", ".asm"}


def source_dependencies(script):
    script = Path(script).resolve()
    root = script.parent
    files = set()
    pending = [script]
    while pending:
        path = pending.pop()
        if path in files:
            continue
        files.add(path)
        suffix = path.suffix.lower()
        if suffix in SOURCE_SUFFIXES:
            source = path.read_text(encoding="utf-8")
            for name in LOCAL_INCLUDE.findall(source):
                header = (path.parent / name).resolve()
                if header.is_relative_to(root) and header.is_file():
                    pending.append(header)
            continue
        if suffix != ".py":
            continue
        module = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(module):
            if isinstance(node, ast.ImportFrom) and node.module:
                paths = [root / (node.module.replace(".", "/") + ".py")]
            elif isinstance(node, ast.Import):
                paths = [root / (part.name.replace(".", "/") + ".py") for part in node.names]
            elif (isinstance(node, ast.Constant) and isinstance(node.value, str)
                  and Path(node.value).suffix.lower() in VERIFIER_SUFFIXES):
                name = node.value
                paths = [root / name, root / "fixtures" / name]
            else:
                continue
            pending.extend(candidate.resolve() for candidate in paths
                           if candidate.is_file() and candidate.resolve().is_relative_to(root))
    return files


def external_argument_inputs(arguments, output):
    output = Path(output).resolve()
    inputs = []
    for argument in arguments:
        if argument.startswith("--") and "=" in argument:
            argument = argument.partition("=")[2]
        elif argument.startswith("-"):
            continue
        if not argument:
            continue
        path = Path(argument).resolve()
        if not path.is_relative_to(output) and (path.is_file() or path.is_dir()):
            inputs.append(path)
    return inputs


def toolchain():
    result = {"executables": {}, "environment": {}}
    for name in (Path(sys.executable).name, "cl.exe", "link.exe", "rc.exe", "mt.exe"):
        path = sys.executable if name == Path(sys.executable).name else shutil.which(name)
        if path:
            executable = Path(path).resolve()
            result["executables"][name] = [str(executable), digest(executable)]
            if name == "cl.exe":
                for component in ("c1xx.dll", "c2.dll", "mspdbcore.dll"):
                    candidate = executable.with_name(component)
                    if candidate.is_file():
                        result["executables"][component] = [str(candidate), digest(candidate)]
    for name in ("INCLUDE", "LIB", "CL", "_CL_", "LINK", "_LINK_", "WindowsSdkDir", "WindowsSDKVersion",
                 "VCToolsInstallDir", "VCToolsVersion", "VSCMD_ARG_TGT_ARCH", "PYTHONPATH"):
        if name in os.environ:
            result["environment"][name] = sha256(os.environ[name].encode()).hexdigest()
    for package in ("pefile", "capstone", "unicorn"):
        try:
            result[package] = version(package)
        except PackageNotFoundError:
            result[package] = None
    return result


def fingerprint(script, arguments, original, tool, pins, extra, compiler):
    def identity(path):
        if path.is_file():
            return digest(path)
        if path.is_dir():
            return tree(path)
        raise ValueError(f"cache input does not exist: {path}")

    data = {
        "schema": "win2win.verifier-cache.v1",
        "win2win_sha256": digest(tool),
        "original": identity(original) if original else None,
        "arguments": arguments,
        "pins": pins,
        "toolchain": compiler,
        "sources": {str(path): digest(path) for path in sorted(source_dependencies(script))},
        "extra": {str(path): identity(path) for path in sorted(set(extra))},
    }
    key = sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return key, data


class CfgCache:
    """Cache raw decoder output; callers still derive and check batch evidence."""

    def __init__(self, directory, tool):
        self.directory = directory / "cfg-v1"
        self.directory.mkdir(exist_ok=True)
        self.tool_sha256 = digest(tool)
        self.pending = {}
        self.reused = 0
        self.decoded = 0

    def scan(self, tool, image, image_sha256, entry, budget, scan, output):
        identity = f"{self.tool_sha256}:{image_sha256}:{entry}:{budget}"
        key = sha256(identity.encode("ascii")).hexdigest()
        if key in self.pending:
            raw = self.pending[key].read_bytes()
        else:
            try:
                stored = (self.directory / key).read_bytes()
            except FileNotFoundError:
                stored = b""
            header, _, raw = stored.partition(b"\n")
            if header != self.header(key, raw):
                raw = b""

        if raw:
            cfg = json.loads(raw)
            if cfg["entry"] != entry:
                raise ValueError(f"cached CFG has the wrong entry for {entry:#x}")
            self.reused += 1
        else:
            cfg, raw = scan(tool, image, entry, budget)
            self.pending[key] = output
            self.decoded += 1
        output.write_bytes(raw)
        return cfg

    @staticmethod
    def header(key, raw):
        return f"{key}:{sha256(raw).hexdigest()}".encode("ascii")

    def publish(self):
        for key, output in self.pending.items():
            raw = output.read_bytes()
            destination = self.directory / key
            with NamedTemporaryFile(dir=self.directory, delete=False) as stream:
                temporary = Path(stream.name)
            try:
                with temporary.open("wb") as stream:
                    stream.write(self.header(key, raw) + b"\n")
                    stream.write(raw)
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)


def restore(cache, key, destination):
    stored = cache / key
    if not stored.is_dir():
        return False
    saved = json.loads((stored / "manifest.json").read_bytes())
    payload = stored / "artifacts"
    if saved["key"] != key or saved["files"] != tree(payload):
        raise ValueError("cached verifier artifacts do not match their manifest")
    shutil.copytree(payload, destination)
    return True


def publish(cache, key, source):
    target = cache / key
    if target.exists():
        return
    files = tree(source)
    with TemporaryDirectory(prefix="win2win-verifier-", dir=cache) as temporary:
        staging = Path(temporary) / "entry"
        staging.mkdir()
        shutil.copytree(source, staging / "artifacts")
        if tree(staging / "artifacts") != files:
            raise ValueError("verifier artifacts changed while copying to cache")
        (staging / "manifest.json").write_text(json.dumps({"key": key, "files": files}, indent=2), encoding="utf-8")
        try:
            staging.rename(target)
        except FileExistsError:
            if not target.is_dir():
                raise
