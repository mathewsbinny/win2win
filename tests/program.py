"""Build and run an input-bound generated native executable, not a slice DLL."""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
import struct
from pathlib import Path
from tempfile import TemporaryDirectory
from fixtures import make_pe,put32

ROOT = Path(__file__).resolve().parents[1]


def run(args, *, timeout=120):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {args}\n{result.stdout}\n{result.stderr}")
    return result


def imports(code,names):
    data=bytearray(4096);base=0x2000
    struct.pack_into('<IIIII',data,0,base+0x80,0,0,base+0x60,base+0x180)
    data[0x60:0x6d]=b'KERNEL32.dll\0';pos=0x300
    for k,name in enumerate(names):
        encoded=b'\0\0'+name.encode()+b'\0';data[pos:pos+len(encoded)]=encoded
        struct.pack_into('<I',data,0x80+4*k,base+pos);struct.pack_into('<I',data,0x180+4*k,base+pos);pos=(pos+len(encoded)+1)&~1
    result=make_pe(code,data);put32(result,0x98+104,0x2000);put32(result,0x98+108,40);return result

def verify_output_path_protection(executable: Path, pe: Path, out: Path) -> None:
    # Reports must never clobber inputs, including on argument errors.
    original=pe.read_bytes()
    for suffix in [[],['--unknown']]:
        failure=subprocess.run([str(executable),str(pe),'--report',str(pe),*suffix],capture_output=True,text=True,timeout=30)
        assert failure.returncode==2 and pe.read_bytes()==original
    alias=out/'input-hardlink.exe'
    if alias.exists():alias.unlink()
    os.link(pe,alias)
    failure=subprocess.run([str(executable),str(pe),'--report',str(alias)],capture_output=True,text=True,timeout=30)
    assert failure.returncode==2 and alias.read_bytes()==original
    for option in ('--log-missed-seeds', '--log-missed-edges'):
        for destination in (pe, alias):
            failure = subprocess.run([str(executable), str(pe), '--fallback-interpreter', option, str(destination)],
                                     capture_output=True, text=True, timeout=30)
            assert failure.returncode == 2 and 'must not modify a protected input' in failure.stderr
            assert destination.read_bytes() == original
    alias.unlink()
    log = out / 'protected-missed-edges.jsonl'
    log.write_bytes(b'existing log\n')
    for second, suffix, diagnosis in (('--report', [], 'require separate files'),
                                        ('--report', ['--unknown', 'ignored'], 'unknown runtime option'),
                                        ('--log-missed-seeds', [], 'require separate files')):
        failure = subprocess.run([str(executable), str(pe), '--fallback-interpreter',
                                  '--log-missed-edges', str(log), second, str(log), *suffix],
                                 capture_output=True, text=True, timeout=30)
        assert failure.returncode == 2 and diagnosis in failure.stderr
        assert log.read_bytes() == b'existing log\n'


def verify_generated_diff_arenas(executable: Path, image: Path, output: Path, writer: int, reader: int) -> None:
    def replay(name, normalize):
        spec = output / f"diff-arenas-{name}.spec"
        report = output / f"diff-arenas-{name}.json"
        cases = []
        for entry in (writer, reader):
            lines = [f"entry 0x{entry:x}", "regs 0 0 0 0 0x28008000 0 0 0 0x202 0x1f80",
                     "mem 0x28008000 0df0adde"]
            if not normalize and entry == writer:
                lines.extend(("mem 0x2800f000 00", "mem 0x290000f0 00"))
            cases.append("\n".join(lines))
        header = "generated-arenas-v1\n" if normalize else ""
        spec.write_text(header + "\n---\n".join(cases) + "\n", encoding="ascii")
        run([str(executable), str(image), "--diff-function", str(spec), str(report)])
        return json.loads(report.read_bytes())

    legacy = replay("legacy", False)
    reset = replay("reset", True)
    assert "generated_arena_policy" not in legacy
    assert reset["generated_arena_policy"] == "win2win.diff-generated-arenas.v1"
    assert len(legacy["cases"]) == len(reset["cases"]) == 2
    assert all(case["ok"] for batch in (legacy, reset) for case in batch["cases"])
    assert legacy["cases"][1]["regs"][:2] == [0xaa, 0xbb], legacy
    assert reset["cases"][1]["regs"][:2] == [0, 0], reset


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--tool',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--cxx',default='c++');a=ap.parse_args();a.tool=a.tool.resolve();a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)
    # This PE is also executed by the real Windows loader on Windows CI. It
    # verifies allocation/heap ownership, stdcall cleanup and file I/O end-to-end.
    # It does not depend on any Win2Win implementation to produce its original
    # Windows result, and does not embed game code.
    names=['VirtualAlloc','VirtualFree','HeapCreate','HeapAlloc','HeapReAlloc',
           'HeapSize','HeapFree','HeapDestroy','SetLastError','GetLastError',
           'CreateFileA','WriteFile','GetFileSize','CloseHandle','ExitProcess']
    code=bytearray();failures=[]
    def emit(text):code.extend(bytes.fromhex(text))
    def push(value):code.extend(b'\x68'+struct.pack('<I',value))
    def call(name):code.extend(b'\xff\x15'+struct.pack('<I',0x402180+4*names.index(name)))
    def fail(condition='84'):
        emit('0f'+condition);failures.append(len(code));code.extend(bytes(4))
    def check_bool():emit('85c0');fail()
    push(4);push(0x3000);push(8192);push(0);call('VirtualAlloc');check_bool();emit('89c3')
    emit('c70357575231')  # [EBX] = four-byte record signature
    push(0);push(0);push(0);call('HeapCreate');check_bool();emit('89c6')
    push(16);push(8);emit('56');call('HeapAlloc');check_bool();emit('89c7')
    emit('833f00');fail('85');emit('c70778563412')
    push(64);emit('57');push(8);emit('56');call('HeapReAlloc');check_bool();emit('89c7')
    emit('813f78563412');fail('85');emit('837f2000');fail('85')
    emit('57');push(0);emit('56');call('HeapSize');emit('83f840');fail('82')
    emit('8b07894304')  # payload read from the reallocated heap block
    emit('57');push(0);emit('56');call('HeapFree');check_bool()
    emit('56');call('HeapDestroy');check_bool()
    push(0x1234);call('SetLastError');call('GetLastError');emit('3d34120000');fail('85');emit('89430c')
    push(0);push(0x80);push(2);push(0);push(0);push(0x40000000);push(0x402900);call('CreateFileA')
    emit('83f8ff');fail();emit('89c5')
    push(0);push(0x402940);push(16);emit('5355');call('WriteFile');check_bool()
    emit('833d4029400010');fail('85')
    push(0);emit('55');call('GetFileSize');emit('83f810');fail('85')
    emit('55');call('CloseHandle');check_bool()
    push(0x8000);push(0);emit('53');call('VirtualFree');check_bool()
    push(0);call('ExitProcess');emit('c3')
    failure=len(code);push(99);call('ExitProcess');emit('c3')
    for position in failures:struct.pack_into('<i',code,position,failure-position-4)
    arena_writer = 0x401000 + len(code)
    emit("c60500f00028aa c605f0000029bb c3")
    arena_reader = 0x401000 + len(code)
    emit("0fb60500f00028 0fb60df0000029 c3")
    raw=imports(code,names)
    # Complete OS/subsystem and stack/heap fields for the native Windows loader.
    for offset,value in [(4,(len(code)+511)&~511),(8,4096),(20,0x1000),(24,0x2000),
                         (40,5),(48,5),(72,0x100000),(76,0x1000),(80,0x100000),(84,0x1000)]:
        put32(raw,0x98+offset,value)
    data_offset=struct.unpack_from('<I',raw,0x98+224+40+20)[0]
    raw[data_offset+0x900:data_offset+0x90b]=b'result.bin\0'
    pe=a.out/'input.exe';pe.write_bytes(raw)
    expected=struct.pack('<IIII',0x31525757,0x12345678,0,0x1234)
    native_original={'status':'not_run','reason':'requires Windows native PE32 loader'}
    native_root=a.out/'original';native_root.mkdir(exist_ok=True)
    if os.name=='nt':
        native=subprocess.run([str(pe)],cwd=native_root,capture_output=True,timeout=30)
        if native.returncode!=0:raise RuntimeError(f'Original Windows PE32 failed: {native.returncode}')
        if (native_root/'result.bin').read_bytes()!=expected:raise RuntimeError('Original Windows result differs')
        native_original={'status':'passed','exit_code':native.returncode,'output_sha256':hashlib.sha256(expected).hexdigest(),
                         'oracle':'original PE32 executed by Windows, not Unicorn or the Win2Win runtime'}
    cfg=json.loads(run([str(a.tool),'cfg',str(pe)]).stdout);assert not cfg['diagnostics']
    project=a.out/'project';shutil.rmtree(project,ignore_errors=True)
    run([str(a.tool),'project',str(pe),str(project),'--seed',hex(arena_writer),'--seed',hex(arena_reader)])
    manifest=json.loads((project/'manifest.json').read_text());assert manifest['sha256']==hashlib.sha256(pe.read_bytes()).hexdigest()
    run(['cmake','-S',str(project),'-B',str(project/'build'),'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',f'-DWIN2WIN_SOURCE={ROOT}', '-DWIN2WIN_OUTPUT_NAME=recompiled_program', f'-DCMAKE_CXX_COMPILER={a.cxx}'])
    run(['cmake','--build',str(project/'build'),'--target','recompiled_program','--parallel','2'], timeout=360)
    executable=project/'build'/('recompiled_program.exe' if os.name=='nt' else 'recompiled_program');report=a.out/'report.json'
    guest_root=a.out/'generated';guest_root.mkdir(exist_ok=True)
    result=run([str(executable),str(pe),'--root',str(guest_root),'--allow-write','--report',str(report)])
    assert (guest_root/'result.bin').read_bytes()==expected
    if os.name=='nt':assert (guest_root/'result.bin').read_bytes()==(native_root/'result.bin').read_bytes()
    evidence=json.loads(report.read_text());assert evidence['exited'] and evidence['exit_code']==0 and evidence['api_calls']==15,evidence
    assert evidence['instruction_map_sha256']==manifest['instruction_map_sha256'],evidence
    verify_generated_diff_arenas(executable, pe, a.out, arena_writer, arena_reader)
    # A real input and generated program exercise typed failure telemetry. The
    # original error/process fields remain present for existing report readers.
    budget_report=a.out/'budget-fault.json'
    budget_failure=subprocess.run([str(executable),str(pe),'--root',str(guest_root),'--budget','1','--report',str(budget_report)],capture_output=True,text=True,timeout=30)
    assert budget_failure.returncode==2,budget_failure
    budget=json.loads(budget_report.read_text());fault=budget['fault']
    assert budget['error'] and budget['process'],budget
    assert fault['schema']=='win2win.guest-fault.v1' and fault['kind']=='budget',budget
    assert fault['address']==fault['guest_pc'] and fault['phase']=='execution',budget

    # An author-written PE with one intentionally absent bridge verifies the
    # same class as a target hitting an unimplemented CRT or Win32 import.
    missing_pe=a.out/'missing-import.exe';missing_pe.write_bytes(imports(bytes.fromhex('ff1580214000c3'),['DefinitelyMissingBridge']))
    missing_project=a.out/'missing-import-project'
    if missing_project.exists():
        if missing_project.resolve().parent != a.out:
            raise ValueError(f'Missing import project is outside the test output: {missing_project}')
        shutil.rmtree(missing_project)
    run([str(a.tool),'project',str(missing_pe),str(missing_project)])
    run(['cmake','-S',str(missing_project),'-B',str(missing_project/'build'),'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',f'-DWIN2WIN_SOURCE={ROOT}', '-DWIN2WIN_OUTPUT_NAME=recompiled_program', f'-DCMAKE_CXX_COMPILER={a.cxx}'])
    run(['cmake','--build',str(missing_project/'build'),'--target','recompiled_program','--parallel','2'], timeout=360)
    missing_executable=missing_project/'build'/('recompiled_program.exe' if os.name=='nt' else 'recompiled_program')
    missing_report=a.out/'missing-import-fault.json'
    missing_failure=subprocess.run([str(missing_executable),str(missing_pe),'--root',str(guest_root),'--report',str(missing_report)],capture_output=True,text=True,timeout=30)
    assert missing_failure.returncode==2,missing_failure
    missing=json.loads(missing_report.read_text());fault=missing['fault'];transfer=missing['process']['recent_transfers'][-1]
    assert missing['error'].startswith('unimplemented Win32 import kernel32.dll!DefinitelyMissingBridge'),missing
    assert fault['schema']=='win2win.guest-fault.v1' and fault['kind']=='unsupported',missing
    assert fault['address']==fault['guest_pc']==transfer['pc'] and fault['phase']=='api-dispatch',missing
    assert fault['active_api']=='kernel32.dll!DefinitelyMissingBridge' and fault['transfer_sequence']==transfer['sequence'],missing
    assert transfer['completed'] is False,missing
    # A TLS callback branches through a writable pointer to code outside the
    # admitted graph. The resulting report must name the actual previous step.
    callback_code = bytes.fromhex('31c0c3').ljust(0x10,b'\xcc')
    callback_code += bytes.fromhex('90 ff2520204000')
    callback_code = callback_code.ljust(0x30,b'\xcc') + bytes.fromhex('c20c00')
    callback_data = bytearray(0x48)
    put32(callback_data,0x08,0x402040)
    put32(callback_data,0x0c,0x402030)
    put32(callback_data,0x20,0x401030)
    put32(callback_data,0x30,0x401010)
    callback_image = make_pe(callback_code,callback_data)
    put32(callback_image,0x98+96+9*8,0x2000)
    put32(callback_image,0x98+100+9*8,24)
    callback_pe = a.out/'callback-gap.exe'
    callback_pe.write_bytes(callback_image)
    callback_report = a.out/'callback-gap-fault.json'
    with TemporaryDirectory(prefix='callback-gap-',dir=a.out) as temporary:
        callback_project = Path(temporary)/'project'
        callback_build = callback_project/'build'
        run([str(a.tool),'project',str(callback_pe),str(callback_project)])
        run(['cmake','-S',str(callback_project),'-B',str(callback_build),'-G','Ninja',
               '-DCMAKE_BUILD_TYPE=Release',f'-DWIN2WIN_SOURCE={ROOT}', '-DWIN2WIN_OUTPUT_NAME=recompiled_program', f'-DCMAKE_CXX_COMPILER={a.cxx}'])
        run(['cmake','--build',str(callback_build),'--target','recompiled_program','--parallel','2'], timeout=360)
        callback_executable = callback_build/executable.name
        callback_failure = subprocess.run(
            [str(callback_executable),str(callback_pe),'--root',str(guest_root),'--report',str(callback_report)],
            capture_output=True,text=True,timeout=30)
        assert callback_failure.returncode==2,callback_failure
        callback_failure_report = json.loads(callback_report.read_text())
        callback_fault = callback_failure_report['fault']
        callback_manifest = json.loads((callback_project/'manifest.json').read_text())
        assert callback_failure_report['process']['instruction_map_sha256']==callback_manifest['instruction_map_sha256']
        assert callback_fault['kind']=='untranslated' and callback_fault['phase']=='callback',callback_fault
        assert callback_fault['guest_pc']==0x401030 and callback_fault['callback_entry']==0x401010,callback_fault
        assert callback_fault['previous_guest_pc']==0x401011 and callback_fault['thread_id']==1,callback_fault

        seeded_project = Path(temporary)/'seeded'
        run([str(a.tool),'project',str(callback_pe),str(seeded_project),'--seed','0x00401030'])
        seeded_manifest = json.loads((seeded_project/'manifest.json').read_text())
        assert seeded_manifest['sha256']==callback_manifest['sha256']
        assert seeded_manifest['instruction_map_sha256']!=callback_manifest['instruction_map_sha256']
        assert 0x401030 in seeded_manifest['roots']
        # Both versions have a single code page. Rebuild only the emissions
        # that changed so this uses the same fixture runtime and input image.
        for candidate in seeded_project.iterdir():
            previous = callback_project/candidate.name
            if not previous.exists() or previous.read_bytes()!=candidate.read_bytes():
                shutil.copyfile(candidate,previous)
        run(['cmake','--build',str(callback_build),'--target','recompiled_program','--parallel','2'], timeout=360)
        seeded_report = a.out/'callback-seeded-report.json'
        run([str(callback_executable),str(callback_pe),'--root',str(guest_root),'--report',str(seeded_report)])
        seeded = json.loads(seeded_report.read_text())
        assert seeded['exited'] and seeded['exit_code']==0,seeded
        assert seeded['instruction_map_sha256']==seeded_manifest['instruction_map_sha256'],seeded

    altered=a.out/'wrong.exe';raw=bytearray(pe.read_bytes());raw[-1]^=1;altered.write_bytes(raw)
    failure=subprocess.run([str(executable),str(altered)],capture_output=True,text=True,timeout=30);assert failure.returncode==2 and 'SHA-256' in failure.stderr
    failure=subprocess.run([str(a.tool),'project',str(pe),str(project)],capture_output=True,text=True,timeout=30);assert failure.returncode and 'already exists' in failure.stderr
    verify_output_path_protection(executable, pe, a.out)
    (a.out/'acceptance.json').write_text(json.dumps({'schema':'win2win.program-test.v2','native_original':native_original,'output_sha256':hashlib.sha256(expected).hexdigest(),'native_pointer_bits':ctypes.sizeof(ctypes.c_void_p)*8,'program':evidence,'guest_fault_telemetry':{'budget':budget['fault'],'unsupported_dispatch':missing['fault'],'untranslated_callback':callback_fault},'wrong_input_rejected':True,'existing_output_preserved':True,'input_report_collision_rejected':True,'missed_log_collision_rejected':True},indent=2)+'\n')
    print(f'Generated native EXE: heap, memory, last-error, file record and exit passed; native Windows comparison: {native_original["status"]}')
if __name__=='__main__':main()
