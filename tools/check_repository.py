"""Verify tracked-source policy and the required decoder gitlink."""
from __future__ import annotations
from os import fsdecode
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT)
def check_index_line_endings():
    for line in git('ls-files', '--eol', '-z').split(b'\0'):
        if not line:
            continue
        attributes, raw_path = line.split(b'\t', 1)
        fields = attributes.split()
        if fields[0] in {b'i/crlf', b'i/mixed'} and b'attr/-text' not in fields:
            raise RuntimeError('tracked text must use LF in the Git index: ' + fsdecode(raw_path))


def main():
    check_index_line_endings()
    tracked={}
    for line in git('ls-files','--stage','-z').split(b'\0'):
        if not line:
            continue
        header, raw_path = line.split(b'\t', 1)
        mode,sha,stage = header.decode('ascii').split()
        path = fsdecode(raw_path)
        if stage!='0':raise RuntimeError('unmerged index')
        tracked[path]=(mode,sha)
        if Path(path).suffix.lower() in {'.exe','.dll','.xbe','.xex','.zip','.pdb','.bundle'}:
            raise RuntimeError('binary/game material must not be tracked: '+path)
        if path.startswith(('local/','build/','generated/','research/')):
            raise RuntimeError('private/generated/research path tracked: '+path)
    decoder='third_party/zydis'
    if tracked.get(decoder,('',))[0]!='160000':
        raise RuntimeError('decoder must be a pinned gitlink')
    zydis=ROOT/'third_party/zydis'
    current=subprocess.check_output(['git','-C',str(zydis),'rev-parse','HEAD'],text=True).strip()
    if current!=tracked[decoder][1]:raise RuntimeError('decoder checkout does not match gitlink')
    for required in ['LICENSE','dependencies/zycore/LICENSE']:
        if not (zydis/required).is_file():raise RuntimeError('missing upstream license: '+required)
    print('source policy passed; LF text, pinned decoder, no tracked game binaries or local research')
if __name__=='__main__':main()
