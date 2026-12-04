"""Compare Win2Win path-based CRT adapters with the native VC80 x86 CRT."""
from pathlib import Path
import struct

from crt_case_program import compare_fixture, fixture_options


FUNCTIONS = {
    "_access",
    "_waccess",
    "_chmod",
    "_mkdir",
    "_unlink",
    "_wunlink",
    "remove",
    "_wremove",
    "rename",
    "_wrename",
    "_getcwd",
    "_fullpath",
    "free",
    "_errno",
    "_set_invalid_parameter_handler",
}
ROWS = (
    (1, 73, 0),  # _getcwd(path,sizeof(path))==path && equal(path,cwd)
    (100, 34, 0),  # (_getcwd(short_buffer,sizeof(short_buffer))==NULL)*100+short_buffer[0]
    (1, 73, 0),  # attached(allocated=_getcwd(NULL,0),"")
    (1, 73, 0),  # attached(allocated=_getcwd(NULL,-1),"")
    (1, 22, 1),  # _getcwd(path,0)==NULL
    (1, 22, 1),  # _getcwd(path,-1)==NULL
    (1, 73, 0),  # _fullpath(path,NULL,sizeof(path))==path && equal(path,cwd)
    (1, 73, 0),  # _fullpath(path,"",sizeof(path))==path && equal(path,cwd)
    (1, 73, 0),  # attached(_fullpath(path,"dir\\..\\not_created.dat",sizeof(path)),"\\not_created.dat")
    (1, 73, 0),  # attached(allocated=_fullpath(NULL,"not_created.dat",0),"\\not_created.dat")
    (226, 34, 0),  # (_fullpath(short_buffer,"leaf",sizeof(short_buffer))==NULL)*100+short_buffer[0]
    (226, 22, 1),  # (_fullpath(short_buffer,"leaf",0)==NULL)*100+short_buffer[0]
    (0, 73, 0),  # _mkdir("fixture")
    (-1, 17, 0),  # _mkdir("fixture")
    (-1, 2, 0),  # _mkdir("fixture\\missing\\sibling")
    (0, 73, 0),  # _access("fixture\\file.dat",0)
    (0, 73, 0),  # _access("fixture\\file.dat",6)
    (-1, 22, 1),  # _access("fixture\\file.dat",1)
    (-1, 22, 1),  # _access("fixture\\file.dat",8)
    (-1, 22, 1),  # _access("fixture\\file.dat",-1)
    (-1, 2, 0),  # _waccess(L"fixture\\not_found.dat",0)
    (-1, 2, 0),  # _access("",0)
    (-1, 22, 1),  # _waccess(NULL,0)
    (0, 73, 0),  # _chmod("fixture\\file.dat",0400)
    (-1, 13, 0),  # _access("fixture\\file.dat",2)
    (0, 73, 0),  # _waccess(L"fixture\\file.dat",4)
    (0, 73, 0),  # _waccess(L"fixture",6)
    (-1, 13, 0),  # _unlink("fixture\\file.dat")
    (0, 73, 0),  # _chmod("fixture\\file.dat",0600)
    (0, 73, 0),  # _chmod("fixture\\file.dat",01777)
    (0, 73, 0),  # _access("fixture\\file.dat",2)
    (-1, 2, 0),  # _chmod("missing.dat",0600)
    (-1, 22, 1),  # _chmod(NULL,0600)
    (0, 73, 0),  # rename("fixture\\file.dat","fixture\\moved.dat")
    (0, 73, 0),  # _waccess(L"fixture\\moved.dat",0)
    (-1, 17, 0),  # _wrename(L"fixture\\file.dat",L"fixture\\moved.dat")
    (0, 73, 0),  # _wunlink(L"fixture\\moved.dat")
    (-1, 2, 0),  # _wunlink(L"fixture\\moved.dat")
    (0, 73, 0),  # _wrename(L"fixture\\file.dat",L"fixture\\moved.dat")
    (0, 73, 0),  # _wremove(L"fixture\\moved.dat")
    (-1, 2, 0),  # remove("fixture\\missing.dat")
    (-1, 13, 0),  # _unlink("fixture")
    (-1, 13, 0),  # _wremove(L"fixture")
    (-1, 13, 0),  # _unlink("fixture\\file.dat")
    (-1, 13, 0),  # rename("fixture\\file.dat","fixture\\moved.dat")
    (0, 73, 0),  # remove("fixture\\file.dat")
    (-1, 2, 0),  # _access("fixture\\file.dat",0)
    (-1, 2, 0),  # _mkdir(NULL)
    (-1, 2, 0),  # _unlink(NULL)
    (-1, 2, 0),  # _wremove(NULL)
    (-1, 2, 0),  # rename(NULL, "fixture\\moved.dat")
    (-1, 2, 0),  # _wrename(L"fixture\\file.dat", NULL)
)
EXPECTED = b"".join(struct.pack("<iiI", *row) for row in ROWS)

if __name__ == "__main__":
    raise SystemExit(compare_fixture(
        fixture_options(), Path(__file__).with_suffix(".c"), FUNCTIONS, EXPECTED,
    ))
