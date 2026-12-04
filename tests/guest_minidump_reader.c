#include <windows.h>
#include <dbghelp.h>

int wmain(int argc,wchar_t **argv) {
    static const ULONG expected[]={SystemInfoStream,MiscInfoStream,ModuleListStream,
                                   ThreadListStream,MemoryListStream};
    HANDLE file,mapping;
    void *view;
    unsigned index;
    int code=0;
    if(argc!=2)return 1;
    file=CreateFileW(argv[1],GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,0);
    if(file==INVALID_HANDLE_VALUE)return 2;
    mapping=CreateFileMappingW(file,0,PAGE_READONLY,0,0,0);
    if(!mapping){CloseHandle(file);return 3;}
    view=MapViewOfFile(mapping,FILE_MAP_READ,0,0,0);
    if(!view)code=4;
    else {
        for(index=0;index<sizeof(expected)/sizeof(expected[0]);++index) {
            MINIDUMP_DIRECTORY *directory=0;
            void *stream=0;
            ULONG size=0;
            if(!MiniDumpReadDumpStream(view,expected[index],&directory,&stream,&size) ||
               !directory || !stream || !size || directory->StreamType!=expected[index] ||
               size!=directory->Location.DataSize) {
                code=(int)(10+index);
                break;
            }
        }
        UnmapViewOfFile(view);
    }
    CloseHandle(mapping);
    CloseHandle(file);
    return code;
}
