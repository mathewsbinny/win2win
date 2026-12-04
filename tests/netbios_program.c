#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <nb30.h>
#include <stddef.h>

typedef char ncb_layout[(sizeof(NCB)==64 && offsetof(NCB,ncb_buffer)==4 &&
                 offsetof(NCB,ncb_length)==8 && offsetof(NCB,ncb_cmd_cplt)==49) ? 1 : -1];

static UCHAR buffer[sizeof(LANA_ENUM)+4];
static NCB ncb;
static DWORD report[5][11];
static BYTE output[5][sizeof(buffer)];

static void request(unsigned i,UCHAR command,UCHAR lana,WORD length) {
    unsigned b;
    volatile BYTE *region=buffer,*observation=output[i];
    for(b=0;b<sizeof(buffer);++b)region[b]=0xA5;
    ncb.ncb_command=command;
    ncb.ncb_retcode=0xFC;
    ncb.ncb_cmd_cplt=0xFD;
    ncb.ncb_lsn=0;
    ncb.ncb_num=0;
    ncb.ncb_lana_num=lana;
    ncb.ncb_length=length;
    ncb.ncb_buffer=length?buffer:NULL;
    SetLastError(0x1234);
    report[i][0]=Netbios(&ncb);
    report[i][1]=GetLastError();
    report[i][2]=ncb.ncb_retcode;
    report[i][3]=ncb.ncb_cmd_cplt;
    report[i][4]=ncb.ncb_command;
    report[i][5]=ncb.ncb_lana_num;
    report[i][6]=ncb.ncb_length;
    report[i][7]=ncb.ncb_buffer==(length?buffer:NULL);
    report[i][8]=ncb.ncb_lsn;
    report[i][9]=ncb.ncb_num;
    report[i][10]=sizeof(LANA_ENUM);
    for(b=0;b<sizeof(buffer);++b)observation[b]=region[b];
}

void probe(void) {
    request(0,NCBENUM,0,sizeof(LANA_ENUM));
    request(1,NCBENUM,0,1);
    request(2,NCBENUM,0,0);
    request(3,NCBRESET,255,0);
    request(4,NCBENUM,0,sizeof(LANA_ENUM));
    DWORD written;
    const HANDLE file=CreateFileA("netbios.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(file==INVALID_HANDLE_VALUE || !WriteFile(file,report,sizeof(report),&written,NULL) ||
       written!=sizeof(report) || !WriteFile(file,output,sizeof(output),&written,NULL) ||
       written!=sizeof(output) || !CloseHandle(file))ExitProcess(1);
    ExitProcess(0);
}
