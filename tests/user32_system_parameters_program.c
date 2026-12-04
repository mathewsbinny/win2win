#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static struct Query {
    UINT action, parameter, cb;
    BOOL null_output;
} const queries[] = {
    {SPI_GETWORKAREA,0,0,0}, {SPI_GETMOUSE,0,0,0},
    {SPI_GETMOUSESPEED,0,0,0}, {SPI_GETMOUSETRAILS,0,0,0},
    {SPI_GETMOUSEHOVERHEIGHT,0,0,0}, {SPI_GETMOUSEHOVERWIDTH,0,0,0},
    {SPI_GETMOUSEHOVERTIME,0,0,0}, {SPI_GETKEYBOARDDELAY,0,0,0},
    {SPI_GETKEYBOARDSPEED,0,0,0}, {SPI_GETBEEP,0,0,0},
    {SPI_GETSCREENSAVEACTIVE,0,0,0}, {SPI_GETSCREENSAVETIMEOUT,0,0,0},
    {SPI_GETSCREENSAVERRUNNING,0,0,0}, {SPI_GETDRAGFULLWINDOWS,0,0,0},
    {SPI_GETSHOWSOUNDS,0,0,0}, {SPI_GETWHEELSCROLLLINES,0,0,0},
    {SPI_GETFOREGROUNDLOCKTIMEOUT,0,0,0}, {SPI_GETICONTITLEWRAP,0,0,0},
    {SPI_GETICONTITLELOGFONT,sizeof(LOGFONTA),0,0},
    {SPI_GETANIMATION,sizeof(ANIMATIONINFO),sizeof(ANIMATIONINFO),0},
    {SPI_GETANIMATION,0,sizeof(ANIMATIONINFO),0},
    {SPI_GETANIMATION,sizeof(ANIMATIONINFO),4,0},
    {SPI_GETNONCLIENTMETRICS,sizeof(NONCLIENTMETRICSA),sizeof(NONCLIENTMETRICSA),0},
    {SPI_GETNONCLIENTMETRICS,sizeof(NONCLIENTMETRICSA)-4,sizeof(NONCLIENTMETRICSA)-4,0},
    {SPI_GETNONCLIENTMETRICS,sizeof(NONCLIENTMETRICSA),0x12345678,0},
    {SPI_GETICONMETRICS,sizeof(ICONMETRICSA),sizeof(ICONMETRICSA),0},
    {SPI_GETMINIMIZEDMETRICS,sizeof(MINIMIZEDMETRICS),sizeof(MINIMIZEDMETRICS),0},
    {SPI_GETWORKAREA,0,0,1}, {SPI_GETBEEP,0,0,1},
};
static struct Record {DWORD action, result, error, words[88];} records[sizeof(queries)/sizeof(queries[0])];

void __cdecl probe(void) {
    DWORD count;
    HANDLE file;
    unsigned i,j;
    for(i=0;i<sizeof(queries)/sizeof(queries[0]);++i) {
        const struct Query *query=&queries[i];
        struct Record *record=&records[i];
        record->action=query->action;
        for(j=0;j<88;++j) record->words[j]=0x90120000+j;
        if(query->cb)record->words[1]=query->cb;
        SetLastError(0x12345);
        record->result=SystemParametersInfoA(query->action,query->parameter,
            query->null_output?NULL:&record->words[1],0);
        record->error=GetLastError();
    }
    file=CreateFileA("record.bin",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0);
    if(file==INVALID_HANDLE_VALUE ||
        !WriteFile(file,records,sizeof(records),&count,0) || count!=sizeof(records)) ExitProcess(1);
    CloseHandle(file);
    ExitProcess(0);
}
