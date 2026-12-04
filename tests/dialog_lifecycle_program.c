#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static DWORD record[128], n;
static DWORD template_buffer[128];
static unsigned char* cursor;
static DWORD commands, initializes;
static LPARAM initial_parameter;
static HWND command_control, focus_control;
static DWORD modal_post, modal_end, modal_parameter;
#define RECORD(v) record[n++]=(DWORD)(v)
#define MODAL_MESSAGE (WM_APP+17)

static void word(unsigned value) {
    *cursor++=(unsigned char)value;
    *cursor++=(unsigned char)(value>>8);
}
static void dword(DWORD value) {
    word(value&0xffff);
    word(value>>16);
}
static void text(const wchar_t* s) {
    while(*s)word(*s++);
    word(0);
}
static const DLGTEMPLATE* make_template(BOOL extended) {
    cursor=(unsigned char*)template_buffer;
    if(extended) {
        word(1);
        word(0xffff);
        dword(0);
        dword(0);
        dword(WS_POPUP|WS_CAPTION|WS_SYSMENU);
    } else {
        dword(WS_POPUP|WS_CAPTION|WS_SYSMENU|WS_VISIBLE);
        dword(0);
    }
    word(1);
    word(0);word(0);word(100);word(40);
    word(0);word(0);
    text(extended?L"Win2Win modal":L"Win2Win modeless");
    if((UINT_PTR)cursor&2)word(0);
    if(extended) {
        dword(0);
        dword(0);
        dword(WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_DEFPUSHBUTTON);
    } else {
        dword(WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_DEFPUSHBUTTON);
        dword(0);
    }
    word(4);word(4);word(40);word(15);
    if(extended)dword(IDOK);
    else word(IDOK);
    word(0xffff);word(0x80);
    text(L"Go");
    word(0);
    return (const DLGTEMPLATE*)template_buffer;
}

INT_PTR CALLBACK fixture_dialog(HWND window,UINT message,WPARAM w,LPARAM l) {
    if(message==WM_INITDIALOG) {
        ++initializes;
        initial_parameter=l;
        focus_control=(HWND)w;
        SetWindowLongA(window,DWL_USER,0x15263748);
        if(l==0x1177)
            modal_post=PostMessageA(window,MODAL_MESSAGE,0x7890,(LPARAM)0xfeff1234u);
        return TRUE;
    }
    if(message==WM_COMMAND && LOWORD(w)==IDOK) {
        ++commands;
        command_control=(HWND)l;
        return TRUE;
    }
    if(message==MODAL_MESSAGE) {
        modal_parameter=(DWORD)l ^ (DWORD)w;
        modal_end=EndDialog(window,-42);
        return TRUE;
    }
    return FALSE;
}

static void resource_fixture(HINSTANCE instance,LPCSTR name,LPARAM parameter,const char first) {
    char buffer[32];
    HWND dialog, child;
    int count;
    dialog=CreateDialogParamA(instance,name,NULL,fixture_dialog,parameter);
    RECORD(dialog!=NULL);
    if(!dialog)ExitProcess(21);
    RECORD(initial_parameter==(LPARAM)parameter);
    RECORD(GetWindowLongA(dialog,DWL_USER));
    RECORD(GetWindowLongA(dialog,DWL_DLGPROC)==(LONG)(LONG_PTR)fixture_dialog);
    child=GetDlgItem(dialog,101);
    RECORD(child!=NULL && IsWindow(child));
    count=GetDlgItemTextA(dialog,101,buffer,32);
    RECORD(count);
    RECORD(buffer[0]==first);
    RECORD(SetDlgItemTextA(dialog,101,"Edited"));
    RECORD(GetDlgItemTextA(dialog,101,buffer,32));
    RECORD((unsigned char)buffer[0]);
    RECORD(DestroyWindow(dialog));
    RECORD(IsWindow(dialog));
    RECORD(IsWindow(child));
}

void __cdecl probe(void) {
    HINSTANCE instance=GetModuleHandleA(NULL);
    HWND dialog, button;
    MSG message;
    HANDLE file;
    DWORD written;
    resource_fixture(instance,MAKEINTRESOURCEA(100),0x4271,'S');
    resource_fixture(instance,"NAMED_DLG",0x4272,'E');

    dialog=CreateDialogIndirectParamA(instance,make_template(FALSE),NULL,fixture_dialog,0x2289);
    RECORD(dialog!=NULL);
    if(!dialog)ExitProcess(22);
    RECORD(initial_parameter);
    button=GetDlgItem(dialog,IDOK);
    RECORD(button!=NULL);
    RECORD(focus_control==button);
    RECORD(IsWindow(button));
    SetFocus(button);
    message.hwnd=button;
    message.message=WM_KEYDOWN;
    message.wParam=VK_RETURN;
    message.lParam=1;
    message.time=0x55;
    message.pt.x=7; message.pt.y=2;
    RECORD(IsDialogMessageA(dialog,&message));
    RECORD(commands);
    RECORD(command_control==button);
    RECORD(message.message);
    RECORD(message.wParam);
    RECORD(DestroyWindow(dialog));
    RECORD(IsWindow(button));

    RECORD(DialogBoxIndirectParamA(instance,make_template(TRUE),NULL,fixture_dialog,0x1177));
    RECORD(initializes);
    RECORD(modal_post);
    RECORD(modal_end);
    RECORD(modal_parameter);
    SetLastError(7);
    RECORD(CreateDialogParamA(instance,MAKEINTRESOURCEA(404),NULL,fixture_dialog,0)==NULL);
    RECORD(GetLastError());
    SetLastError(8);
    RECORD(EndDialog(NULL,10));
    RECORD(GetLastError());

    file=CreateFileA("record.bin",GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);
    if(file==INVALID_HANDLE_VALUE ||
       !WriteFile(file,record,n*sizeof(DWORD),&written,NULL) ||
       written!=n*sizeof(DWORD))ExitProcess(23);
    CloseHandle(file);
    ExitProcess(0);
}
