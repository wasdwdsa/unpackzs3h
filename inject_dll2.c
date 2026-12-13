#include <stdio.h>
#include <windows.h>

FILE *fp;

void PatchMemory(DWORD target, const char *orig, const char *buf, DWORD size);
LPVOID SetupHook(char *module, char *name, void *func);

BOOL (__stdcall *Resume_GetThreadContext)(HANDLE hThread, CONTEXT *lpContext) = NULL;

BOOL __stdcall Hook_GetThreadContext(HANDLE hThread, CONTEXT *lpContext) {
    DWORD return_addr;

    __asm {
        mov eax, [ebp + 4]
        mov return_addr, eax
    }
    fp = fopen("debug_msg_dbg.txt", "a");
    if (!fp)
        MessageBoxA(NULL, "fopen failed :(", "failed", 0);
    fprintf(fp, "[+] GetThreadContext(0x%X, 0x%X); return_addr = %X\n", (DWORD)hThread, (DWORD)lpContext, (DWORD)return_addr);
    fprintf(fp, "lpContext->EIP = %X\n", lpContext->Eip);
    fclose(fp);
    return (Resume_GetThreadContext(hThread, lpContext));
}

void hexdump(BYTE *buf, int size, FILE *fp) {
    int i;
    for (i = 0; i < size; i++) {
        if (i % 32 == 0)
            fprintf(fp, "%08X | ", (UINT)buf + i);
        fprintf(fp, "%02X ", buf[i]);
        if (i % 32 == 31)
            fprintf(fp, "\n");
    }
    fprintf(fp, "\n");
}

DWORD (__stdcall *Resume_FailedNanomites)(void) = NULL;

DWORD __declspec ( naked ) Hook_FailedNanomites(void) {
    static DWORD (__stdcall *Get_hThread)(DWORD) = (DWORD(__stdcall *)(DWORD))0x6678E5E8;
    static HANDLE thread;
    __asm {
        pushad
        /*
        66732A05 | 8B46 04                  | mov eax,dword ptr ds:[esi+4]           |
        66732A08 | 8B4E 08                  | mov ecx,dword ptr ds:[esi+8]           |
        66732A0B | FF70 08                  | push dword ptr ds:[eax+8]              |
        66732A0E | E8 D5BB0500              | call ~df394b.6678E5E8                  |
        */
        mov    	eax, [esi + 4]
        mov    	ecx, [esi + 8]
        push 	dword ptr [eax + 8]
        call    Get_hThread
        mov    	thread, eax
    }
    TerminateThread(thread, 0);
    __asm {
        popad
        jmp    	Resume_FailedNanomites
    }
}

BOOL (__stdcall *Resume_SetThreadContext)(HANDLE hThread, CONTEXT *lpContext) = NULL;

BOOL __stdcall Hook_SetThreadContext(HANDLE hThread, CONTEXT *lpContext) {
    DWORD return_addr;

    __asm {
        mov eax, [ebp + 4]
        mov return_addr, eax
    }
    fp = fopen("debug_msg_dbg.txt", "a");
    if (!fp)
        MessageBoxA(NULL, "fopen failed :(", "failed", 0);
    fprintf(fp, "[+] SetThreadContext(0x%X, 0x%X); return_addr = %X\n", (DWORD)hThread, (DWORD)lpContext, (DWORD)return_addr);
    fprintf(fp, "lpContext->EIP = %X\n", lpContext->Eip);
    fclose(fp);
    TerminateThread(hThread, 0);
    return 1;
    return (Resume_SetThreadContext(hThread, lpContext));
}

BOOL (__stdcall *Resume_WriteProcessMemory)(HANDLE hProcess,
                    LPVOID lpBaseAddress,
                    LPCVOID lpBuffer,
                    SIZE_T nSize,
                    SIZE_T * lpNumberOfBytesWritten) = NULL;

BOOL __stdcall Hook_WriteProcessMemory(HANDLE hProcess,
                    LPVOID lpBaseAddress,
                    LPCVOID lpBuffer,
                    SIZE_T nSize,
                    SIZE_T *lpNumberOfBytesWritten) {
    DWORD return_addr;

    __asm {
        mov eax, [ebp + 4]
        mov return_addr, eax
    }
    fp = fopen("debug_msg_dbg.txt", "a");
    if (!fp)
        MessageBoxA(NULL, "fopen failed :(", "failed", 0);
    fprintf(fp, "[+] WriteProcessMemory(0x%X, 0x%X, 0x%X, 0x%X, 0x%X); return_addr = %X\n", (DWORD)hProcess, (DWORD)lpBaseAddress, (DWORD)lpBuffer, (DWORD)nSize, (DWORD)lpNumberOfBytesWritten, return_addr);
    hexdump((BYTE*)lpBuffer, nSize, fp);
    fclose(fp);
    return (Resume_WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten));
}

DWORD (__stdcall *Resume_AfterWaitForDebugEvent)(void) = NULL;

DWORD __declspec ( naked ) Hook_AfterWaitForDebugEvent(void) {
    static DWORD firstCall = 0;
    static LPDEBUG_EVENT debugEvent;
    __asm {
        pushad
        mov debugEvent, eax
    }
    if (!firstCall) {
        /* patch jnz */
        /*
        6678F559 | E8 8BE6F9FF              | call <~df394b.sub_6672DBE9>            |
        6678F55E | 66:3D 0100               | cmp ax,1                               |
        6678F562 | 0F85 5E010000            | jne ~df394b.6678F6C6                   |
        */
        PatchMemory(0x6678F562, "\x0F\x85\x5E\x01\x00\x00", "\x90\x90\x90\x90\x90\x90", 6);

        /*
        6670148D | 8B4424 04                | mov eax,dword ptr ss:[esp+4]           |
        66701491 | C1E0 02                  | shl eax,2                              |
        66701494 | 3905 D8827A66            | cmp dword ptr ds:[667A82D8],eax        |
        6670149A | 73 05                    | jae ~df394b.667014A1                   |
        6670149C | A3 D8827A66              | mov dword ptr ds:[667A82D8],eax        |
        */
        PatchMemory(0x6670149A, "\x73", "\xEB", 1);

        /*
        6679028B | C746 0C 01000180         | mov dword ptr ds:[esi+C],80010001       |
        66790292 | E9 9C000000              | jmp ~df394b.66790333                    |
        */
        Resume_FailedNanomites = (DWORD(__stdcall *)(void))SetupHook(NULL, (char *)0x6679028B, &Hook_FailedNanomites);
        Resume_WriteProcessMemory = (BOOL(__stdcall *)(HANDLE,LPVOID,LPCVOID,SIZE_T,PSIZE_T))SetupHook("kernel32.dll", "WriteProcessMemory", &Hook_WriteProcessMemory);
        Resume_GetThreadContext = (BOOL(__stdcall *)(HANDLE, CONTEXT *))SetupHook("kernel32.dll", "GetThreadContext", &Hook_GetThreadContext);
        Resume_SetThreadContext = (BOOL(__stdcall *)(HANDLE, CONTEXT *))SetupHook("kernel32.dll", "SetThreadContext", &Hook_SetThreadContext);

        fp = fopen("debug_msg_dbg.txt", "w");
        firstCall = 1;
        if (!fp)
            MessageBoxA(NULL, "fopen failed :(", "failed", 0);
    } else {
        fp = fopen("debug_msg_dbg.txt", "a");
        if (!fp)
            MessageBoxA(NULL, "fopen failed :(", "failed", 0);
    }

    if (debugEvent->dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
        fprintf(fp, "---\n");
        fprintf(fp, "Exception Code : %X\n", debugEvent->u.Exception.ExceptionRecord.ExceptionCode);
        fprintf(fp, "Exception Addr : %X\n", (DWORD)debugEvent->u.Exception.ExceptionRecord.ExceptionAddress);
    }
    fclose(fp);
    __asm {
        popad
        jmp Resume_AfterWaitForDebugEvent
    }
}

DWORD (__stdcall *Resume_BeforeCall0x12121212)(void) = NULL;

DWORD __declspec ( naked ) Hook_BeforeCall0x12121212(void) {
    __asm {
        pushad
    }
    /*
    6678E46C | 8D45 8C                  | lea eax,dword ptr ss:[ebp-74]          |
    6678E46F | 50                       | push eax                               |
    6678E470 | 56                       | push esi                               |
    6678E471 | 8D4D 08                  | lea ecx,dword ptr ss:[ebp+8]           |
    */
    Resume_AfterWaitForDebugEvent = (DWORD(__stdcall *)(void))SetupHook(NULL, (char *)0x6678E46F, &Hook_AfterWaitForDebugEvent);
    __asm {
        popad
        jmp Resume_BeforeCall0x12121212
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    DisableThreadLibraryCalls(GetModuleHandleA("inject_dll2.dll"));

    /*
    00401378 | 51                       | push ecx                               |
    00401379 | FFD0                     | call eax                               |
    0040137B | 59                       | pop ecx                                |
    */
    Resume_BeforeCall0x12121212 = (DWORD(__stdcall *)(void))SetupHook(NULL, (char *)0x00401378, &Hook_BeforeCall0x12121212);

    return TRUE;
}
