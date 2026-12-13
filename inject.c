#include <windows.h>
#include <stdio.h>

#define EXE_NAME "Zhen SanGuoWuShuang 3 Hyper.exe"
#define DLL_NAME "inject_dll1.dll"

int main(void) {
    PROCESS_INFORMATION pinfo;
    STARTUPINFOA        sinfo;

    GetStartupInfoA(&sinfo);

    if (!CreateProcessA(EXE_NAME, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &sinfo, &pinfo)) {
        printf("CreateProcessA failed, err=%lu\n", GetLastError());
        return 1;
    }

    LPVOID addr = VirtualAllocEx(pinfo.hProcess, NULL, 0x100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!addr) {
        printf("VirtualAllocEx failed, err=%lu\n", GetLastError());
        goto cleanup;
    }

    if (!WriteProcessMemory(pinfo.hProcess, addr, DLL_NAME, sizeof(DLL_NAME), NULL)) {
        printf("WriteProcessMemory failed, err=%lu\n", GetLastError());
        goto cleanup;
    }

    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    FARPROC pLoadLibrary = GetProcAddress(hKernel, "LoadLibraryA");
    if (!pLoadLibrary) {
        printf("GetProcAddress failed, err=%lu\n", GetLastError());
        goto cleanup;
    }

    HANDLE hThread = CreateRemoteThread(pinfo.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLibrary, addr, 0, NULL);
    if (!hThread) {
        printf("CreateRemoteThread failed, err=%lu\n", GetLastError());
        goto cleanup;
    }

    WaitForSingleObject(hThread, INFINITE);
    ResumeThread(pinfo.hThread);

    WaitForSingleObject(pinfo.hProcess, INFINITE);

cleanup:
    if (hThread)           CloseHandle(hThread);
    if (pinfo.hThread)     CloseHandle(pinfo.hThread);
    if (pinfo.hProcess)    CloseHandle(pinfo.hProcess);
    return 0;
}
