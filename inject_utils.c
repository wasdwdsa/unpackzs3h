#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>

#pragma comment(lib, "psapi.lib")

int __stdcall LDE(void *address, DWORD type);

HMODULE FindModuleByAddress(DWORD_PTR address) {
    HANDLE hSnap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 
        GetCurrentProcessId());
    if (hSnap == INVALID_HANDLE_VALUE) return NULL;

    MODULEENTRY32 me = { sizeof(MODULEENTRY32) };
    HMODULE result = NULL;

    if (Module32First(hSnap, &me)) {
        do {
            DWORD_PTR base = (DWORD_PTR)me.modBaseAddr;
            if (address >= base && address < base + me.modBaseSize) {
                result = (HMODULE)me.modBaseAddr;
                break;
            }
        } while (Module32Next(hSnap, &me));
    }
    CloseHandle(hSnap);
    return result;
}

const char* FindNameByAddress(DWORD_PTR rawAddress) {
    HMODULE hModule = FindModuleByAddress(rawAddress);
    if (hModule == NULL) return NULL;

    BYTE* base = (BYTE*)hModule;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    IMAGE_DATA_DIRECTORY* expDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDir->VirtualAddress == 0 || expDir->Size == 0) return NULL;

    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(base + expDir->VirtualAddress);
    DWORD* funcRvas = (DWORD*)(base + exp->AddressOfFunctions);
    DWORD* nameRvas = (DWORD*)(base + exp->AddressOfNames);
    WORD*  ordinals = (WORD*)(base + exp->AddressOfNameOrdinals);
    DWORD targetRva = (DWORD)(rawAddress - (DWORD_PTR)base);

    DWORD *idxToNameRva = (DWORD *)calloc(1, sizeof(DWORD) * exp->NumberOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        WORD fi = ordinals[i];
        if (fi < exp->NumberOfFunctions) {
            idxToNameRva[fi] = nameRvas[i];
        }
    }

    DWORD found = (DWORD)-1;

    for (DWORD i = 0; i < exp->NumberOfFunctions; i++) {
        DWORD funcRva = funcRvas[i];
        if (funcRva == 0) continue;

        if (funcRva >= expDir->VirtualAddress && 
            funcRva < expDir->VirtualAddress + expDir->Size) {
            continue;
        }

        if (funcRva == targetRva) {
            found = i;
            break;
        }
    }

    if (found == (DWORD)-1) {
        return NULL;
    }

    DWORD idx = idxToNameRva[found];
    free(idxToNameRva);
    if (idx != 0) {
        return (const char *)(base + idx);
    } else {
        /* Ordinal */
        return (const char *)(exp->Base + found);
    }
}

const char *forwarders[][3] = {
    { "RtlExitUserThread", "KERNEL32.DLL", "ExitThread" },
    { "RtlLeaveCriticalSection", "KERNEL32.DLL", "LeaveCriticalSection" },
    { "RtlEnterCriticalSection", "KERNEL32.DLL", "EnterCriticalSection" },
    { "RtlInitializeCriticalSection", "KERNEL32.DLL", "InitializeCriticalSection" },
    { "RtlDeleteCriticalSection", "KERNEL32.DLL", "DeleteCriticalSection" },
    { "RtlSizeHeap", "KERNEL32.DLL", "HeapSize" },
    { "RtlReAllocateHeap", "KERNEL32.DLL", "HeapReAlloc" },
    { "RtlAllocateHeap", "KERNEL32.DLL", "HeapAlloc" },
    { "NtdllDefWindowProc_A", "USER32.DLL", "DefWindowProcA" },
    { "CoUninitialize", "OLE32.DLL", "CoUninitialize" },
    { "CoFreeUnusedLibraries", "OLE32.DLL", "CoFreeUnusedLibraries" },
    { "CoTaskMemFree", "OLE32.DLL", "CoTaskMemFree" },
    { "CoTaskMemAlloc", "OLE32.DLL", "CoTaskMemAlloc" },
    { "CoCreateInstance", "OLE32.DLL", "CoCreateInstance" },
};

char* FindModuleNameByAddress(DWORD_PTR address) {
    HMODULE module = FindModuleByAddress(address);
    if (module == NULL)
        return NULL;

    char path[MAX_PATH], *p;
    GetModuleFileNameA(module, path, MAX_PATH);
    for (p = path; *p; p++)
        *p = toupper(*p);
    p = path + strlen(path);
    while (p != path && p[-1] != '/' && p[-1] != '\\')
        p--;

    const char *fn = FindNameByAddress(address);

    if (strcmp(p, "NTDLL.DLL") == 0 || strcmp(p, "COMBASE.DLL") == 0) {
        for (int i = 0; i < sizeof(forwarders) / sizeof(forwarders[0]); i++) {
            if (strcmp(fn, forwarders[i][0]) == 0) {
                p = (char *)forwarders[i][1];
                fn = (char *)forwarders[i][2];
            }
        }
    }

    char *ret = (char *)calloc(1, strlen(p) + strlen(fn) + 2);
    memcpy(ret, p, strlen(p));
    memcpy(ret + strlen(p) + 1, fn, strlen(fn));
    return ret;
}

DWORD GetPageProtection(LPVOID address) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0) {
        return 0;
    }
    return mbi.Protect;
}

DWORD IsAddrReadable(LPVOID address) {
    int p = GetPageProtection(address);
    return p == 2 || p == 4 || p == 0x20 || p == 0x40;
}

void PatchMemory(DWORD target, const char *orig, const char *buf, DWORD size) {
    char err[100];
    DWORD    OldProtect;
    BYTE    *addr = (BYTE*)target;
    VirtualProtect((LPVOID)addr, size, PAGE_EXECUTE_READWRITE, &OldProtect);
    if (orig && memcmp(addr, orig, size)) {
        sprintf(err, "PatchMemory error %08X, %02X, %02X", target, *addr, *orig);
        MessageBoxA(NULL, err, "failed", 0);
        exit(EXIT_FAILURE);
    }
    memcpy(addr, buf, size);
    VirtualProtect((LPVOID)addr, size, OldProtect, &OldProtect);
}

DWORD FindInstruction(DWORD addr, char *inst, size_t len) {
    DWORD offset = 0;
    while (memcmp((BYTE *)addr + offset, inst, len)) {
        offset += LDE((BYTE *)addr + offset, 0);
    }
    return addr + offset;
}

LPVOID SetupHook(char *module, char *name, void *hook) {
    FARPROC proc = module ? GetProcAddress(GetModuleHandleA(module), name) : (FARPROC)name;
    if (!proc)
        MessageBoxA(NULL, name, "Error", 0);

    void *trampo = VirtualAlloc(0, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memset(trampo, 0x90, 0x1000);
    int len = 0;
    while (len < 5)
        len += LDE((BYTE*)proc + len, 0);
    memcpy(trampo, proc, len);
    *(BYTE *)((BYTE*)trampo + len) = 0xE9;
    *(DWORD *)((BYTE*)trampo + len + 1) = (BYTE*)proc - (BYTE*)trampo - 5;

    char buf[5];
    *(BYTE *)(buf) = 0xE9;
    *(DWORD*)(buf + 1) = (BYTE*)hook - (BYTE*)proc - 5;
    PatchMemory((DWORD)proc, NULL, buf, 5);
    return trampo;
}
