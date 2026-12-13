#include <stdio.h>
#include <windows.h>

char* FindModuleNameByAddress(DWORD_PTR address);
DWORD IsAddrReadable(LPVOID address);
void PatchMemory(DWORD target, const char *orig, const char *buf, DWORD size);
DWORD FindInstruction(DWORD addr, char *inst, size_t len);
LPVOID SetupHook(char *module, char *name, void *func);
void Dump();

void PrintChange(DWORD addr, BYTE *orig, BYTE *ptr, size_t size, FILE *fp) {
        fprintf(fp, "%08X | ", addr);
        for (DWORD i = 0; i < size; i++) {
            fprintf(fp, "%02X ", orig[i]);
        }
        fprintf(fp, memcmp(orig, ptr, size) ? " ==> " : " === ");
        for (DWORD i = 0; i < size; i++) {
            fprintf(fp, "%02X ", ptr[i]);
        }
        fprintf(fp, "\n");
}

void FixStolenBytes(void) {
    DWORD addrs[] = {
        0x402348, 0x402637, 0x4026D6, 0x4D15B3, 0x4D178C, 0x4D19CD, 0x4D1B70, 0x4D2102,
        0x53ED49, 0x53EF52, 0x5408A0,
    };

    /*
    6673CF5A | E8 11000000              | call ~df394b.6673CF70                  |
    6673CF5F | 66:B8 0100               | mov ax,1                               |
    6673CF63 | 5E                       | pop esi                                |
    6673CF64 | 83C4 30                  | add esp,30                             |
    6673CF67 | C2 0400                  | ret 4                                  |
        
        ||
        \/

    6673CF5A    83C4 7C                 ADD ESP,7C
    6673CF5D    C3                      RET
    */
    PatchMemory(0x6673CF5A, "\xE8\x11\x00\x00", "\x83\xC4\x7C\xC3", 4);

    FILE *fp = fopen("debug_msg_stolen_bytes.txt", "w");
    BYTE backup[16];
    for (DWORD i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++) {
        DWORD addr = addrs[i];
        memcpy(backup, (BYTE *)addr, sizeof(backup));

        __asm {
                pushad
                jmp     end
            go:
                push    addr
                ret
            end:
                call    go
                popad
        }

        PrintChange(addr, backup, (BYTE *)addr, 16, fp);
    }
    fclose(fp);
}

DWORD CheckNextBytes(BYTE *p) {
    if ((INT)p == 0x404CEE) return 1;
    if ((INT)p == 0x53BE2E) return 1;
    while (*p == 0xCC)
        p++;
    if (*p == 0x90) {
        // It is padding after function end
        return 0;
    } else if (((int)p & 0xF) == 0) {
        while (*--p == 0xCC)
            ;
        if (p[0] == 0xC3 || p[-2] == 0xC2)
            return 0;
    }
    return 1;
}

void FixNanomites(void) {
    FILE *fp = NULL;
    DWORD imagebase = (DWORD)GetModuleHandle(NULL);
    IMAGE_DOS_HEADER *idh = (IMAGE_DOS_HEADER *)imagebase;
    IMAGE_NT_HEADERS *inh = (IMAGE_NT_HEADERS *)((BYTE*)imagebase + idh->e_lfanew);
    IMAGE_SECTION_HEADER *ishTxt = (IMAGE_SECTION_HEADER*)((BYTE*)inh + sizeof (IMAGE_NT_HEADERS));
    DWORD txtVa = imagebase + ishTxt->VirtualAddress;
    DWORD txtSize = ishTxt->Misc.VirtualSize;
    BYTE backup[16];
    DWORD start = 0;
	DWORD specialTest = 0;

#if 0
    specialTest = 1;
    fp = fopen("debug_msg_nanomites.txt", "r");
    if (fp) {
        DWORD lastAddr = 0;
        fseek(fp, -114, SEEK_END);
        fscanf(fp, "%08X", &lastAddr);
        fclose(fp);
        start = lastAddr - txtVa + 1;
    }
#endif

    fp = fopen("debug_msg_nanomites.txt", start == 0 ? "w" : "a");
    for (DWORD i = start; i < txtSize; i++) {
        BYTE *ptr = (BYTE *)(txtVa + i);
        if (*ptr != 0xCC || (!specialTest && (ptr[1] != 0xCC || !CheckNextBytes(ptr))))
            continue;

        /* Maybe Nanomites */
        memcpy(backup, ptr, sizeof(backup));
        HANDLE hThread = CreateThread(NULL, 100, (LPTHREAD_START_ROUTINE)ptr, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (hThread == NULL) {
            char buf_error[40];
            sprintf(buf_error, "CreateThread failed : %X", GetLastError());
            MessageBoxA(NULL, buf_error, "failed", 0);
            exit(EXIT_FAILURE);
        }
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);

        PrintChange(txtVa + i, backup, ptr, 16, fp);
        if (specialTest) {
            fclose(fp);
            exit(0);
        }
    }
    fclose(fp);
}

DWORD ResolveApiCall(DWORD addr, DWORD op) {
    DWORD solve_addr;

    __asm {
            pushad
            jmp     end
        go:
            cmp     op, 0x25
            jnz     dont_set_jmp
            push    0xDEADBEEF
        dont_set_jmp:
            push    addr
            ret

        end:
            call    go
            mov     [esp + 0x1C], eax
            popad
            mov     solve_addr, eax
    }
}

struct _api {
    char dll[100];
    char fn[100];
    DWORD addr;
} apis[10000], apiCalls[10000];
size_t apiNum = 0;
size_t apiCallNum = 0;

void AddApi(DWORD addr, const char *dll, const char *fn) {
    strcpy(apis[apiNum].dll, dll);
    strcpy(apis[apiNum].fn, fn);
    apis[apiNum].addr = addr;
	apiNum++;
}

void AddApiCall(DWORD addr, const char *dll, const char *fn) {
    strcpy(apiCalls[apiCallNum].dll, dll);
    strcpy(apiCalls[apiCallNum].fn, fn);
    apiCalls[apiCallNum].addr = addr;
	apiCallNum++;
}

void FixApiCall(void) {
    /*
    6678D644 | E8 96FBFFFF              | call ~df394b.6678D1DF                  |
    6678D649 | 59                       | pop ecx                                |
    6678D64A | 59                       | pop ecx                                |
    6678D64B | 8945 F4                  | mov dword ptr ss:[ebp-C],eax           |
    6678D64E | 8B45 E0                  | mov eax,dword ptr ss:[ebp-20]          |
        ||
        \/

    6678D649    81 C4 84 00 00 00   ADD ESP,84
    6678D64F    C3                  RET
    */
    PatchMemory(0x6678D649, "\x59\x59\x89\x45\xF4\x8B\x45\xE0", "\x81\xC4\x84\x00\x00\x00\xC3\x90", 8);

    /*
    6678D3CC | 6A FF                    | push FFFFFFFF                          |
    6678D3CE | FF35 28037F66            | push dword ptr ds:[667F0328]           |
    6678D3D4 | FF15 90407966            | call dword ptr ds:[<WaitForSingleObjec |
    */
    PatchMemory(0x6678D3CC,
            "\x6A\xFF\xFF\x35\x28\x03\x7F\x66\xFF\x15\x90\x40\x79\x66",
            "\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90", 14);

    DWORD imagebase = (DWORD)GetModuleHandle(NULL);
    IMAGE_DOS_HEADER *idh = (IMAGE_DOS_HEADER *)imagebase;
    IMAGE_NT_HEADERS *inh = (IMAGE_NT_HEADERS *)((BYTE*)imagebase + idh->e_lfanew);
    IMAGE_SECTION_HEADER *ishTxt = (IMAGE_SECTION_HEADER *)((BYTE*)inh + sizeof(IMAGE_NT_HEADERS));
    IMAGE_SECTION_HEADER *ishRdata = (IMAGE_SECTION_HEADER *)((BYTE*)inh + sizeof(IMAGE_NT_HEADERS) + sizeof(IMAGE_SECTION_HEADER));
    DWORD txtVa = imagebase + ishTxt->VirtualAddress;
    DWORD rdataVa = imagebase + ishRdata->VirtualAddress;
    DWORD rdataEnd = rdataVa + ishRdata->Misc.VirtualSize;

    FILE *fp = fopen("debug_msg_import.txt", "w");

    for (DWORD i = 0x60C000; i < 0x60C3F0; i += 4) {
        if (*(DWORD *)i == 0)
            continue;

        BYTE *p_val = (BYTE*)(*(DWORD*)i);
        DWORD solve_addr = (DWORD)p_val;
        if (p_val[0] == 0x68 && p_val[5] == 0x9C && p_val[6] == 0x60) {
            // some random free-to-use place
            PatchMemory(0x6678DDDD, NULL, "\xFF\x25", 2);
            PatchMemory(0x6678DDDD + 2, NULL, (char *)&i, 4);
            solve_addr = ResolveApiCall(0x6678DDDD, 0x25);
        }

        char *s = FindModuleNameByAddress(solve_addr);
        AddApi(i, s, s + strlen(s) + 1);
        fprintf(fp, "%08X %s %s\n", i, s, s + strlen(s) + 1);
    }

    for (DWORD i = 0; i < ishTxt->Misc.VirtualSize; i++) {
        DWORD solve_addr = 0;
        DWORD addr = txtVa + i;
        BYTE *ptr = (BYTE*)(txtVa + i);
        DWORD val = ptr[5] << 0x18 | ptr[4] << 0x10 | ptr[3] << 0x8 | ptr[2];
        if (ptr[0] == 0xFF && (ptr[1] == 0x15 || ptr[1] == 0x25) && val >= rdataVa && val < rdataEnd) {
            /* CALL DWORD PTR OR JMP DWORD PTR */
            BYTE *p_val = (BYTE*)(*(DWORD*)val);
            if (p_val[0] == 0x68 && p_val[5] == 0x9C && p_val[6] == 0x60) {
                solve_addr = ResolveApiCall(addr, ptr[1]);
            }
        } else if (ptr[0] == 0xE9) {
            /* JMP Stxt774 */
            val = (ptr[4] << 0x18 | ptr[3] << 0x10 | ptr[2] << 0x8 | ptr[1]) + (DWORD)ptr + 5;
            if (val >= 0x9D0000 && val < 0x9D3000) {
                solve_addr = ResolveApiCall(addr, 0);
            }
        }

        if (solve_addr) {
            char *s = FindModuleNameByAddress(solve_addr);
            AddApiCall(addr, s, s + strlen(s) + 1);
            fprintf(fp, "obfuscated: %08X %s %s\n", addr, s, s + strlen(s) + 1);
        }
    }

    fclose(fp);
}

DWORD AlignUp(DWORD size, DWORD align) {
    return (size + align - 1) / align * align;
}

DWORD VaToRva(DWORD va) {
    return va - (DWORD)GetModuleHandleA(NULL);
}

DWORD RvaToRaw(DWORD rva) {
    BYTE *base = (BYTE *)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)(base);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);

    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER *s = sec + i;
        if (rva >= s->VirtualAddress && rva < s->VirtualAddress + s->Misc.VirtualSize)
            return rva - s->VirtualAddress + s->PointerToRawData;
    }
    return 0;
}

void Dump() {
    BYTE *base = (BYTE *)GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER      *dos = (IMAGE_DOS_HEADER *)(base);
    IMAGE_NT_HEADERS      *nt  = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_OPTIONAL_HEADER *oh  = &nt->OptionalHeader;
    IMAGE_SECTION_HEADER  *sec = IMAGE_FIRST_SECTION(nt);

    // ignore the last two sections
    WORD sections = nt->FileHeader.NumberOfSections - 2;

    // get file size
    DWORD fileSize = oh->SizeOfHeaders;
    DWORD vaSize = 0;
    for (WORD i = 0; i < sections; ++i) {
        IMAGE_SECTION_HEADER *s = sec + i;
        if (s->PointerToRawData == 0 || s->SizeOfRawData == 0)
            continue;
        if (s->PointerToRawData + s->SizeOfRawData > fileSize)
            fileSize = s->PointerToRawData + s->SizeOfRawData;
        if (s->VirtualAddress + s->Misc.VirtualSize > vaSize)
            vaSize = s->VirtualAddress + s->Misc.VirtualSize;
    }

    // add space for import table section
    char *lastDll = NULL, *lastFn = NULL;
    size_t idtSize = 0;
    size_t iatSize = 0;
    size_t strSize = 0;

    FILE *fp = fopen("debug_msg.txt", "w");
    for (DWORD i = 0; i < apiNum; i++) {
        struct _api *api = apis + i;
        if (!lastDll || strcmp(api->dll, lastDll)) {
            strSize += AlignUp(strlen(api->dll) + 1, 2);
            idtSize += 20;
            iatSize += 4; // 4 bytes for zeros
            lastDll = api->dll;
            lastFn = NULL;
            fprintf(fp, "%s\n", api->dll);
        }
        strSize += AlignUp(strlen(api->fn) + 1, 2) + 2;
        iatSize += 4;
        lastFn = api->fn;
        fprintf(fp, "    %s %08X\n", api->fn, api->addr);
    }
    idtSize += 20; // ending
    fprintf(fp, "apiNum=%d idtSize=%d iatSize=%d strSize=%d\n", apiNum, idtSize, iatSize, strSize);

    DWORD idataSize = idtSize + iatSize + strSize;
    DWORD idataVa = AlignUp(vaSize, oh->SectionAlignment);
    DWORD sizeOfImage = idataVa + AlignUp(idataSize, oh->SectionAlignment);
    fileSize += AlignUp(idataSize, oh->FileAlignment);

    // copy header and existing sections
    BYTE *image = (BYTE *)calloc(1, fileSize);
    memcpy(image, base, oh->SizeOfHeaders);
    for (WORD i = 0; i < sections; ++i) {
        IMAGE_SECTION_HEADER *s = sec + i;
        if (s->PointerToRawData == 0 || s->SizeOfRawData == 0)
            continue;
        size_t len = s->SizeOfRawData;
        if (s->Misc.VirtualSize != 0 && s->Misc.VirtualSize < len)
            len = s->Misc.VirtualSize;
        memcpy(image + s->PointerToRawData, base + s->VirtualAddress, len);
    }
    memset(image + 0xF00, 0, 0x100);

    nt = (IMAGE_NT_HEADERS*)(image + dos->e_lfanew);
    oh  = &nt->OptionalHeader;
    sec = IMAGE_FIRST_SECTION(nt) + sections;

    nt->FileHeader.NumberOfSections = sections + 1;
    oh->SizeOfImage = sizeOfImage;
    oh->ImageBase = (ULONG_PTR)base;
    oh->CheckSum = 0;
    oh->AddressOfEntryPoint = 0x1F6FE4;

    // remove the last two sections and add an .idata section
    memset(sec, 0, sizeof(IMAGE_SECTION_HEADER) * 2);
    memcpy(sec->Name, ".idata", 6);
    sec->Misc.VirtualSize = AlignUp(idataSize, oh->SectionAlignment);
    sec->VirtualAddress = idataVa;
    sec->SizeOfRawData = AlignUp(idataSize, oh->FileAlignment);
    sec->PointerToRawData = fileSize - AlignUp(idataSize, oh->FileAlignment);
    sec->Characteristics = 0x40000040;

    // keep IAT at the original position (.rdata), put IDT/ILT in .idata
    IMAGE_SECTION_HEADER *isec = IMAGE_FIRST_SECTION(nt) + 1;
    BYTE *rdata = image + isec->PointerToRawData;
    DWORD rdataVa = isec->VirtualAddress;
    DWORD rdataSize = isec->Misc.VirtualSize;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress = rdataVa;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size = iatSize;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = idataVa;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = idtSize;

    fprintf(fp, "VirtualAddress=%08X PointerToRawData=%08X\n", sec->VirtualAddress, sec->PointerToRawData);

    // build IDT/ILT/IAT
    BYTE *idata = image + sec->PointerToRawData;
    DWORD *iat = (DWORD *)(rdata);  // .rdata
    DWORD *idt = (DWORD *)(idata);  // .idata
    DWORD *ilt = (DWORD *)(idata + idtSize);
    DWORD *currIat = iat;
    BYTE *strings = idata + iatSize + idtSize;
    lastDll = NULL;

    for (DWORD i = 0; i < apiNum; i++) {
        struct _api *api = apis + i;

        if (!lastDll || strcmp(api->dll, lastDll)) {
            if (lastDll != NULL) {
                iat++;
                ilt++;
            }

            // fill IDT entry
            idt[0] = idataVa + ((BYTE *)ilt - idata);
            idt[3] = idataVa + ((BYTE *)strings - idata);
            idt[4] = rdataVa + ((BYTE *)iat - rdata);
            idt += 5;

            // fill dll name string
            memcpy(strings, api->dll, strlen(api->dll));
            strings += AlignUp(strlen(api->dll) + 1, 2);

            lastDll = api->dll;
        }

        // fill ILT/IAT entry
        *ilt = *iat = idataVa + (strings - idata);
        currIat = iat;

        // fill function name string
        memcpy(strings + 2, api->fn, strlen(api->fn));
        strings += 2 + AlignUp(strlen(api->fn) + 1, 2);

        iat++;
        ilt++;
    }

    // fix obfuscated instructions
    for (DWORD i = 0; i < apiCallNum; i++) {
        struct _api *api = apiCalls + i;

        DWORD addr = api->addr;
        DWORD rawPos = RvaToRaw(VaToRva(addr));
        BYTE opcode = image[rawPos];
        if (opcode == 0xE9)
            *(WORD *)(image + rawPos) = 0x15FF;

        for (DWORD j = 0; j < apiNum; j++) {
//            fprintf(fp, "Fix %s %s %s %s", apiCalls[i].dll, apis[j].dll, apiCalls[i].fn, apis[j].fn);
            if (strcmp(apiCalls[i].dll, apis[j].dll) == 0 && strcmp(apiCalls[i].fn, apis[j].fn) == 0) {
                *(DWORD *)(image + rawPos + 2) = apis[j].addr;
                fprintf(fp, "Fix %08X: %08X\n", addr, apis[j].addr);
                break;
            }
        }
    }

    fclose(fp);

    HANDLE h = CreateFileA("dump.exe", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0;
    WriteFile(h, image, fileSize, &written, NULL);
    CloseHandle(h);
}

typedef BOOL (__stdcall *GetVersionExAFunc)(LPOSVERSIONINFO lpVersionInfo);
GetVersionExAFunc Resume_GetVersionExA = NULL;

BOOL __stdcall Hook_GetVersionExA(LPOSVERSIONINFO lpVersionInfo) {
    DWORD return_addr;

    __asm {
        mov eax, [ebp + 4]
        mov return_addr, eax
    }
    /*
    005F7004 | FF15 D4C06000            | call dword ptr ds:[<&GetVersionExA>]    |
    005F700A | 8B4E 10                  | mov ecx,dword ptr ds:[esi+10]           |
    */
    if (return_addr == 0x005F700A) {
        FixNanomites();
        FixApiCall();
        FixStolenBytes();
        Dump();
        MessageBoxA(NULL, "Done", "Done", 0);
        exit(0);
    }
    return Resume_GetVersionExA(lpVersionInfo);
}

char dllName[0x8000];

typedef BOOL (__stdcall *CreateProcessAFunc)(LPCSTR lpApplicationName,
                                        LPSTR lpCommandLine,
                                        LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                        LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                        BOOL bInheritHandles,
                                        DWORD dwCreationFlags,
                                        LPVOID lpEnvironment,
                                        LPCSTR lpCurrentDirectory,
                                        LPSTARTUPINFOA lpStartupInfo,
                                        LPPROCESS_INFORMATION lpProcessInformation);
CreateProcessAFunc Resume_CreateProcessA = NULL;

BOOL __stdcall Hook_CreateProcessA(LPCSTR lpApplicationName,
                                        LPSTR lpCommandLine,
                                        LPSECURITY_ATTRIBUTES lpProcessAttributes,
                                        LPSECURITY_ATTRIBUTES lpThreadAttributes,
                                        BOOL bInheritHandles,
                                        DWORD dwCreationFlags,
                                        LPVOID lpEnvironment,
                                        LPCSTR lpCurrentDirectory,
                                        LPSTARTUPINFOA lpStartupInfo,
                                        LPPROCESS_INFORMATION lpProcessInformation) {
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    /* Change Creation flag to CREATE_SUSPENDED */
    BOOL result = Resume_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes, 
                    lpThreadAttributes, bInheritHandles, CREATE_SUSPENDED,
                    lpEnvironment, lpCurrentDirectory, lpStartupInfo, 
                    lpProcessInformation);
    LPVOID addr = VirtualAllocEx(lpProcessInformation->hProcess, 0, strlen(dllName) + 1, 
                    MEM_COMMIT, PAGE_READWRITE);
    WriteProcessMemory(lpProcessInformation->hProcess, addr, (void*)dllName, strlen(dllName) + 1, NULL);
    HANDLE hThread = CreateRemoteThread(lpProcessInformation->hProcess, NULL, 0,
                    (LPTHREAD_START_ROUTINE)GetProcAddress(hKernel32, "LoadLibraryA"),
                    addr, 0, NULL);
    WaitForSingleObject(hThread, INFINITE);
    ResumeThread(lpProcessInformation->hThread);
    CloseHandle(hThread);
    return result;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    DisableThreadLibraryCalls(GetModuleHandleA("inject_dll1.dll"));

    DWORD len = GetModuleFileNameA(hinstDLL, dllName, sizeof(dllName));
    if (len == 0 || len >= sizeof(dllName))
        exit(EXIT_FAILURE);
    dllName[strlen(dllName) - 5] = '2';

    Resume_GetVersionExA = (GetVersionExAFunc)
            SetupHook("kernel32.dll", "GetVersionExA", &Hook_GetVersionExA);

    Resume_CreateProcessA = (CreateProcessAFunc)
            SetupHook("kernel32.dll", "CreateProcessA", &Hook_CreateProcessA);

    return TRUE;
}
