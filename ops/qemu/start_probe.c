#include <stdio.h>
#include <windows.h>

/* Runs in the guest as SAMPLE.EXE. For each TESTS\NNNN.BIN on the delivery CD it asks Windows to
 * create the process suspended, notes the error code and ends it, so no code of the file runs.
 * The answer leaves the guest through the trace: each byte is one call into .answer (start_test.py). */
__asm__(".section .answer,\"xr\"\n"
        ".balign 4096\n"
        ".globl _answer_table\n"
        "_answer_table:\n"
        ".rept 256\n"
        "ret\n"
        ".balign 16\n"
        ".endr\n"
        ".text\n");
extern const unsigned char answer_table[];

static void send_byte(unsigned int value)
{
    ((void (*)(void))(answer_table + 16 * (value & 255)))();
}

static void answer(unsigned int index, DWORD code)
{
    unsigned char frame[7] = {0xa5, index & 255, index >> 8, code & 255, code >> 8 & 255,
                              code >> 16 & 255, code >> 24};
    unsigned int sum = 0, i;

    for (i = 0; i < sizeof(frame); i++) {
        send_byte(frame[i]);
        sum += frame[i];
    }
    send_byte(sum);
}

static DWORD try_start(const char *source, const char *path)
{
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    DWORD code = 0;

    if (!CopyFileA(source, path, FALSE)) return 0x20000000u | GetLastError();
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    if (CreateProcessA(path, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &startup, &process)) {
        TerminateProcess(process.hProcess, 0);
        WaitForSingleObject(process.hProcess, 10000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    } else {
        code = GetLastError();
        if (code == 0) code = 0x20000000u;
    }
    DeleteFileA(path);
    return code;
}

int main(void)
{
    char source[32], path[32];
    char letter;
    unsigned int index;

    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);
    for (letter = 'D'; letter <= 'K'; letter++) {
        snprintf(source, sizeof(source), "%c:\\", letter);
        if (GetDriveTypeA(source) != DRIVE_CDROM) continue;
        for (index = 0; index < 0xffff; index++) {
            snprintf(source, sizeof(source), "%c:\\TESTS\\%04u.BIN", letter, index);
            if (GetFileAttributesA(source) == INVALID_FILE_ATTRIBUTES) break;
            snprintf(path, sizeof(path), "C:\\Panda\\t%04u.exe", index);
            answer(index, try_start(source, path));
        }
        if (index) break;
    }
    answer(0xffff, 0);
    return 0;
}
