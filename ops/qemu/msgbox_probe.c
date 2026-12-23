#include <windows.h>

int main(void)
{
    static const char text[] = "message box closed\r\n";
    DWORD written;
    HANDLE file;

    MessageBoxA(NULL, "Close me", "msgbox_probe", MB_OK);
    file = CreateFileA("C:\\Panda\\msgbox_done.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_FLAG_WRITE_THROUGH, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    WriteFile(file, text, sizeof(text) - 1, &written, NULL);
    FlushFileBuffers(file);
    CloseHandle(file);
    return 0;
}
