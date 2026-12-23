#include <windows.h>

/* dismiss_test.sh looks for this section in the trace: it runs only once the box is closed. */
__attribute__((section(".closed"), noinline)) static int box_closed(void)
{
    Sleep(1);
    return 0;
}

int main(void)
{
    MessageBoxA(NULL, "Close me", "msgbox_probe", MB_OK);
    return box_closed();
}
