#include <stdio.h>
#include <windows.h>

int main(void)
{
    int answer = MessageBoxA(NULL, "Close me", "msgbox_probe", MB_OK);
    FILE *file = fopen("C:\\Panda\\msgbox_done.txt", "w");
    if (!file) return 1;
    fprintf(file, "closed %d\n", answer);
    fclose(file);
    return 0;
}
