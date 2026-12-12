/* Read a line from the terminal without echo. Portable down to Windows 2000. */
#pragma once
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#include <conio.h>
static int read_passphrase(const char *prompt, char *buf, size_t n) {
    const char *env = getenv("RT2570_PSK");
    if (env) { strncpy(buf, env, n - 1); buf[n-1] = 0; return 0; }
    size_t i = 0; int ch;
    fputs(prompt, stderr);
    while ((ch = _getch()) != '\r' && ch != '\n' && ch != EOF) {
        if (ch == '\b') { if (i) i--; continue; }
        if (i + 1 < n) buf[i++] = (char)ch;
    }
    buf[i] = 0; fputc('\n', stderr); return 0;
}
#else
#include <termios.h>
#include <unistd.h>
static int read_passphrase(const char *prompt, char *buf, size_t n) {
    const char *env = getenv("RT2570_PSK");
    if (env) { strncpy(buf, env, n - 1); buf[n-1] = 0; unsetenv("RT2570_PSK"); return 0; }  /* not inherited by commands we run */
    struct termios old, quiet; int tty = isatty(0) && tcgetattr(0, &old) == 0;
    fputs(prompt, stderr);
    if (tty) { quiet = old; quiet.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(0, TCSANOW, &quiet); }
    if (!fgets(buf, (int)n, stdin)) buf[0] = 0;
    if (tty) { tcsetattr(0, TCSANOW, &old); fputc('\n', stderr); }
    buf[strcspn(buf, "\r\n")] = 0; return 0;
}
#endif
