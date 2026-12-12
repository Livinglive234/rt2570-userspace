/* RT2570 Wi-Fi — Windows notification-area (tray) app for rt2570d.
 * Plain Win32 + Winsock, no resources or common controls, so it runs on Windows 2000
 * and later. Talks to the daemon on 127.0.0.1:47570 (protocol in src/daemon.c). The macOS and
 * Linux daemon now uses a Unix socket instead; the Windows port will need TCP (or a named pipe)
 * with its own administrator check.
 * Build (MinGW): see CMakeLists.txt, or
 *   i686-w64-mingw32-gcc -O2 -municode -mwindows -o rt2570tray.exe tray.c -lws2_32
 */
#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0500
#define WINVER 0x0500
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CTL_PORT 47570
#define WM_TRAY      (WM_APP + 1)
#define WM_STATUS    (WM_APP + 2)   /* lParam = status* (freed by receiver) */
#define WM_SCANNED   (WM_APP + 3)   /* lParam = scanres* */
#define WM_CMDDONE   (WM_APP + 4)   /* lParam = wchar_t* error or NULL */

#define ID_DISCONNECT 100
#define ID_SCAN       101
#define ID_WINDOW     102
#define ID_START      103
#define ID_STOP       104
#define ID_EXIT       105
#define ID_OPT0       110           /* + index into opts[] */
#define ID_RATE0      200           /* + index into rates[] */
#define ID_NET0       300           /* + index into nets */
#define ID_LIST       400
#define ID_JOIN       401

typedef struct { char ssid[33]; int signal, ch, secure; } net;
typedef struct { int ok; char state[16], ssid[33], ip[32], mac[24], bssid[24], iface[32], mode[8], error[128];
                 int signal, ch, rate, secure, opt[3], retry; unsigned long rx, tx; } status;
typedef struct { int n; net nets[64]; } scanres;

static HINSTANCE hinst;
static HWND hwnd_main, hwnd_win, hwnd_list, hwnd_info;
static NOTIFYICONDATAW nid;
static status st;
static scanres nets;
static volatile LONG scanning;
static const int rates[] = {0, 2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108};
static const char *opts[] = {"adaptive", "shortpre", "hwcrypt"};
static const wchar_t *opt_titles[] = {L"Adjust Rate from Retries", L"Short Preamble", L"Hardware Encryption"};

/* ---------- control client ---------- */

/* Sends one request line, fills out (NUL-terminated) with the reply. 0 = OK. */
static int request(const char *line, char *out, int outsz, int timeout_ms) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return -1;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof timeout_ms);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout_ms, sizeof timeout_ms);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(CTL_PORT); a.sin_addr.s_addr = inet_addr("127.0.0.1");
    int n = 0;
    if (connect(s, (struct sockaddr *)&a, sizeof a) == 0 && send(s, line, (int)strlen(line), 0) == (int)strlen(line)) {
        int r;
        while (n < outsz - 1 && (r = recv(s, out + n, outsz - 1 - n, 0)) > 0) {
            n += r; out[n] = 0;
            if (n >= 4 && !strcmp(out + n - 4, "END\n")) break;
        }
    }
    closesocket(s);
    out[n] = 0;
    return n > 0 ? 0 : -1;
}

/* Splits the next line of *p into at most max tab-separated fields (in place). */
static int next_line(char **p, char **f, int max) {
    if (!**p) return 0;
    char *e = strchr(*p, '\n'); if (e) *e = 0;
    int n = 0; char *c = *p;
    f[n++] = c;
    while (n < max && (c = strchr(c, '\t'))) { *c++ = 0; f[n++] = c; }
    *p = e ? e + 1 : *p + strlen(*p);
    return n;
}

static void cpy(char *d, int n, const char *s) { strncpy(d, s, n - 1); d[n - 1] = 0; }

static void get_status(status *o) {
    static char buf[4096]; char *p = buf, *f[3];
    memset(o, 0, sizeof *o);
    if (request("STATUS\n", buf, sizeof buf, 2000)) return;
    o->ok = 1;
    int n;
    while ((n = next_line(&p, f, 2)) > 0) {
        const char *v = n > 1 ? f[1] : "";
        if (!strcmp(f[0], "state")) cpy(o->state, sizeof o->state, v);
        else if (!strcmp(f[0], "ssid")) cpy(o->ssid, sizeof o->ssid, v);
        else if (!strcmp(f[0], "ip")) cpy(o->ip, sizeof o->ip, v);
        else if (!strcmp(f[0], "mac")) cpy(o->mac, sizeof o->mac, v);
        else if (!strcmp(f[0], "bssid")) cpy(o->bssid, sizeof o->bssid, v);
        else if (!strcmp(f[0], "iface")) cpy(o->iface, sizeof o->iface, v);
        else if (!strcmp(f[0], "rate_mode")) cpy(o->mode, sizeof o->mode, v);
        else if (!strcmp(f[0], "error")) cpy(o->error, sizeof o->error, v);
        else if (!strcmp(f[0], "signal")) o->signal = atoi(v);
        else if (!strcmp(f[0], "channel")) o->ch = atoi(v);
        else if (!strcmp(f[0], "rate")) o->rate = atoi(v);
        else if (!strcmp(f[0], "secure")) o->secure = atoi(v);
        else if (!strcmp(f[0], "rx_frames")) o->rx = strtoul(v, NULL, 10);
        else if (!strcmp(f[0], "tx_frames")) o->tx = strtoul(v, NULL, 10);
        else if (!strcmp(f[0], "tx_retry_pct")) o->retry = atoi(v);
        else if (!strncmp(f[0], "opt_", 4))
            for (int i = 0; i < 3; i++) if (!strcmp(f[0] + 4, opts[i])) o->opt[i] = atoi(v);
    }
}

static DWORD WINAPI status_thread(LPVOID arg) {
    (void)arg;
    for (;;) {
        status *s = (status *)malloc(sizeof *s);
        get_status(s);
        PostMessageW(hwnd_main, WM_STATUS, 0, (LPARAM)s);
        Sleep(2000);
    }
}

static DWORD WINAPI scan_thread(LPVOID arg) {
    (void)arg;
    static char buf[16384]; char *p = buf, *f[5];
    scanres *r = (scanres *)calloc(1, sizeof *r);
    if (request("SCAN\n", buf, sizeof buf, 8000) == 0) {
        while (r->n < 64 && next_line(&p, f, 5) == 5)
            if (!strcmp(f[0], "net")) {
                net *n = &r->nets[r->n++];
                n->signal = atoi(f[1]); n->ch = atoi(f[2]); n->secure = atoi(f[3]); cpy(n->ssid, sizeof n->ssid, f[4]);
            }
    }
    PostMessageW(hwnd_main, WM_SCANNED, 0, (LPARAM)r);
    return 0;
}

static void start_scan(void) {
    if (InterlockedExchange(&scanning, 1)) return;
    HANDLE h = CreateThread(NULL, 0, scan_thread, NULL, 0, NULL);
    if (h) CloseHandle(h); else scanning = 0;
}

/* Fire-and-forget command; reply error (if any) comes back as WM_CMDDONE. */
static DWORD WINAPI cmd_thread(LPVOID arg) {
    char *line = (char *)arg, buf[512];
    wchar_t *err = NULL;
    if (request(line, buf, sizeof buf, 5000)) err = _wcsdup(L"The driver (rt2570d) is not running.");
    else if (!strncmp(buf, "ERR\t", 4)) {
        char *e = strchr(buf + 4, '\n'); if (e) *e = 0;
        int n = MultiByteToWideChar(CP_UTF8, 0, buf + 4, -1, NULL, 0);
        err = (wchar_t *)malloc(n * sizeof(wchar_t)); MultiByteToWideChar(CP_UTF8, 0, buf + 4, -1, err, n);
    }
    SecureZeroMemory(line, strlen(line));       /* may hold a passphrase */
    free(line);
    PostMessageW(hwnd_main, WM_CMDDONE, 0, (LPARAM)err);
    return 0;
}

static void command(const char *line) {
    char *c = _strdup(line);
    HANDLE h = CreateThread(NULL, 0, cmd_thread, c, 0, NULL);
    if (h) CloseHandle(h); else free(c);
}

/* ---------- helpers ---------- */

static void utf8w(const char *s, wchar_t *w, int n) {
    if (!MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n)) MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
}
static void rate_text(int r, wchar_t *o, int n) {
    if (r == 11) _snwprintf(o, n, L"5.5 Mb/s"); else _snwprintf(o, n, L"%d Mb/s", r / 2);
    o[n - 1] = 0;
}
static int bars(int dbm) { return dbm >= -60 ? 3 : dbm >= -72 ? 2 : 1; }
static int connected(void) { return st.ok && !strcmp(st.state, "connected"); }

/* 16x16 tray icon: four signal bars, lit up to `level` (0-4); a red cross if no driver. */
static HICON make_icon(int level, int nodriver) {
    HDC dc = GetDC(NULL), mdc = CreateCompatibleDC(dc);
    HBITMAP color = CreateCompatibleBitmap(dc, 16, 16), mask = CreateBitmap(16, 16, 1, 1, NULL);
    HGDIOBJ old = SelectObject(mdc, color);
    RECT all = {0, 0, 16, 16};
    HBRUSH black = (HBRUSH)GetStockObject(BLACK_BRUSH);
    FillRect(mdc, &all, black);
    HBRUSH on = CreateSolidBrush(RGB(0, 120, 215)), off = CreateSolidBrush(RGB(160, 160, 160));
    for (int i = 0; i < 4; i++) {
        RECT r = {1 + i * 4, 13 - (i + 1) * 3, 1 + i * 4 + 3, 15};
        FillRect(mdc, &r, i < level ? on : off);
    }
    if (nodriver) {
        HPEN pen = CreatePen(PS_SOLID, 2, RGB(210, 30, 30)); HGDIOBJ op = SelectObject(mdc, pen);
        MoveToEx(mdc, 2, 2, NULL); LineTo(mdc, 14, 14); MoveToEx(mdc, 14, 2, NULL); LineTo(mdc, 2, 14);
        SelectObject(mdc, op); DeleteObject(pen);
    }
    /* mask: 0 = opaque where we drew (anything not black), 1 = transparent */
    SelectObject(mdc, mask);
    FillRect(mdc, &all, (HBRUSH)GetStockObject(WHITE_BRUSH));
    HBRUSH k = (HBRUSH)GetStockObject(BLACK_BRUSH);
    for (int i = 0; i < 4; i++) { RECT r = {1 + i * 4, 13 - (i + 1) * 3, 1 + i * 4 + 3, 15}; FillRect(mdc, &r, k); }
    if (nodriver) {
        HPEN pen = CreatePen(PS_SOLID, 2, RGB(0, 0, 0)); HGDIOBJ op = SelectObject(mdc, pen);
        MoveToEx(mdc, 2, 2, NULL); LineTo(mdc, 14, 14); MoveToEx(mdc, 14, 2, NULL); LineTo(mdc, 2, 14);
        SelectObject(mdc, op); DeleteObject(pen);
    }
    SelectObject(mdc, old);
    ICONINFO ii = {TRUE, 0, 0, mask, color};
    HICON ic = CreateIconIndirect(&ii);
    DeleteObject(color); DeleteObject(mask); DeleteObject(on); DeleteObject(off);
    DeleteDC(mdc); ReleaseDC(NULL, dc);
    return ic;
}

static void update_tray(void) {
    int level = connected() ? bars(st.signal) + 1 : 0;
    HICON ic = make_icon(level, !st.ok);
    wchar_t ss[40]; utf8w(st.ssid, ss, 40);
    if (!st.ok) _snwprintf(nid.szTip, 64, L"RT2570 Wi-Fi: driver not running");
    else if (connected()) _snwprintf(nid.szTip, 64, L"RT2570 Wi-Fi: %s (%d dBm)", ss, st.signal);
    else if (!strcmp(st.state, "connecting")) _snwprintf(nid.szTip, 64, L"RT2570 Wi-Fi: connecting to %s", ss);
    else _snwprintf(nid.szTip, 64, L"RT2570 Wi-Fi: not connected");
    nid.szTip[63] = 0;
    HICON prev = nid.hIcon;
    nid.hIcon = ic; nid.uFlags = NIF_ICON | NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &nid);
    if (prev) DestroyIcon(prev);
}

/* ---------- passphrase prompt (a small modal window, no dialog resources) ---------- */

static wchar_t pass_buf[80]; static int pass_done;
static LRESULT CALLBACK pass_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_COMMAND && (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL)) {
        if (LOWORD(w) == IDOK) GetDlgItemTextW(h, 10, pass_buf, 80);
        pass_done = LOWORD(w) == IDOK ? 1 : -1;
        DestroyWindow(h); return 0;
    }
    if (m == WM_CLOSE) { pass_done = -1; DestroyWindow(h); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static int ask_passphrase(const wchar_t *ssid, char *out, int outsz) {
    HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    wchar_t title[96]; _snwprintf(title, 96, L"Join \"%s\"", ssid); title[95] = 0;
    HWND h = CreateWindowExW(WS_EX_DLGMODALFRAME | WS_EX_TOPMOST, L"RT2570Pass", title,
                             WS_POPUP | WS_CAPTION | WS_SYSMENU, (sw - 320) / 2, (sh - 140) / 2, 320, 140,
                             hwnd_main, NULL, hinst, NULL);
    HWND c[4];
    c[0] = CreateWindowW(L"STATIC", L"WPA2 password (8-63 characters):", WS_CHILD | WS_VISIBLE, 12, 12, 290, 16, h, NULL, hinst, NULL);
    c[1] = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
                           12, 32, 290, 22, h, (HMENU)10, hinst, NULL);
    c[2] = CreateWindowW(L"BUTTON", L"Join", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 132, 66, 80, 24, h, (HMENU)IDOK, hinst, NULL);
    c[3] = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 222, 66, 80, 24, h, (HMENU)IDCANCEL, hinst, NULL);
    for (int i = 0; i < 4; i++) SendMessageW(c[i], WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(c[1], EM_LIMITTEXT, 63, 0);
    ShowWindow(h, SW_SHOW); SetForegroundWindow(h); SetFocus(c[1]);
    pass_done = 0;
    MSG msg;
    while (!pass_done && GetMessageW(&msg, NULL, 0, 0) > 0)
        if (!IsDialogMessageW(h, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    int ok = pass_done == 1;
    if (ok) ok = WideCharToMultiByte(CP_UTF8, 0, pass_buf, -1, out, outsz, NULL, NULL) > 0;
    SecureZeroMemory(pass_buf, sizeof pass_buf);
    return ok;
}

static void join(const char *ssid, int secure) {
    char pass[200] = "", line[300];
    wchar_t w[40]; utf8w(ssid, w, 40);
    for (;;) {
        if (!secure) break;
        if (!ask_passphrase(w, pass, sizeof pass)) return;
        size_t pl = strlen(pass);
        if (pl >= 8 && pl <= 63) break;
        MessageBoxW(hwnd_main, L"The password must be 8 to 63 characters.", L"RT2570 Wi-Fi", MB_ICONWARNING);
    }
    _snprintf(line, sizeof line, "CONNECT\t%s\t%s\n", ssid, pass); line[sizeof line - 1] = 0;
    command(line);
    SecureZeroMemory(pass, sizeof pass); SecureZeroMemory(line, sizeof line);
}

/* ---------- status window ---------- */

static void update_window(void) {
    if (!hwnd_win) return;
    wchar_t t[1024], ss[40], ip[32], mac[24], bss[24], ifc[32], er[128], rt[16];
    utf8w(st.ssid, ss, 40); utf8w(st.ip, ip, 32); utf8w(st.mac, mac, 24); utf8w(st.bssid, bss, 24);
    utf8w(st.iface, ifc, 32); utf8w(st.error, er, 128); rate_text(st.rate, rt, 16);
    if (!st.ok) _snwprintf(t, 1024, L"Driver not running.");
    else if (connected())
        _snwprintf(t, 1024, L"Connected to %s\r\nSignal %d dBm, channel %d, %s (%s)\r\nIP address %s on %s\r\n"
                   L"Adapter %s, access point %s\r\nFrames in %lu, out %lu; sends retried %d%%",
                   ss, st.signal, st.ch, rt, !strcmp(st.mode, "manual") ? L"fixed" : L"automatic",
                   ip[0] ? ip : L"(waiting for DHCP)", ifc, mac, bss, st.rx, st.tx, st.retry < 0 ? 0 : st.retry);
    else if (!strcmp(st.state, "connecting")) _snwprintf(t, 1024, L"Connecting to %s...\r\n%s", ss, er);
    else _snwprintf(t, 1024, L"Not connected. Pick a network and press Join.\r\nAdapter %s", mac);
    t[1023] = 0;
    SetWindowTextW(hwnd_info, t);
}

static void fill_list(void) {
    if (!hwnd_list) return;
    SendMessageW(hwnd_list, LB_RESETCONTENT, 0, 0);
    for (int i = 0; i < nets.n; i++) {
        wchar_t w[40], line[96]; utf8w(nets.nets[i].ssid, w, 40);
        _snwprintf(line, 96, L"%s\t%d dBm   ch %d   %s", w, nets.nets[i].signal, nets.nets[i].ch, nets.nets[i].secure ? L"WPA2" : L"Open");
        line[95] = 0;
        SendMessageW(hwnd_list, LB_ADDSTRING, 0, (LPARAM)line);
    }
}

static LRESULT CALLBACK win_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE: {
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        hwnd_info = CreateWindowW(L"STATIC", L"", WS_CHILD | WS_VISIBLE, 12, 12, 400, 80, h, NULL, hinst, NULL);
        hwnd_list = CreateWindowExW(WS_EX_CLIENTEDGE, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP |
                                    LBS_NOTIFY | LBS_USETABSTOPS | LBS_NOINTEGRALHEIGHT, 12, 100, 400, 200, h, (HMENU)ID_LIST, hinst, NULL);
        int tab = 110; SendMessageW(hwnd_list, LB_SETTABSTOPS, 1, (LPARAM)&tab);
        HWND b[3];
        b[0] = CreateWindowW(L"BUTTON", L"Scan", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 12, 310, 80, 24, h, (HMENU)ID_SCAN, hinst, NULL);
        b[1] = CreateWindowW(L"BUTTON", L"Disconnect", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 242, 310, 80, 24, h, (HMENU)ID_DISCONNECT, hinst, NULL);
        b[2] = CreateWindowW(L"BUTTON", L"Join", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 332, 310, 80, 24, h, (HMENU)ID_JOIN, hinst, NULL);
        SendMessageW(hwnd_info, WM_SETFONT, (WPARAM)font, TRUE); SendMessageW(hwnd_list, WM_SETFONT, (WPARAM)font, TRUE);
        for (int i = 0; i < 3; i++) SendMessageW(b[i], WM_SETFONT, (WPARAM)font, TRUE);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(w) == ID_JOIN || (LOWORD(w) == ID_LIST && HIWORD(w) == LBN_DBLCLK)) {
            int i = (int)SendMessageW(hwnd_list, LB_GETCURSEL, 0, 0);
            if (i >= 0 && i < nets.n) join(nets.nets[i].ssid, nets.nets[i].secure);
            return 0;
        }
        return SendMessageW(hwnd_main, WM_COMMAND, w, l);
    case WM_CLOSE: DestroyWindow(h); return 0;
    case WM_DESTROY: hwnd_win = hwnd_list = hwnd_info = NULL; return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void show_window(void) {
    if (!hwnd_win) {
        RECT r = {0, 0, 424, 346};
        AdjustWindowRect(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE);
        hwnd_win = CreateWindowW(L"RT2570Win", L"RT2570 Wi-Fi", WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                 CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top, NULL, NULL, hinst, NULL);
        fill_list(); update_window();
    }
    ShowWindow(hwnd_win, SW_SHOWNORMAL); SetForegroundWindow(hwnd_win);
    if (!connected()) start_scan();
}

/* ---------- tray menu ---------- */

static void tray_menu(void) {
    HMENU m = CreatePopupMenu();
    wchar_t t[128], ss[40]; utf8w(st.ssid, ss, 40);
    if (!st.ok) {
        AppendMenuW(m, MF_STRING | MF_GRAYED, 0, L"Driver not running");
        AppendMenuW(m, MF_SEPARATOR, 0, NULL);
        AppendMenuW(m, MF_STRING, ID_START, L"Start Driver");
    } else {
        if (connected()) _snwprintf(t, 128, L"Connected to %s (%d dBm)", ss, st.signal);
        else if (!strcmp(st.state, "connecting")) _snwprintf(t, 128, L"Connecting to %s...", ss);
        else _snwprintf(t, 128, L"Not connected");
        t[127] = 0;
        AppendMenuW(m, MF_STRING | MF_GRAYED, 0, t);
        AppendMenuW(m, MF_SEPARATOR, 0, NULL);
        if (nets.n == 0) AppendMenuW(m, MF_STRING | MF_GRAYED, 0, scanning ? L"Scanning..." : L"No networks found");
        for (int i = 0; i < nets.n && i < 20; i++) {
            wchar_t w[40], line[64]; utf8w(nets.nets[i].ssid, w, 40);
            _snwprintf(line, 64, L"%s%s", w, nets.nets[i].secure ? L"  (WPA2)" : L""); line[63] = 0;
            int cur = strcmp(st.state, "idle") && !strcmp(nets.nets[i].ssid, st.ssid);
            AppendMenuW(m, MF_STRING | (cur ? MF_CHECKED : 0), ID_NET0 + i, line);
        }
        if (!connected()) AppendMenuW(m, MF_STRING, ID_SCAN, L"Scan Again");
        AppendMenuW(m, MF_SEPARATOR, 0, NULL);
        if (strcmp(st.state, "idle")) AppendMenuW(m, MF_STRING, ID_DISCONNECT, L"Disconnect");
        HMENU rm = CreatePopupMenu();
        int cur = !strcmp(st.mode, "manual") ? st.rate : 0;
        for (int i = 0; i < (int)(sizeof rates / sizeof *rates); i++) {
            wchar_t rt[16]; if (rates[i]) rate_text(rates[i], rt, 16); else wcscpy(rt, L"Automatic");
            AppendMenuW(rm, MF_STRING | (rates[i] == cur ? MF_CHECKED : 0), ID_RATE0 + i, rt);
            if (!i) AppendMenuW(rm, MF_SEPARATOR, 0, NULL);
        }
        AppendMenuW(m, MF_POPUP, (UINT_PTR)rm, L"Data Rate");
        HMENU om = CreatePopupMenu();
        for (int i = 0; i < 3; i++) AppendMenuW(om, MF_STRING | (st.opt[i] ? MF_CHECKED : 0), ID_OPT0 + i, opt_titles[i]);
        AppendMenuW(om, MF_SEPARATOR, 0, NULL);
        AppendMenuW(om, MF_STRING | MF_GRAYED, 0, L"Experimental. Preamble/encryption reconnect.");
        AppendMenuW(m, MF_POPUP, (UINT_PTR)om, L"Speed Options");
        AppendMenuW(m, MF_STRING, ID_WINDOW, L"Status Window...");
        AppendMenuW(m, MF_SEPARATOR, 0, NULL);
        AppendMenuW(m, MF_STRING, ID_STOP, L"Stop Driver");
    }
    AppendMenuW(m, MF_STRING, ID_EXIT, L"Exit");
    SetMenuDefaultItem(m, st.ok ? ID_WINDOW : ID_START, FALSE);
    POINT p; GetCursorPos(&p);
    SetForegroundWindow(hwnd_main);                 /* so the menu closes when clicking elsewhere */
    TrackPopupMenu(m, TPM_RIGHTBUTTON, p.x, p.y, 0, hwnd_main, NULL);
    PostMessageW(hwnd_main, WM_NULL, 0, 0);
    DestroyMenu(m);
}

static void start_driver(void) {
    wchar_t path[MAX_PATH], *slash;
    GetModuleFileNameW(NULL, path, MAX_PATH);
    if ((slash = wcsrchr(path, L'\\'))) wcscpy(slash + 1, L"rt2570d.exe");
    /* "runas" asks for elevation on Vista+; on 2000/XP it simply runs (needs an admin account). */
    if ((INT_PTR)ShellExecuteW(NULL, L"runas", path, NULL, NULL, SW_SHOWMINNOACTIVE) <= 32 &&
        (INT_PTR)ShellExecuteW(NULL, L"open", path, NULL, NULL, SW_SHOWMINNOACTIVE) <= 32)
        MessageBoxW(NULL, L"Could not start rt2570d.exe (it should be next to this program).", L"RT2570 Wi-Fi", MB_ICONERROR);
}

static LRESULT CALLBACK main_proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    static UINT taskbar_created;
    switch (m) {
    case WM_CREATE: taskbar_created = RegisterWindowMessageW(L"TaskbarCreated"); return 0;
    case WM_TRAY:
        if (l == WM_RBUTTONUP || l == WM_LBUTTONUP) { if (!connected() && st.ok) start_scan(); tray_menu(); }
        else if (l == WM_LBUTTONDBLCLK) show_window();
        return 0;
    case WM_STATUS: {
        status *s = (status *)l;
        int was_idle = !st.ok || !strcmp(st.state, "idle") || !st.state[0];
        st = *s; free(s);
        update_tray(); update_window();
        if (st.ok && was_idle && !strcmp(st.state, "idle") && nets.n == 0) start_scan();
        return 0;
    }
    case WM_SCANNED: {
        scanres *r = (scanres *)l;
        if (r->n || !st.ok) nets = *r;
        free(r); scanning = 0; fill_list();
        return 0;
    }
    case WM_CMDDONE:
        if (l) { MessageBoxW(hwnd_win ? hwnd_win : h, (wchar_t *)l, L"RT2570 Wi-Fi", MB_ICONWARNING); free((void *)l); }
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == ID_DISCONNECT) command("DISCONNECT\n");
        else if (id == ID_SCAN) start_scan();
        else if (id == ID_WINDOW) show_window();
        else if (id == ID_START) start_driver();
        else if (id == ID_STOP) command("QUIT\n");
        else if (id == ID_EXIT) DestroyWindow(h);
        else if (id >= ID_OPT0 && id < ID_OPT0 + 3) {
            char line[48]; _snprintf(line, sizeof line, "OPT\t%s\t%d\n", opts[id - ID_OPT0], !st.opt[id - ID_OPT0]); line[47] = 0; command(line);
        } else if (id >= ID_RATE0 && id < ID_RATE0 + (int)(sizeof rates / sizeof *rates)) {
            char line[32]; _snprintf(line, sizeof line, "RATE\t%d\n", rates[id - ID_RATE0]); line[31] = 0; command(line);
        } else if (id >= ID_NET0 && id < ID_NET0 + nets.n) join(nets.nets[id - ID_NET0].ssid, nets.nets[id - ID_NET0].secure);
        return 0;
    }
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &nid);
        PostQuitMessage(0);
        return 0;
    }
    if (m == taskbar_created && taskbar_created) {           /* Explorer restarted */
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE; Shell_NotifyIconW(NIM_ADD, &nid); return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE prev, PWSTR cmd, int show) {
    (void)prev; (void)cmd; (void)show;
    hinst = hi;
    if (CreateMutexW(NULL, TRUE, L"RT2570WiFiTray") && GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    WSADATA wsa; if (WSAStartup(MAKEWORD(2, 0), &wsa)) return 1;

    WNDCLASSW wc; memset(&wc, 0, sizeof wc);
    wc.hInstance = hi; wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpfnWndProc = main_proc; wc.lpszClassName = L"RT2570Tray"; RegisterClassW(&wc);
    wc.lpfnWndProc = win_proc; wc.lpszClassName = L"RT2570Win"; wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1); RegisterClassW(&wc);
    wc.lpfnWndProc = pass_proc; wc.lpszClassName = L"RT2570Pass"; RegisterClassW(&wc);
    hwnd_main = CreateWindowW(L"RT2570Tray", L"RT2570 Wi-Fi", 0, 0, 0, 0, 0, NULL, NULL, hi, NULL);

    memset(&nid, 0, sizeof nid);
    nid.cbSize = NOTIFYICONDATAW_V1_SIZE;       /* the layout Windows 2000 understands */
    nid.hWnd = hwnd_main; nid.uID = 1; nid.uCallbackMessage = WM_TRAY;
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    nid.hIcon = make_icon(0, 1);
    wcscpy(nid.szTip, L"RT2570 Wi-Fi");
    Shell_NotifyIconW(NIM_ADD, &nid);

    HANDLE t = CreateThread(NULL, 0, status_thread, NULL, 0, NULL); if (t) CloseHandle(t);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0)
        if (!hwnd_win || !IsDialogMessageW(hwnd_win, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    WSACleanup();
    return 0;
}
