// ApiMon 테스트용 GUI 프로그램
// 버튼마다 여러 Win32 API를 호출하고, DLL 로드/언로드, 작업 스레드, 동적 코드에서의 호출을 재현한다.
// 호출한 내용은 오른쪽 로그 창에 표시된다.
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <share.h>
#include <cstdlib>
#include <cstdarg>
#include <cwchar>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

#ifdef _WIN64
#define ARCH L"x64"
#else
#define ARCH L"x86"
#endif

enum {
    ID_FILE_WRITE = 100, ID_FILE_READ, ID_FILE_DELETE, ID_MSGBOX, ID_REG, ID_VIRTUAL, ID_HEAP, ID_TICK,
    ID_LOAD_VER, ID_FREE_VER, ID_LOAD_HTTP, ID_FREE_HTTP, ID_GETPROC, ID_SOCKET, ID_THREAD, ID_DYNCODE,
    ID_CREATEPROC, ID_ALL, ID_TIMER_CHK, ID_CLEAR, ID_LOG, ID_WSASTARTUP, ID_WSACLEANUP,
};
static const UINT WM_APP_LOG = WM_APP + 1;
static const UINT_PTR TIMER_ID = 1;

struct ButtonDef { int id; const wchar_t* text; };
static const ButtonDef kButtons[] = {
    {ID_FILE_WRITE, L"CreateFileW + WriteFile"},
    {ID_FILE_READ,  L"CreateFileW + ReadFile"},
    {ID_FILE_DELETE,L"DeleteFileW"},
    {ID_MSGBOX,     L"MessageBoxW"},
    {ID_REG,        L"RegOpenKeyExW + RegQueryValueExW"},
    {ID_VIRTUAL,    L"VirtualAlloc + VirtualFree"},
    {ID_HEAP,       L"HeapAlloc + HeapFree"},
    {ID_TICK,       L"GetTickCount + Sleep"},
    {ID_LOAD_VER,   L"LoadLibrary version.dll"},
    {ID_FREE_VER,   L"FreeLibrary version.dll"},
    {ID_LOAD_HTTP,  L"LoadLibrary winhttp.dll"},
    {ID_FREE_HTTP,  L"FreeLibrary winhttp.dll"},
    {ID_GETPROC,    L"GetProcAddress → GetFileVersionInfoSizeW"},
    {ID_SOCKET,     L"ws2_32: socket + connect"},
    {ID_WSASTARTUP, L"WSAStartup"},
    {ID_WSACLEANUP, L"WSACleanup"},
    {ID_THREAD,     L"CreateThread (CreateFileW x5)"},
    {ID_DYNCODE,    L"동적 코드에서 GetTickCount 호출"},
    {ID_CREATEPROC, L"CreateProcessW (cmd /c exit)"},
    {ID_ALL,        L"▶ 모두 실행 (MessageBox 제외)"},
};

static HWND g_hwnd, g_log;
static HFONT g_font;
static HMODULE g_hVersion, g_hWinhttp;
static wchar_t g_tempFile[MAX_PATH];
static HMODULE g_hWs2;              // WSAStartup / WSACleanup 버튼용 ws2_32.dll
static FILE* g_logFile;             // 실행 인자로 받은 로그 파일 (없으면 nullptr)
static wchar_t g_logPath[MAX_PATH * 2];

// ---------------------------------------------------------------------------
// 로그 (다른 스레드에서는 PostMessage로 UI 스레드에 전달)
// ---------------------------------------------------------------------------
static void Log(const wchar_t* fmt, ...) {
    wchar_t body[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(body, _countof(body), _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t* line = new wchar_t[1100];
    swprintf_s(line, 1100, L"[%02u:%02u:%02u.%03u] TID=%-6lu %s",
               st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentThreadId(), body);
    if (!PostMessageW(g_hwnd, WM_APP_LOG, 0, (LPARAM)line)) delete[] line;
}

// UI 스레드에서만 호출되므로 파일 쓰기에 별도 동기화가 필요 없다.
static void AppendLog(wchar_t* line) {
    LRESULT idx = SendMessageW(g_log, LB_ADDSTRING, 0, (LPARAM)line);
    SendMessageW(g_log, LB_SETTOPINDEX, (WPARAM)idx, 0);
    if (g_logFile) {
        int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, nullptr, 0, nullptr, nullptr);
        if (n > 1) {
            char* utf8 = new char[n];
            WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, n, nullptr, nullptr);
            fprintf(g_logFile, "%s\n", utf8);
            fflush(g_logFile);
            delete[] utf8;
        }
    }
    delete[] line;
}

// ---------------------------------------------------------------------------
// 테스트 동작
// ---------------------------------------------------------------------------
static void DoFileWrite() {
    HANDLE h = CreateFileW(g_tempFile, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log(L"CreateFileW 실패 (err=%lu)", GetLastError()); return; }
    SYSTEMTIME st; GetLocalTime(&st);
    char data[128];
    int n = sprintf_s(data, "ApiMon test %02u:%02u:%02u\r\n", st.wHour, st.wMinute, st.wSecond);
    DWORD wr = 0;
    WriteFile(h, data, (DWORD)n, &wr, nullptr);
    CloseHandle(h);
    Log(L"CreateFileW/WriteFile/CloseHandle: %lu바이트 → %s", wr, g_tempFile);
}

static void DoFileRead() {
    HANDLE h = CreateFileW(g_tempFile, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Log(L"CreateFileW(읽기) 실패 (err=%lu) - 먼저 쓰기를 실행하세요", GetLastError()); return; }
    char buf[256] = {};
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    Log(L"CreateFileW/ReadFile/CloseHandle: %lu바이트 읽음", rd);
}

static void DoFileDelete() {
    BOOL ok = DeleteFileW(g_tempFile);
    Log(L"DeleteFileW: %s", ok ? L"성공" : L"실패 (파일 없음?)");
}

static void DoMessageBox() {
    Log(L"MessageBoxW 호출");
    MessageBoxW(g_hwnd, L"ApiMon 테스트용 MessageBoxW 입니다.", L"TestTargetGui", MB_OK | MB_ICONINFORMATION);
}

static void DoRegistry() {
    HKEY key;
    LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &key);
    if (r != ERROR_SUCCESS) { Log(L"RegOpenKeyExW 실패 (%ld)", r); return; }
    wchar_t name[256] = {};
    DWORD size = sizeof(name), type = 0;
    r = RegQueryValueExW(key, L"ProductName", nullptr, &type, (LPBYTE)name, &size);
    RegCloseKey(key);
    Log(L"RegOpenKeyExW/RegQueryValueExW/RegCloseKey: ProductName=%s", r == ERROR_SUCCESS ? name : L"(실패)");
}

static void DoVirtual() {
    void* p = VirtualAlloc(nullptr, 64 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) { memset(p, 0xAB, 4096); VirtualFree(p, 0, MEM_RELEASE); }
    Log(L"VirtualAlloc/VirtualFree: 64KB @ 0x%p", p);
}

static void DoHeap() {
    HANDLE heap = GetProcessHeap();
    void* p = HeapAlloc(heap, HEAP_ZERO_MEMORY, 1000);
    HeapFree(heap, 0, p);
    Log(L"HeapAlloc/HeapFree: 1000바이트 @ 0x%p", p);
}

static void DoTick() {
    DWORD t1 = GetTickCount();
    Sleep(50);
    DWORD t2 = GetTickCount();
    Log(L"GetTickCount/Sleep(50): 경과 %lums", t2 - t1);
}

static void DoLoad(HMODULE& h, const wchar_t* name) {
    if (h) { Log(L"%s 는 이미 로드됨 (0x%p)", name, h); return; }
    h = LoadLibraryW(name);
    Log(L"LoadLibraryW(%s) → 0x%p", name, h);
}

static void DoFree(HMODULE& h, const wchar_t* name) {
    if (!h) { Log(L"%s 는 이 프로그램이 로드하지 않았음", name); return; }
    FreeLibrary(h);
    Log(L"FreeLibrary(%s) 0x%p", name, h);
    h = nullptr;
}

static void DoGetProc() {
    HMODULE h = LoadLibraryW(L"version.dll");   // 참조 카운트 +1 (아래에서 해제)
    if (!h) { Log(L"version.dll 로드 실패"); return; }
    typedef DWORD(WINAPI * PFN)(LPCWSTR, LPDWORD);
    PFN fn = (PFN)GetProcAddress(h, "GetFileVersionInfoSizeW");
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    DWORD dummy = 0, size = fn ? fn(L"C:\\Windows\\System32\\notepad.exe", &dummy) : 0;
    FreeLibrary(h);
    Log(L"GetProcAddress(GetFileVersionInfoSizeW)=0x%p → notepad.exe 버전정보 %lu바이트", fn, size);
}

static void DoSocket() {
    // ws2_32.dll 을 동적으로 로드하므로 모듈 로드 이벤트도 함께 확인할 수 있다.
    HMODULE ws = LoadLibraryW(L"ws2_32.dll");
    if (!ws) { Log(L"ws2_32.dll 로드 실패"); return; }
    auto pWSAStartup = (int(WSAAPI*)(WORD, LPWSADATA))GetProcAddress(ws, "WSAStartup");
    auto pWSACleanup = (int(WSAAPI*)())GetProcAddress(ws, "WSACleanup");
    auto pSocket = (SOCKET(WSAAPI*)(int, int, int))GetProcAddress(ws, "socket");
    auto pConnect = (int(WSAAPI*)(SOCKET, const sockaddr*, int))GetProcAddress(ws, "connect");
    auto pClose = (int(WSAAPI*)(SOCKET))GetProcAddress(ws, "closesocket");
    auto pLastErr = (int(WSAAPI*)())GetProcAddress(ws, "WSAGetLastError");

    WSADATA wd;
    pWSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET s = pSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = (USHORT)((9 >> 8) | (9 << 8));        // htons(9) - discard 포트, 보통 연결 거부됨
    addr.sin_addr.s_addr = 0x0100007F;                    // 127.0.0.1
    int r = pConnect(s, (sockaddr*)&addr, sizeof(addr));
    int err = r ? pLastErr() : 0;
    pClose(s);
    pWSACleanup();
    FreeLibrary(ws);
    Log(L"ws2_32 WSAStartup/socket/connect(127.0.0.1:9)/closesocket: %s (WSA err=%d)", r ? L"연결 실패(정상)" : L"연결됨", err);
}

static bool LoadWs2() {
    if (!g_hWs2) {
        g_hWs2 = LoadLibraryW(L"ws2_32.dll");
        if (!g_hWs2) { Log(L"ws2_32.dll 로드 실패 (err=%lu)", GetLastError()); return false; }
        Log(L"LoadLibraryW(ws2_32.dll) → 0x%p", g_hWs2);
    }
    return true;
}

static void DoWSAStartup() {
    if (!LoadWs2()) return;
    auto pWSAStartup = (int(WSAAPI*)(WORD, LPWSADATA))GetProcAddress(g_hWs2, "WSAStartup");
    WSADATA wd = {};
    int r = pWSAStartup(MAKEWORD(2, 2), &wd);
    if (r == 0)
        Log(L"WSAStartup(2.2) 성공: 버전 %u.%u, %S", LOBYTE(wd.wVersion), HIBYTE(wd.wVersion), wd.szDescription);
    else
        Log(L"WSAStartup 실패 (%d)", r);
}

static void DoWSACleanup() {
    if (!LoadWs2()) return;
    auto pWSACleanup = (int(WSAAPI*)())GetProcAddress(g_hWs2, "WSACleanup");
    auto pLastErr = (int(WSAAPI*)())GetProcAddress(g_hWs2, "WSAGetLastError");
    int r = pWSACleanup();
    if (r == 0) Log(L"WSACleanup 성공");
    else {
        int e = pLastErr();
        Log(L"WSACleanup 실패 (WSA err=%d%s)", e, e == WSANOTINITIALISED ? L", WSAStartup 먼저 호출 필요" : L"");
    }
}

static DWORD WINAPI WorkerThread(LPVOID) {
    Log(L"작업 스레드 시작");
    for (int i = 0; i < 5; ++i) {
        HANDLE h = CreateFileW(L"NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        Log(L"작업 스레드 CreateFileW(NUL) %d/5", i + 1);
        Sleep(300);
    }
    Log(L"작업 스레드 종료");
    return 0;
}

static void DoThread() {
    HANDLE h = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
    if (h) CloseHandle(h);
}

// VirtualAlloc 영역에 작은 코드를 만들어 그 안에서 GetTickCount를 호출한다.
// ApiMon에서는 호출 주소가 "모듈 밖"으로 표시되어야 한다.
static void DoDynCode() {
    void* fn = (void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount");
    BYTE code[32];
    size_t n = 0;
#ifdef _WIN64
    const BYTE pre[] = {0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8};          // sub rsp,28h ; mov rax, imm64
    memcpy(code, pre, sizeof(pre)); n = sizeof(pre);
    memcpy(code + n, &fn, 8); n += 8;
    const BYTE post[] = {0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3};   // call rax ; add rsp,28h ; ret
    memcpy(code + n, post, sizeof(post)); n += sizeof(post);
#else
    code[n++] = 0xB8;                                                  // mov eax, imm32
    memcpy(code + n, &fn, 4); n += 4;
    const BYTE post[] = {0xFF, 0xD0, 0xC3};                            // call eax ; ret
    memcpy(code + n, post, sizeof(post)); n += sizeof(post);
#endif
    BYTE* mem = (BYTE*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) { Log(L"VirtualAlloc 실패"); return; }
    memcpy(mem, code, n);
    DWORD old;
    VirtualProtect(mem, 4096, PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), mem, n);
    DWORD t = ((DWORD(WINAPI*)())mem)();
    Log(L"동적 코드(0x%p)에서 GetTickCount 호출 → %lu", mem, t);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static void DoCreateProcess() {
    wchar_t cmd[] = L"cmd.exe /c exit 0";
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        Log(L"CreateProcessW 실패 (err=%lu)", GetLastError());
        return;
    }
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    Log(L"CreateProcessW(cmd /c exit 0) PID=%lu", pi.dwProcessId);
}

static void RunCommand(int id) {
    switch (id) {
    case ID_FILE_WRITE:  DoFileWrite(); break;
    case ID_FILE_READ:   DoFileRead(); break;
    case ID_FILE_DELETE: DoFileDelete(); break;
    case ID_MSGBOX:      DoMessageBox(); break;
    case ID_REG:         DoRegistry(); break;
    case ID_VIRTUAL:     DoVirtual(); break;
    case ID_HEAP:        DoHeap(); break;
    case ID_TICK:        DoTick(); break;
    case ID_LOAD_VER:    DoLoad(g_hVersion, L"version.dll"); break;
    case ID_FREE_VER:    DoFree(g_hVersion, L"version.dll"); break;
    case ID_LOAD_HTTP:   DoLoad(g_hWinhttp, L"winhttp.dll"); break;
    case ID_FREE_HTTP:   DoFree(g_hWinhttp, L"winhttp.dll"); break;
    case ID_GETPROC:     DoGetProc(); break;
    case ID_SOCKET:      DoSocket(); break;
    case ID_WSASTARTUP:  DoWSAStartup(); break;
    case ID_WSACLEANUP:  DoWSACleanup(); break;
    case ID_THREAD:      DoThread(); break;
    case ID_DYNCODE:     DoDynCode(); break;
    case ID_CREATEPROC:  DoCreateProcess(); break;
    case ID_ALL:
        Log(L"===== 모두 실행 =====");
        for (const auto& b : kButtons)
            if (b.id != ID_ALL && b.id != ID_MSGBOX) RunCommand(b.id);
        break;
    }
}

// ---------------------------------------------------------------------------
// 창
// ---------------------------------------------------------------------------
static const int kMargin = 10, kBtnW = 290, kBtnH = 28, kGap = 4;

static HWND MakeCtrl(const wchar_t* cls, const wchar_t* text, DWORD style, int x, int y, int w, int h, int id) {
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                             g_hwnd, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_font, TRUE);
    return c;
}

static void CreateControls() {
    wchar_t info[256];
    swprintf_s(info, L"PID %lu  (%s)   - 버튼을 눌러 API를 호출하세요", GetCurrentProcessId(), ARCH);
    MakeCtrl(L"STATIC", info, 0, kMargin, kMargin, kBtnW, 20, -1);

    int y = kMargin + 26;
    for (const auto& b : kButtons) {
        MakeCtrl(L"BUTTON", b.text, BS_PUSHBUTTON, kMargin, y, kBtnW, kBtnH, b.id);
        y += kBtnH + kGap;
    }
    y += 4;
    MakeCtrl(L"BUTTON", L"1초마다 CreateFileW + WriteFile 반복", BS_AUTOCHECKBOX, kMargin, y, kBtnW, 22, ID_TIMER_CHK);
    y += 26;
    MakeCtrl(L"BUTTON", L"로그 지우기", BS_PUSHBUTTON, kMargin, y, kBtnW, kBtnH, ID_CLEAR);

    g_log = MakeCtrl(L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | WS_HSCROLL | LBS_NOINTEGRALHEIGHT | LBS_NOSEL,
                     kMargin * 2 + kBtnW, kMargin, 400, 400, ID_LOG);
    SendMessageW(g_log, LB_SETHORIZONTALEXTENT, 1600, 0);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        g_hwnd = hwnd;
        CreateControls();
        Log(L"시작: PID=%lu, 임시 파일=%s", GetCurrentProcessId(), g_tempFile);
        if (g_logFile) Log(L"로그 파일: %s", g_logPath);
        else if (g_logPath[0]) Log(L"로그 파일을 열 수 없습니다: %s", g_logPath);
        return 0;
    case WM_SIZE:
        if (g_log) {
            int x = kMargin * 2 + kBtnW;
            MoveWindow(g_log, x, kMargin, LOWORD(lp) - x - kMargin, HIWORD(lp) - kMargin * 2, TRUE);
        }
        return 0;
    case WM_GETMINMAXINFO:
        ((MINMAXINFO*)lp)->ptMinTrackSize = {760, 830};
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == ID_CLEAR) { SendMessageW(g_log, LB_RESETCONTENT, 0, 0); return 0; }
        if (id == ID_TIMER_CHK) {
            bool on = SendMessageW((HWND)lp, BM_GETCHECK, 0, 0) == BST_CHECKED;
            if (on) SetTimer(hwnd, TIMER_ID, 1000, nullptr); else KillTimer(hwnd, TIMER_ID);
            Log(L"반복 타이머 %s", on ? L"시작" : L"중지");
            return 0;
        }
        RunCommand(id);
        return 0;
    }
    case WM_TIMER:
        if (wp == TIMER_ID) DoFileWrite();
        return 0;
    case WM_APP_LOG:
        AppendLog((wchar_t*)lp);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_ID);
        DeleteFileW(g_tempFile);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// 사용법: TestTargetGui.exe [로그파일]   또는   TestTargetGui.exe -o 로그파일
static void ParseArgs() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return;
    if (argc >= 2) {
        const wchar_t* a = argv[1];
        if ((!wcscmp(a, L"-o") || !wcscmp(a, L"/o")) && argc >= 3) a = argv[2];
        wcscpy_s(g_logPath, a);
    }
    LocalFree(argv);
    // 실행 중에도 다른 프로그램이 로그를 읽을 수 있도록 읽기 공유로 연다.
    if (g_logPath[0]) g_logFile = _wfsopen(g_logPath, L"ab", _SH_DENYWR);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int nShow) {
    ParseArgs();
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf_s(g_tempFile, L"%sApiMonTest_%lu.txt", tmp, GetCurrentProcessId());

    NONCLIENTMETRICSW ncm = {sizeof(ncm)};
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
    g_font = CreateFontIndirectW(&ncm.lfMessageFont);

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"ApiMonTestTargetGui";
    RegisterClassExW(&wc);

    wchar_t title[128];
    swprintf_s(title, L"ApiMon TestTarget GUI (%s) - PID %lu", ARCH, GetCurrentProcessId());
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, title, WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT, 1100, 850, nullptr, nullptr, hInst, nullptr);
    ShowWindow(hwnd, nShow);
    UpdateWindow(hwnd);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    DeleteObject(g_font);
    if (g_logFile) fclose(g_logFile);
    return (int)m.wParam;
}
