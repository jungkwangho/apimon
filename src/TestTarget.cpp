// ApiMon 동작 확인용 테스트 프로그램 (콘솔)
//  ApiMon.bat 이 감시하는 API를 차례로 한 번씩 호출하고 끝납니다.
//  장시간 감시를 시작하기 전에 그 PC에서 ApiMon 이 중단점·인자·스택·짝 집계를 제대로 잡는지 확인하는 용도입니다.
//
//  부작용 없음:
//   - 소켓은 127.0.0.1 의 임시 포트(0번 → OS가 빈 포트 배정)만 쓰고, 자기 자신에게 연결한 뒤 바로 닫습니다.
//     다른 프로그램(감시 대상 등)의 포트와 겹치지 않고 외부로 나가는 통신도 없습니다.
//   - Winsock 초기화 횟수는 프로세스마다 따로라서 이 프로그램의 WSACleanup 은 다른 프로세스에 영향이 없습니다.
//   - DLL 은 Windows 기본 version.dll 만 올렸다 내립니다. 파일은 NUL 장치만 엽니다.
//
//  사용법: TestTarget.exe [-bad]
//   -bad : 마지막에 WSACleanup 을 한 번 더 불러 ApiMon -pair 의 "★ PAIR MISMATCH" 경고가 나오는지 확인합니다.
//          (초기화되지 않은 상태의 WSACleanup 은 오류 10093 만 돌려줄 뿐 아무 것도 바꾸지 않습니다)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <cstdio>
#include <cstring>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "mswsock.lib")

static int g_step = 0, g_fail = 0;
static const int kSteps = 9;

static void Result(const char* what, bool ok, DWORD err = 0) {
    ++g_step;
    if (ok) printf("[%d/%d] %-48s OK\n", g_step, kSteps, what);
    else { printf("[%d/%d] %-48s FAILED (error %lu)\n", g_step, kSteps, what, err); ++g_fail; }
    fflush(stdout);
    Sleep(300);   // 로그에서 단계를 구분하기 쉽도록
}

// 127.0.0.1:임시포트 에서 대기하는 소켓
static SOCKET Listen(sockaddr_in& addr) {
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return l;
    addr = {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    int len = sizeof(addr);
    if (bind(l, (sockaddr*)&addr, sizeof(addr)) != 0 || getsockname(l, (sockaddr*)&addr, &len) != 0 || listen(l, 4) != 0) {
        closesocket(l);
        return INVALID_SOCKET;
    }
    return l;
}

static SOCKET Connect(const sockaddr_in& addr) {
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c != INVALID_SOCKET && connect(c, (const sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(c);
        return INVALID_SOCKET;
    }
    return c;
}

// accept (동기) - 감시 대상 exe 가 쓰는 방식
static void TestAccept() {
    sockaddr_in addr;
    SOCKET l = Listen(addr);
    SOCKET c = (l != INVALID_SOCKET) ? Connect(addr) : INVALID_SOCKET;
    SOCKET a = INVALID_SOCKET;
    if (c != INVALID_SOCKET) {
        sockaddr_in peer = {};
        int len = sizeof(peer);
        a = accept(l, (sockaddr*)&peer, &len);
    }
    DWORD err = (a == INVALID_SOCKET) ? (DWORD)WSAGetLastError() : 0;
    if (a != INVALID_SOCKET) closesocket(a);
    if (c != INVALID_SOCKET) closesocket(c);
    if (l != INVALID_SOCKET) closesocket(l);
    Result("accept (127.0.0.1, ephemeral port)", a != INVALID_SOCKET, err);
}

// AcceptEx (overlapped) - Boost.Asio async_accept 가 쓰는 방식
static void TestAcceptEx(LPFN_ACCEPTEX fn, const char* label) {
    if (!fn) { Result(label, false, ERROR_PROC_NOT_FOUND); return; }
    sockaddr_in addr;
    SOCKET l = Listen(addr);
    SOCKET a = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bool ok = false;
    DWORD err = 0;
    if (l != INVALID_SOCKET && a != INVALID_SOCKET) {
        char buf[2 * (sizeof(sockaddr_in) + 16)];
        DWORD got = 0;
        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        BOOL r = fn(l, a, buf, 0, sizeof(sockaddr_in) + 16, sizeof(sockaddr_in) + 16, &got, &ov);
        if (!r && WSAGetLastError() == ERROR_IO_PENDING) {
            SOCKET c = Connect(addr);   // 대기 중인 AcceptEx 를 완료시킴
            if (WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0)
                r = GetOverlappedResult((HANDLE)l, &ov, &got, FALSE);
            else
                CancelIoEx((HANDLE)l, &ov), GetOverlappedResult((HANDLE)l, &ov, &got, TRUE), SetLastError(WAIT_TIMEOUT);
            if (c != INVALID_SOCKET) closesocket(c);
        }
        ok = r != FALSE;
        if (!ok) err = GetLastError();
        CloseHandle(ov.hEvent);
    } else {
        err = WSAGetLastError();
    }
    if (a != INVALID_SOCKET) closesocket(a);
    if (l != INVALID_SOCKET) closesocket(l);
    Result(label, ok, err);
}

static LPFN_ACCEPTEX AcceptExViaIoctl() {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return nullptr;
    GUID guid = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX fn = nullptr;
    DWORD bytes = 0;
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid, sizeof(guid), &fn, sizeof(fn), &bytes, nullptr, nullptr);
    closesocket(s);
    return fn;
}

static DWORD WINAPI FreeAndExit(LPVOID p) {
    FreeLibraryAndExitThread((HMODULE)p, 0);
}

int main(int argc, char** argv) {
    bool bad = argc > 1 && _stricmp(argv[1], "-bad") == 0;
    printf("TestTarget PID=%lu (%d-bit)%s\n\n", GetCurrentProcessId(), (int)sizeof(void*) * 8,
           bad ? "  -bad: one extra WSACleanup at the end" : "");

    // 1. 파일 (NUL 장치)
    HANDLE h = CreateFileW(L"NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    Result("CreateFileW (NUL device)", h != INVALID_HANDLE_VALUE, GetLastError());
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);

    // 2. Winsock 초기화
    WSADATA wd;
    int rc = WSAStartup(MAKEWORD(2, 2), &wd);
    Result("WSAStartup(2.2)", rc == 0, (DWORD)rc);
    bool started = rc == 0;

    // 3~5. accept / AcceptEx
    TestAccept();
    TestAcceptEx(AcceptEx, "AcceptEx (mswsock export)");
    TestAcceptEx(AcceptExViaIoctl(), "AcceptEx (pointer from WSAIoctl)");

    // 6. Winsock 해제 - WSAStartup 과 짝이 맞음
    rc = started ? WSACleanup() : 0;
    Result("WSACleanup", rc == 0, rc ? (DWORD)WSAGetLastError() : 0);

    // 7. DLL 로드 / 해제
    HMODULE m = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    DWORD err = GetLastError();
    BOOL freed = m ? FreeLibrary(m) : FALSE;
    Result("LoadLibraryExW + FreeLibrary (version.dll)", m && freed, m ? GetLastError() : err);

    // 8. FreeLibraryAndExitThread
    m = LoadLibraryExW(L"version.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    err = GetLastError();
    bool ok = false;
    if (m) {
        HANDLE t = CreateThread(nullptr, 0, FreeAndExit, m, 0, nullptr);
        if (t) { ok = WaitForSingleObject(t, 5000) == WAIT_OBJECT_0; CloseHandle(t); }
        else err = GetLastError();
    }
    Result("FreeLibraryAndExitThread (version.dll)", ok, err);

    // 9. 짝 불일치 시험 (-bad) - 초기화되지 않은 상태라 10093 이 나는 것이 정상
    if (bad) {
        rc = WSACleanup();
        DWORD e = rc ? (DWORD)WSAGetLastError() : 0;
        ++g_step;
        printf("[%d/%d] %-48s error %lu (expected)\n", g_step, kSteps, "extra WSACleanup (-bad)", e);
    } else {
        ++g_step;
        printf("[%d/%d] %-48s skipped\n", g_step, kSteps, "extra WSACleanup (only with -bad)");
    }

    printf("\n%s\n", g_fail ? "Some steps FAILED." : "All steps completed.");
    return g_fail ? 1 : 0;
}
