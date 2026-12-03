// ApiMon - Windows API 호출 감시 도구 (디버거 방식)
//
// 동작 원리
//   1) Debug API(CreateProcess+DEBUG_ONLY_THIS_PROCESS 또는 DebugActiveProcess)로 대상에 붙는다.
//   2) CREATE_PROCESS / LOAD_DLL 이벤트로 로드된 모듈 목록을 유지한다.
//   3) 모듈이 로드될 때 원격 메모리의 Export 테이블을 읽어 감시할 API 주소를 찾고 INT3(0xCC)를 쓴다.
//   4) 브레이크포인트가 걸리면 스택 최상단([SP])의 리턴 주소 = 호출한 코드의 주소를 읽어
//      시간/스레드/API/호출 주소/호출 모듈+오프셋을 출력한다.
//   5) 원래 바이트를 복원 → 싱글 스텝 1회 → INT3 재설치 (그동안 다른 스레드는 일시 정지).
//
// 제약: 감시 도구와 대상의 비트수가 같아야 한다 (x64 → x64 대상, x86 → 32비트 대상).

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <sddl.h>
#include <aclapi.h>

#include <io.h>
#include <fcntl.h>
#include <share.h>
#include <cstdio>
#include <cstdarg>
#include <cwctype>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <atomic>
#include <algorithm>
#include "Signature.h"
#include <dbghelp.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "ws2_32.lib")

#ifdef _WIN64
#define REG_IP(c) (c).Rip
#define REG_SP(c) (c).Rsp
#define ARCH_NAME L"x64"
#else
#define REG_IP(c) (c).Eip
#define REG_SP(c) (c).Esp
#define ARCH_NAME L"x86"
#endif

// ---------------------------------------------------------------------------
// 데이터 구조
// ---------------------------------------------------------------------------
// 로더(ntdll)가 모듈마다 기록해 두는 로드 원인 (LDR_DATA_TABLE_ENTRY, Windows 8 이상)
struct LdrInfo {
    bool valid = false;
    int reason = -1;            // LDR_DLL_LOAD_REASON
    ULONG_PTR parent = 0;       // 이 모듈을 필요로 한 모듈 (ParentDllBase)
    ULONGLONG loadTime = 0;     // 로드 시각 (UTC, FILETIME 단위)
};

// 실행 중 로드될 때 스택으로 추정한 "누가 로드를 요청했나"
enum LoadKind {
    LK_NONE = 0,        // 모름 (attach 전에 이미 로드됨)
    LK_INIT,            // 프로세스 초기화 중 로더/시스템 DLL
    LK_PROGRAM,         // 대상 프로그램(또는 그 의존 DLL)의 코드
    LK_CALLBACK,        // user32 커널 콜백 (__ClientLoadLibrary: 전역 훅 등)
    LK_REMOTE_THREAD,   // LoadLibrary 를 시작 주소로 하는 스레드 (CreateRemoteThread 주입)
    LK_OTHER_DLL,       // 실행파일 의존성 밖 DLL 의 코드
    LK_OUTSIDE,         // 어느 모듈에도 속하지 않는 코드
    LK_SYSTEM,          // 시스템 DLL 내부 (요청한 코드를 스택에서 못 찾음)
};

struct Module {
    std::wstring path;
    std::wstring name;      // 파일명 (예: kernel32.dll)
    std::wstring key;       // 비교용: 소문자, 확장자 제거 (예: kernel32)
    ULONG_PTR base = 0;
    DWORD size = 0;
    std::wstring sign;      // 서명 정보 한 줄 (-nosign 이면 비어 있음)
    std::wstring org;       // 유효한 서명의 서명자 O= 값
    bool msSigned = false;  // Microsoft 서명 (-nosign 이면 Windows 폴더 아래인지로 대신 판단)
    LdrInfo ldr;
    int loadKind = LK_NONE;
    std::wstring loadBy;    // 로드를 요청한 코드 위치
    std::wstring loadVia;   // 요청 코드와 로더 사이의 시스템 DLL (예: combase.dll)
    bool owned = false;     // 실행파일의 의존 관계 안에 있음
};

struct ApiSpec {
    std::wstring moduleKey; // 비어 있으면 모든 모듈에서 검색
    std::string func;
};

// -a 의 인자 지정 (예: LoadLibraryExW!LPCWSTR 1,HANDLE 2,DWORD 3)
enum ArgKind { AK_PTR, AK_STR_A, AK_STR_W, AK_U8, AK_U16, AK_I16, AK_U32, AK_I32, AK_BOOL, AK_SOCKET, AK_HMODULE, AK_SOCKADDR };
struct ArgSpec {
    int index = 0;          // 1부터 시작하는 인자 위치
    ArgKind kind = AK_PTR;
    std::wstring type;      // 사용자가 적은 형식 이름 (표시용)
};

struct Breakpoint {
    ULONG_PTR addr = 0;
    BYTE orig = 0;
    bool armed = false;
    ULONG_PTR moduleBase = 0;
    std::string func;
    std::wstring display;   // 예: kernelbase!CreateFileW
    bool extFunc = false;   // WSAIoctl 로 얻는 Winsock 확장 함수(export 가 아닌 내부 함수)
};

// export 이름이 아니라 "모듈 + RVA" 로 거는 브레이크포인트 (Winsock 확장 함수용)
struct AddrSpec {
    std::wstring moduleKey;
    DWORD rva = 0;
    std::string func;
};

struct LastHit {
    bool valid = false;
    bool merged = false;    // kernel32 → kernelbase jmp 스텁으로 이미 합쳐진 상태
    ULONG_PTR sp = 0, ret = 0, modBase = 0;
    std::string func;
    std::wstring display;
};

struct ExportInfo {
    std::string name;
    DWORD rva = 0;
    bool forwarded = false;
    std::string forwarder;  // 예: NTDLL.RtlAllocateHeap
};

// ---------------------------------------------------------------------------
// 전역 상태 (디버그 루프 스레드에서만 접근; 입력 스레드는 atomic 플래그만 건드림)
// ---------------------------------------------------------------------------
static HANDLE g_hProcess = nullptr;
static DWORD g_pid = 0;
static ULONG_PTR g_exeBase = 0;
static bool g_attached = false;     // 실행 중인 프로세스에 attach (최초 LOAD_DLL 이벤트들은 가짜)
static ULONG_PTR g_kiUserCallback = 0;
static std::map<ULONG_PTR, Module> g_modules;
static std::map<ULONG_PTR, Breakpoint> g_bps;
static std::vector<ApiSpec> g_specs;
static std::vector<AddrSpec> g_addrSpecs;
static std::map<std::string, std::vector<ArgSpec>> g_argDefs;  // 함수 이름 → 표시할 인자 (모듈 무관)

// -pair 획득:해제 (각 쪽은 / 로 여러 함수 가능)
struct PairDef {
    std::vector<std::string> acq, rel;
    std::wstring label;     // 예: WSAStartup ↔ WSACleanup
};
struct PairCount {
    unsigned long long acq = 0, rel = 0;
    std::wstring lastAcq, lastRel;  // 마지막 호출 시각
};
static std::vector<PairDef> g_pairs;
static std::vector<std::map<std::wstring, PairCount>> g_pairCounts;   // g_pairs 와 같은 순서, 호출 모듈 → 횟수
static std::map<DWORD, HANDLE> g_threads;
static std::set<DWORD> g_ownThreadHandles;  // g_threads 중 ApiMon 이 OpenThread 로 연 핸들 (직접 닫아야 함)
static std::map<DWORD, LastHit> g_lastHit;
static DWORD g_stepTid = 0;
static ULONG_PTR g_stepBp = 0;
static ULONGLONG g_stepStart = 0;           // 싱글 스텝을 시작한 시각 (끝나지 않는 스텝 감지용)
static DWORD g_abortedStepTid = 0;          // 시간 초과로 취소한 스텝의 스레드
static ULONGLONG g_abortedAt = 0;           // 스텝을 취소한 시각 (늦게 오는 이벤트는 이 직후에만 무시)
static HANDLE g_finishedEvent = nullptr;    // 분리/집계/로그 마무리가 끝나면 신호 (창 닫기·로그오프 처리기가 기다림)
static std::vector<HANDLE> g_suspended;
static bool g_initialBpSeen = false;
static bool g_checkSign = true;     // -nosign 이면 서명 확인 생략
static int g_stackDepth = 0;        // -stack N : API 호출 시 표시할 호출 스택 프레임 수 (0 = 표시 안 함)
static std::wstring g_symPath;      // -sympath : PDB 검색 경로 추가
static bool g_symInit = false;
static FILE* g_log = nullptr;
static unsigned long long g_hitCount = 0;
static std::atomic<bool> g_quit{false};
static std::atomic<bool> g_printModules{false};

// ---------------------------------------------------------------------------
// 출력
// ---------------------------------------------------------------------------
static void Out(const wchar_t* fmt, ...) {
    wchar_t buf[4096];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    fputws(buf, stdout);
    fflush(stdout);
    if (g_log) {
        int n = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
        if (n > 1) {
            std::string s(n - 1, '\0');
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, s.data(), n, nullptr, nullptr);
            fputs(s.c_str(), g_log);
            fflush(g_log);
        }
    }
}

// swprintf_s 는 버퍼가 모자라면 프로세스를 강제 종료(invalid parameter)하므로, 잘라서 쓰는 버전을 쓴다.
// (모듈 이름/경로 등 대상 프로그램이 정하는 문자열이 길어도 감시가 죽지 않게)
template <size_t N>
static int FmtTrunc(wchar_t (&b)[N], const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnwprintf_s(b, N, _TRUNCATE, fmt, ap);
    va_end(ap);
    return r;
}

static std::wstring Widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }

static std::string Narrow(const std::wstring& s) {
    int n = WideCharToMultiByte(CP_ACP, 0, s.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string r(n > 0 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_ACP, 0, s.c_str(), -1, r.data(), n, nullptr, nullptr);
    return r;
}

static std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

// "C:\...\KERNEL32.DLL" → "kernel32"
static std::wstring ModuleKey(const std::wstring& nameOrPath) {
    std::wstring s = nameOrPath;
    size_t p = s.find_last_of(L"\\/");
    if (p != std::wstring::npos) s = s.substr(p + 1);
    s = Lower(s);
    if (s.size() > 4) {
        std::wstring ext = s.substr(s.size() - 4);
        if (ext == L".dll" || ext == L".exe" || ext == L".sys" || ext == L".drv") s.resize(s.size() - 4);
    }
    return s;
}

// ---------------------------------------------------------------------------
// 원격 메모리
// ---------------------------------------------------------------------------
static bool ReadMem(ULONG_PTR addr, void* buf, SIZE_T size) {
    if (size == 0) return true;
    SIZE_T rd = 0;
    return ReadProcessMemory(g_hProcess, (LPCVOID)addr, buf, size, &rd) && rd == size;
}

static bool WriteByte(ULONG_PTR addr, BYTE b) {
    DWORD oldProt = 0;
    BOOL prot = VirtualProtectEx(g_hProcess, (LPVOID)addr, 1, PAGE_EXECUTE_READWRITE, &oldProt);
    SIZE_T wr = 0;
    BOOL ok = WriteProcessMemory(g_hProcess, (LPVOID)addr, &b, 1, &wr);
    if (prot) VirtualProtectEx(g_hProcess, (LPVOID)addr, 1, oldProt, &oldProt);
    FlushInstructionCache(g_hProcess, (LPCVOID)addr, 1);
    return ok && wr == 1;
}

static DWORD RemoteImageSize(ULONG_PTR base) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS nt{};
    if (!ReadMem(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    if (!ReadMem(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt.OptionalHeader.SizeOfImage;
}

// 원격 프로세스에 매핑된 이미지의 Export 테이블을 읽는다 (이름 있는 export만).
static bool ReadExports(ULONG_PTR base, std::vector<ExportInfo>& out) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS nt{};
    if (!ReadMem(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (!ReadMem(base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC) return false;
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return true;
    const IMAGE_DATA_DIRECTORY dd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dd.VirtualAddress == 0 || dd.Size < sizeof(IMAGE_EXPORT_DIRECTORY) || dd.Size > 64 * 1024 * 1024) return true;

    std::vector<BYTE> blk(dd.Size);
    if (!ReadMem(base + dd.VirtualAddress, blk.data(), dd.Size)) return false;
    // 대상이 조작한 값으로 덧셈이 넘치지 않도록 64비트로 계산한다.
    const unsigned long long lo = dd.VirtualAddress, hi = lo + dd.Size;

    auto get = [&](DWORD rva, void* dst, size_t n) -> bool {
        if (rva >= lo && (unsigned long long)rva + n <= hi) { memcpy(dst, blk.data() + (rva - lo), n); return true; }
        return ReadMem(base + rva, dst, n);
    };
    auto getStr = [&](DWORD rva) -> std::string {
        std::string s;
        if (rva >= lo && rva < hi) {
            for (DWORD i = rva - dd.VirtualAddress; i < dd.Size && blk[i]; ++i) s += (char)blk[i];
            return s;
        }
        for (int i = 0; i < 512; ++i) {
            char c;
            if (!ReadMem(base + rva + i, &c, 1) || !c) break;
            s += c;
        }
        return s;
    };

    IMAGE_EXPORT_DIRECTORY ed{};
    memcpy(&ed, blk.data(), sizeof(ed));
    if (ed.NumberOfFunctions > 0x100000 || ed.NumberOfNames > 0x100000) return false;
    std::vector<DWORD> funcs(ed.NumberOfFunctions), names(ed.NumberOfNames);
    std::vector<WORD> ords(ed.NumberOfNames);
    if (!get(ed.AddressOfFunctions, funcs.data(), funcs.size() * sizeof(DWORD))) return false;
    if (!get(ed.AddressOfNames, names.data(), names.size() * sizeof(DWORD))) return false;
    if (!get(ed.AddressOfNameOrdinals, ords.data(), ords.size() * sizeof(WORD))) return false;

    out.reserve(names.size());
    for (size_t i = 0; i < names.size(); ++i) {
        if (ords[i] >= funcs.size()) continue;
        ExportInfo e;
        e.name = getStr(names[i]);
        e.rva = funcs[ords[i]];
        if (e.rva >= lo && e.rva < hi) {
            e.forwarded = true;
            e.forwarder = getStr(e.rva);
        }
        out.push_back(std::move(e));
    }
    return true;
}

// ---------------------------------------------------------------------------
// 모듈 / 주소 표시
// ---------------------------------------------------------------------------
static const Module* FindModuleByAddr(ULONG_PTR addr) {
    auto it = g_modules.upper_bound(addr);
    if (it == g_modules.begin()) return nullptr;
    --it;
    const Module& m = it->second;
    if (addr >= m.base && addr < m.base + (m.size ? m.size : 1)) return &m;
    return nullptr;
}

static std::wstring DescribeAddr(ULONG_PTR addr) {
    const Module* m = FindModuleByAddr(addr);
    wchar_t buf[512];
    if (m) FmtTrunc(buf, L"%s+0x%IX", m->name.c_str(), addr - m->base);
    else   FmtTrunc(buf, L"<outside any module: generated code/shellcode?>");
    return buf;
}

// ---------------------------------------------------------------------------
// 브레이크포인트
// ---------------------------------------------------------------------------
static void SetBp(ULONG_PTR addr, const Module& m, const std::string& func, bool extFunc = false) {
    if (g_bps.count(addr)) return;
    Breakpoint bp;
    bp.addr = addr;
    bp.moduleBase = m.base;
    bp.func = func;
    bp.extFunc = extFunc;
    bp.display = m.key + L"!" + Widen(func);
    // 데이터 export(변수)에 INT3 를 쓰면 대상의 데이터가 깨지므로, 실행 가능한 코드 페이지에만 건다.
    MEMORY_BASIC_INFORMATION mbi{};
    const DWORD kExec = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if (!VirtualQueryEx(g_hProcess, (LPCVOID)addr, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        !(mbi.Protect & kExec) || (mbi.Protect & PAGE_GUARD)) {
        Out(L"  [warn] %s @ 0x%p is not executable code (data export?); not watched\n", bp.display.c_str(), (void*)addr);
        return;
    }
    if (!ReadMem(addr, &bp.orig, 1) || !WriteByte(addr, 0xCC)) {
        Out(L"  [warn] %s @ 0x%p failed to set breakpoint (err=%lu)\n", bp.display.c_str(), (void*)addr, GetLastError());
        return;
    }
    bp.armed = true;
    g_bps[addr] = bp;
    Out(L"  [watch] %-45s @ 0x%p\n", bp.display.c_str(), (void*)addr);
}

static void AddSpec(const std::wstring& moduleKey, const std::string& func);

static void ResolveSpecInModule(const ApiSpec& spec, const Module& m, const std::vector<ExportInfo>& exps) {
    if (!spec.moduleKey.empty() && spec.moduleKey != m.key) return;
    for (const auto& e : exps) {
        if (e.name != spec.func) continue;
        if (!e.forwarded) {
            SetBp(m.base + e.rva, m, e.name);
        } else if (!spec.moduleKey.empty()) {
            // 명시적으로 지정한 모듈의 export가 forwarder면 실제 구현 위치를 따라간다.
            // (모듈 미지정 검색은 실제 구현 모듈에서 어차피 잡히므로 무시)
            size_t dot = e.forwarder.find('.');
            if (dot == std::string::npos) return;
            std::wstring tmod = ModuleKey(Widen(e.forwarder.substr(0, dot)));
            std::string tfunc = e.forwarder.substr(dot + 1);
            if (tfunc.empty() || tfunc[0] == '#') {
                Out(L"  [warn] %s!%S is an ordinal forwarder (%S); not followed.\n",
                    m.key.c_str(), e.name.c_str(), e.forwarder.c_str());
                return;
            }
            if (tmod.rfind(L"api-ms-", 0) == 0 || tmod.rfind(L"ext-ms-", 0) == 0) {
                Out(L"  [info] %s!%S → %S (API Set): watching kernelbase!%S as the likely target.\n",
                    m.key.c_str(), e.name.c_str(), e.forwarder.c_str(), tfunc.c_str());
                tmod = L"kernelbase";
            } else {
                Out(L"  [info] %s!%S is forwarded to %S; watching the target function.\n",
                    m.key.c_str(), e.name.c_str(), e.forwarder.c_str());
            }
            AddSpec(tmod, tfunc);
        }
        return;
    }
}

// spec을 추가하고 이미 로드된 모듈에 대해 즉시 해석한다.
static void AddSpec(const std::wstring& moduleKey, const std::string& func) {
    for (auto& s : g_specs)
        if (s.moduleKey == moduleKey && s.func == func) return;
    g_specs.push_back({moduleKey, func});
    ApiSpec spec = g_specs.back();
    for (auto& [base, m] : g_modules) {
        if (!spec.moduleKey.empty() && spec.moduleKey != m.key) continue;
        std::vector<ExportInfo> exps;
        if (ReadExports(m.base, exps)) ResolveSpecInModule(spec, m, exps);
    }
}

static void OnModuleLoaded(const Module& m) {
    for (const auto& a : g_addrSpecs)
        if (a.moduleKey == m.key && a.rva < m.size) SetBp(m.base + a.rva, m, a.func, true);

    std::vector<ExportInfo> exps;
    bool needed = false;
    for (auto& s : g_specs) if (s.moduleKey.empty() || s.moduleKey == m.key) { needed = true; break; }
    if (!needed || !ReadExports(m.base, exps)) return;
    std::vector<ApiSpec> specs = g_specs;   // ResolveSpecInModule이 g_specs를 늘릴 수 있으므로 복사본 순회
    for (auto& s : specs) ResolveSpecInModule(s, m, exps);
}

// ---------------------------------------------------------------------------
// 심볼 / 호출 스택 (dbghelp)
//  - 모듈 로드/언로드 때 dbghelp 에도 등록해 두고, API 호출 시 StackWalk64 로 스택을 따라간다.
//  - PDB 가 있으면 함수 이름을, 없으면 가장 가까운 export 이름을 표시한다.
// ---------------------------------------------------------------------------
static void InitSymbols() {
    if (g_symInit) return;      // 모듈 로드 요청자 추적에도 스택이 필요하므로 -stack 0 이어도 초기화
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS);
    std::wstring path = g_symPath;
    wchar_t env[2048];
    DWORD n = GetEnvironmentVariableW(L"_NT_SYMBOL_PATH", env, _countof(env));
    if (n && n < _countof(env)) path += (path.empty() ? L"" : L";") + std::wstring(env);
    g_symInit = SymInitializeW(g_hProcess, path.empty() ? nullptr : path.c_str(), FALSE) != FALSE;
    if (!g_symInit) Out(L"[warn] SymInitialize failed (err=%lu) - call stacks and load requesters are unavailable.\n", GetLastError());
}

// 대상 exe 가 있는 폴더도 PDB 검색 경로에 넣는다 (PDB 를 exe 옆에 두는 경우).
static void AddSymbolDir(const std::wstring& filePath) {
    if (!g_symInit) return;
    size_t p = filePath.find_last_of(L"\\/");
    if (p == std::wstring::npos) return;
    wchar_t cur[4096] = {};
    SymGetSearchPathW(g_hProcess, cur, _countof(cur));
    std::wstring path = cur;
    path += (path.empty() ? L"" : L";") + filePath.substr(0, p);
    SymSetSearchPathW(g_hProcess, path.c_str());
}

static void SymLoad(const std::wstring& path, ULONG_PTR base, DWORD size) {
    if (g_symInit && path != L"<unknown>")
        SymLoadModuleExW(g_hProcess, nullptr, path.c_str(), nullptr, base, size, nullptr, 0);
}

static void SymUnload(ULONG_PTR base) {
    if (g_symInit) SymUnloadModule64(g_hProcess, base);
}

// 리턴 주소 pc 를 "함수명+0x오프셋" 으로. 리턴 주소는 call 다음 명령이므로 pc-1 로 함수를 찾는다.
static std::wstring SymText(ULONG_PTR pc, bool returnAddr = true) {
    if (!g_symInit || !pc) return L"";
    alignas(SYMBOL_INFOW) BYTE buf[sizeof(SYMBOL_INFOW) + 512 * sizeof(wchar_t)] = {};
    auto* si = reinterpret_cast<SYMBOL_INFOW*>(buf);
    si->SizeOfStruct = sizeof(SYMBOL_INFOW);
    si->MaxNameLen = 512;
    DWORD64 disp = 0;
    if (!SymFromAddrW(g_hProcess, returnAddr ? pc - 1 : pc, &disp, si)) return L"";
    wchar_t out[700];
    FmtTrunc(out, L"%s+0x%llX%s", si->Name, (unsigned long long)(pc - si->Address),
               (si->Flags & SYMFLAG_EXPORT) ? L"  (nearest export, approximate)" : L"");
    return out;
}

// API 진입 시점의 스레드 컨텍스트에서 호출 스택을 출력한다.
static void PrintStack(HANDLE hThread, const CONTEXT& entryCtx, ULONG_PTR apiAddr, ULONG_PTR ret) {
    if (!g_symInit) return;
    CONTEXT c = entryCtx;
    STACKFRAME64 sf = {};
#ifdef _WIN64
    const DWORD machine = IMAGE_FILE_MACHINE_AMD64;     // x64 는 unwind 정보로 진입 시점부터 바로 따라갈 수 있다
    UNREFERENCED_PARAMETER(ret);
    c.Rip = apiAddr;        // INT3 직후라 RIP 가 +1 되어 있으므로 API 시작 주소로 맞춘다
    sf.AddrPC.Offset = c.Rip;
    sf.AddrStack.Offset = c.Rsp;
    sf.AddrFrame.Offset = c.Rbp;
#else
    // x86 은 함수 진입 직후(push ebp 전)라 EBP 가 아직 호출자 것이므로,
    // 리턴 주소를 꺼낸 "호출자 프레임" 상태로 한 단계 되돌려 시작한다.
    const DWORD machine = IMAGE_FILE_MACHINE_I386;
    c.Eip = (DWORD)ret;
    c.Esp += sizeof(DWORD);
    sf.AddrPC.Offset = c.Eip;
    sf.AddrStack.Offset = c.Esp;
    sf.AddrFrame.Offset = c.Ebp;
#endif
    sf.AddrPC.Mode = sf.AddrStack.Mode = sf.AddrFrame.Mode = AddrModeFlat;

    int shown = 0;
    for (int guard = 0; shown < g_stackDepth && guard < g_stackDepth + 4; ++guard) {
        if (!StackWalk64(machine, g_hProcess, hThread, &sf, &c, nullptr, SymFunctionTableAccess64,
                         SymGetModuleBase64, nullptr))
            break;
        ULONG_PTR pc = (ULONG_PTR)sf.AddrPC.Offset;
        if (!pc) break;
        if (pc == apiAddr) continue;            // x64 의 첫 프레임은 API 자기 자신
        std::wstring sym = SymText(pc);
        Out(L"      #%-2d 0x%p  %-34s %s\n", shown, (void*)pc, DescribeAddr(pc).c_str(), sym.c_str());
        ++shown;
    }
    if (shown == 0) Out(L"      (call stack unavailable)\n");
}

// "\Device\HarddiskVolume3\Windows\SysWOW64\x.dll" → "C:\Windows\SysWOW64\x.dll"
static std::wstring DevicePathToDos(const std::wstring& dev) {
    wchar_t drives[512] = {};
    if (!GetLogicalDriveStringsW(_countof(drives) - 1, drives)) return dev;
    for (const wchar_t* d = drives; *d; d += wcslen(d) + 1) {
        wchar_t letter[3] = {d[0], L':', 0};
        wchar_t target[MAX_PATH] = {};
        if (!QueryDosDeviceW(letter, target, _countof(target))) continue;
        size_t n = wcslen(target);
        if (dev.size() > n && _wcsnicmp(dev.c_str(), target, n) == 0 && dev[n] == L'\\')
            return std::wstring(letter) + dev.substr(n);
    }
    return dev;
}

// 프로세스에 실제로 매핑된 파일의 경로 (WoW64 리디렉션과 무관한 실제 위치)
static std::wstring MappedPath(HANDLE hProcess, ULONG_PTR base) {
    wchar_t buf[MAX_PATH * 2] = {};
    if (!GetMappedFileNameW(hProcess, (LPVOID)base, buf, _countof(buf))) return L"";
    return DevicePathToDos(buf);
}

static std::wstring PathFromHandle(HANDLE hFile, ULONG_PTR base) {
    wchar_t buf[MAX_PATH * 2] = {};
    if (hFile && hFile != INVALID_HANDLE_VALUE) {
        DWORD n = GetFinalPathNameByHandleW(hFile, buf, _countof(buf), FILE_NAME_NORMALIZED);
        if (n > 0 && n < _countof(buf)) {
            std::wstring s = buf;
            if (s.rfind(L"\\\\?\\UNC\\", 0) == 0) s = L"\\\\" + s.substr(8);
            else if (s.rfind(L"\\\\?\\", 0) == 0) s = s.substr(4);
            return s;
        }
    }
    std::wstring mapped = MappedPath(g_hProcess, base);
    return mapped.empty() ? L"<unknown>" : mapped;
}

// ---------------------------------------------------------------------------
// 로드 원인 / 로드 요청자 / 실행파일 의존성 판단
//  1) 로더 기록: PEB→Ldr 의 모듈 항목에 Windows 가 남긴 LoadReason, ParentDllBase, LoadTime 을 읽는다.
//     (문서화되지 않은 구조체라 오프셋은 Windows 8 ~ 11 공통 값. 값이 이상하면 쓰지 않는다)
//  2) 로드 요청자: LOAD_DLL 이벤트 순간의 스레드 스택에서 처음 나오는 비시스템 코드를 찾는다.
//  3) 실행파일 의존: exe 에서 시작해 정적 import/포워더/지연 로드 관계(부모)로 이어지거나,
//     대상 프로그램 코드가 직접 LoadLibrary 한 모듈. 그 밖의 모듈은 "의존성 밖".
// ---------------------------------------------------------------------------
#ifdef _WIN64
static const size_t kPebLdr = 0x18, kPebImageBase = 0x10, kLdrInLoadOrder = 0x10;
static const size_t kEntDllBase = 0x30, kEntParent = 0xB8, kEntLoadTime = 0x100, kEntReason = 0x10C, kEntSize = 0x110;
#else
static const size_t kPebLdr = 0x0C, kPebImageBase = 0x08, kLdrInLoadOrder = 0x0C;
static const size_t kEntDllBase = 0x18, kEntParent = 0x60, kEntLoadTime = 0x88, kEntReason = 0x94, kEntSize = 0x98;
#endif

static bool LoaderFieldsSupported() {
    static int cached = -1;
    if (cached < 0) {
        auto rtlGetVersion = (LONG(WINAPI*)(OSVERSIONINFOW*))GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
        OSVERSIONINFOW vi{sizeof(vi)};
        cached = (rtlGetVersion && rtlGetVersion(&vi) == 0 && vi.dwBuildNumber >= 9200) ? 1 : 0;
    }
    return cached == 1;
}

static bool ReadRemote(HANDLE h, ULONG_PTR addr, void* buf, SIZE_T size) {
    SIZE_T rd = 0;
    return ReadProcessMemory(h, (LPCVOID)addr, buf, size, &rd) && rd == size;
}

// 대상 프로세스의 로더 모듈 목록 → base 별 LdrInfo
static bool ReadLoaderTable(HANDLE hProc, std::map<ULONG_PTR, LdrInfo>& out, ULONG_PTR* exeBase) {
    using NtQipFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto ntQip = (NtQipFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    struct { LONG_PTR exitStatus; ULONG_PTR peb; ULONG_PTR affinity; LONG_PTR basePri; ULONG_PTR pid, parentPid; } pbi{};
    if (!ntQip || ntQip(hProc, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), nullptr) < 0 || !pbi.peb) return false;
    ULONG_PTR ldr = 0;
    if (!ReadRemote(hProc, pbi.peb + kPebLdr, &ldr, sizeof(ldr)) || !ldr) return false;
    if (exeBase) ReadRemote(hProc, pbi.peb + kPebImageBase, exeBase, sizeof(*exeBase));
    const bool fields = LoaderFieldsSupported();
    const ULONG_PTR head = ldr + kLdrInLoadOrder;
    ULONG_PTR cur = 0;
    if (!ReadRemote(hProc, head, &cur, sizeof(cur))) return false;
    for (int i = 0; cur && cur != head && i < 8192; ++i) {
        BYTE e[kEntSize];
        if (!ReadRemote(hProc, cur, e, sizeof(e))) break;
        ULONG_PTR base = *(ULONG_PTR*)(e + kEntDllBase);
        LdrInfo li;
        if (fields) {
            li.reason = *(LONG*)(e + kEntReason);
            li.parent = *(ULONG_PTR*)(e + kEntParent);
            li.loadTime = *(ULONGLONG*)(e + kEntLoadTime);
            li.valid = li.reason >= -1 && li.reason <= 9;   // 구조가 다르면 엉뚱한 값이 나오므로 버린다
        }
        if (base) out[base] = li;
        cur = *(ULONG_PTR*)e;   // InLoadOrderLinks.Flink
    }
    return true;
}

static const wchar_t* ReasonText(int r) {
    switch (r) {
    case 0: return L"static import";
    case 1: return L"static forwarder";
    case 2: return L"dynamic forwarder";
    case 3: return L"delay-load";
    case 4: return L"LoadLibrary (runtime load)";
    case 5: return L"mapped as image (AsImage)";
    case 6: return L"mapped as data (AsData)";
    case 7: case 8: return L"enclave";
    case 9: return L"hotpatch image";
    default: return L"unknown";
    }
}
static bool IsDependencyReason(int r) { return r >= 0 && r <= 3; }

static const wchar_t* KindText(int k) {
    switch (k) {
    case LK_INIT:          return L"loader/system DLL during process initialization";
    case LK_PROGRAM:       return L"target program code";
    case LK_CALLBACK:      return L"user32 kernel callback (__ClientLoadLibrary: load path of SetWindowsHookEx global hook DLLs and theme DLLs)";
    case LK_REMOTE_THREAD: return L"thread started at LoadLibrary (likely CreateRemoteThread injection)";
    case LK_OTHER_DLL:     return L"code in a DLL outside the executable's dependencies";
    case LK_OUTSIDE:       return L"code outside any module (shellcode/manual mapping suspected)";
    case LK_SYSTEM:        return L"inside a system DLL (requesting code not found on the stack)";
    default:               return L"";
    }
}

// "CN=x, O=MarkAny Inc., L=Seoul" → "MarkAny Inc."
static std::wstring SignerOrg(const std::wstring& dn) {
    size_t p = (dn.rfind(L"O=", 0) == 0) ? 0 : dn.find(L", O=");
    if (p == std::wstring::npos) return L"";
    p += (p == 0) ? 2 : 4;
    if (p < dn.size() && dn[p] == L'"') {
        size_t e = dn.find(L'"', p + 1);
        return dn.substr(p + 1, e == std::wstring::npos ? std::wstring::npos : e - p - 1);
    }
    size_t e = dn.find(L", ", p);
    return dn.substr(p, e == std::wstring::npos ? std::wstring::npos : e - p);
}

static void FillSigner(Module& m) {
    if (g_checkSign) {
        const SignInfo& s = GetSignInfo(m.path);
        m.sign = SignText(s);
        if (s.isSigned && s.trust == 0) m.org = SignerOrg(s.subject);
        m.msSigned = m.org == L"Microsoft Corporation";
    } else {
        wchar_t win[MAX_PATH] = {};
        GetWindowsDirectoryW(win, MAX_PATH);
        m.msSigned = Lower(m.path).rfind(Lower(win) + L"\\", 0) == 0;
    }
}

static const Module* FindByBase(const std::vector<Module*>& mods, ULONG_PTR base) {
    for (const Module* m : mods) if (m->base == base) return m;
    return nullptr;
}

static void ComputeOwnership(const std::vector<Module*>& mods, ULONG_PTR exeBase) {
    for (Module* m : mods)
        m->owned = m->base == exeBase || m->key == L"ntdll" || m->key == L"kernel32" || m->key == L"kernelbase";
    for (bool changed = true; changed;) {
        changed = false;
        for (Module* m : mods) {
            if (m->owned) continue;
            bool own = m->loadKind == LK_PROGRAM;
            if (!own && m->ldr.valid && IsDependencyReason(m->ldr.reason)) {
                const Module* parent = FindByBase(mods, m->ldr.parent);
                own = parent && parent->owned;
            }
            if (own) { m->owned = true; changed = true; }
        }
    }
}

static bool IsSuspect(const Module& m, const std::wstring& exeOrg) {
    return g_checkSign && !m.owned && !m.msSigned && !(!exeOrg.empty() && m.org == exeOrg);
}

static std::wstring LoadTimeText(ULONGLONG t) {
    FILETIME ft{(DWORD)t, (DWORD)(t >> 32)};
    SYSTEMTIME utc, local;
    if (!t || !FileTimeToSystemTime(&ft, &utc) || !SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) return L"";
    wchar_t buf[64];
    FmtTrunc(buf, L"%02u:%02u:%02u.%03u", local.wHour, local.wMinute, local.wSecond, local.wMilliseconds);
    return buf;
}

static std::wstring RequestText(const Module& m) {
    std::wstring s = KindText(m.loadKind);
    if (!m.loadVia.empty()) s += L" (via " + m.loadVia + L")";
    if (!m.loadBy.empty()) s += L"  @ " + m.loadBy;
    return s;
}

// 모듈 한 개의 "로드: ..." 설명 줄
static std::wstring LoadLine(const Module& m, const std::vector<Module*>& mods, ULONG_PTR exeBase,
                             const std::wstring& exeOrg) {
    std::wstring s = L"load: ";
    if (m.base == exeBase) {
        s += L"the executable itself";
    } else {
        if (m.ldr.valid) {
            s += ReasonText(m.ldr.reason);
            if (IsDependencyReason(m.ldr.reason) && m.ldr.parent) {
                const Module* p = FindByBase(mods, m.ldr.parent);
                wchar_t hex[32];
                FmtTrunc(hex, L"0x%p", (void*)m.ldr.parent);
                s += L" ← " + (p ? p->name : std::wstring(hex));
            }
            if (!IsDependencyReason(m.ldr.reason)) {
                std::wstring t = LoadTimeText(m.ldr.loadTime);
                if (!t.empty()) s += L" " + t;
            }
        } else {
            s += L"no load reason recorded";
        }
        if (m.loadKind != LK_NONE) s += L", requested by: " + RequestText(m);
        s += m.owned ? L"  [exe dependency]" : L"  [outside dependencies]";
        if (IsSuspect(m, exeOrg)) s += L"  ★suspect external";
    }
    return s;
}

static void PrintModuleTable(const std::wstring& title, const std::vector<Module*>& mods, ULONG_PTR exeBase) {
    std::wstring exeOrg;
    if (const Module* exe = FindByBase(mods, exeBase)) exeOrg = exe->org;
    Out(L"\n=== %s (%zu) ===\n", title.c_str(), mods.size());
    Out(L"  %-*s  %-10s  %s\n", (int)sizeof(ULONG_PTR) * 2 + 2, L"Base", L"Size", L"Path");
    for (const Module* m : mods) {
        Out(L"  0x%p  0x%08X  %s\n", (void*)m->base, m->size, m->path.c_str());
        if (!m->sign.empty()) Out(L"      └ %s\n", m->sign.c_str());
        Out(L"      └ %s\n", LoadLine(*m, mods, exeBase, exeOrg).c_str());
    }

    size_t outside = 0, suspect = 0;
    for (const Module* m : mods) if (!m->owned) { ++outside; if (IsSuspect(*m, exeOrg)) ++suspect; }
    Out(L"\n=== Modules outside the executable's dependencies: %zu (★suspect external: %zu, not signed by Microsoft%s) ===\n", outside, suspect,
        exeOrg.empty() ? L"" : (L"/" + exeOrg).c_str());
    if (!LoaderFieldsSupported()) Out(L"  (this Windows version has no loader records; the classification may be inaccurate)\n");
    for (const Module* m : mods) {
        if (m->owned) continue;
        std::wstring why = m->ldr.valid ? ReasonText(m->ldr.reason) : L"no load reason recorded";
        if (m->ldr.valid && IsDependencyReason(m->ldr.reason))
            if (const Module* p = FindByBase(mods, m->ldr.parent)) why += L" ← " + p->name;
        if (m->loadKind != LK_NONE) why += L", requested by: " + std::wstring(KindText(m->loadKind));
        Out(L"  %s %-28s %s%s%s\n", IsSuspect(*m, exeOrg) ? L"★" : L" ", m->name.c_str(), why.c_str(),
            m->org.empty() ? L"" : L", signer: ", m->org.c_str());
    }
    Out(L"\n");
}

static std::vector<Module*> AllModules() {
    std::vector<Module*> v;
    for (auto& [b, m] : g_modules) v.push_back(&m);
    return v;
}

static void RefreshLoaderInfo() {
    std::map<ULONG_PTR, LdrInfo> t;
    ReadLoaderTable(g_hProcess, t, nullptr);
    for (auto& [b, m] : g_modules)
        if (auto it = t.find(b); it != t.end()) m.ldr = it->second;
    ComputeOwnership(AllModules(), g_exeBase);
}

static void PrintModules() {
    RefreshLoaderInfo();
    PrintModuleTable(L"Loaded modules", AllModules(), g_exeBase);
}

// 스레드의 현재 위치부터 리턴 주소 목록
static std::vector<ULONG_PTR> WalkFrames(HANDLE hThread, CONTEXT c, int maxFrames) {
    std::vector<ULONG_PTR> out;
    if (!g_symInit) return out;
    STACKFRAME64 sf = {};
#ifdef _WIN64
    const DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    sf.AddrPC.Offset = c.Rip; sf.AddrStack.Offset = c.Rsp; sf.AddrFrame.Offset = c.Rbp;
#else
    const DWORD machine = IMAGE_FILE_MACHINE_I386;
    sf.AddrPC.Offset = c.Eip; sf.AddrStack.Offset = c.Esp; sf.AddrFrame.Offset = c.Ebp;
#endif
    sf.AddrPC.Mode = sf.AddrStack.Mode = sf.AddrFrame.Mode = AddrModeFlat;
    while ((int)out.size() < maxFrames &&
           StackWalk64(machine, g_hProcess, hThread, &sf, &c, nullptr, SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
        if (!sf.AddrPC.Offset) break;
        out.push_back((ULONG_PTR)sf.AddrPC.Offset);
    }
    return out;
}

static ULONG_PTR ExportAddr(const wchar_t* key, const char* name) {
    for (auto& [b, m] : g_modules) {
        if (m.key != key) continue;
        std::vector<ExportInfo> e;
        if (ReadExports(b, e))
            for (auto& x : e) if (!x.forwarded && x.name == name) return b + x.rva;
    }
    return 0;
}

static bool IsLoadLibraryAddr(ULONG_PTR a) {
    const Module* m = FindModuleByAddr(a);
    if (!m || (m->key != L"kernel32" && m->key != L"kernelbase")) return false;
    std::vector<ExportInfo> e;
    if (!ReadExports(m->base, e)) return false;
    for (auto& x : e)
        if (!x.forwarded && m->base + x.rva == a && x.name.rfind("LoadLibrary", 0) == 0) return true;
    return false;
}

static ULONG_PTR ThreadStartAddr(HANDLE hThread) {
    using NtQitFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto ntQit = (NtQitFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    ULONG_PTR a = 0;
    if (ntQit) ntQit(hThread, 9 /*ThreadQuerySetWin32StartAddress*/, &a, sizeof(a), nullptr);
    return a;
}

static std::wstring FrameText(ULONG_PTR pc, bool returnAddr = true) {
    std::wstring s = DescribeAddr(pc), sym = SymText(pc, returnAddr);
    if (!sym.empty()) s += L" (" + sym + L")";
    return s;
}

// LOAD_DLL 이벤트 순간 (스레드는 로더 안에서 멈춰 있음) 스택으로 로드 요청자를 추정한다.
static void ClassifyLoad(DWORD tid, Module& m) {
    auto th = g_threads.find(tid);
    if (th == g_threads.end()) return;
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th->second, &ctx)) return;
    if (!g_kiUserCallback) g_kiUserCallback = ExportAddr(L"ntdll", "KiUserCallbackDispatcher");

    const Module* via = nullptr;
    const std::vector<ULONG_PTR> frames = WalkFrames(th->second, ctx, 64);
    static const bool dbg = GetEnvironmentVariableW(L"APIMON_DEBUG_LOAD", nullptr, 0) > 0;
    if (dbg) for (ULONG_PTR pc : frames) Out(L"        . %s\n", FrameText(pc).c_str());
    auto keyAt = [&](size_t i) -> std::wstring {
        const Module* x = FindModuleByAddr(frames[i]);
        return x ? x->key : L"";
    };
    for (size_t i = 0; i < frames.size(); ++i) {
        const ULONG_PTR pc = frames[i];
        const Module* fm = FindModuleByAddr(pc);
        if (!fm) { m.loadKind = LK_OUTSIDE; m.loadBy = FrameText(pc); return; }
        if (fm->base == m.base) continue;
        // 훅 DLL 주입 경로: 커널이 user32!__ClientLoadLibrary 콜백을 부르고 그 함수가 바로 LoadLibraryExW 를 부른다.
        //   [.. kernelbase!LoadLibraryExW] [user32 한 프레임] [ntdll!KiUserCallbackDispatcher]
        // (일반 윈도우 메시지 콜백은 user32 프레임이 여러 개이거나 다른 DLL 이 끼어 있다)
        if (g_kiUserCallback && pc >= g_kiUserCallback && pc < g_kiUserCallback + 0x80 && i >= 2 &&
            keyAt(i - 1) == L"user32" && (keyAt(i - 2) == L"kernelbase" || keyAt(i - 2) == L"kernel32")) {
            m.loadKind = LK_CALLBACK;
            m.loadBy = FrameText(frames[i - 1]);
            return;
        }
        const bool system = fm->msSigned && fm->base != g_exeBase;
        if (!system) {
            m.loadKind = fm->owned ? LK_PROGRAM : LK_OTHER_DLL;
            m.loadBy = FrameText(pc);
            if (via) m.loadVia = via->name;
            return;
        }
        if (fm->key != L"ntdll" && fm->key != L"kernelbase" && fm->key != L"kernel32") via = fm;
    }
    ULONG_PTR start = ThreadStartAddr(th->second);
    if (start && IsLoadLibraryAddr(start)) {
        m.loadKind = LK_REMOTE_THREAD;
        m.loadBy = L"thread start address " + FrameText(start, false);
        return;
    }
    m.loadKind = g_initialBpSeen ? LK_SYSTEM : LK_INIT;
    if (via) m.loadVia = via->name;
}

static void AddModule(ULONG_PTR base, HANDLE hFile, DWORD tid) {
    // 언로드 이벤트 없이 같은 주소에 다시 로드된 경우: 이전 모듈의 브레이크포인트/심볼 정보를 먼저 정리한다
    // (남겨 두면 새 모듈에 INT3 를 못 걸고, dbghelp 에 같은 주소가 중복 등록된다)
    if (g_modules.count(base)) {
        for (auto b = g_bps.begin(); b != g_bps.end();) b = (b->second.moduleBase == base) ? g_bps.erase(b) : std::next(b);
        SymUnload(base);
        g_modules.erase(base);
    }
    Module m;
    m.base = base;
    m.path = PathFromHandle(hFile, base);
    size_t p = m.path.find_last_of(L"\\/");
    m.name = (p == std::wstring::npos) ? m.path : m.path.substr(p + 1);
    m.key = ModuleKey(m.name);
    m.size = RemoteImageSize(base);
    FillSigner(m);
    g_modules[base] = m;
    Module& mod = g_modules[base];
    SymLoad(mod.path, base, mod.size);

    // attach 직후의 LOAD_DLL 이벤트는 이미 로드된 모듈을 알려 주는 것이라 스택이 의미 없다.
    if (tid && base != g_exeBase && !(g_attached && !g_initialBpSeen)) {
        RefreshLoaderInfo();
        ClassifyLoad(tid, mod);
        ComputeOwnership(AllModules(), g_exeBase);
    }
    if (g_initialBpSeen) {
        Out(L"[LOAD]   0x%p  0x%08X  %s\n", (void*)base, mod.size, mod.path.c_str());
        if (!mod.sign.empty()) Out(L"      └ %s\n", mod.sign.c_str());
        if (mod.loadKind != LK_NONE) Out(L"      └ requested by: %s\n", RequestText(mod).c_str());
        std::wstring exeOrg = g_modules.count(g_exeBase) ? g_modules[g_exeBase].org : L"";
        if (IsSuspect(mod, exeOrg))
            Out(L"      └ ★suspect external: outside the executable's dependencies, not signed by Microsoft%s\n",
                exeOrg.empty() ? L"" : (L"/" + exeOrg).c_str());
    }
    OnModuleLoaded(mod);
}

static void RemoveModule(ULONG_PTR base) {
    auto it = g_modules.find(base);
    if (it == g_modules.end()) return;
    Out(L"[UNLOAD] 0x%p  %s\n", (void*)base, it->second.path.c_str());
    for (auto b = g_bps.begin(); b != g_bps.end();) {
        if (b->second.moduleBase == base) b = g_bps.erase(b);
        else ++b;
    }
    SymUnload(base);
    g_modules.erase(it);
}

// ---------------------------------------------------------------------------
// 싱글 스텝 처리 (다른 스레드 일시 정지 → 한 명령 실행 → INT3 재설치)
// ---------------------------------------------------------------------------
static void FinishStep() {
    if (!g_stepTid) return;
    auto it = g_bps.find(g_stepBp);
    if (it != g_bps.end() && !it->second.armed) {
        if (WriteByte(it->second.addr, 0xCC)) it->second.armed = true;
    }
    for (HANDLE h : g_suspended) ResumeThread(h);
    g_suspended.clear();
    g_stepTid = 0;
    g_stepBp = 0;
}

// 스텝 중인 스레드가 대상 프로그램 자신에 의해 일시 정지돼 있으면 스텝이 끝나지 않고,
// 그동안 다른 스레드는 모두 멈춰 있어 대상이 굳는다. 일정 시간이 지나면 스텝을 취소하고 나머지를 풀어 준다.
// (트랩 플래그를 지우고 INT3 를 다시 설치하므로, 그 스레드는 나중에 같은 위치에서 다시 걸린다)
// 종료 요청 중에는 분리를 미루지 않도록 0.5초만 기다린다 (창 닫기·로그오프는 몇 초 안에 강제 종료됨).
static void AbortStepIfStuck() {
    if (!g_stepTid || GetTickCount64() - g_stepStart < (g_quit ? 500u : 3000u)) return;
    g_abortedStepTid = g_stepTid;   // 이미 끝난 스텝의 이벤트가 늦게 오면 무시하기 위해
    g_abortedAt = GetTickCount64();
    if (auto t = g_threads.find(g_stepTid); t != g_threads.end()) {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(t->second, &c)) { c.EFlags &= ~0x100u; SetThreadContext(t->second, &c); }
    }
    Out(L"[warn] thread %lu did not finish a single step in 3 seconds (suspended by the target?); released other threads.\n",
        g_stepTid);
    FinishStep();
}

// ---------------------------------------------------------------------------
// 인자 값 표시
//  API 진입 시점(첫 명령에서 멈춤)의 레지스터/스택에서 읽는다.
//   x86 : 인자 N = [ESP + 4*N]   ([ESP] 는 리턴 주소)
//   x64 : 인자 1~4 = RCX, RDX, R8, R9 / 인자 N(5~) = [RSP + 8*N]
// ---------------------------------------------------------------------------
static bool ArgSlot(const CONTEXT& c, int idx, ULONG_PTR& v) {
#ifdef _WIN64
    switch (idx) {
    case 1: v = c.Rcx; return true;
    case 2: v = c.Rdx; return true;
    case 3: v = c.R8;  return true;
    case 4: v = c.R9;  return true;
    }
    return ReadMem(c.Rsp + 8 * (ULONG_PTR)idx, &v, sizeof(v));
#else
    DWORD d = 0;
    if (!ReadMem(c.Esp + 4 * (ULONG_PTR)idx, &d, sizeof(d))) return false;
    v = d;
    return true;
#endif
}

// 원격 NUL 종료 문자열 (페이지 단위로 읽어 읽을 수 없는 곳에서 멈춤)
static bool ReadRemoteCStr(ULONG_PTR addr, size_t cs, size_t maxChars, std::vector<BYTE>& out, bool& truncated) {
    truncated = false;
    BYTE buf[256];
    while (out.size() < maxChars * cs) {
        ULONG_PTR a = addr + out.size();
        size_t n = std::min<size_t>(sizeof(buf), 0x1000 - (a & 0xFFF));
        n -= n % cs;
        if (n == 0) n = cs;
        if (!ReadMem(a, buf, n)) { truncated = !out.empty(); return !out.empty(); }
        for (size_t i = 0; i + cs <= n; i += cs) {
            if (buf[i] == 0 && (cs == 1 || buf[i + 1] == 0)) return true;
            out.insert(out.end(), buf + i, buf + i + cs);
            if (out.size() >= maxChars * cs) { truncated = true; return true; }
        }
    }
    return true;
}

static std::wstring EscapeText(const std::wstring& s) {
    std::wstring r;
    for (wchar_t c : s) {
        if (c == L'\r') r += L"\\r";
        else if (c == L'\n') r += L"\\n";
        else if (c == L'\t') r += L"\\t";
        else if (c == L'"') r += L"\\\"";
        else if (c < 0x20) { wchar_t b[8]; FmtTrunc(b, L"\\x%02X", (unsigned)c); r += b; }
        else r += c;
    }
    return r;
}

static std::wstring FormatArg(const ArgSpec& a, ULONG_PTR v) {
    wchar_t b[256];
    switch (a.kind) {
    case AK_STR_A:
    case AK_STR_W: {
        if (!v) return L"NULL";
        if (v < 0x10000) { FmtTrunc(b, L"0x%IX (not a string: ordinal/integer %Iu)", v, v); return b; }
        FmtTrunc(b, L"0x%p ", (void*)v);
        std::vector<BYTE> raw;
        bool truncated = false;
        const size_t cs = a.kind == AK_STR_W ? 2 : 1;
        if (!ReadRemoteCStr(v, cs, 260, raw, truncated)) return std::wstring(b) + L"<unreadable>";
        std::wstring s;
        if (cs == 2) s.assign((const wchar_t*)raw.data(), raw.size() / 2);
        else if (!raw.empty()) {
            int n = MultiByteToWideChar(CP_ACP, 0, (const char*)raw.data(), (int)raw.size(), nullptr, 0);
            s.resize(n);
            MultiByteToWideChar(CP_ACP, 0, (const char*)raw.data(), (int)raw.size(), s.data(), n);
        }
        return std::wstring(b) + L"\"" + EscapeText(s) + L"\"" + (truncated ? L"…" : L"");
    }
    case AK_U8:  FmtTrunc(b, L"0x%02X (%u)", (unsigned)(BYTE)v, (unsigned)(BYTE)v); return b;
    case AK_U16: FmtTrunc(b, L"0x%04X (%u)", (unsigned)(WORD)v, (unsigned)(WORD)v); return b;
    case AK_I16: FmtTrunc(b, L"0x%04X (%d)", (unsigned)(WORD)v, (int)(short)v); return b;
    case AK_U32: FmtTrunc(b, L"0x%08X (%u)", (DWORD)v, (DWORD)v); return b;
    case AK_I32: FmtTrunc(b, L"0x%08X (%d)", (DWORD)v, (int)(DWORD)v); return b;
    case AK_BOOL:
        if ((DWORD)v == 0) return L"FALSE";
        if ((DWORD)v == 1) return L"TRUE";
        FmtTrunc(b, L"0x%X (TRUE)", (DWORD)v);
        return b;
    case AK_SOCKET:
        if (v == (ULONG_PTR)INVALID_SOCKET) return L"INVALID_SOCKET";
        FmtTrunc(b, L"%Iu (0x%IX)", v, v);
        return b;
    case AK_HMODULE: {
        if (!v) return L"NULL";
        // LoadLibraryEx(AS_DATAFILE 등)로 얻은 핸들은 하위 비트가 켜져 있다
        auto it = g_modules.find(v & ~(ULONG_PTR)3);
        FmtTrunc(b, L"0x%p (%s)", (void*)v, it != g_modules.end() ? it->second.name.c_str() : L"not a loaded module");
        return b;
    }
    case AK_SOCKADDR: {
        if (!v) return L"NULL";
        sockaddr_in6 sa{};
        if (!ReadMem(v, &sa, sizeof(sockaddr_in))) { FmtTrunc(b, L"0x%p <unreadable>", (void*)v); return b; }
        wchar_t ip[64] = {};
        if (sa.sin6_family == AF_INET) {
            auto* s4 = (sockaddr_in*)&sa;
            InetNtopW(AF_INET, &s4->sin_addr, ip, _countof(ip));
            FmtTrunc(b, L"0x%p (%s:%u)", (void*)v, ip, ntohs(s4->sin_port));
        } else if (sa.sin6_family == AF_INET6 && ReadMem(v, &sa, sizeof(sa))) {
            InetNtopW(AF_INET6, &sa.sin6_addr, ip, _countof(ip));
            FmtTrunc(b, L"0x%p ([%s]:%u)", (void*)v, ip, ntohs(sa.sin6_port));
        } else {
            FmtTrunc(b, L"0x%p (family=%u)", (void*)v, (unsigned)sa.sin6_family);
        }
        return b;
    }
    default:
        FmtTrunc(b, L"0x%p", (void*)v);
        return b;
    }
}

// "AcceptEx(WSAIoctl)" → "AcceptEx"
static std::string BaseFuncName(const std::string& func) {
    size_t p = func.find('(');
    return p == std::string::npos ? func : func.substr(0, p);
}

static void PrintArgs(const Breakpoint& bp, const CONTEXT& ctx, const wchar_t* indent) {
    auto it = g_argDefs.find(BaseFuncName(bp.func));
    if (it == g_argDefs.end()) return;
    for (const ArgSpec& a : it->second) {
        ULONG_PTR v = 0;
        if (!ArgSlot(ctx, a.index, v)) continue;    // 읽을 수 없으면 생략
        Out(L"%sarg%d  %-9s = %s\n", indent, a.index, a.type.c_str(), FormatArg(a, v).c_str());
    }
}

// ---------------------------------------------------------------------------
// 짝 API 집계 (-pair 획득:해제, 예: WSAStartup:WSACleanup)
//  호출한 모듈별로 획득/해제 횟수를 세어, 해제가 더 많아지는 순간 경고하고 감시 종료 시 표로 출력한다.
//  호출 모듈은 직접 호출자이되, 그것이 kernel32/ws2_32 같은 API 계층이면 스택에서 그 바깥 모듈을 쓴다.
//  (예: LoadLibraryW → LoadLibraryExW 는 LoadLibraryW 를 부른 모듈로 센다)
// ---------------------------------------------------------------------------
static bool IsApiLayerModule(const std::wstring& key) {
    return key == L"kernel32" || key == L"kernelbase" || key == L"ntdll" ||
           key == L"ws2_32" || key == L"wsock32" || key == L"mswsock";
}

static std::wstring PairOwner(HANDLE hThread, const CONTEXT& ctx, ULONG_PTR apiAddr, ULONG_PTR ret) {
    const Module* m = FindModuleByAddr(ret);
    if (!m) return L"<outside any module>";
    if (!IsApiLayerModule(m->key) || !g_symInit) return m->name;
    CONTEXT c = ctx;
#ifdef _WIN64
    c.Rip = apiAddr;
#else
    c.Eip = (DWORD)ret;         // 호출자 프레임에서 시작 (PrintStack 과 같은 방식)
    c.Esp += sizeof(DWORD);
#endif
    for (ULONG_PTR pc : WalkFrames(hThread, c, 24)) {
        if (pc == apiAddr) continue;
        const Module* f = FindModuleByAddr(pc);
        if (!f) return L"<outside any module>";
        if (!IsApiLayerModule(f->key)) return f->name;
    }
    return m->name;
}

static std::wstring NowText() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t b[32];
    FmtTrunc(b, L"%02u:%02u:%02u.%03u", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return b;
}

static bool InList(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

// outerFunc: ↳ 내부 호출이면 바깥 호출 함수 이름 (같은 짝의 바깥 호출이 이미 세어졌으면 다시 세지 않는다)
static void CountPair(const Breakpoint& bp, HANDLE hThread, const CONTEXT& ctx, ULONG_PTR ret,
                      const std::string* outerFunc, const wchar_t* indent) {
    const std::string f = BaseFuncName(bp.func);
    std::wstring owner;
    for (size_t i = 0; i < g_pairs.size(); ++i) {
        const PairDef& p = g_pairs[i];
        const bool isAcq = InList(p.acq, f), isRel = InList(p.rel, f);
        if (!isAcq && !isRel) continue;
        if (outerFunc) {
            std::string of = BaseFuncName(*outerFunc);
            if (InList(p.acq, of) || InList(p.rel, of)) continue;
        }
        if (owner.empty()) owner = PairOwner(hThread, ctx, bp.addr, ret);
        PairCount& c = g_pairCounts[i][owner];
        if (isAcq) { ++c.acq; c.lastAcq = NowText(); }
        else       { ++c.rel; c.lastRel = NowText(); }
        unsigned long long totalAcq = 0, totalRel = 0;
        for (const auto& [k, v] : g_pairCounts[i]) { totalAcq += v.acq; totalRel += v.rel; }
        Out(L"%s[pair] %s  %s: acquire %llu / release %llu   (process total %llu / %llu)\n", indent, p.label.c_str(),
            owner.c_str(), c.acq, c.rel, totalAcq, totalRel);
        if (isRel && c.rel > c.acq)
            Out(L"%s★ PAIR MISMATCH: %s has released more times (%llu) than it acquired (%llu)\n", indent, owner.c_str(),
                c.rel, c.acq);
        if (isRel && totalRel >= totalAcq)
            Out(L"%s★ Process-wide releases have reached acquires - it may now be fully released%s\n", indent,
                g_attached ? L" (calls before attach are not counted)" : L"");
    }
}

static void PrintPairSummary() {
    for (size_t i = 0; i < g_pairs.size(); ++i) {
        const PairDef& p = g_pairs[i];
        Out(L"\n=== Pair API call counts: %s ===\n", p.label.c_str());
        if (g_attached) Out(L"  (only calls after attach are counted; acquires made before attach are not included)\n");
        std::vector<std::pair<std::wstring, PairCount>> rows(g_pairCounts[i].begin(), g_pairCounts[i].end());
        if (rows.empty()) { Out(L"  no calls\n"); continue; }
        std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
            long long da = (long long)a.second.acq - (long long)a.second.rel;
            long long db = (long long)b.second.acq - (long long)b.second.rel;
            return da != db ? da < db : a.first < b.first;
        });
        Out(L"  %-40s %8s %8s %8s\n", L"Calling module", L"Acquire", L"Release", L"Diff");
        unsigned long long totalAcq = 0, totalRel = 0;
        for (const auto& [owner, c] : rows) {
            long long d = (long long)c.acq - (long long)c.rel;
            std::wstring mark;
            if (d < 0) mark = L"  ★ more releases (last release " + c.lastRel + L")";
            else if (d > 0) mark = L"  (acquired, not released)";
            Out(L"  %-40s %8llu %8llu %+8lld%s\n", owner.c_str(), c.acq, c.rel, d, mark.c_str());
            totalAcq += c.acq;
            totalRel += c.rel;
        }
        Out(L"  %-40s %8llu %8llu %+8lld\n", L"Total", totalAcq, totalRel, (long long)totalAcq - (long long)totalRel);
        Out(L"  ※ Counts are function entries. A failed acquire (e.g. a failed WSAStartup) still counts once.\n");
    }
}

static void ReportHit(DWORD tid, const Breakpoint& bp, ULONG_PTR sp, ULONG_PTR ret, HANDLE hThread,
                      const CONTEXT& ctx) {
    // kernel32!X 가 kernelbase!X 로 jmp 하는 스텁인 경우 같은 호출이 두 번 잡히므로 하나로 합친다.
    LastHit& lh = g_lastHit[tid];
    if (lh.valid && !lh.merged && lh.sp == sp && lh.ret == ret && lh.func == bp.func &&
        lh.modBase != bp.moduleBase) {
        lh.merged = true;
        lh.modBase = bp.moduleBase;     // 실제 실행 중인 모듈 (아래의 내부 호출 판단에 사용)
        return;
    }
    const Module* caller = FindModuleByAddr(ret);
    // 확장 함수를 같은 모듈 안에서 부른 경우(예: export AcceptEx 래퍼 → 내부 AcceptEx)는
    // 바깥 호출이 이미 기록됐으므로 생략한다.
    if (bp.extFunc && caller && caller->base == bp.moduleBase) return;

    // 감시 중인 다른 API 안에서 호출된 경우 (예: accept → WSAAccept, LoadLibraryW → LoadLibraryExW):
    // 직전 기록이 같은 스레드의 바깥 호출이고(SP 가 더 깊음), 호출자가 그 API 의 모듈이며,
    // 바깥 호출의 리턴 주소가 아직 스택에 남아 있으면(=아직 리턴하지 않음) 내부 호출로 본다.
    ULONG_PTR outerSlot = 0;
    if (lh.valid && sp < lh.sp && caller && caller->base == lh.modBase &&
        ReadMem(lh.sp, &outerSlot, sizeof(outerSlot)) && outerSlot == lh.ret) {
        Out(L"      ↳ inside %s: called %s\n", lh.display.c_str(), bp.display.c_str());
        PrintArgs(bp, ctx, L"          ");
        CountPair(bp, hThread, ctx, ret, &lh.func, L"          ");
        lh.sp = sp; lh.ret = ret; lh.func = bp.func; lh.modBase = bp.moduleBase; lh.merged = false;
        lh.display = bp.display;
        return;
    }
    lh.valid = true; lh.merged = false; lh.sp = sp; lh.ret = ret; lh.func = bp.func; lh.modBase = bp.moduleBase;
    lh.display = bp.display;

    ++g_hitCount;
    SYSTEMTIME st;
    GetLocalTime(&st);
    Out(L"[%02u:%02u:%02u.%03u] TID=%-6lu %-34s caller=0x%p  module=%s\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, tid,
        bp.display.c_str(), (void*)ret, DescribeAddr(ret).c_str());
    PrintArgs(bp, ctx, L"      ");
    CountPair(bp, hThread, ctx, ret, nullptr, L"      ");
    if (g_stackDepth > 0) PrintStack(hThread, ctx, bp.addr, ret);
}

static DWORD OnException(const DEBUG_EVENT& ev) {
    const EXCEPTION_RECORD& er = ev.u.Exception.ExceptionRecord;
    const ULONG_PTR addr = (ULONG_PTR)er.ExceptionAddress;
    const DWORD tid = ev.dwThreadId;

    if (er.ExceptionCode == EXCEPTION_BREAKPOINT) {
        auto it = g_bps.find(addr);
        if (it == g_bps.end()) {
            if (!g_initialBpSeen) {             // 로더/attach 시의 최초 시스템 브레이크포인트
                g_initialBpSeen = true;
                PrintModules();
                Out(L"Breakpoints set: %zu.  [m] module list  [q]/Ctrl+C stop (detach)\n\n", g_bps.size());
                return DBG_CONTINUE;
            }
            return DBG_EXCEPTION_NOT_HANDLED;   // 대상 프로그램 자체의 int3
        }
        Breakpoint& bp = it->second;
        auto th = g_threads.find(tid);
        if (th == g_threads.end()) {        // 스레드 생성 이벤트를 못 받은 경우 (attach 직후 등): 직접 연다
            HANDLE h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                                  FALSE, tid);
            if (h) { th = g_threads.emplace(tid, h).first; g_ownThreadHandles.insert(tid); }
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;    // 스택 추적에 EBP/RBP 등 정수 레지스터도 필요
        if (th == g_threads.end() || !GetThreadContext(th->second, &ctx)) {
            // 레지스터를 못 고치면 이 브레이크포인트는 영구히 해제해 대상이 INT3 에 다시 걸리지 않게 한다.
            if (bp.armed) { WriteByte(addr, bp.orig); bp.armed = false; }
            if (th != g_threads.end()) {
                CONTEXT c2{};
                c2.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(th->second, &c2)) { REG_IP(c2) = addr; SetThreadContext(th->second, &c2); }
            }
            Out(L"[warn] %s: could not read thread %lu registers; this breakpoint is removed.\n", bp.display.c_str(), tid);
            g_bps.erase(it);
            return DBG_CONTINUE;
        }

        // 다른 스레드가 싱글 스텝 중인데, 그 전에 이미 INT3 에 걸려 대기하던 이 스레드의 이벤트가 왔다.
        // 여기서 처리하면 스텝 중인 스레드를 일시 정지시켜 영원히 끝나지 않으므로(대상 멈춤),
        // IP 를 INT3 위치로 되돌리고 이 스레드도 멈춰 두었다가, 스텝이 끝난 뒤 다시 걸리게 한다.
        if (g_stepTid && tid != g_stepTid) {
            REG_IP(ctx) = addr;
            SetThreadContext(th->second, &ctx);
            if (SuspendThread(th->second) != (DWORD)-1) g_suspended.push_back(th->second);
            return DBG_CONTINUE;
        }

        if (tid == g_abortedStepTid) g_abortedStepTid = 0;   // 그 스레드가 다시 진행했으므로 늦은 이벤트는 더 없다

        ULONG_PTR sp = REG_SP(ctx), ret = 0;
        ReadMem(sp, &ret, sizeof(ret));         // 함수 진입 시점의 [SP] = 리턴 주소 = 호출 지점 다음 명령
        ReportHit(tid, bp, sp, ret, th->second, ctx);

        // 원래 바이트 복원 후 같은 주소에서 싱글 스텝
        WriteByte(addr, bp.orig);
        bp.armed = false;
        REG_IP(ctx) = addr;
        ctx.EFlags |= 0x100;                    // Trap Flag
        SetThreadContext(th->second, &ctx);

        g_stepTid = tid;
        g_stepBp = addr;
        g_stepStart = GetTickCount64();
        for (auto& [otid, h] : g_threads)
            if (otid != tid && SuspendThread(h) != (DWORD)-1) g_suspended.push_back(h);
        return DBG_CONTINUE;
    }

    if (er.ExceptionCode == EXCEPTION_SINGLE_STEP && tid == g_stepTid) {
        FinishStep();
        return DBG_CONTINUE;
    }
    // 취소한 스텝의 늦은 이벤트만 삼킨다. 시간이 지난 뒤의 싱글 스텝은 대상 자신의 것(하드웨어 BP 등)이므로 넘긴다.
    if (er.ExceptionCode == EXCEPTION_SINGLE_STEP && tid == g_abortedStepTid) {
        const bool late = GetTickCount64() - g_abortedAt < 5000;
        g_abortedStepTid = 0;
        if (late) return DBG_CONTINUE;
    }

    if (tid == g_stepTid) FinishStep();
    return DBG_EXCEPTION_NOT_HANDLED;
}

// ---------------------------------------------------------------------------
// 디버그 루프
// ---------------------------------------------------------------------------
// 스레드의 트랩 플래그를 지운다 (스텝 도중 분리할 때 대상이 싱글 스텝 예외를 받지 않도록).
static void ClearTrapFlag(DWORD tid) {
    if (auto t = g_threads.find(tid); t != g_threads.end()) {
        CONTEXT c{};
        c.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(t->second, &c) && (c.EFlags & 0x100u)) { c.EFlags &= ~0x100u; SetThreadContext(t->second, &c); }
    }
}

static void Detach() {
    // 스텝 도중 분리하는 경우(디버그 이벤트 대기 실패 등): 트랩 플래그를 지우고 멈춰 둔 스레드를 풀어 준다.
    if (g_stepTid) { ClearTrapFlag(g_stepTid); g_abortedStepTid = g_stepTid; g_abortedAt = GetTickCount64(); }
    for (HANDLE h : g_suspended) ResumeThread(h);
    g_suspended.clear();
    g_stepTid = 0;
    g_stepBp = 0;

    std::set<ULONG_PTR> bpAddrs;    // RemoveModule 로 지운 것은 이미 메모리에서 사라진 모듈이라 필요 없다
    for (auto& [addr, bp] : g_bps) {
        bpAddrs.insert(addr);
        if (bp.armed) { WriteByte(addr, bp.orig); bp.armed = false; }
    }
    // 원래 바이트를 되돌리기 직전에 다른 스레드가 INT3 을 실행했으면, 그 이벤트는 조금 늦게 큐에 들어올 수 있다.
    // 큐가 잠깐 비었다고 바로 분리하면 그 이벤트가 버려지고 대상이 처리되지 않은 INT3 으로 죽는다(멀티스레드 시험에서 재현).
    // 그래서 300ms 동안 이벤트가 없을 때까지(최대 5초) 받아서, 그런 스레드는 IP 를 INT3 위치로 되돌려 원래 명령부터 실행하게 한다.
    DEBUG_EVENT ev{};
    const ULONGLONG start = GetTickCount64();
    DWORD quietMs = 0;
    while (quietMs < 300 && GetTickCount64() - start < 5000) {
        if (!WaitForDebugEvent(&ev, 50)) {
            if (GetLastError() != ERROR_SEM_TIMEOUT) break;
            quietMs += 50;
            continue;
        }
        quietMs = 0;
        DWORD cont = DBG_CONTINUE;
        bool exited = false;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile); break;
        case LOAD_DLL_DEBUG_EVENT:       if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile); break;
        case CREATE_THREAD_DEBUG_EVENT:  g_threads[ev.dwThreadId] = ev.u.CreateThread.hThread; break;
        case EXIT_PROCESS_DEBUG_EVENT:   exited = true; break;
        case EXCEPTION_DEBUG_EVENT: {
            const EXCEPTION_RECORD& er = ev.u.Exception.ExceptionRecord;
            const ULONG_PTR addr = (ULONG_PTR)er.ExceptionAddress;
            if (er.ExceptionCode == EXCEPTION_BREAKPOINT && bpAddrs.count(addr)) {
                HANDLE h = nullptr;
                bool own = false;
                if (auto t = g_threads.find(ev.dwThreadId); t != g_threads.end()) h = t->second;
                else if ((h = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, ev.dwThreadId)) != nullptr) own = true;
                CONTEXT c{};
                c.ContextFlags = CONTEXT_CONTROL;
                if (h && GetThreadContext(h, &c)) { REG_IP(c) = addr; SetThreadContext(h, &c); }
                if (own) CloseHandle(h);
            } else if (er.ExceptionCode == EXCEPTION_SINGLE_STEP && ev.dwThreadId == g_abortedStepTid &&
                       GetTickCount64() - g_abortedAt < 5000) {
                g_abortedStepTid = 0;               // 취소한 스텝의 늦은 이벤트: 대상에 넘기지 않는다
            } else if (!(er.ExceptionCode == EXCEPTION_BREAKPOINT && !g_initialBpSeen)) {
                cont = DBG_EXCEPTION_NOT_HANDLED;   // 대상 자신의 예외는 그대로 넘긴다
            }
            break;
        }
        default: break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        if (exited) {
            Out(L"\nTarget process exited while detaching. Total calls: %llu.\n", g_hitCount);
            PrintPairSummary();
            return;
        }
    }
    if (DebugActiveProcessStop(g_pid))
        Out(L"\nDetached from the target process (it keeps running). Total calls: %llu.\n", g_hitCount);
    else
        Out(L"\nDetach failed (err=%lu)\n", GetLastError());
    PrintPairSummary();
}

// ---------------------------------------------------------------------------
// 백그라운드 감시(-hide)와 외부 종료(-stop)
//  감시 중인 ApiMon 은 세션 단위 이름 있는 이벤트를 만들고, -stop 이 그 이벤트를 켜면 q 와 똑같이 분리한다.
//  -stop 이 로그 위치를 알려 줄 수 있도록 로그 경로를 이름 있는 공유 메모리에 적어 둔다.
//  bat 을 관리자 권한으로 실행해도 일반 권한의 -stop 이 접근할 수 있도록 Everyone + 낮은 무결성 레이블을 준다.
// ---------------------------------------------------------------------------
static std::wstring QuoteArg(const std::wstring& a);

static const wchar_t* kStopEventName = L"Local\\ApiMon_Stop";
static const wchar_t* kLogInfoName = L"Local\\ApiMon_LogPath";
static const DWORD kLogInfoBytes = 4096;
static HANDLE g_stopEvent = nullptr;
static HANDLE g_logInfo = nullptr;

// sddl: 보안 설명자. 무결성 레이블은 Medium: 일반 권한(-stop)은 쓸 수 있고, 낮은 무결성(브라우저 샌드박스 등)은 못 쓴다.
static bool OpenSharedAttrs(SECURITY_ATTRIBUTES& sa, PSECURITY_DESCRIPTOR& sd, const wchar_t* sddl) {
    sd = nullptr;
    sa = {sizeof(sa), nullptr, FALSE};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr))
        return false;
    sa.lpSecurityDescriptor = sd;
    return true;
}

static void PublishStopControl(const std::wstring& logPath) {
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd;
    // 이벤트: 누구나(같은 세션) 신호/대기만 가능 (0x100002 = SYNCHRONIZE | EVENT_MODIFY_STATE)
    OpenSharedAttrs(sa, sd, L"D:(A;;0x100002;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)");
    g_stopEvent = CreateEventW(&sa, TRUE, FALSE, kStopEventName);
    if (g_stopEvent && GetLastError() == ERROR_ALREADY_EXISTS) {
        // 다른 ApiMon(또는 다른 프로그램)이 같은 이름을 이미 쓰고 있다
        Out(L"[warn] another ApiMon (or another program) already uses the stop signal; ApiMon -stop stops both.\n");
        ResetEvent(g_stopEvent);    // 이전 -stop 이 남긴 신호 제거
    }
    if (!g_stopEvent)
        Out(L"[warn] could not create the stop signal (err=%lu); ApiMon -stop will not work. Press q to stop.\n", GetLastError());
    if (sd) LocalFree(sd);
    if (!logPath.empty()) {
        // 로그 경로: 다른 프로세스는 읽기만 (만든 이 프로세스의 핸들만 쓸 수 있다)
        OpenSharedAttrs(sa, sd, L"D:(A;;GR;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)");
        g_logInfo = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, kLogInfoBytes, kLogInfoName);
        if (g_logInfo && GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(g_logInfo); g_logInfo = nullptr; }
        if (g_logInfo) {
            if (void* p = MapViewOfFile(g_logInfo, FILE_MAP_WRITE, 0, 0, kLogInfoBytes)) {
                wchar_t full[MAX_PATH * 2];
                DWORD n = GetFullPathNameW(logPath.c_str(), _countof(full), full, nullptr);
                wcsncpy_s((wchar_t*)p, kLogInfoBytes / sizeof(wchar_t), (n && n < _countof(full)) ? full : logPath.c_str(), _TRUNCATE);
                UnmapViewOfFile(p);
            }
        }
        if (sd) LocalFree(sd);
    }
}

// 같은 세션에서 실행 중인 다른 ApiMon 프로세스
static std::vector<DWORD> OtherApiMonPids() {
    std::vector<DWORD> pids;
    DWORD self = GetCurrentProcessId(), mySession = 0;
    ProcessIdToSessionId(self, &mySession);
    wchar_t me[MAX_PATH];
    GetModuleFileNameW(nullptr, me, MAX_PATH);
    const wchar_t* myName = wcsrchr(me, L'\\') ? wcsrchr(me, L'\\') + 1 : me;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W pe{sizeof(pe)};
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        DWORD sess = 0;
        if (pe.th32ProcessID != self && _wcsicmp(pe.szExeFile, myName) == 0 &&
            ProcessIdToSessionId(pe.th32ProcessID, &sess) && sess == mySession)
            pids.push_back(pe.th32ProcessID);
    }
    CloseHandle(snap);
    return pids;
}

// ---------------------------------------------------------------------------
// 중복 실행 방지: 감시하는 ApiMon 은 세션 단위 이름 있는 뮤텍스를 잡고 있는다.
//  -hide 의 부모(창 없는 ApiMon 을 띄우기만 함)는 확인만 하고, 실제로 감시하는 쪽이 뮤텍스를 만든다.
// ---------------------------------------------------------------------------
static const wchar_t* kRunMutexName = L"Local\\ApiMon_Running";
static HANDLE g_runMutex = nullptr;
static const int kRcAlreadyRunning = 3;

// 이미 감시 중이면 화면(과 가능하면 로그)에 알리고 종료 코드 3 을 돌려준다. 아니면 0.
// create: true 면 뮤텍스를 만들어 이 프로세스가 감시 중임을 표시한다.
static int CheckAlreadyRunning(const std::wstring& logPath, bool create) {
    bool running = false;
    if (create) {
        SECURITY_ATTRIBUTES sa;
        PSECURITY_DESCRIPTOR sd;
        OpenSharedAttrs(sa, sd, L"D:(A;;0x100000;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)");
        g_runMutex = CreateMutexW(&sa, FALSE, kRunMutexName);
        DWORD e = GetLastError();
        if (sd) LocalFree(sd);
        if (g_runMutex && e == ERROR_ALREADY_EXISTS) { CloseHandle(g_runMutex); g_runMutex = nullptr; running = true; }
        else if (!g_runMutex && e == ERROR_ACCESS_DENIED) running = true;     // 다른 권한의 ApiMon 이 만든 뮤텍스
    } else if (HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, kRunMutexName)) {
        CloseHandle(h);
        running = true;
    } else if (GetLastError() == ERROR_ACCESS_DENIED) {
        running = true;
    }
    if (!running) return 0;

    // 실행 중인 ApiMon 의 로그 경로 (-stop 용 공유 메모리)
    std::wstring otherLog;
    if (HANDLE m = OpenFileMappingW(FILE_MAP_READ, FALSE, kLogInfoName)) {
        if (const void* p = MapViewOfFile(m, FILE_MAP_READ, 0, 0, kLogInfoBytes)) {
            otherLog.assign((const wchar_t*)p, wcsnlen((const wchar_t*)p, kLogInfoBytes / sizeof(wchar_t)));
            UnmapViewOfFile(p);
        }
        CloseHandle(m);
    }
    // 로그에도 남긴다. 실행 중인 ApiMon 과 같은 로그 파일이면 그쪽이 쓰기를 막고 있어 열리지 않으므로 건드리지 않는다.
    if (!logPath.empty() && !g_log) g_log = _wfsopen(logPath.c_str(), L"w", _SH_DENYWR);
    std::wstring pids;
    for (DWORD p : OtherApiMonPids()) pids += (pids.empty() ? L"" : L", ") + std::to_wstring(p);
    Out(L"[ERROR] ApiMon is already monitoring in this session%s%s%s. Only one ApiMon can monitor at a time.\n"
        L"        Stop it first with ApiMon -stop (ApiMon_stop.bat), then start again.\n",
        pids.empty() ? L"" : L" (PID ", pids.c_str(), pids.empty() ? L"" : L")");
    if (!otherLog.empty()) Out(L"        Its log: %s\n", otherLog.c_str());
    if (g_log) { fclose(g_log); g_log = nullptr; }
    return kRcAlreadyRunning;
}

// ---------------------------------------------------------------------------
// 자기 보호
//  1) 프로세스/스레드 접근 권한 축소: 다른 프로세스가 ApiMon 의 메모리를 쓰거나, 스레드를 만들거나,
//     디버거로 붙거나, 강제 종료하지 못하게 한다. (조회/대기만 허용. SeDebugPrivilege 를 쓰는 관리자는 막을 수 없음)
//     OWNER RIGHTS 항목을 넣어 같은 사용자가 소유자 권한으로 DACL 을 다시 바꾸는 것도 막는다.
//  2) DLL 로드 제한: 네트워크 경로·낮은 무결성 DLL 로드 금지, System32 우선,
//     AppInit_DLLs·전역 윈도 훅·Winsock LSP 같은 자동 주입 경로를 끈다.
// ---------------------------------------------------------------------------
static void RestrictObject(HANDLE h, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) return;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present)
        SetSecurityInfo(h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, dacl, nullptr);
    LocalFree(sd);
}

// 0x101000 = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,  0x100800 = SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION
static void RestrictThread(HANDLE h) { RestrictObject(h, L"D:P(A;;0x100800;;;WD)(A;;GA;;;SY)(A;;RC;;;OW)"); }

static void HardenSelf() {
    RestrictObject(GetCurrentProcess(), L"D:P(A;;0x101000;;;WD)(A;;GA;;;SY)(A;;RC;;;OW)");
    RestrictThread(GetCurrentThread());
}

// DLL 로드 제한은 이 프로세스가 만드는 자식 프로세스에 상속된다(실측). 대상 프로그램의 DLL 검색 순서가 바뀌면
// 진단하려는 동작 자체가 달라질 수 있으므로, 대상을 실행(또는 연결)한 뒤에 켠다.
static void ApplyLoadPolicies() {
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY il{};
    il.NoRemoteImages = 1;
    il.NoLowMandatoryLabelImages = 1;
    il.PreferSystem32Images = 1;
    if (!SetProcessMitigationPolicy(ProcessImageLoadPolicy, &il, sizeof(il)))
        Out(L"[warn] could not restrict DLL loading into ApiMon (err=%lu).\n", GetLastError());
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ep{};
    ep.DisableExtensionPoints = 1;
    if (!SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, &ep, sizeof(ep)))
        Out(L"[warn] could not disable DLL injection extension points in ApiMon (err=%lu).\n", GetLastError());
}

static int StopRunning() {
    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, kStopEventName);
    if (!ev) {
        // 대상 프로그램이 끝나면 ApiMon 도 집계를 남기고 스스로 끝나므로, 이미 끝난 경우는 실패가 아니다 (코드 2 로 구분)
        if (OtherApiMonPids().empty()) {
            Out(L"Monitoring has already ended - ApiMon is not running.\n"
                L"(ApiMon ends by itself when the target program exits, and writes the summary to the log.)\n");
            return 2;
        }
        // ApiMon 은 실행 중인데 종료 신호가 없음: 창에서 감시 중이거나(q 로 종료), 종료 신호를 만들지 못한 경우
        Out(L"ApiMon is running, but it cannot be stopped from here (no stop signal in this session).\n"
            L"If it runs in a window, press q there. Otherwise close the target program normally; ApiMon ends with it.\n");
        return 1;
    }
    std::wstring logPath;
    if (HANDLE m = OpenFileMappingW(FILE_MAP_READ, FALSE, kLogInfoName)) {
        if (const void* p = MapViewOfFile(m, FILE_MAP_READ, 0, 0, kLogInfoBytes)) {
            logPath.assign((const wchar_t*)p, wcsnlen((const wchar_t*)p, kLogInfoBytes / sizeof(wchar_t)));
            UnmapViewOfFile(p);
        }
        CloseHandle(m);
    }
    // 감시 중인 ApiMon 만 실행 중 뮤텍스를 만든다. 그 뮤텍스가 사라지면 감시가 끝난 것이다.
    // (다른 ApiMon 프로세스 전체를 기다리면 동시에 실행한 -stop 이나 -l 까지 기다리게 된다)
    // 뮤텍스를 열 수 없으면(권한이 다른 ApiMon) 예전처럼 다른 ApiMon 프로세스가 끝나기를 기다린다.
    auto mutexState = [] {      // 1 = 있음, 0 = 없음, -1 = 알 수 없음
        if (HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, kRunMutexName)) { CloseHandle(h); return 1; }
        return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : -1;
    };
    const bool useMutex = mutexState() == 1;
    std::vector<DWORD> before = OtherApiMonPids();
    SetEvent(ev);
    Out(L"Stop requested. Waiting for ApiMon to detach and write the summary...\n");
    bool done = false;
    for (int i = 0; i < 600 && !done; ++i) {     // 최대 60초
        Sleep(100);
        if (useMutex) { done = mutexState() == 0; continue; }
        std::vector<DWORD> now = OtherApiMonPids();
        done = std::none_of(now.begin(), now.end(), [&](DWORD p) {
            return std::find(before.begin(), before.end(), p) != before.end();
        });
    }
    ResetEvent(ev);
    CloseHandle(ev);
    if (!done) { Out(L"[warn] ApiMon is still running after 60 seconds.\n"); return 1; }
    Out(L"ApiMon stopped. The target program keeps running.\n");
    if (!logPath.empty()) Out(L"Log: %s\n", logPath.c_str());
    return 0;
}

// 같은 인자(-hide 제외)로 창 없는 ApiMon 을 띄우고, 바로 실패하지 않았는지 확인한 뒤 돌아온다.
static int LaunchHidden(int argc, wchar_t** argv, const std::wstring& logPath) {
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring cmd = QuoteArg(exe);
    bool afterDashes = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--") afterDashes = true;
        if (!afterDashes && a == L"-hide") continue;
        cmd += L' ';
        cmd += QuoteArg(a);
    }
    STARTUPINFOW si{sizeof(si)};
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        Out(L"Could not start ApiMon in the background (err=%lu).\n", GetLastError());
        return 1;
    }
    CloseHandle(pi.hThread);
    int rc = 0;
    DWORD code = 1;
    if (WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 0) {
        // 대상 프로그램이 5초 안에 정상 종료해 감시도 정상적으로 끝난 경우
        Out(L"Monitoring already finished: the target program exited within 5 seconds.\n");
        Out(L"Log: %s\n", logPath.c_str());
    } else if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) {
        Out(L"[ERROR] Background ApiMon stopped right after starting (exit code %lu).\n", code);
        Out(L"        See the log for the reason: %s\n", logPath.c_str());
        rc = code ? (int)code : 1;
    } else {
        Out(L"ApiMon is monitoring in the background (PID %lu). No window is shown.\n", pi.dwProcessId);
        Out(L"Log: %s\n", logPath.c_str());
        Out(L"To stop monitoring: ApiMon -stop  (the target program keeps running)\n");
    }
    CloseHandle(pi.hProcess);
    return rc;
}

static int DebugLoop() {
    DEBUG_EVENT ev{};
    for (;;) {
        if (g_printModules.exchange(false)) PrintModules();
        if (g_stopEvent && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) g_quit = true;
        if (g_quit && g_stepTid == 0 && g_hProcess) { Detach(); return 0; }
        if (g_quit) AbortStepIfStuck();     // 종료 요청 중: 끝나지 않는 스텝 때문에 분리가 늦어지지 않게

        if (!WaitForDebugEvent(&ev, 100)) {
            DWORD e = GetLastError();
            if (e == ERROR_SEM_TIMEOUT) { AbortStepIfStuck(); continue; }
            Out(L"WaitForDebugEvent failed (err=%lu)\n", e);
            // 브레이크포인트를 남긴 채 끝나면 대상이 다음 호출에서 죽으므로, 되돌리고 분리를 시도한다.
            if (g_hProcess) Detach();
            return 1;
        }

        DWORD cont = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: {
            auto& ci = ev.u.CreateProcessInfo;
            g_hProcess = ci.hProcess;
            g_threads[ev.dwThreadId] = ci.hThread;
            InitSymbols();
            g_exeBase = (ULONG_PTR)ci.lpBaseOfImage;
            AddModule((ULONG_PTR)ci.lpBaseOfImage, ci.hFile, 0);
            if (auto it = g_modules.find((ULONG_PTR)ci.lpBaseOfImage); it != g_modules.end())
                AddSymbolDir(it->second.path);
            if (ci.hFile) CloseHandle(ci.hFile);
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            g_threads[ev.dwThreadId] = ev.u.CreateThread.hThread;
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            if (ev.dwThreadId == g_stepTid) FinishStep();
            if (auto t = g_threads.find(ev.dwThreadId); t != g_threads.end())   // 싱글 스텝 중 다른 스레드가 끝낸 경우
            {
                g_suspended.erase(std::remove(g_suspended.begin(), g_suspended.end(), t->second), g_suspended.end());
                // 디버그 이벤트로 받은 핸들은 시스템이 닫지만, OpenThread 로 직접 연 핸들은 여기서 닫는다 (핸들 누수 방지)
                if (g_ownThreadHandles.erase(ev.dwThreadId)) CloseHandle(t->second);
            }
            g_threads.erase(ev.dwThreadId);
            g_lastHit.erase(ev.dwThreadId);
            break;
        case LOAD_DLL_DEBUG_EVENT:
            AddModule((ULONG_PTR)ev.u.LoadDll.lpBaseOfDll, ev.u.LoadDll.hFile, ev.dwThreadId);
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            break;
        case UNLOAD_DLL_DEBUG_EVENT:
            RemoveModule((ULONG_PTR)ev.u.UnloadDll.lpBaseOfDll);
            break;
        case EXCEPTION_DEBUG_EVENT:
            cont = OnException(ev);
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            Out(L"\nTarget process exited (exit code=%lu). Total calls: %llu.\n", ev.u.ExitProcess.dwExitCode, g_hitCount);
            PrintPairSummary();
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            return 0;
        default:
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
}

// ---------------------------------------------------------------------------
// 보조 기능
// ---------------------------------------------------------------------------
static void EnableDebugPrivilege() {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(tok);
}

static DWORD FindPidByName(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{sizeof(pe)};
    DWORD pid = 0;
    std::wstring want = Lower(name);
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe))
        if (Lower(pe.szExeFile) == want) { pid = pe.th32ProcessID; break; }
    CloseHandle(snap);
    return pid;
}

// 대상이 이 도구와 같은 비트수인지 확인
static bool SameBitness(DWORD pid) {
    BOOL selfWow = FALSE, targetWow = FALSE;
    IsWow64Process(GetCurrentProcess(), &selfWow);
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return true;    // 판단 불가 → 시도는 해본다
    IsWow64Process(h, &targetWow);
    CloseHandle(h);
#ifdef _WIN64
    return !targetWow;
#else
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    bool os64 = si.wProcessorArchitecture != PROCESSOR_ARCHITECTURE_INTEL;
    return !os64 || targetWow;
#endif
}

static int ListModulesOnly(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        Out(L"Module snapshot failed (err=%lu). Check administrator rights and bitness (x86/x64).\n", GetLastError());
        return 1;
    }
    // Toolhelp 는 WoW64 프로세스의 DLL 경로를 System32 로 돌려주므로,
    // 실제로 매핑된 파일 경로(SysWOW64 등)를 따로 구한다.
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    std::vector<Module> mods;
    MODULEENTRY32W me{sizeof(me)};
    for (BOOL ok = Module32FirstW(snap, &me); ok; ok = Module32NextW(snap, &me)) {
        Module m;
        m.base = (ULONG_PTR)me.modBaseAddr;
        m.size = me.modBaseSize;
        m.path = hProc ? MappedPath(hProc, m.base) : L"";
        if (m.path.empty()) m.path = me.szExePath;
        size_t p = m.path.find_last_of(L"\\/");
        m.name = (p == std::wstring::npos) ? m.path : m.path.substr(p + 1);
        m.key = ModuleKey(m.name);
        FillSigner(m);
        mods.push_back(m);
    }
    CloseHandle(snap);

    // 로더 기록(로드 원인/부모)으로 실행파일 의존성 판단
    std::map<ULONG_PTR, LdrInfo> ldr;
    ULONG_PTR exeBase = 0;
    if (hProc) {
        ReadLoaderTable(hProc, ldr, &exeBase);
        CloseHandle(hProc);
    }
    for (auto& m : mods)
        if (auto it = ldr.find(m.base); it != ldr.end()) m.ldr = it->second;
    std::sort(mods.begin(), mods.end(), [](const Module& a, const Module& b) { return a.base < b.base; });
    std::vector<Module*> ptrs;
    for (auto& m : mods) ptrs.push_back(&m);
    ComputeOwnership(ptrs, exeBase);

    wchar_t title[64];
    FmtTrunc(title, L"PID %lu loaded modules", pid);
    PrintModuleTable(title, ptrs, exeBase);
    return 0;
}

// ---------------------------------------------------------------------------
// Winsock 확장 함수 (AcceptEx 등)
//  서버는 보통 AcceptEx 를 mswsock.dll 의 export 가 아니라
//  WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) 로 받은 포인터로 호출한다. 이 포인터는 export 가 아닌
//  내부 함수라 이름으로는 브레이크포인트를 걸 수 없다. 그래서 ApiMon 자신이 같은 WSAIoctl 을 호출해
//  "모듈 + RVA" 를 구하고, 대상 프로세스의 같은 모듈 같은 위치에 브레이크포인트를 건다.
//  (같은 비트수의 같은 시스템 DLL 이므로 RVA 가 동일하다)
// ---------------------------------------------------------------------------
struct ExtFuncDef { const char* name; GUID guid; };
static const ExtFuncDef kExtFuncs[] = {
    {"AcceptEx", WSAID_ACCEPTEX},
    {"ConnectEx", WSAID_CONNECTEX},
    {"DisconnectEx", WSAID_DISCONNECTEX},
    {"TransmitFile", WSAID_TRANSMITFILE},
    {"GetAcceptExSockaddrs", WSAID_GETACCEPTEXSOCKADDRS},
};

static bool ResolveExtensionFunction(const GUID& guid, std::wstring& moduleKey, DWORD& rva) {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return false;
    bool ok = false;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s != INVALID_SOCKET) {
        GUID g = guid;
        void* fn = nullptr;
        DWORD bytes = 0;
        if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof(g), &fn, sizeof(fn), &bytes, nullptr,
                     nullptr) == 0 && fn) {
            HMODULE mod = nullptr;
            wchar_t path[MAX_PATH] = {};
            if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   (LPCWSTR)fn, &mod) && GetModuleFileNameW(mod, path, MAX_PATH)) {
                moduleKey = ModuleKey(path);
                rva = (DWORD)((ULONG_PTR)fn - (ULONG_PTR)mod);
                ok = true;
            }
        }
        closesocket(s);
    }
    WSACleanup();
    return ok;
}

// ---------------------------------------------------------------------------
// -a 해석: [모듈!]함수[!형식 번호][,형식 번호 ...]
//   예) kernelbase!LoadLibraryExW!LPCWSTR 1,HANDLE 2,DWORD 3,FreeLibrary!HMODULE 1
//   쉼표로 나눈 조각 중 "형식 번호" 모양(공백 + 숫자로 끝나고 ! 가 없음)은 바로 앞 함수의 인자다.
//   잘못된 인자 지정은 안내만 하고 무시한다 (감시는 계속).
// ---------------------------------------------------------------------------
static const int kMaxArgIndex = 16;

static std::wstring Trim(const std::wstring& s) {
    size_t b = s.find_first_not_of(L" \t"), e = s.find_last_not_of(L" \t");
    return b == std::wstring::npos ? L"" : s.substr(b, e - b + 1);
}

static bool LookupArgKind(const std::wstring& typeName, ArgKind& k) {
    std::wstring t;
    for (wchar_t c : typeName) if (c != L' ' && c != L'\t') t += (wchar_t)towupper(c);
    static const struct { const wchar_t* name; ArgKind kind; } kTypes[] = {
        {L"LPCSTR", AK_STR_A}, {L"LPSTR", AK_STR_A}, {L"PCSTR", AK_STR_A}, {L"PSTR", AK_STR_A},
        {L"CHAR*", AK_STR_A}, {L"CONSTCHAR*", AK_STR_A},
        {L"LPCWSTR", AK_STR_W}, {L"LPWSTR", AK_STR_W}, {L"PCWSTR", AK_STR_W}, {L"PWSTR", AK_STR_W},
        {L"WCHAR*", AK_STR_W}, {L"CONSTWCHAR*", AK_STR_W}, {L"WCHAR_T*", AK_STR_W}, {L"CONSTWCHAR_T*", AK_STR_W},
        {L"BYTE", AK_U8}, {L"UCHAR", AK_U8},
        {L"WORD", AK_U16}, {L"USHORT", AK_U16}, {L"SHORT", AK_I16},
        {L"DWORD", AK_U32}, {L"UINT", AK_U32}, {L"ULONG", AK_U32}, {L"UINT32", AK_U32},
        {L"INT", AK_I32}, {L"LONG", AK_I32}, {L"INT32", AK_I32},
        {L"BOOL", AK_BOOL},
        {L"SOCKET", AK_SOCKET},
        {L"HMODULE", AK_HMODULE}, {L"HINSTANCE", AK_HMODULE},
        {L"SOCKADDR*", AK_SOCKADDR}, {L"CONSTSOCKADDR*", AK_SOCKADDR}, {L"LPSOCKADDR", AK_SOCKADDR},
        {L"PSOCKADDR", AK_SOCKADDR}, {L"SOCKADDR_IN*", AK_SOCKADDR}, {L"PSOCKADDR_IN", AK_SOCKADDR},
        {L"HANDLE", AK_PTR}, {L"HWND", AK_PTR}, {L"HKEY", AK_PTR}, {L"PVOID", AK_PTR}, {L"LPVOID", AK_PTR},
        {L"LPCVOID", AK_PTR}, {L"SIZE_T", AK_PTR}, {L"ULONG_PTR", AK_PTR}, {L"UINT_PTR", AK_PTR},
        {L"DWORD_PTR", AK_PTR}, {L"LONG_PTR", AK_PTR}, {L"INT_PTR", AK_PTR}, {L"LPARAM", AK_PTR},
        {L"WPARAM", AK_PTR}, {L"PTR", AK_PTR},
    };
    for (const auto& e : kTypes) if (t == e.name) { k = e.kind; return true; }
    // 그 밖의 포인터 형식(LPxxx, Pxxx, xxx*)과 핸들(Hxxx)은 주소/값만 16진수로 표시
    if (!t.empty() && (t.back() == L'*' || t.rfind(L"LP", 0) == 0 || t[0] == L'P' || t[0] == L'H')) {
        k = AK_PTR;
        return true;
    }
    return false;
}

// "LPCWSTR 1" 모양이면 true. 잘못된 지정이면 err 에 이유를 넣는다 (err 가 비어 있으면 정상).
static bool IsArgToken(const std::wstring& tok, ArgSpec& a, std::wstring& err) {
    std::wstring t = Trim(tok);
    size_t sp = t.find_last_of(L" \t");
    if (t.empty() || t.find(L'!') != std::wstring::npos || sp == std::wstring::npos) return false;
    std::wstring num = t.substr(sp + 1), type = Trim(t.substr(0, sp));
    if (num.empty() || type.empty() || num.find_first_not_of(L"0123456789") != std::wstring::npos) return false;
    err.clear();
    a.index = _wtoi(num.c_str());
    a.type = type;
    if (a.index < 1 || a.index > kMaxArgIndex) err = L"position must be 1-" + std::to_wstring(kMaxArgIndex);
    else if (!LookupArgKind(type, a.kind)) err = L"unknown type";
    return true;
}

static void AddArgDef(const std::string& func, const ArgSpec& a) {
    auto& v = g_argDefs[func];
    for (auto& x : v) if (x.index == a.index) { x = a; return; }   // 같은 번호는 나중 지정이 우선
    v.push_back(a);
    std::sort(v.begin(), v.end(), [](const ArgSpec& l, const ArgSpec& r) { return l.index < r.index; });
}

static void ParseApiTokens(const std::vector<std::wstring>& tokens) {
    std::string curFunc;
    for (const std::wstring& raw : tokens) {
        std::wstring tok = Trim(raw);
        if (tok.empty()) continue;
        ArgSpec a;
        std::wstring err;
        if (IsArgToken(tok, a, err)) {
            if (curFunc.empty()) err = L"no function before it";
            if (err.empty()) AddArgDef(curFunc, a);
            else Out(L"[info] argument \"%s\" ignored: %s.\n", tok.c_str(), err.c_str());
            continue;
        }
        // [모듈!]함수[!형식 번호]  (끝의 ! 뒤가 비었거나 잘못된 인자면 무시)
        std::vector<std::wstring> parts;
        for (size_t s = 0;;) {
            size_t e = tok.find(L'!', s);
            parts.push_back(Trim(tok.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s)));
            if (e == std::wstring::npos) break;
            s = e + 1;
        }
        bool hasArg = false;
        ArgSpec first;
        std::wstring firstErr;
        if (parts.size() >= 2) {
            if (parts.back().empty()) parts.pop_back();
            else if (IsArgToken(parts.back(), first, firstErr)) { hasArg = true; parts.pop_back(); }
        }
        if (parts.empty() || parts.size() > 2 || parts.back().empty()) {
            Out(L"[info] cannot parse \"%s\"; ignored. Format: [module!]function[!TYPE N]\n", tok.c_str());
            curFunc.clear();
            continue;
        }
        ApiSpec spec;
        spec.func = Narrow(parts.back());
        if (parts.size() == 2) spec.moduleKey = ModuleKey(parts[0]);
        bool dup = false;
        for (auto& s : g_specs) dup |= (s.moduleKey == spec.moduleKey && s.func == spec.func);
        if (!dup) g_specs.push_back(spec);
        curFunc = spec.func;
        if (hasArg) {
            if (firstErr.empty()) AddArgDef(curFunc, first);
            else Out(L"[info] argument \"%s %d\" of %s ignored: %s.\n", first.type.c_str(), first.index, parts.back().c_str(),
                     firstErr.c_str());
        }
    }
}

// -pair 획득1/획득2:해제1/해제2[,...]  (모듈! 접두어는 무시하고 함수 이름으로 맞춘다)
static void ParsePairOptions(const std::vector<std::wstring>& values) {
    auto splitTrim = [](const std::wstring& s, wchar_t sep) {
        std::vector<std::wstring> out;
        for (size_t b = 0;;) {
            size_t e = s.find(sep, b);
            std::wstring t = Trim(s.substr(b, e == std::wstring::npos ? std::wstring::npos : e - b));
            if (!t.empty()) out.push_back(t);
            if (e == std::wstring::npos) break;
            b = e + 1;
        }
        return out;
    };
    for (const std::wstring& v : values) {
        for (const std::wstring& tok : splitTrim(v, L',')) {
            size_t colon = tok.find(L':');
            std::vector<std::wstring> acq, rel;
            if (colon != std::wstring::npos) {
                acq = splitTrim(tok.substr(0, colon), L'/');
                rel = splitTrim(tok.substr(colon + 1), L'/');
            }
            if (acq.empty() || rel.empty()) {
                Out(L"[info] -pair \"%s\" ignored: the format is acquire:release (e.g. WSAStartup:WSACleanup).\n", tok.c_str());
                continue;
            }
            PairDef p;
            auto add = [&](const std::vector<std::wstring>& names, std::vector<std::string>& dst) {
                for (const std::wstring& n : names) {
                    size_t bang = n.find_last_of(L'!');
                    std::wstring fn = Trim(bang == std::wstring::npos ? n : n.substr(bang + 1));
                    if (fn.empty()) continue;
                    dst.push_back(Narrow(fn));
                    if (!p.label.empty() && p.label.back() != L' ') p.label += L"/";
                    p.label += fn;
                }
            };
            add(acq, p.acq);
            p.label += L" ↔ ";
            add(rel, p.rel);
            g_pairs.push_back(p);
            // 짝 함수가 -a 에 없으면 감시 대상에 넣는다 (모든 모듈에서 이름으로 검색)
            for (const auto* side : {&p.acq, &p.rel})
                for (const std::string& fn : *side) {
                    bool watched = false;
                    for (const auto& s : g_specs) watched |= (s.func == fn);
                    if (!watched) {
                        g_specs.push_back({L"", fn});
                        Out(L"[info] also watching %S for -pair.\n", fn.c_str());
                    }
                }
            Out(L"[pair] %s\n", p.label.c_str());
        }
    }
    g_pairCounts.resize(g_pairs.size());
}

// -a 로 지정한 API 중 확장 함수가 있으면 WSAIoctl 경로용 브레이크포인트도 추가한다.
static void AddExtensionSpecs() {
    for (const auto& spec : g_specs) {
        if (!spec.moduleKey.empty() && spec.moduleKey != L"mswsock") continue;
        for (const auto& ef : kExtFuncs) {
            if (spec.func != ef.name) continue;
            std::wstring mod;
            DWORD rva = 0;
            if (!ResolveExtensionFunction(ef.guid, mod, rva)) {
                Out(L"[warn] could not get the WSAIoctl pointer for %S; watching the export only.\n", ef.name);
                break;
            }
            std::string func = std::string(ef.name) + "(WSAIoctl)";
            bool dup = false;
            for (const auto& a : g_addrSpecs) dup |= (a.moduleKey == mod && a.rva == rva);
            if (!dup) {
                g_addrSpecs.push_back({mod, rva, func});
                Out(L"[info] %S: also watching the real function returned by WSAIoctl (%s+0x%X) as %s!%S.\n", ef.name, mod.c_str(),
                    rva, mod.c_str(), func.c_str());
            }
            break;
        }
    }
}

static BOOL WINAPI CtrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT ||
        type == CTRL_LOGOFF_EVENT || type == CTRL_SHUTDOWN_EVENT) {
        g_quit = true;
        // 창 닫기·로그오프·종료: 이 처리기가 돌아오면 Windows 가 프로세스를 끝내므로(약 5초 제한),
        // 분리하고 집계와 로그를 마무리할 때까지 기다린다. 고정 시간만 기다리면 INT3 이 대상에 남을 수 있다.
        if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) {
            if (g_finishedEvent) WaitForSingleObject(g_finishedEvent, 4500);
            else Sleep(2000);
        }
        return TRUE;
    }
    return FALSE;
}

static std::atomic<bool> g_inputStop{false};

// 콘솔 키 입력을 폴링한다 (블로킹 읽기를 쓰지 않아 종료 시 멈추지 않음).
static DWORD WINAPI InputThread(LPVOID) {
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    while (!g_inputStop) {
        if (WaitForSingleObject(hIn, 200) != WAIT_OBJECT_0) continue;
        INPUT_RECORD rec[16];
        DWORD n = 0;
        if (!ReadConsoleInputW(hIn, rec, _countof(rec), &n)) break;
        for (DWORD i = 0; i < n; ++i) {
            if (rec[i].EventType != KEY_EVENT || !rec[i].Event.KeyEvent.bKeyDown) continue;
            wchar_t c = rec[i].Event.KeyEvent.uChar.UnicodeChar;
            if (c == L'm' || c == L'M') g_printModules = true;
            else if (c == L'q' || c == L'Q') g_quit = true;
        }
    }
    return 0;
}

static std::wstring QuoteArg(const std::wstring& a) {
    if (!a.empty() && a.find_first_of(L" \t\"") == std::wstring::npos) return a;
    std::wstring r = L"\"";
    size_t bs = 0;
    for (wchar_t c : a) {
        if (c == L'\\') { ++bs; continue; }
        if (c == L'"') { r.append(bs * 2 + 1, L'\\'); r += c; bs = 0; continue; }
        r.append(bs, L'\\'); bs = 0; r += c;
    }
    r.append(bs * 2, L'\\');
    return r + L"\"";
}

static void Usage() {
    Out(L"ApiMon (" ARCH_NAME L") - Windows API call monitor\n\n"
        L"Usage:\n"
        L"  ApiMon -l -p <PID>|-n <name.exe>             list loaded modules only\n"
        L"  ApiMon -a <API> [-a <API> ...] -p <PID>       attach to a running process\n"
        L"  ApiMon -a <API> [-a <API> ...] -n <name.exe>  attach by process name\n"
        L"  ApiMon -a <API> [...] -- <exe> [args...]      launch and monitor\n\n"
        L"Options:\n"
        L"  -a <API>   API to watch. Repeat the option or separate with commas\n"
        L"             module!function  e.g. kernel32!CreateFileW, user32!MessageBoxW\n"
        L"             function only    e.g. CreateFileW  (watched in every module that exports it)\n"
        L"             with arguments   e.g. LoadLibraryExW!LPCWSTR 1,HANDLE 2,DWORD 3\n"
        L"                        (!TYPE N after the function; following \"TYPE N\" items belong to the same function)\n"
        L"             types: LPCSTR LPCWSTR BYTE WORD SHORT DWORD INT BOOL SOCKET HMODULE\n"
        L"                   SOCKADDR* HANDLE PVOID SIZE_T and LPxxx/Pxxx/xxx*/Hxxx (hex)\n"
        L"  -pair <acquire:release>  APIs that must balance. Counts calls per calling module, warns when\n"
        L"             releases exceed acquires, prints a summary at the end. e.g. -pair WSAStartup:WSACleanup\n"
        L"             Separate pairs with commas and functions on one side with /. They are watched automatically\n"
        L"  -o <file>  also write the output to a UTF-8 log file\n"
        L"  -nosign    skip module signature (signer DN) checks\n"
        L"  -stack <N> show up to N call stack frames per API call (e.g. -stack 10)\n"
        L"  -sympath <path>  extra PDB search paths (separate with semicolons). The target exe folder is always included\n"
        L"  -hide      monitor in the background with no window (requires -o). Returns once monitoring has started\n"
        L"  ApiMon -stop     stop the ApiMon that is monitoring in this session (same as pressing q; the target keeps running)\n\n"
        L"Keys while running: [m] current module list   [q] or Ctrl+C  stop monitoring (the target keeps running)\n"
        L"Clicking inside the window does not pause monitoring (QuickEdit is turned off while ApiMon runs).\n\n"
        L"Note: use the x64 build for 64-bit targets and the x86 build for 32-bit targets.\n");
}

// ---------------------------------------------------------------------------
// CRT 의 잘못된 인자 처리기: 기본 동작(프로세스 즉시 종료) 대신 오류만 돌려주게 한다.
// 감시 중인 ApiMon 이 갑자기 죽으면 대상 안에 INT3 가 남아 대상까지 죽을 수 있기 때문.
static void __cdecl IgnoreInvalidParameter(const wchar_t*, const wchar_t*, const wchar_t*, unsigned int, uintptr_t) {}

int wmain(int argc, wchar_t** argv) {
    // DLL 은 System32 에서만 찾는다 (ApiMon 폴더에 같은 이름의 DLL 을 넣어 관리자 권한으로 실행되게 하는 공격 방지).
    // 정적 import 는 링커 옵션 /DEPENDENTLOADFLAG:0x800 으로 같은 규칙을 적용한다 (build.bat).
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    _set_invalid_parameter_handler(IgnoreInvalidParameter);
    HardenSelf();

    DWORD outType = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
    _setmode(_fileno(stdout), outType == FILE_TYPE_CHAR ? _O_U16TEXT : _O_U8TEXT);

    DWORD pid = 0;
    std::wstring procName, logPath;
    std::vector<std::wstring> apis;
    std::vector<std::wstring> launch;
    std::vector<std::wstring> pairArgs;
    bool listOnly = false, hide = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> std::wstring { return (i + 1 < argc) ? argv[++i] : L""; };
        if (a == L"--") { for (++i; i < argc; ++i) launch.push_back(argv[i]); break; }
        else if (a == L"-p") pid = wcstoul(next().c_str(), nullptr, 0);
        else if (a == L"-n") procName = next();
        else if (a == L"-o") logPath = next();
        else if (a == L"-l") listOnly = true;
        else if (a == L"-hide") hide = true;
        else if (a == L"-stop") return StopRunning();
        else if (a == L"-nosign") g_checkSign = false;
        else if (a == L"-stack") {
            g_stackDepth = (int)wcstol(next().c_str(), nullptr, 10);
            if (g_stackDepth <= 0 || g_stackDepth > 64) { Out(L"-stack must be between 1 and 64.\n"); return 1; }
        }
        else if (a == L"-sympath") g_symPath = next();
        else if (a == L"-pair") pairArgs.push_back(next());
        else if (a == L"-a") {
            std::wstring v = next();
            size_t s = 0;
            while (s <= v.size()) {
                size_t c = v.find(L',', s);
                std::wstring t = v.substr(s, c == std::wstring::npos ? std::wstring::npos : c - s);
                if (!t.empty()) apis.push_back(t);
                if (c == std::wstring::npos) break;
                s = c + 1;
            }
        }
        else if (a == L"-h" || a == L"/?" || a == L"--help") { Usage(); return 0; }
        else { Out(L"Unknown option: %s\n\n", a.c_str()); Usage(); return 1; }
    }

    if (hide) {
        if (logPath.empty()) { Out(L"-hide needs a log file (-o <file>): there is no window to show the output.\n"); return 1; }
        if (listOnly || (!pid && procName.empty() && launch.empty())) { Usage(); return 1; }
        if (int rc = CheckAlreadyRunning(logPath, false)) return rc;
        return LaunchHidden(argc, argv, logPath);
    }

    // 감시 모드면 이미 감시 중인 ApiMon 이 있는지 먼저 확인한다 (로그 파일을 열기 전에: 같은 로그를 덮어쓰지 않도록)
    if (!listOnly && (pid || !procName.empty() || !launch.empty()))
        if (int rc = CheckAlreadyRunning(logPath, true)) return rc;

    // _wfopen_s 는 쓰기 중 다른 프로세스의 읽기를 막으므로, 실행 중에도 로그를 볼 수 있게 읽기 공유로 연다.
    if (!logPath.empty() && (g_log = _wfsopen(logPath.c_str(), L"w", _SH_DENYWR)) == nullptr) {
        Out(L"Cannot open the log file: %s\n", logPath.c_str());
        return 1;
    }

    EnableDebugPrivilege();

    if (!procName.empty()) {
        pid = FindPidByName(procName);
        if (!pid) { Out(L"Process not found: %s\n", procName.c_str()); return 1; }
    }

    if (listOnly) {
        if (!pid) { Usage(); return 1; }
        return ListModulesOnly(pid);
    }

    if (!pid && launch.empty()) { Usage(); return 1; }
    ParseApiTokens(apis);
    ParsePairOptions(pairArgs);
    if (g_specs.empty()) Out(L"[info] no API given with -a; showing module load/unload only.\n");
    for (auto& [func, args] : g_argDefs) {
        std::wstring list;
        for (auto& a : args) list += (list.empty() ? L"" : L", ") + std::to_wstring(a.index) + L":" + a.type;
        Out(L"[args] %S → %s\n", func.c_str(), list.c_str());
    }
    AddExtensionSpecs();

    if (!launch.empty()) {
        DWORD binType = 0;
        if (GetBinaryTypeW(launch[0].c_str(), &binType)) {
#ifdef _WIN64
            if (binType == SCS_32BIT_BINARY) { Out(L"This is a 32-bit executable. Use the x86 build of ApiMon.\n"); return 1; }
#else
            if (binType == SCS_64BIT_BINARY) { Out(L"This is a 64-bit executable. Use the x64 build of ApiMon.\n"); return 1; }
#endif
        }
        std::wstring cmd;
        for (size_t i = 0; i < launch.size(); ++i) { if (i) cmd += L' '; cmd += QuoteArg(launch[i]); }
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                            DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE, nullptr, nullptr, &si, &pi)) {
            DWORD e = GetLastError();
            Out(L"Launch failed: %s (err=%lu)\n", cmd.c_str(), e);
            if (e == ERROR_ELEVATION_REQUIRED)
                Out(L"The target requires administrator rights. Run ApiMon (or the bat file) as administrator.\n");
            return 1;
        }
        pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Out(L"Launched: %s  (PID %lu)\n", cmd.c_str(), pid);
    } else {
        if (!SameBitness(pid)) {
            Out(L"Bitness differs from the target (PID %lu). Use the %s build of ApiMon.\n",
                pid, sizeof(void*) == 8 ? L"x86" : L"x64");
            return 1;
        }
        if (!DebugActiveProcess(pid)) {
            DWORD e = GetLastError();
            Out(L"Cannot attach to PID %lu (err=%lu). Check administrator rights and whether another debugger is attached.\n", pid, e);
            return 1;
        }
        g_attached = true;
        Out(L"Attached to PID %lu.\n", pid);
    }
    g_pid = pid;
    DebugSetProcessKillOnExit(FALSE);
    ApplyLoadPolicies();    // 대상을 만든 뒤에 (대상에 상속되지 않도록)

    g_finishedEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SetConsoleCtrlHandler(CtrlHandler, TRUE);
    PublishStopControl(logPath);
    HANDLE hInput = nullptr;
    HANDLE hConIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD conMode = 0;
    bool restoreMode = false;
    if (GetConsoleMode(hConIn, &conMode)) {
        // 빠른 편집(QuickEdit) 모드에서 창을 클릭하면 콘솔 출력이 멈추고, 그 사이 대상 프로그램도 멈춘다. 감시 중에는 끈다.
        restoreMode = SetConsoleMode(hConIn, (conMode | ENABLE_EXTENDED_FLAGS) & ~ENABLE_QUICK_EDIT_MODE) != FALSE;
        hInput = CreateThread(nullptr, 0, InputThread, nullptr, CREATE_SUSPENDED, nullptr);
        if (hInput) { RestrictThread(hInput); ResumeThread(hInput); }
    }

    int rc = DebugLoop();
    g_inputStop = true;
    if (hInput) { WaitForSingleObject(hInput, 1000); CloseHandle(hInput); }
    if (restoreMode) SetConsoleMode(hConIn, conMode | ENABLE_EXTENDED_FLAGS);
    if (g_stopEvent) CloseHandle(g_stopEvent);
    if (g_logInfo) CloseHandle(g_logInfo);
    if (g_log) fclose(g_log);
    g_log = nullptr;
    if (g_finishedEvent) SetEvent(g_finishedEvent);
    return rc;
}
