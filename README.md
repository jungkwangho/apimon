# ApiMon — Windows API 호출 감시 도구

> **⚠ 사용 제한 및 주의**
> 1. 이 프로그램은 디버거로 다른 프로그램의 동작을 들여다보는 진단 도구이므로, **악의적인 목적으로 오용되면 보안에 위협이 될 수 있습니다.**
> 2. 이 프로그램은 **고객사 환경에서만 발생하는 특수한 문제를 점검하고 해결하기 위해, 고객사의 요청에 따라 일시적으로만 사용**하는 것을 목적으로 합니다.
>    지정된 PC와 담당자 이외로 복사·전달하지 마세요. **유출 또는 오용되어 발생한 피해에 대해서는 책임질 수 없습니다.**
> 3. 고객사 PC에서 작업이 끝나면 **복사한 폴더를 반드시 삭제**하게 하세요. ([작업 후 폴더 삭제](#작업-후-폴더-삭제) 참고)

대상 프로세스에 **디버거로 붙어** 다음을 표시합니다. DLL 주입이나 외부 라이브러리는 필요 없습니다.

1. 대상이 로드한 모듈 목록 (시작 시 전체 목록, 이후 로드/언로드 실시간 표시)
2. 지정한 Win32 API가 호출될 때 **시간 · 스레드 ID · 호출한 코드 주소 · 그 코드가 포함된 모듈(+오프셋)**

```
[23:05:55.328] TID=13376  kernel32!CreateFileW   caller=0x00D910EF  module=TestTarget.exe+0x10EF
```

ApiMon.exe, TestTarget.exe, bat 파일의 화면 출력과 로그는 모두 영어입니다. (bat 파일 안의 주석은 한국어)

## 빌드

```powershell
.\build.bat
```

빌드 결과는 `bin\x86\ApiMon.exe`(32비트 대상용)와 `bin\x64\ApiMon.exe`(64비트 대상용)입니다.
**32비트 대상 프로그램에는 `bin\x86\ApiMon.exe`를 사용하세요.** 비트수가 다르면 안내 메시지를 띄우고 종료합니다.

## 사용법

```powershell
# 모듈 목록만 보기
bin\x86\ApiMon.exe -l -n target.exe

# 실행 중인 프로세스에 붙어서 감시 (PID 또는 이름)
bin\x86\ApiMon.exe -a kernel32!CreateFileW -a user32!MessageBoxW -p 1234
bin\x86\ApiMon.exe -a CreateFileW,ReadFile,WriteFile -n target.exe -o log.txt

# 새로 실행하면서 감시 (시작 직후 호출까지 잡힘)
bin\x86\ApiMon.exe -a ws2_32!connect -a ws2_32!send -- C:\path\target.exe arg1 arg2
```

| 옵션 | 설명 |
|---|---|
| `-a <API>` | 감시할 API. 여러 번 쓰거나 쉼표로 구분. `모듈!함수` 또는 `함수`만 (그 이름을 export하는 모든 모듈). `!형식 번호`로 인자 표시 (아래 참고) |
| `-p <PID>` / `-n <이름>` | 실행 중인 프로세스에 연결 |
| `-- <exe> [인자]` | 새 프로세스로 실행 (새 콘솔 창에서 실행됨) |
| `-l` | 모듈 목록만 출력하고 종료 |
| `-pair <획득:해제>` | 짝이 맞아야 하는 API의 호출 횟수를 호출 모듈별로 세어 비교 (아래 참고) |
| `-o <파일>` | 출력을 UTF-8 로그 파일로도 저장 |
| `-hide` | 창 없이 백그라운드로 감시 (`-o` 필수). 감시가 시작된 것을 확인하고 바로 돌아옵니다 |
| `ApiMon -stop` | 이 세션에서 감시 중인 ApiMon 을 종료 (`q`와 같음, 대상은 계속 실행). 로그 위치를 알려 줍니다 |
| `-nosign` | 모듈 서명 확인을 생략 (모듈이 많을 때 연결 속도를 높이려면) |
| `-stack <N>` | API가 호출될 때 호출 스택을 N단계(1~64)까지 표시 |
| `-sympath <경로>` | PDB 검색 경로 추가 (세미콜론으로 여러 개). 대상 exe 폴더와 `_NT_SYMBOL_PATH`는 자동 포함 |

### 인자 값 표시

함수 뒤에 `!형식 번호`를 붙이면 호출될 때 그 인자 값을 호출 스택보다 먼저 표시합니다.
쉼표 뒤에 `형식 번호` 모양(공백 + 숫자, `!` 없음)이 오면 바로 앞 함수의 다음 인자로 봅니다. 번호는 1부터 시작하는 인자 위치입니다.

```powershell
ApiMon -a "LoadLibraryExW!LPCWSTR 1,HANDLE 2,DWORD 3,FreeLibrary!HMODULE 1,ws2_32!connect!SOCKET 1,SOCKADDR* 2" -stack 5 -- target.exe
```

```
[10:43:42.924] TID=20244  kernel32!LoadLibraryA              caller=0x0084102B  module=LibChain.exe+0x102B
      arg1  LPCSTR    = 0x008501B0 "version.dll"
      #0  0x0084102B  LibChain.exe+0x102B
      ↳ inside kernel32!LoadLibraryA: called kernelbase!LoadLibraryExW
          arg1  LPCWSTR   = 0x005FC198 "version.dll"
          arg2  HANDLE    = 0x00000000
          arg3  DWORD     = 0x00000000 (0)
[10:43:43.231] TID=20244  kernel32!FreeLibrary               caller=0x00841043  module=LibChain.exe+0x1043
      arg1  HMODULE   = 0x75120000 (version.dll)
[10:44:59.920] TID=20908  ws2_32!connect                     caller=0x00B911E5  module=SocketTest.exe+0x11E5
      arg1  SOCKET    = 280 (0x118)
      arg2  SOCKADDR* = 0x00F5F700 (127.0.0.1:52777)
```

| 형식 | 표시 |
|---|---|
| `LPCSTR` `LPSTR` `PCSTR` `CHAR*` | ANSI 문자열 (최대 260자, 0x10000 미만 값은 서수/정수로 표시) |
| `LPCWSTR` `LPWSTR` `PCWSTR` `WCHAR*` | 유니코드 문자열 |
| `BYTE` `WORD` `SHORT` `DWORD` `UINT` `ULONG` `INT` `LONG` | 16진수 (10진수) |
| `BOOL` | TRUE / FALSE |
| `SOCKET` | 10진수 (16진수), `INVALID_SOCKET` |
| `HMODULE` `HINSTANCE` | 주소 (모듈 이름) |
| `SOCKADDR*` `LPSOCKADDR` `SOCKADDR_IN*` | 주소 (IP:포트, IPv4/IPv6) |
| `HANDLE` `PVOID` `SIZE_T` `LPARAM` …, 그 밖의 `LPxxx` `Pxxx` `xxx*` `Hxxx` | 16진수 값 |

- 인자 값은 **함수에 들어가는 순간**의 값입니다. 출력용 인자(예: `accept`의 주소 버퍼)는 아직 채워지지 않았습니다.
- x86은 `[ESP + 4×번호]`, x64는 1~4번째를 RCX/RDX/R8/R9, 5번째부터 `[RSP + 8×번호]`에서 읽습니다.
  x86에서 64비트 정수나 구조체를 값으로 넘기는 함수는 그 뒤 인자의 위치가 밀리므로 번호를 스택 칸 기준으로 적어야 합니다.
- 함수의 실제 인자 개수는 알 수 없으므로, 개수보다 큰 번호를 적으면 스택에 있던 다른 값이 표시됩니다.
- 잘못된 지정(앞에 함수가 없는 인자, 1~16 밖의 번호, 모르는 형식, 비어 있는 `!`)은 안내만 하고 무시하며 감시는 계속됩니다.
  읽을 수 없는 인자는 표시하지 않습니다.
- 인자 지정은 함수 이름에 붙으므로 kernel32/kernelbase 양쪽, `AcceptEx`의 WSAIoctl 경로, `↳` 내부 호출에도 똑같이 적용됩니다.

### 짝 API 호출 집계 (`-pair`)

`WSAStartup`/`WSACleanup` 처럼 짝이 맞아야 하는 API를 지정하면, **호출한 모듈별로** 획득/해제 횟수를 셉니다.

```powershell
ApiMon -a "..." -pair WSAStartup:WSACleanup -stack 16 -o ApiMon.log -- target.exe
```

- 짝 함수 호출마다 현재 횟수를 한 줄 기록하고, **어떤 모듈의 해제가 획득보다 많아지는 순간** `★ PAIR MISMATCH`,
  **프로세스 전체 해제 횟수가 획득에 도달하는 순간** `★ Process-wide releases have reached acquires` 경고를 그 호출의 스택 바로 옆에 남깁니다.
- 감시를 끝낼 때(`q`, Ctrl+C) 또는 대상이 종료될 때 집계 표를 출력합니다. 해제가 더 많은 모듈이 맨 위에 옵니다.

```
[11:11:01.840] TID=7236   ws2_32!WSACleanup                  caller=0x6C611031  module=BadWsa.dll+0x1031
      [pair] WSAStartup ↔ WSACleanup  BadWsa.dll: acquire 1 / release 2   (process total 3 / 2)
      ★ PAIR MISMATCH: BadWsa.dll has released more times (2) than it acquired (1)
[11:11:01.841] TID=7236   ws2_32!WSACleanup                  caller=0x00D01076  module=PairTest.exe+0x1076
      [pair] WSAStartup ↔ WSACleanup  PairTest.exe: acquire 2 / release 1   (process total 3 / 3)
      ★ Process-wide releases have reached acquires - it may now be fully released

=== Pair API call counts: WSAStartup ↔ WSACleanup ===
  Calling module                                    Acquire  Release     Diff
  BadWsa.dll                                      1        2       -1  ★ more releases (last release 11:11:01.840)
  PairTest.exe                                    2        1       +1  (acquired, not released)
  Total                                           3        3       +0
```

- 형식: `획득:해제`. 여러 쌍은 쉼표, 한쪽에 함수 여러 개는 `/` (예: `LoadLibraryW/LoadLibraryExW:FreeLibrary`). `모듈!` 접두어는 무시하고 함수 이름으로 맞춥니다.
  지정한 함수가 `-a`에 없으면 자동으로 감시 대상에 넣습니다. 인자 표시가 필요하면 `-a`에 따로 적으세요.
- **호출 모듈**: 직접 호출자가 kernel32/kernelbase/ntdll/ws2_32/wsock32/mswsock 같은 API 계층이면 스택을 따라 그 바깥의 첫 모듈로 셉니다.
  libcurl, OpenSSL, MFC 처럼 다른 DLL을 거쳐 부르면 그 DLL로 셉니다(그 DLL 자체의 짝이 맞는지가 보입니다).
- 같은 짝에 속한 바깥 호출 안에서 불린 내부 호출(`↳`)은 다시 세지 않습니다.
- 함수에 **들어간 횟수** 기준입니다. 실패한 획득 호출도 1회로 셉니다.
- attach 모드에서는 attach 이후 호출만 세므로, 그 전에 획득해 둔 모듈은 해제가 더 많아 보일 수 있습니다. 정확히 보려면 대상을 새로 실행하세요.
- `LoadLibrary`/`FreeLibrary` 짝은 참고용입니다. Windows 로더 자체(apphelp 등)는 `LoadLibrary`를 거치지 않고 모듈을 올리고,
  한 모듈이 올린 DLL을 다른 모듈이 내릴 수도 있어 모듈별 차이가 생깁니다.

### 호출 스택 (`-stack`)

```powershell
bin\x86\ApiMon.exe -a ws2_32!WSAStartup,ws2_32!WSACleanup -stack 10 -n server.exe -o C:\temp\server_api.log
```

```
[01:12:31.113] TID=14420  ws2_32!WSACleanup   caller=0x00621BD4  module=TestTargetGui.exe+0x1BD4
      #0  0x00621BD4  TestTargetGui.exe+0x1BD4   RunCommand+0x6E4
      #1  0x00622165  TestTargetGui.exe+0x2165   WndProc+0x285
      #2  0x74FF6B70  user32.dll+0x36B70         DispatchMessageW+0x4E0  (nearest export, approximate)
      ...
```

- `#0`이 API를 직접 호출한 코드, 그 아래가 차례로 더 바깥 호출자입니다. 각 프레임은 `모듈+오프셋`과 함수 이름을 보여줍니다.
- **함수 이름**: 모듈의 PDB를 찾으면 정확한 함수 이름이 나옵니다. 대상 exe와 같은 폴더의 PDB와 빌드할 때 기록된 PDB 경로는 자동으로 찾습니다.
  PDB가 없으면 그 앞에 있는 가장 가까운 export 이름을 `(nearest export, approximate)`으로 표시합니다. 이 이름은 **실제 함수와 다를 수 있으니** 참고만 하고, `모듈+오프셋`을 기준으로 보세요.
- 감시 대상 서버의 PDB가 있으면 `-sympath`로 그 폴더를 알려주세요. 정적 라이브러리(.lib) 안의 함수 이름까지 볼 수 있습니다.
- x86에서 PDB가 없고 프레임 포인터를 생략(FPO, `/O2` 기본값)한 모듈을 지나면, 그 위의 프레임이 끊기거나 틀릴 수 있습니다.
- x64에서 동적으로 생성된 코드(VirtualAlloc 영역 등)는 unwind 정보가 없어서 그 프레임에서 스택 추적이 멈춥니다.
- 지정한 **모든** API에 스택이 붙으므로, 자주 호출되는 API와 함께 쓰면 출력이 많아지고 대상이 느려집니다.

### 내부 호출 표시 (`↳`)

감시 중인 API가 감시 중인 다른 API를 내부에서 부르면, 안쪽 호출은 스택 없이 한 줄로만 표시됩니다.

```
[09:36:38.154] TID=11224  ws2_32!accept   caller=0x00B911F0  module=SocketTest.exe+0x11F0
      ↳ inside ws2_32!accept: called ws2_32!WSAAccept
```

- `accept` → `WSAAccept`, `LoadLibraryW` → `LoadLibraryExW`, 마지막 `WSACleanup` → `FreeLibrary(mswsock)` 등이 이렇게 표시됩니다.
- `accept`는 내부에서 `WSAAccept`를 부르므로 `WSAAccept`만 감시해도 accept 호출이 잡힙니다. 다만 이때 호출자가 `ws2_32.dll`로 나오므로, 서버 코드를 바로 보려면 `accept`도 함께 감시하세요.

### Winsock 확장 함수 (AcceptEx 등)

서버는 보통 `AcceptEx`를 mswsock.dll의 export가 아니라 `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)`로 받은 포인터로 호출합니다.
이 포인터는 export와 **다른 내부 함수**라서, export 이름만으로 감시하면 대부분의 호출을 놓칩니다.

`-a`에 `AcceptEx`, `ConnectEx`, `DisconnectEx`, `TransmitFile`, `GetAcceptExSockaddrs` 중 하나를 지정하면,
ApiMon이 자기 프로세스에서 같은 `WSAIoctl`을 호출해 실제 함수 위치(모듈+RVA)를 구한 뒤 대상에서도 그 위치를 함께 감시합니다.

```
[info] AcceptEx: also watching the real function returned by WSAIoctl (mswsock+0x14780) as mswsock!AcceptEx(WSAIoctl).
```

### 모듈 목록과 서명 정보

모듈 목록(시작 시 목록, `[LOAD]` 줄, `-l`, `m` 키)에는 각 DLL의 **실제 파일 경로**와 서명 정보가 함께 표시됩니다.
32비트 프로세스는 `C:\Windows\System32\...` 가 아니라 실제로 로드된 `C:\Windows\SysWOW64\...` 경로가 나옵니다.

```
  0x75170000  0x000F0000  C:\Windows\SysWOW64\kernel32.dll
      └ signer: CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US  [embedded signature, valid]
  0x00440000  0x00028000  D:\...\TestTargetGui.exe
      └ not signed
  0x72570000  0x00015000  C:\temp\tampered.dll
      └ signer: CN=..., O=Microsoft Corporation, ...  [embedded signature, verification failed: file modified (hash mismatch)]
```

- **내장 서명**: 파일 안에 Authenticode 서명이 있는 경우. 서명자는 파일에 들어 있는 인증서의 Subject DN입니다.
- **카탈로그 서명**: 파일에는 서명이 없고 Windows 카탈로그(.cat)에 해시가 등록된 경우. 서명자는 카탈로그 서명자입니다.
  (많은 Windows DLL은 두 가지를 모두 갖고 있으며, 이때 ApiMon은 내장 서명을 표시합니다. PowerShell `Get-AuthenticodeSignature`는 카탈로그를 우선해서 표시하므로 종류가 다르게 나올 수 있습니다.)
- 검증은 `WinVerifyTrust`로 하며 네트워크 지연을 피하려고 **인증서 해지(CRL/OCSP) 확인은 하지 않습니다.**
- 같은 경로의 결과는 캐시되므로 DLL을 다시 로드해도 다시 검증하지 않습니다.

### 로드 원인과 외부 DLL 가려내기

모듈마다 **왜 로드됐는지**, **누가 로드를 요청했는지**를 함께 표시해서, 대상 프로그램이 원래 필요로 하지 않는 DLL을 가려냅니다.

```
[LOAD]   0x73B60000  0x00079000  C:\Windows\SysWOW64\IMGSF50Filter.dll
      └ signer: CN=MarkAny Inc., O=MarkAny Inc., ...  [embedded signature, valid]
      └ requested by: user32 kernel callback (__ClientLoadLibrary: load path of SetWindowsHookEx global hook DLLs and theme DLLs)  @ user32.dll+0x403C1
      └ ★suspect external: outside the executable's dependencies, not signed by Microsoft

=== Modules outside the executable's dependencies: 19 (★suspect external: 2, not signed by Microsoft) ===
  ★ IMGSF50Filter.dll            LoadLibrary (runtime load), requested by: user32 kernel callback ..., signer: MarkAny Inc.
    psapi.dll                    static import ← IMGSF50Filter.dll, signer: Microsoft Corporation
```

1. **로드 원인** — Windows 로더가 모듈마다 기록해 두는 값(PEB의 모듈 목록, Windows 8 이상)을 읽습니다.
   `정적 import`, `정적/동적 포워더`, `지연 로드`, `LoadLibrary(실행 중 로드)`, `데이터로 매핑` 등과 함께,
   정적 import/지연 로드는 **어느 모듈 때문에 로드됐는지(← 부모)**, 실행 중 로드는 **로드 시각**이 표시됩니다.
   attach 하기 전에 로드된 모듈에도 기록이 남아 있으므로 `-l`, `-p`/`-n` 에서도 볼 수 있습니다.
2. **로드 요청자** — `LOAD_DLL` 이벤트 순간 그 스레드의 스택에서 처음 나오는 비(非)Microsoft 코드를 찾습니다.
   (ApiMon 이 실행 중에 지켜본 로드에만 있고, `-l` 이나 attach 전에 로드된 모듈에는 없습니다)

   | 표시 | 의미 |
   |---|---|
   | 대상 프로그램 코드 (`X 경유`) | exe 또는 exe 의존 DLL의 코드가 직접, 또는 시스템 DLL(`X`)을 거쳐 요청 |
   | user32 커널 콜백 (`__ClientLoadLibrary`) | `SetWindowsHookEx` 전역 훅 DLL이 주입되는 경로. Windows 테마 DLL(uxtheme)도 같은 경로로 로드됩니다 |
   | LoadLibrary 로 시작한 스레드 | 스레드 시작 주소가 `LoadLibrary*` — `CreateRemoteThread` 주입 |
   | 실행파일 의존성 밖 DLL 의 코드 | 이미 주입된 DLL이 또 다른 DLL을 로드 |
   | 모듈 밖 코드 | 어느 모듈에도 속하지 않는 코드(쉘코드, 수동 매핑)가 로드 |
   | 시스템 DLL 내부 / 프로세스 초기화 중 | 스택에 시스템 DLL만 있음 (스레드 풀, DLL 초기화 등) |
3. **실행파일 의존 / 의존성 밖** — exe에서 시작해 `정적 import`·포워더·지연 로드의 부모 관계로 이어지거나,
   대상 프로그램 코드가 직접 로드한 모듈은 `[실행파일 의존]`, 나머지는 `[의존성 밖]`입니다.
   의존성 밖이면서 **Microsoft 서명도, exe와 같은 회사 서명도 아닌** 모듈에 `★suspect external`이 붙습니다.
   시작 시 목록, `m` 키, `-l`의 마지막에 의존성 밖 모듈 요약이 나옵니다.

주의
- 로더 기록은 문서화되지 않은 구조체에서 읽습니다. Windows 10/11(x86·x64)에서 확인했으며, 값이 이상하면 사용하지 않고 `원인 기록 없음`으로 표시합니다.
- `-l`과 attach 모드에서는 요청자 정보가 없으므로, 대상 프로그램이 `LoadLibrary`로 직접 로드한 DLL도 `[의존성 밖]`으로 나옵니다. 정확히 보려면 ApiMon으로 대상을 **새로 실행**하세요.
- `-nosign`이면 서명 대신 "Windows 폴더 아래 파일인지"로 시스템 DLL을 판단하고, `★suspect external`은 표시하지 않습니다.
  (IMGSF50Filter.dll 처럼 SysWOW64에 설치되는 제품도 있으므로 서명 확인을 켜 두는 것이 좋습니다)

실행 중 키: **`m`** 현재 모듈 목록, **`q`** 또는 **Ctrl+C** 감시 종료. 종료할 때 브레이크포인트를 원래대로 되돌린 뒤 분리하므로 대상 프로그램은 계속 실행됩니다.
감시하는 동안에는 콘솔의 빠른 편집(QuickEdit) 모드를 꺼 둡니다. 창을 클릭해 선택 모드가 되면 출력이 멈추고 그 사이 대상 프로그램도 멈추기 때문입니다(종료 시 원래대로 복원).

### 백그라운드 감시 (`-hide`, `-stop`)

```powershell
ApiMon -hide -a "..." -pair WSAStartup:WSACleanup -stack 10 -o "%USERPROFILE%\ApiMon\ApiMon.log" -- target.exe
ApiMon -stop
```

- `-hide` 는 같은 인자로 **창 없는 ApiMon** 을 띄우고 5초 동안 살펴본 뒤 돌아옵니다. 그 사이 끝나 버리면(대상 실행 실패 등) 오류와 로그 위치를 보여 주고 0이 아닌 코드로 끝납니다.
  대상이 5초 안에 정상 종료해 감시가 정상적으로 끝난 경우는 실패가 아니므로 그 사실과 로그 위치를 보여 주고 0 으로 끝납니다.
- `-stop` 은 같은 Windows 세션에서 감시 중인 ApiMon 에 종료 신호를 보내고, 분리와 짝 집계를 로그에 남기고 끝날 때까지(최대 60초) 기다립니다.
  감시 중인 ApiMon 이 잡고 있는 `Local\ApiMon_Running` 뮤텍스가 사라지는 것으로 끝났는지 판단하므로, `-stop` 을 동시에 두 번 실행해도 서로 기다리지 않습니다.
- 대상 프로그램이 끝나면 ApiMon 도 집계를 로그에 남기고 스스로 끝납니다. 그 뒤의 `-stop` 은 "이미 끝남"으로 보고 종료 코드 **2** 를 돌려주며,
  `ApiMon_stop.bat` 은 이를 오류가 아닌 정상으로 안내합니다. 종료 코드 0 = 종료함, 1 = 종료하지 못함(감시는 계속되는 중), 2 = 이미 끝나 있었음.
- **한 세션에서 감시는 하나만** 할 수 있습니다. 감시하는 ApiMon 은 `Local\ApiMon_Running` 뮤텍스를 잡고 있고, 이미 감시 중이면 새 ApiMon 은
  `[ERROR] ApiMon is already monitoring in this session (PID n)` 과 실행 중인 쪽의 로그 위치를 화면(과 `-o` 로그)에 남기고 종료 코드 **3** 으로 끝납니다.
  이 확인은 로그 파일을 열기 전에 하므로, 같은 로그 경로를 주어도 실행 중인 감시의 로그를 덮어쓰지 않습니다. bat 은 코드 3 을 "이미 실행 중" 안내로 보여 줍니다.
  종료 신호는 일반 권한에서도 열 수 있게 만들어 두었지만, 확실하게 하려면 감시를 시작할 때와 같은 권한(관리자 권한)으로 실행하세요.
- 창 닫기·로그오프·시스템 종료 때도 분리하고 짝 집계를 남깁니다. Windows 가 몇 초 안에 프로세스를 끝내므로, 분리와 로그 마무리가 끝날 때까지(최대 4.5초) 기다리고, 끝나지 않는 싱글 스텝은 0.5초 만에 취소합니다.
- 작업 관리자에서 ApiMon 을 강제로 끝내면 브레이크포인트가 대상에 남아 대상이 죽을 수 있습니다. 반드시 `-stop` 으로 끝내세요.

## 실행 스크립트 (scripts\ApiMon.bat)

> 저장소에는 대상 설치 경로 등 환경별 값이 들어가지 않도록 `ApiMon.bat`, `ApiMon_dist.bat`, `test.bat` 을 `.gitignore` 로 빼고
> `*.bat.example` 만 올려 둡니다. 새로 받았으면 `.example` 을 복사해 확장자를 `.bat` 으로 바꾸고 `TARGET` 을 그 PC에 맞게 고치세요.
> (`scripts\`, `bin\x86\`, `bin\x64\` 모두 같습니다.)

대상 프로그램을 ApiMon으로 실행하면서 감시하는 bat 파일입니다. 대상은 bat 위쪽 `TARGET` 에 지정합니다.

1. bat 파일과 `bin\x86\ApiMon.exe`를 **같은 폴더**에 둡니다. 대상 프로그램은 다른 폴더에 있어도 됩니다.
2. bat 파일 위쪽 설정을 고칩니다.
   - `TARGET`: 대상 프로그램의 전체 경로, 또는 bat 파일 기준 상대 경로
     (예: `C:\Program Files (x86)\회사명\제품명\대상.exe`)
   - `TARGET_ARGS`: 대상 프로그램 인자 (없으면 비움)
   - `LOG_DIR`: 로그 폴더. 비우면 바탕화면, `.`이면 bat 파일이 있는 폴더
   - `STACK`: 호출 스택 단계 수, `APIS`: 감시할 API
   - `PAIRS`: `-pair` 로 넘길 짝 API (기본 `WSAStartup:WSACleanup`)
   - `HIDE`: `1`(기본)이면 창 없이 백그라운드로 감시, `0`이면 bat 창에서 감시
3. bat 파일을 실행합니다. 대상 프로그램은 **자기 설치 폴더를 작업 디렉토리로** 실행됩니다.
   `HIDE=1` 이면 감시가 시작된 것을 확인한 뒤 bat 창을 닫아도 됩니다.
4. 로그는 `LOG_DIR\ApiMon.log`에 실시간으로 기록되며, 실행 중에도 메모장이나 `Get-Content -Wait`로 볼 수 있습니다.
   이미 `ApiMon.log`가 있으면 `ApiMon_날짜_시간.log`로 이름을 바꿔 보관합니다.
5. 감시를 끝내려면 `HIDE=1` 은 같은 폴더의 `ApiMon_stop.bat`(내부적으로 `ApiMon -stop`)을, `HIDE=0` 은 bat 창에서 `q`를 누릅니다.
   어느 쪽이든 대상 프로그램은 계속 실행됩니다.
6. ApiMon 이 이미 감시 중이면(백그라운드라 보이지 않을 수 있음) 새로 시작하지 않고 `ApiMon_stop.bat` 으로 먼저 끝내라고 안내합니다.

기본 감시 대상: `WSAStartup`, `WSACleanup`, `accept`, `AcceptEx`(WSAIoctl 경로 포함),
`LoadLibraryExW`, `FreeLibrary`, `FreeLibraryAndExitThread`, 호출 스택 10단계.
`WSAStartup`/`WSACleanup` 은 짝 집계(`-pair`)도 켜져 있어, 해제가 더 많은 모듈을 즉시 `★`로 표시하고 종료 시 표로 보여 줍니다.
DLL 로드/언로드(`[LOAD]`/`[UNLOAD]`)는 항상 함께 기록됩니다.

- `accept`: 대상 exe 는 `wsock32!accept`(동기)를 쓰며, 이는 `ws2_32!accept` 로 들어옵니다.
- `AcceptEx`: 대상과 같은 폴더의 HTTP 모듈 DLL(Boost.Asio)은 `async_accept` → `AcceptEx` 만 씁니다.
- `LoadLibraryA/W/ExA` 는 모두 내부에서 `LoadLibraryExW` 를 부르므로 `LoadLibraryExW` 만 감시합니다. 원래 호출한 곳은 호출 스택에 나옵니다.
- `WSAAccept` 는 `accept` 내부에서만 불리므로 넣지 않았습니다.

- 대상 프로그램이 이미 실행 중이면 어떻게 할지 묻습니다.
  - `Y`: 실행 중인 프로세스를 종료(`taskkill /f`)하고 새로 실행. 종료되지 않으면 10초 뒤 오류를 보여주고 멈춥니다.
  - `N`: 종료하지 않고 하나 더 실행. 같은 포트를 쓰는 서버라면 두 번째 인스턴스는 다르게 동작할 수 있습니다.
  - `C`: 취소. 이때는 이전 로그도 그대로 둡니다.
  - 실행 중인 프로세스를 종료하지 않고 감시만 하려면 `ApiMon.exe -n <이름>`으로 연결하세요.
  - 대상이 관리자 권한으로 실행 중이면 bat 파일도 관리자 권한으로 실행해야 종료할 수 있습니다.
- 대상이 관리자 권한을 요구하면(오류 740) bat 파일을 **관리자 권한으로 실행**하세요.
- bat 파일은 CP949(ANSI)로 저장되어 있습니다. 편집기에서 UTF-8로 저장하면 한글 줄이 깨지고 명령이 오동작할 수 있습니다.
- 경로에 괄호가 들어갈 수 있으므로(`Program Files (x86)`), bat 파일 안에서 경로 변수를 `if ( ... )` 괄호 블록 안에 쓰지 마세요.
  괄호 블록 안의 `)`가 블록을 닫아 "…은(는) 예상되지 않았습니다." 오류가 납니다.
- Windows 자체 모듈(ucrtbase, user32 등)도 시작할 때 LoadLibraryExW를 자주 부르므로, 시작 직후의 로그가 많습니다.

### 배포용 bat (ApiMon_dist.bat, ApiMon_stop_dist.bat, test_dist.bat)

`bin\x86` 의 `ApiMon_dist.bat`, `ApiMon_stop_dist.bat`, `test_dist.bat` 은 `ApiMon.bat`, `ApiMon_stop.bat`, `test.bat` 에서 **주석(rem)만 뺀 배포용 복사본**입니다.
동작은 같고, 안내 문구에 나오는 bat 이름만 배포용 이름(`ApiMon_dist.bat`, `ApiMon_stop_dist.bat`)을 가리킵니다.
원본 bat 을 고친 뒤에는 배포용도 다시 만들어 주세요(주석 줄과 연속 빈 줄을 지우고 bat 이름만 바꾸면 됩니다).

#### 테스트 전에 준비할 파일 (배포 폴더)

아래 7개 파일을 `bin\x86` 에서 **한 폴더에 모아** 대상 PC로 전달합니다. 모두 같은 폴더에 있어야 합니다.
대상 프로그램이 32비트이므로 반드시 `bin\x86` 의 파일을 쓰세요(`bin\x64` 와 섞으면 안 됩니다).

| 파일 | 용도 | 없으면 |
|---|---|---|
| `ApiMon.exe` | 감시 프로그램 본체 (x86 빌드) | 모든 bat 이 `[ERROR] 이 bat 파일과 같은 폴더에 ApiMon.exe 가 없음` 으로 멈춤 |
| `test_dist.bat` | 1단계: 이 PC에서 감시가 되는지 12개 항목으로 확인 | 사전 확인을 못 함 |
| `TestTarget.exe` | `test_dist.bat` 이 감시하는 시험용 프로그램. 감시 대상 API를 한 번씩 부르고 끝남 | `test_dist.bat` 이 `[ERROR] 이 bat 파일과 같은 폴더에 TestTarget.exe 가 없음` 으로 멈춤 |
| `TestTarget.pdb` | `TestTarget.exe` 의 심볼. 호출 스택의 함수 이름 확인용 | "호출 스택에 함수 이름 표시됨" 항목만 FAIL |
| `ApiMon_dist.bat` | 2단계: 대상 프로그램을 백그라운드 감시로 실행 | 감시 시작 불가 |
| `ApiMon_stop_dist.bat` | 3단계: 장애 재현 후 감시 종료 (대상은 계속 실행) | 감시를 끝낼 방법이 없음 (작업 관리자로 강제 종료하면 안 됨) |
| `테스트방법.txt` | IT 운영자용 안내서 (동작 확인 → 감시 시작 → 재현 후 종료 → 로그 전달) | — |

보내기 전에 확인할 것:
- `ApiMon_dist.bat` 의 `TARGET` 이 **그 PC에 설치된 대상 프로그램 경로**와 같은지 (설치 폴더나 exe 이름이 PC마다 다를 수 있음).
  다르면 운영자 PC에서 `[ERROR] 대상 프로그램이 없음` 이 나고 감시가 시작되지 않습니다.
- 원본 bat 을 고쳤다면 배포용 bat 3개를 다시 만들었는지, `ApiMon.exe` 가 최신 빌드인지.
- 압축해서 보낼 때 `.bat`/`.exe` 가 메일·보안 솔루션에서 차단될 수 있으니, 받는 쪽에서 7개 파일이 모두 풀렸는지 확인하게 하세요.

감시 후 운영자에게서 받을 파일은 `테스트방법.txt` 5단계에 정리되어 있습니다(`ApiMon.log`, 장애 시각, 대상 프로그램 로그, 이벤트 로그, WER 충돌 보고서 폴더).

#### 작업 후 폴더 삭제

폴더는 작업자 본인 폴더 아래(예: `C:\Users\사용자이름\ApiMon`)에 두게 하세요. `C:\ApiMon` 처럼 C 드라이브 바로 아래 만든 폴더는
기본 설정상 다른 사용자도 파일을 바꿀 수 있어, ApiMon.exe 를 바꿔치기해 관리자 권한으로 실행되게 할 수 있습니다(`테스트방법.txt` 1단계).
로그를 받은 뒤에는 고객사 PC에 복사한 폴더를 **반드시 통째로 삭제**하게 하세요. `테스트방법.txt` 6단계에도 같은 내용이 있습니다.

- ApiMon 은 다른 프로그램을 들여다보는 진단 도구라 고객사 PC에 남겨 두면 안 됩니다. 로그에도 그 PC의 프로그램 구성 정보가 들어 있습니다.
- 삭제 전에 `ApiMon_stop_dist.bat` 으로 감시를 끝냈는지, 작업 관리자에 `ApiMon.exe` 가 없는지 확인합니다.
  감시 중인 ApiMon 을 강제로 끝내거나 실행 중에 폴더를 지우려 하면 대상 프로그램이 죽을 수 있습니다.
- 로그를 묶은 zip 파일도 전달 후 삭제하고 휴지통을 비웁니다.
- 전달받은 쪽(개발 측)도 분석이 끝나면 고객사 로그를 보관 정책에 따라 정리하세요.

## 감시 전 동작 확인 (test.bat, TestTarget.exe)

장시간 감시를 시작하기 전에, 그 PC에서 ApiMon이 제대로 동작하는지 먼저 확인합니다.
`bin\x86`(또는 `bin\x64`)의 `ApiMon.exe`, `TestTarget.exe`, `TestTarget.pdb`, `test.bat`을 같은 폴더에 두고 `test.bat`을 실행하세요.
몇 초 안에 끝나고, 로그를 검사한 결과를 보여 줍니다.

```
==== 결과 ====
  [PASS] WSAStartup 호출 감지됨
  [PASS] WSAStartup 인자 표시됨 - 버전 2.2
  [PASS] accept 호출 감지됨
  ...
  [PASS] 짝 집계 - TestTarget.exe 획득 1 / 해제 2 가 불일치로 표시됨
  [PASS] TestTarget 정상 종료됨

모두 통과 (12). 이 PC에서 ApiMon 이 정상 동작함. ApiMon.bat 으로 감시를 시작하면 됨.
```

- `test.bat` 은 `ApiMon.bat` 과 **같은 감시 설정**(`APIS`, `PAIRS`, `STACK`)을 씁니다. `ApiMon.bat` 을 바꾸면 `test.bat` 도 맞춰 주세요.
- `TestTarget.exe` 는 `WSAStartup` → `accept` → `AcceptEx`(mswsock export, WSAIoctl 로 얻은 함수) → `WSACleanup` →
  `LoadLibraryExW`/`FreeLibrary` → `LoadLibraryExW`/`FreeLibraryAndExitThread` 순서로 한 번씩 호출합니다.
  `-bad` 를 주면 마지막에 `WSACleanup` 을 한 번 더 불러 **일부러 짝 불일치**를 만듭니다(`test.bat` 은 이 옵션으로 실행합니다).
  로그의 `★ PAIR MISMATCH` 경고는 이 때문이며 정상입니다.
- 부작용이 없습니다. 소켓은 `127.0.0.1`의 임시 포트에 자기 자신만 연결하므로 대상 프로그램의 포트와 겹치지 않고 외부 통신도 없습니다.
  Winsock 초기화 횟수는 프로세스마다 따로라서 다른 프로그램에 영향이 없고, DLL은 Windows 기본 `version.dll`만 올렸다 내립니다.
- 로그: `test.bat` 폴더의 `TestTarget_ApiMon.log` (그 폴더에 쓸 수 없으면 `%TEMP%`). 실행할 때마다 덮어씁니다.
- 실패한 항목이 있으면 로그에서 해당 API 줄을 찾아 보세요. 보안 프로그램이 디버거 연결을 막는 PC에서는 대부분의 항목이 실패합니다.

## 테스트 프로그램 (TestTargetGui.exe)

`bin\x86\TestTargetGui.exe`(32비트)와 `bin\x64\TestTargetGui.exe` 를 실행하면 창 제목에 PID가 표시됩니다.
버튼마다 아래 API를 호출하고 오른쪽 로그 창에 시간·스레드·결과를 남깁니다.

실행 인자로 로그 파일을 주면 로그 창 내용을 그 파일에도 UTF-8로 추가 기록합니다.

```powershell
bin\x86\TestTargetGui.exe C:\temp\gui.log
bin\x86\TestTargetGui.exe -o C:\temp\gui.log
```

| 버튼 | 호출되는 API / 확인할 수 있는 것 |
|---|---|
| CreateFileW + WriteFile / ReadFile / DeleteFileW | 임시 파일 쓰기·읽기·삭제 (`CloseHandle` 포함) |
| MessageBoxW | `user32!MessageBoxW` |
| RegOpenKeyExW + RegQueryValueExW | HKLM\...\CurrentVersion\ProductName 읽기 |
| VirtualAlloc / HeapAlloc / GetTickCount + Sleep | 메모리·시간 관련 API |
| LoadLibrary / FreeLibrary version.dll, winhttp.dll | **모듈 로드/언로드 이벤트** (`[LOAD]`, `[UNLOAD]`) |
| GetProcAddress → GetFileVersionInfoSizeW | 동적으로 얻은 함수 포인터 호출도 잡히는지 확인 |
| ws2_32: socket + connect | ws2_32를 동적 로드 후 127.0.0.1:9 연결 시도 |
| WSAStartup / WSACleanup | 각각 따로 호출. 순서를 바꿔 누르면 실패(WSA err 10093)도 재현 가능 |
| CreateThread | 작업 스레드가 `CreateFileW`를 5번 호출 (**다른 TID**로 표시) |
| 동적 코드에서 GetTickCount 호출 | VirtualAlloc 영역의 코드가 API 호출 → 호출 모듈이 **`<outside any module>`** 으로 표시 |
| CreateProcessW | `cmd.exe /c exit 0` 실행 |
| 모두 실행 | MessageBox를 뺀 전부를 차례로 실행 |
| 1초마다 반복 (체크박스) | 타이머로 `CreateFileW`/`WriteFile` 반복 호출 |

예시:

```powershell
bin\x86\ApiMon.exe -a CreateFileW,WriteFile,ReadFile,RegOpenKeyExW,LoadLibraryW,FreeLibrary,GetProcAddress,GetTickCount,CreateThread,CreateProcessW,user32!MessageBoxW,ws2_32!connect -n TestTargetGui.exe
```

## 동작 원리

- `DebugActiveProcess` / `CreateProcess(DEBUG_ONLY_THIS_PROCESS)` 로 디버거가 되어 `LOAD_DLL` / `UNLOAD_DLL` 이벤트로 모듈 목록을 유지합니다.
- 모듈이 로드되면 대상 메모리에서 Export 테이블을 읽어 API 주소를 찾고 첫 바이트에 `INT3`(0xCC)를 씁니다.
  아직 로드되지 않은 DLL(예: 나중에 `LoadLibrary` 되는 DLL)의 API도 로드되는 순간 자동으로 걸립니다.
- 브레이크포인트에서 `[ESP]`(x64는 `[RSP]`) = 리턴 주소를 읽습니다. 이 값이 **호출 명령 바로 다음 주소**이며 해당 모듈을 찾아 `모듈+오프셋`으로 표시합니다.
  (실제 `call` 명령의 시작 주소는 보통 이 값보다 5~6바이트 앞입니다. IDA/x64dbg 등에서 `모듈 베이스 + 오프셋`으로 찾아가면 됩니다.)
- 원래 바이트 복원 → 싱글 스텝 → INT3 재설치. 그동안 다른 스레드는 일시 정지하므로 멀티스레드에서도 호출이 빠지지 않습니다.
  싱글 스텝 중에 다른 스레드가 이미 INT3 에 걸려 있던 경우, 그 스레드는 INT3 위치로 되돌려 멈춰 두었다가 스텝이 끝난 뒤 다시 걸리게 합니다.
  스텝이 3초 안에 끝나지 않으면(대상이 그 스레드를 일시 정지한 경우 등) 스텝을 취소하고 나머지 스레드를 풀어 대상이 굳지 않게 합니다.

## 안정성 / 보안 처리

- **대상 프로그램 보호**: 실행 코드가 아닌 export(데이터 변수)에는 INT3 를 쓰지 않습니다(`[warn] ... not executable code`).
  분리(`q`, `-stop`) 시에는 INT3 를 모두 되돌린 뒤, 그 직전에 INT3 에 걸린 스레드의 IP 도 되돌리고 분리합니다.
  INT3 을 실행한 스레드의 이벤트는 조금 늦게 도착할 수 있어서, 디버그 이벤트가 300ms 동안 오지 않을 때까지(최대 5초) 받은 뒤 분리합니다.
  (큐가 비자마자 분리하던 이전 버전은 여러 스레드가 감시 API 를 계속 부르는 중에 분리하면 드물게 대상이 0x80000003 으로 죽었습니다.)
  디버그 이벤트 대기가 실패해 감시를 끝낼 때도 INT3 를 되돌린 뒤 분리합니다.
  취소한 싱글 스텝의 늦은 이벤트는 취소 직후 5초 동안만 무시하고, 그 뒤의 싱글 스텝 예외(대상의 하드웨어 브레이크포인트 등)는 대상에 넘깁니다.
- **ApiMon 자체 보호**: 대상이 조작한 PE/Export 정보로 범위 계산이 넘치지 않게 64비트로 검사하고, 출력 문자열이 길어도
  프로세스가 강제 종료되지 않게 잘라서 씁니다(CRT invalid parameter 처리기 포함). ApiMon 이 갑자기 죽으면 대상 안에 INT3 가 남아 대상도 죽을 수 있기 때문입니다.
- **DLL 하이재킹 방지**: dbghelp/wintrust/crypt32 등은 System32 에서만 읽습니다(`/DEPENDENTLOADFLAG:0x800`, `SetDefaultDllDirectories`).
  ApiMon 폴더에 같은 이름의 DLL 을 넣어 관리자 권한으로 실행되게 하는 공격을 막습니다.
- **ApiMon 프로세스 접근 제한**: 시작하자마자 자기 프로세스/스레드의 DACL 을 조회·대기만 허용하도록 바꿉니다.
  다른 프로세스는 ApiMon 에 메모리 쓰기·원격 스레드 생성(DLL injection)·스레드 레지스터 조작·디버거 연결·강제 종료를 할 수 없습니다(실측: 모두 오류 5).
  OWNER RIGHTS 항목으로 같은 사용자가 소유자 권한으로 DACL 을 되돌리는 것도 막습니다. 대상 프로그램의 권한은 바뀌지 않습니다.
- **DLL 로드 제한**(프로세스 완화 정책): 네트워크 경로·낮은 무결성 DLL 로드 금지, System32 우선, AppInit_DLLs·전역 윈도 훅·Winsock LSP 같은 자동 주입 경로 끔.
  이 정책은 자식 프로세스에 상속되므로(실측) **대상을 실행/연결한 뒤에** 켭니다. 대상 프로그램의 DLL 검색 순서는 바뀌지 않습니다.
  켜지 못하면 로그에 `[warn] could not restrict DLL loading ...` 이 남습니다.
- 한계: `SeDebugPrivilege` 를 가진 관리자(예: 관리자 권한 작업 관리자/디버거)는 이 제한을 무시할 수 있습니다. 관리자는 ApiMon 을 거치지 않고도
  대상을 직접 디버깅할 수 있으므로 이것으로 새로 생기는 위험은 없습니다. ApiMon 이 비정상 종료돼도 WER 덤프는 남지 않을 수 있습니다.
- **-stop 공유 객체**(`Local\ApiMon_Stop`, `Local\ApiMon_LogPath`): 무결성 Medium 레이블이라 낮은 무결성 프로세스(브라우저 샌드박스 등)는 건드릴 수 없고,
  로그 경로는 다른 프로세스가 읽기만 할 수 있습니다. 같은 세션의 일반 권한 프로세스는 감시를 멈출 수 있습니다(대상은 영향 없음).
- **장시간 감시 메모리/핸들**: 언로드·스레드 종료 때 모듈·브레이크포인트·심볼·스레드 정보를 정리하고, 같은 주소에 다시 로드된 모듈은 이전 정보를 지운 뒤 등록합니다.
  (호출이 잦은 API + `-stack 10` 으로 1분간 측정: 메모리 약 6MB 에서 더 늘지 않고 핸들 수도 일정) 단, 로그 파일은 계속 커지므로 디스크 여유 공간은 확인하세요.
- 남는 위험: ApiMon.exe 자체를 바꿔치기하는 것은 막을 수 없으므로 폴더는 신뢰할 수 있는 위치에 두고 작업 후 삭제하세요.
  `-stack` 사용 시 대상 exe 폴더의 PDB 를 dbghelp 가 읽습니다.

## 알아둘 점

- **kernel32 vs kernelbase**: 최신 Windows에서 kernel32의 많은 API는 kernelbase로 넘어가는 스텁입니다. 함수명만 지정하면(`-a CreateFileW`) 두 곳 모두에 걸리고 같은 호출은 한 번만 표시합니다. kernel32 export가 forwarder인 경우(예: `kernel32!HeapAlloc` → `ntdll!RtlAllocateHeap`) 자동으로 실제 함수를 따라갑니다.
- **GetProcAddress로 얻은 주소를 호출하는 경우도** API 함수 자체에 걸기 때문에 잡힙니다.
- 호출 주소가 `<모듈 밖>`으로 나오면 힙/VirtualAlloc 영역의 동적 코드(패커, 쉘코드, JIT)에서 호출된 것입니다.
- 호출이 아주 잦은 API(예: `HeapAlloc`, `EnterCriticalSection`)를 감시하면 대상이 크게 느려집니다.
- 안티 디버깅이 있는 프로그램은 디버거 연결을 감지할 수 있습니다. 이미 다른 디버거가 붙은 프로세스에는 연결할 수 없습니다.
- 다른 사용자/관리자 권한 프로세스는 관리자 권한으로 실행해야 합니다.
