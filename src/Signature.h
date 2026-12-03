// Authenticode 서명 정보 조회
//  - 파일에 내장된 서명(Embedded)과 카탈로그(.cat) 서명을 모두 확인한다.
//    (Windows 시스템 DLL은 대부분 카탈로그 서명이라 파일 자체에는 서명이 없다)
//  - WinVerifyTrust 로 검증하고, 서명자 인증서의 Subject DN 을 돌려준다.
//  - 해지(CRL/OCSP) 확인은 네트워크 지연을 피하려고 하지 않는다.
#pragma once
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <string>
#include <vector>
#include <map>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

struct SignInfo {
    bool isSigned = false;
    bool catalog = false;       // true: 카탈로그 서명, false: 파일 내장 서명
    LONG trust = TRUST_E_NOSIGNATURE;   // WinVerifyTrust 결과 (0 = 유효)
    std::wstring subject;       // 서명자 DN (예: CN=Microsoft Windows, O=Microsoft Corporation, ...)
    std::wstring catalogPath;
};

namespace sig {

inline std::wstring NameToStr(const CERT_NAME_BLOB* name) {
    DWORD flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;   // CN 부터 표시
    DWORD n = CertNameToStrW(X509_ASN_ENCODING, const_cast<CERT_NAME_BLOB*>(name), flags, nullptr, 0);
    if (n <= 1) return L"";
    std::wstring s(n, L'\0');
    CertNameToStrW(X509_ASN_ENCODING, const_cast<CERT_NAME_BLOB*>(name), flags, s.data(), n);
    s.resize(n - 1);
    return s;
}

// WinVerifyTrust 상태 데이터에서 서명자 인증서 DN 을 꺼낸다.
inline std::wstring SignerFromState(HANDLE state) {
    if (!state) return L"";
    CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(state);
    if (!prov) return L"";
    CRYPT_PROVIDER_SGNR* sgnr = WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0);
    if (!sgnr || !sgnr->csCertChain || !sgnr->pasCertChain || !sgnr->pasCertChain[0].pCert) return L"";
    return NameToStr(&sgnr->pasCertChain[0].pCert->pCertInfo->Subject);
}

// 검증이 실패해 상태 데이터에 서명자가 없을 때를 위한 보조 경로: PKCS#7 에서 직접 읽는다.
// present 가 주어지면 PKCS#7 서명 데이터가 존재하는지도 알려준다.
inline std::wstring SignerFromPkcs7(const std::wstring& file, DWORD contentFlags, bool* present = nullptr) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD enc = 0, ctype = 0, ftype = 0;
    if (present) *present = false;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, file.c_str(), contentFlags, CERT_QUERY_FORMAT_FLAG_BINARY,
                          0, &enc, &ctype, &ftype, &store, &msg, nullptr))
        return L"";
    if (present) *present = true;
    std::wstring dn;
    DWORD sz = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &sz) && sz) {
        std::vector<BYTE> buf(sz);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &sz)) {
            auto* si = reinterpret_cast<CMSG_SIGNER_INFO*>(buf.data());
            CERT_INFO ci = {};
            ci.Issuer = si->Issuer;
            ci.SerialNumber = si->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                                             CERT_FIND_SUBJECT_CERT, &ci, nullptr);
            if (cert) {
                dn = NameToStr(&cert->pCertInfo->Subject);
                CertFreeCertificateContext(cert);
            }
        }
    }
    if (msg) CryptMsgClose(msg);
    if (store) CertCloseStore(store, 0);
    return dn;
}

inline LONG Verify(WINTRUST_DATA& wd, std::wstring& subject) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG r = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    subject = SignerFromState(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    return r;
}

// PE 헤더의 Security Directory(인증서 테이블)가 있는지로 내장 서명 여부를 판단한다.
inline bool HasEmbeddedSignature(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BYTE buf[4096] = {};
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf), &rd, nullptr);
    CloseHandle(h);
    if (rd < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > rd)
        return false;
    auto* nt32 = reinterpret_cast<IMAGE_NT_HEADERS32*>(buf + dos->e_lfanew);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return false;
    const IMAGE_DATA_DIRECTORY* dir;
    DWORD count;
    if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        dir = nt32->OptionalHeader.DataDirectory;
        count = nt32->OptionalHeader.NumberOfRvaAndSizes;
    } else if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        auto* nt64 = reinterpret_cast<IMAGE_NT_HEADERS64*>(nt32);
        dir = nt64->OptionalHeader.DataDirectory;
        count = nt64->OptionalHeader.NumberOfRvaAndSizes;
    } else {
        return false;
    }
    return count > IMAGE_DIRECTORY_ENTRY_SECURITY && dir[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress &&
           dir[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
}

inline bool CheckEmbedded(const std::wstring& path, SignInfo& out) {
    // WinVerifyTrust(WTD_CHOICE_FILE)는 내장 서명이 없으면 카탈로그까지 자동으로 찾아 성공을 돌려주므로,
    // 파일 안에 서명이 실제로 들어 있는지 PE 헤더로 먼저 확인한다.
    if (!HasEmbeddedSignature(path)) return false;
    std::wstring embeddedSigner = SignerFromPkcs7(path, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED);

    WINTRUST_FILE_INFO fi = {sizeof(fi)};
    fi.pcwszFilePath = path.c_str();
    WINTRUST_DATA wd = {};
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    std::wstring subject;
    LONG r = Verify(wd, subject);
    // 파일이 카탈로그에도 등록돼 있으면 WinVerifyTrust 는 카탈로그 서명자를 돌려줄 수 있으므로
    // 표시는 파일에 내장된 서명자를 우선한다.
    if (!embeddedSigner.empty()) subject = embeddedSigner;
    out.isSigned = true;
    out.catalog = false;
    out.trust = r;
    out.subject = subject;
    return true;
}

inline bool CheckCatalog(const std::wstring& path, SignInfo& out) {
    HANDLE hFile = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    bool found = false;
    // 최신 카탈로그는 SHA256, 오래된 카탈로그는 SHA1 해시로 등록되어 있다.
    const wchar_t* algs[] = {BCRYPT_SHA256_ALGORITHM, nullptr};
    for (const wchar_t* alg : algs) {
        HCATADMIN admin = nullptr;
        GUID driverAction = DRIVER_ACTION_VERIFY;
        if (!CryptCATAdminAcquireContext2(&admin, &driverAction, alg, nullptr, 0)) continue;

        DWORD hashSize = 0;
        SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
        CryptCATAdminCalcHashFromFileHandle2(admin, hFile, &hashSize, nullptr, 0);
        std::vector<BYTE> hash(hashSize);
        SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
        if (hashSize && CryptCATAdminCalcHashFromFileHandle2(admin, hFile, &hashSize, hash.data(), 0)) {
            HCATINFO catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), hashSize, 0, nullptr);
            if (catInfo) {
                CATALOG_INFO ci = {sizeof(ci)};
                if (CryptCATCatalogInfoFromContext(catInfo, &ci, 0)) {
                    std::wstring tag;
                    wchar_t hex[3];
                    for (BYTE b : hash) { swprintf_s(hex, L"%02X", b); tag += hex; }

                    WINTRUST_CATALOG_INFO wci = {sizeof(wci)};
                    wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                    wci.pcwszMemberFilePath = path.c_str();
                    wci.pcwszMemberTag = tag.c_str();
                    wci.hMemberFile = hFile;
                    wci.pbCalculatedFileHash = hash.data();
                    wci.cbCalculatedFileHash = hashSize;
                    wci.hCatAdmin = admin;
                    WINTRUST_DATA wd = {};
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.pCatalog = &wci;
                    std::wstring subject;
                    LONG r = Verify(wd, subject);
                    if (subject.empty()) subject = SignerFromPkcs7(ci.wszCatalogFile, CERT_QUERY_CONTENT_FLAG_ALL);

                    out.isSigned = true;
                    out.catalog = true;
                    out.trust = r;
                    out.subject = subject;
                    out.catalogPath = ci.wszCatalogFile;
                    found = true;
                }
                CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
            }
        }
        CryptCATAdminReleaseContext(admin, 0);
        if (found) break;
    }
    CloseHandle(hFile);
    return found;
}

// "\Device\HarddiskVolume3\..." 형태(GetMappedFileName 결과)도 열 수 있도록 변환
inline std::wstring OpenablePath(const std::wstring& path) {
    if (path.rfind(L"\\Device\\", 0) == 0) return L"\\\\?\\GLOBALROOT" + path;
    return path;
}

}  // namespace sig

// 경로별로 결과를 캐시한다 (DLL 이 언로드/재로드될 때 다시 검증하지 않도록).
inline const SignInfo& GetSignInfo(const std::wstring& path) {
    static std::map<std::wstring, SignInfo> cache;
    std::wstring key = path;
    for (auto& c : key) c = (wchar_t)towlower(c);
    auto it = cache.find(key);
    if (it != cache.end()) return it->second;

    SignInfo info;
    std::wstring p = sig::OpenablePath(path);
    if (!sig::CheckEmbedded(p, info)) sig::CheckCatalog(p, info);
    return cache[key] = info;
}

inline std::wstring TrustText(LONG r) {
    switch (r) {
    case ERROR_SUCCESS:          return L"valid";
    case TRUST_E_BAD_DIGEST:     return L"verification failed: file modified (hash mismatch)";
    case CERT_E_UNTRUSTEDROOT:   return L"verification failed: untrusted root certificate";
    case CERT_E_CHAINING:        return L"verification failed: certificate chain could not be built";
    case CERT_E_EXPIRED:         return L"verification failed: certificate expired";
    case CERT_E_REVOKED:         return L"verification failed: certificate revoked";
    case TRUST_E_EXPLICIT_DISTRUST: return L"verification failed: explicitly distrusted certificate";
    case CRYPT_E_SECURITY_SETTINGS: return L"verification failed: rejected by security policy";
    default: {
        wchar_t buf[64];
        swprintf_s(buf, L"verification failed: 0x%08lX", (unsigned long)r);
        return buf;
    }
    }
}

// 모듈 목록에 붙일 한 줄 설명
inline std::wstring SignText(const SignInfo& s) {
    if (!s.isSigned) return L"not signed";
    std::wstring t = L"signer: ";
    t += s.subject.empty() ? L"<cannot read certificate>" : s.subject;
    t += L"  [";
    t += s.catalog ? L"catalog signature" : L"embedded signature";
    t += L", " + TrustText(s.trust) + L"]";
    return t;
}
