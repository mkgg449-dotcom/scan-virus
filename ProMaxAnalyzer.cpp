#define _WIN32_WINNT 0x0601

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <bcrypt.h>

#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <set>
#include <map>
#include <regex>
#include <cmath>
#include <iomanip>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cctype>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

// ================= GLOBALS =================

HWND g_hMain, g_hBtnSelect, g_hEditPath,
     g_hBtnAnalyze, g_hResult, g_hProgress, g_hBtnLive;

HWND g_hLiveWindow = nullptr;
HWND g_hLiveList = nullptr;

std::wstring g_selectedFile;

// ================= HELPERS =================

static bool RangeOK(size_t off, size_t len, size_t total)
{
    return off <= total && len <= total - off;
}

template<class T>
bool ReadAt(const std::vector<BYTE>& b, size_t off, T& out)
{
    if (!RangeOK(off, sizeof(T), b.size()))
        return false;

    memcpy(&out, b.data() + off, sizeof(T));
    return true;
}

std::vector<BYTE> ReadFileBytes(const std::wstring& path)
{
    std::ifstream f(path, std::ios::binary);

    if (!f)
        return {};

    f.seekg(0, std::ios::end);
    auto n = f.tellg();

    if (n <= 0 || n > (std::streamoff)1024 * 1024 * 512)
        return {};

    f.seekg(0, std::ios::beg);

    std::vector<BYTE> b((size_t)n);

    f.read((char*)b.data(), n);

    if (!f)
        return {};

    return b;
}

std::wstring ToWide(const std::string& s)
{
    if (s.empty())
        return L"";

    int n = MultiByteToWideChar(
        CP_UTF8, 0, s.c_str(),
        (int)s.size(), nullptr, 0
    );

    if (n <= 0)
        return std::wstring(s.begin(), s.end());

    std::wstring w(n, L'\0');

    MultiByteToWideChar(
        CP_UTF8, 0, s.c_str(),
        (int)s.size(), w.data(), n
    );

    return w;
}

std::string ToUTF8(const std::wstring& w)
{
    if (w.empty())
        return {};

    int n = WideCharToMultiByte(
        CP_UTF8, 0, w.c_str(),
        (int)w.size(), nullptr, 0, nullptr, nullptr
    );

    std::string s(n, '\0');

    if (n)
    {
        WideCharToMultiByte(
            CP_UTF8, 0, w.c_str(),
            (int)w.size(), s.data(), n, nullptr, nullptr
        );
    }

    return s;
}

std::wstring Hex(const BYTE* p, size_t n)
{
    std::wstringstream ss;

    ss << std::hex << std::setfill(L'0');

    for (size_t i = 0; i < n; i++)
        ss << std::setw(2) << (unsigned)p[i];

    return ss.str();
}

// ================= SHA256 =================

std::wstring SHA256(const std::vector<BYTE>& data)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;

    DWORD objLen = 0;
    DWORD hashLen = 0;
    DWORD cb = 0;

    std::vector<BYTE> obj;
    std::vector<BYTE> digest;

    if (BCryptOpenAlgorithmProvider(
        &alg,
        BCRYPT_SHA256_ALGORITHM,
        nullptr,
        0
    ) != 0)
    {
        return L"تعذر حساب SHA-256";
    }

    BCryptGetProperty(
        alg,
        BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&objLen,
        sizeof(objLen),
        &cb,
        0
    );

    BCryptGetProperty(
        alg,
        BCRYPT_HASH_LENGTH,
        (PUCHAR)&hashLen,
        sizeof(hashLen),
        &cb,
        0
    );

    obj.resize(objLen);
    digest.resize(hashLen);

    if (BCryptCreateHash(
        alg,
        &hash,
        obj.data(),
        objLen,
        nullptr,
        0,
        0
    ) != 0)
    {
        BCryptCloseAlgorithmProvider(alg, 0);
        return L"تعذر حساب SHA-256";
    }

    if (!data.empty())
    {
        BCryptHashData(
            hash,
            (PUCHAR)data.data(),
            (ULONG)data.size(),
            0
        );
    }

    BCryptFinishHash(
        hash,
        digest.data(),
        hashLen,
        0
    );

    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);

    return Hex(digest.data(), digest.size());
}

// ================= ENTROPY =================

double Entropy(const BYTE* data, size_t n)
{
    if (!n)
        return 0.0;

    size_t counts[256] = { 0 };

    for (size_t i = 0; i < n; i++)
        counts[data[i]]++;

    double h = 0;

    for (size_t c : counts)
    {
        if (c)
        {
            double p = (double)c / n;
            h -= p * std::log2(p);
        }
    }

    return h;
}

// ================= PE STRUCTURES =================

struct SectionInfo
{
    std::string name;

    DWORD virtualSize;
    DWORD virtualAddress;

    DWORD rawSize;
    DWORD rawPtr;

    DWORD characteristics;
};

struct PEInfo
{
    bool valid = false;
    bool is64 = false;

    WORD machine = 0;
    WORD sections = 0;
    WORD characteristics = 0;

    DWORD entry = 0;

    ULONGLONG imageBase = 0;

    WORD subsystem = 0;

    std::vector<SectionInfo> sects;
    std::set<std::string> imports;

    std::wstring error;
};

// ================= RVA CONVERSION =================

bool RvaToOffset(
    const PEInfo& pe,
    DWORD rva,
    size_t& off
)
{
    for (const auto& s : pe.sects)
    {
        DWORD span = std::max(
            s.virtualSize,
            s.rawSize
        );

        if (
            rva >= s.virtualAddress &&
            (ULONGLONG)rva <
            (ULONGLONG)s.virtualAddress + span
        )
        {
            DWORD delta = rva - s.virtualAddress;

            if (delta >= s.rawSize)
                return false;

            off = (size_t)s.rawPtr + delta;

            return true;
        }
    }

    return false;
}

std::string ReadCString(
    const std::vector<BYTE>& b,
    size_t off,
    size_t max = 512
)
{
    if (off >= b.size())
        return {};

    size_t end = off;

    while (
        end < b.size() &&
        end - off < max &&
        b[end]
    )
    {
        end++;
    }

    return std::string(
        (const char*)b.data() + off,
        end - off
    );
}

// ================= PE PARSER =================

PEInfo ParsePE(const std::vector<BYTE>& b)
{
    PEInfo pe;

    WORD mz = 0;
    DWORD lfanew = 0;

    if (
        !ReadAt(b, 0, mz) ||
        mz != 0x5A4D ||
        !ReadAt(b, 0x3c, lfanew)
    )
    {
        pe.error =
            L"الملف ليس PE صالحاً (DOS header غير صحيح).";

        return pe;
    }

    DWORD sig = 0;

    if (
        !ReadAt(b, lfanew, sig) ||
        sig != 0x00004550
    )
    {
        pe.error = L"توقيع PE غير صالح.";
        return pe;
    }

    size_t fh = lfanew + 4;

    ReadAt(b, fh, pe.machine);
    ReadAt(b, fh + 2, pe.sections);
    ReadAt(b, fh + 18, pe.characteristics);

    WORD optSize = 0;

    ReadAt(b, fh + 16, optSize);

    size_t opt = fh + 20;

    WORD magic = 0;

    if (!ReadAt(b, opt, magic))
    {
        pe.error = L"Optional Header ناقص.";
        return pe;
    }

    pe.is64 = (magic == 0x20b);

    if (magic != 0x10b && magic != 0x20b)
    {
        pe.error = L"نوع Optional Header غير معروف.";
        return pe;
    }

    ReadAt(b, opt + 16, pe.entry);

    if (pe.is64)
    {
        ReadAt(b, opt + 24, pe.imageBase);
    }
    else
    {
        DWORD ib = 0;

        ReadAt(b, opt + 28, ib);

        pe.imageBase = ib;
    }

    ReadAt(b, opt + 68, pe.subsystem);

    size_t secOff = opt + optSize;

    if (
        pe.sections > 96 ||
        !RangeOK(
            secOff,
            (size_t)pe.sections * 40,
            b.size()
        )
    )
    {
        pe.error =
            L"جدول الأقسام غير صالح أو خارج الملف.";

        return pe;
    }

    for (unsigned i = 0; i < pe.sections; i++)
    {
        size_t o = secOff + i * 40;

        SectionInfo s{};

        char nm[9] = {};

        memcpy(nm, b.data() + o, 8);

        s.name = nm;

        ReadAt(b, o + 8, s.virtualSize);
        ReadAt(b, o + 12, s.virtualAddress);
        ReadAt(b, o + 16, s.rawSize);
        ReadAt(b, o + 20, s.rawPtr);
        ReadAt(b, o + 36, s.characteristics);

        pe.sects.push_back(s);
    }

    pe.valid = true;

    // Import directory
    // PE32 offset = 96
    // PE32+ offset = 112

    size_t dd = opt + (pe.is64 ? 112 : 96);

    DWORD impRva = 0;
    DWORD impSize = 0;

    if (RangeOK(dd, 16, b.size()))
    {
        ReadAt(b, dd + 8, impRva);
        ReadAt(b, dd + 12, impSize);
    }

    size_t impOff = 0;

    if (
        impRva &&
        RvaToOffset(pe, impRva, impOff) &&
        RangeOK(impOff, 20, b.size())
    )
    {
        for (
            size_t cur = impOff;
            RangeOK(cur, 20, b.size());
            cur += 20
        )
        {
            DWORD original = 0;
            DWORD time = 0;
            DWORD chain = 0;
            DWORD nameRva = 0;
            DWORD first = 0;

            ReadAt(b, cur, original);
            ReadAt(b, cur + 4, time);
            ReadAt(b, cur + 8, chain);
            ReadAt(b, cur + 12, nameRva);
            ReadAt(b, cur + 16, first);

            if (!nameRva && !first && !original)
                break;

            size_t nameOff = 0;

            if (RvaToOffset(pe, nameRva, nameOff))
            {
                auto dll = ReadCString(
                    b,
                    nameOff,
                    260
                );

                if (!dll.empty())
                    pe.imports.insert(dll);
            }
        }
    }

    return pe;
}

// ================= STRING EXTRACTION =================

std::vector<std::string> ExtractStrings(
    const std::vector<BYTE>& b
)
{
    std::set<std::string> unique;

    std::string cur;

    // ASCII

    for (BYTE c : b)
    {
        if (c >= 32 && c <= 126)
        {
            cur.push_back((char)c);
        }
        else
        {
            if (cur.size() >= 4)
                unique.insert(cur);

            cur.clear();
        }
    }

    if (cur.size() >= 4)
        unique.insert(cur);

    // UTF-16LE basic Latin

    cur.clear();

    for (size_t i = 0; i + 1 < b.size(); i += 2)
    {
        BYTE c = b[i];
        BYTE z = b[i + 1];

        if (z == 0 && c >= 32 && c <= 126)
        {
            cur.push_back((char)c);
        }
        else
        {
            if (cur.size() >= 4)
                unique.insert(cur);

            cur.clear();
        }
    }

    if (cur.size() >= 4)
        unique.insert(cur);

    return {
        unique.begin(),
        unique.end()
    };
}

// ================= IP VALIDATION =================

bool IsIPv4(const std::string& ip)
{
    std::stringstream ss(ip);

    std::string part;

    int count = 0;

    while (std::getline(ss, part, '.'))
    {
        if (
            part.empty() ||
            part.size() > 3
        )
        {
            return false;
        }

        int v = 0;

        for (char c : part)
        {
            if (!isdigit((unsigned char)c))
                return false;

            v = v * 10 + c - '0';
        }

        if (v > 255)
            return false;

        count++;
    }

    return count == 4;
}

// ================= FILE ANALYSIS =================

std::wstring AnalyzeFile(const std::wstring& path)
{
    std::wstringstream r;

    auto b = ReadFileBytes(path);

    if (b.empty())
    {
        return L"فشل قراءة الملف أو الملف فارغ/أكبر من الحد المسموح (512 MB).";
    }

    auto pe = ParsePE(b);

    auto strings = ExtractStrings(b);

    std::set<std::string> ips;
    std::set<std::string> urls;
    std::set<std::string> domains;

    std::regex ipR(
        R"((?:\d{1,3}\.){3}\d{1,3})"
    );

    std::regex urlR(
        R"((?:https?|ftp)://[^\s"'<>]+)",
        std::regex::icase
    );

    std::regex domR(
        R"((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})"
    );

    for (const auto& s : strings)
    {
        for (
            std::sregex_iterator i(s.begin(), s.end(), ipR),
            e;
            i != e;
            ++i
        )
        {
            if (IsIPv4(i->str()))
                ips.insert(i->str());
        }

        for (
            std::sregex_iterator i(s.begin(), s.end(), urlR),
            e;
            i != e;
            ++i
        )
        {
            urls.insert(i->str());
        }

        for (
            std::sregex_iterator i(s.begin(), s.end(), domR),
            e;
            i != e;
            ++i
        )
        {
            domains.insert(i->str());
        }
    }

    // ================= REPORT =================

    r << L"=== Pro Max Analyzer | Static Analysis ===\n";

    r << L"الملف: " << path << L"\n";

    r << L"الحجم: "
      << b.size()
      << L" بايت ("
      << std::fixed
      << std::setprecision(2)
      << (b.size() / 1024.0)
      << L" KB)\n";

    r << L"SHA-256: "
      << SHA256(b)
      << L"\n\n";

    // PE

    r << L"--- معلومات PE ---\n";

    if (!pe.valid)
    {
        r << L"تعذر تحليل PE: "
          << pe.error
          << L"\n";
    }
    else
    {
        r << L"نوع: "
          << (pe.is64 ? L"64-bit" : L"32-bit")
          << L"\n";

        r << L"Machine: 0x"
          << std::hex
          << pe.machine
          << std::dec
          << L"\n";

        r << L"Entry Point RVA: 0x"
          << std::hex
          << pe.entry
          << std::dec
          << L"\n";

        r << L"Image Base: 0x"
          << std::hex
          << pe.imageBase
          << std::dec
          << L"\n";

        r << L"Subsystem: "
          << pe.subsystem
          << L"\n";

        r << L"عدد الأقسام: "
          << pe.sections
          << L"\n";

        r << L"الأقسام:\n";

        for (auto& s : pe.sects)
        {
            double ent = 0;

            if (
                s.rawSize &&
                RangeOK(
                    s.rawPtr,
                    s.rawSize,
                    b.size()
                )
            )
            {
                ent = Entropy(
                    b.data() + s.rawPtr,
                    s.rawSize
                );
            }

            r << L"  "
              << ToWide(s.name)
              << L" | VirtualSize="
              << s.virtualSize
              << L" | RawSize="
              << s.rawSize
              << L" | Entropy="
              << std::setprecision(3)
              << ent
              << L"/8";

            if (ent > 7.2)
                r << L" [Entropy مرتفع]";

            if (
                s.rawSize &&
                !RangeOK(
                    s.rawPtr,
                    s.rawSize,
                    b.size()
                )
            )
            {
                r << L" [بيانات القسم خارج الملف]";
            }

            r << L"\n";
        }
    }

    // Imports

    r << L"\n--- Imports (DLLs) ---\n";

    if (pe.imports.empty())
    {
        r << L"لم يتم العثور على Imports أو تعذر قراءتها.\n";
    }
    else
    {
        for (auto& dll : pe.imports)
        {
            r << L"  - "
              << ToWide(dll)
              << L"\n";
        }
    }

    // Strings

    r << L"\n--- Strings ---\n";

    r << L"عدد النصوص الفريدة (4 أحرف فأكثر): "
      << strings.size()
      << L"\n";

    // Indicators

    r << L"\n--- مؤشرات مستخرجة ---\n";

    r << L"IPv4 صالح: "
      << ips.size()
      << L" | URLs: "
      << urls.size()
      << L" | أسماء نطاقات/نصوص: "
      << domains.size()
      << L"\n";

    for (auto& ip : ips)
        r << L"  IP: " << ToWide(ip) << L"\n";

    for (auto& u : urls)
        r << L"  URL: " << ToWide(u) << L"\n";

    for (auto& d : domains)
        r << L"  Domain/string: " << ToWide(d) << L"\n";

    // ================= HEURISTICS =================

    r << L"\n--- مؤشرات أولية (ليست حكم Malware) ---\n";

    int score = 0;

    std::vector<std::wstring> notes;

    if (!pe.valid)
    {
        score += 30;

        notes.push_back(
            L"الملف ليس PE صالحاً أو تعذر تحليل بنيته."
        );
    }

    if (pe.valid && pe.sects.empty())
    {
        score += 15;

        notes.push_back(
            L"PE لا يحتوي أقساماً قابلة للتحليل."
        );
    }

    for (auto& s : pe.sects)
    {
        if (
            s.name == ".text" &&
            s.rawSize &&
            RangeOK(
                s.rawPtr,
                s.rawSize,
                b.size()
            )
        )
        {
            double e = Entropy(
                b.data() + s.rawPtr,
                s.rawSize
            );

            if (e > 7.2)
            {
                score += 20;

                notes.push_back(
                    L"Entropy مرتفع في قسم .text؛ قد يشير لضغط/تشفير، لكنه ليس إثباتاً."
                );
            }
        }
    }

    if (!ips.empty())
    {
        score += 5;

        notes.push_back(
            L"وجود IPs داخل الملف؛ قد تكون طبيعية أو مؤشراً يحتاج تحققاً."
        );
    }

    if (!urls.empty())
    {
        score += 5;

        notes.push_back(
            L"وجود URLs داخل الملف؛ يلزم فحص سياقها."
        );
    }

    for (auto& dll : pe.imports)
    {
        std::string low = dll;

        std::transform(
            low.begin(),
            low.end(),
            low.begin(),
            ::tolower
        );

        if (
            low.find("wininet") != std::string::npos ||
            low.find("winhttp") != std::string::npos ||
            low.find("ws2_32") != std::string::npos
        )
        {
            score += 5;

            notes.push_back(
                L"استيراد مكتبة شبكات (" +
                ToWide(dll) +
                L")؛ الاستخدام الفعلي غير معروف."
            );

            break;
        }
    }

    score = std::min(score, 100);

    r << L"مؤشر heuristic: "
      << score
      << L"/100 (ليس احتمالاً إحصائياً ولا تصنيفاً أمنياً)\n";

    if (notes.empty())
    {
        r << L"لم تظهر المؤشرات المحدودة التي تبحث عنها هذه النسخة.\n";
    }
    else
    {
        for (auto& n : notes)
        {
            r << L"  * "
              << n
              << L"\n";
        }
    }

    r << L"\nتنبيه: التحليل ثابت ولم يتم تشغيل الملف. عدم اكتشاف مؤشرات لا يعني أن الملف آمن.\n";

    return r.str();
}

// ================= PROCESS NAME =================

std::wstring ProcName(DWORD pid)
{
    if (pid == 0)
        return L"System/Idle";

    HANDLE h = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE,
        pid
    );

    if (!h)
        return L"(غير متاح)";

    wchar_t path[MAX_PATH] = {};

    DWORD n = MAX_PATH;

    std::wstring name = L"(غير معروف)";

    if (
        QueryFullProcessImageNameW(
            h,
            0,
            path,
            &n
        )
    )
    {
        std::wstring full(path, n);

        size_t pos = full.find_last_of(L"\\/");

        name =
            pos == std::wstring::npos
            ? full
            : full.substr(pos + 1);
    }

    CloseHandle(h);

    return name;
}

// ================= IP CONVERSION =================

std::wstring IPv4Text(DWORD addr)
{
    IN_ADDR a{};

    a.S_un.S_addr = addr;

    wchar_t out[64] = {};

    if (InetNtopW(AF_INET, &a, out, 64))
        return out;

    return L"?";
}

std::wstring IPv6Text(const BYTE addr[16])
{
    IN6_ADDR a{};

    memcpy(&a, addr, 16);

    wchar_t out[128] = {};

    if (InetNtopW(AF_INET6, &a, out, 128))
        return out;

    return L"?";
}

void AddLiveLine(const std::wstring& line)
{
    if (g_hLiveList)
    {
        SendMessageW(
            g_hLiveList,
            LB_ADDSTRING,
            0,
            (LPARAM)line.c_str()
        );
    }
}

// ================= LIVE CONNECTIONS =================

void RefreshLiveConnections()
{
    if (!g_hLiveList)
        return;

    SendMessageW(
        g_hLiveList,
        LB_RESETCONTENT,
        0,
        0
    );

    // TCP IPv4

    AddLiveLine(L"--- TCP IPv4 ---");

    DWORD size = 0;

    GetExtendedTcpTable(
        nullptr,
        &size,
        FALSE,
        AF_INET,
        TCP_TABLE_OWNER_PID_ALL,
        0
    );

    if (size)
    {
        std::vector<BYTE> buf(size);

        auto t =
            (PMIB_TCPTABLE_OWNER_PID)buf.data();

        if (
            GetExtendedTcpTable(
                t,
                &size,
                FALSE,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0
            ) == NO_ERROR
        )
        {
            for (
                DWORD i = 0;
                i < t->dwNumEntries;
                i++
            )
            {
                auto& e = t->table[i];

                std::wstring state = L"";

                switch (e.dwState)
                {
                    case MIB_TCP_STATE_ESTAB:
                        state = L"ESTABLISHED";
                        break;

                    case MIB_TCP_STATE_LISTEN:
                        state = L"LISTEN";
                        break;

                    case MIB_TCP_STATE_SYN_SENT:
                        state = L"SYN_SENT";
                        break;

                    case MIB_TCP_STATE_SYN_RCVD:
                        state = L"SYN_RCVD";
                        break;

                    case MIB_TCP_STATE_FIN_WAIT1:
                        state = L"FIN_WAIT1";
                        break;

                    case MIB_TCP_STATE_FIN_WAIT2:
                        state = L"FIN_WAIT2";
                        break;

                    case MIB_TCP_STATE_TIME_WAIT:
                        state = L"TIME_WAIT";
                        break;

                    case MIB_TCP_STATE_CLOSE:
                        state = L"CLOSED";
                        break;

                    default:
                        state = L"OTHER";
                }

                wchar_t lp[16], rp[16];

                swprintf(
                    lp,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwLocalPort)
                );

                swprintf(
                    rp,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwRemotePort)
                );

                AddLiveLine(
                    L"TCP | " +
                    state +
                    L" | " +
                    IPv4Text(e.dwLocalAddr) +
                    L":" +
                    lp +
                    L" -> " +
                    IPv4Text(e.dwRemoteAddr) +
                    L":" +
                    rp +
                    L" | PID " +
                    std::to_wstring(e.dwOwningPid) +
                    L" | " +
                    ProcName(e.dwOwningPid)
                );
            }
        }
    }

    // TCP IPv6

    AddLiveLine(L"--- TCP IPv6 ---");

    size = 0;

    GetExtendedTcpTable(
        nullptr,
        &size,
        FALSE,
        AF_INET6,
        TCP_TABLE_OWNER_PID_ALL,
        0
    );

    if (size)
    {
        std::vector<BYTE> buf(size);

        auto t =
            (PMIB_TCP6TABLE_OWNER_PID)buf.data();

        if (
            GetExtendedTcpTable(
                t,
                &size,
                FALSE,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0
            ) == NO_ERROR
        )
        {
            for (
                DWORD i = 0;
                i < t->dwNumEntries;
                i++
            )
            {
                auto& e = t->table[i];

                wchar_t lp[16], rp[16];

                swprintf(
                    lp,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwLocalPort)
                );

                swprintf(
                    rp,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwRemotePort)
                );

                AddLiveLine(
                    L"TCP6 | state " +
                    std::to_wstring(e.dwState) +
                    L" | [" +
                    IPv6Text(e.ucLocalAddr) +
                    L"]:" +
                    lp +
                    L" -> [" +
                    IPv6Text(e.ucRemoteAddr) +
                    L"]:" +
                    rp +
                    L" | PID " +
                    std::to_wstring(e.dwOwningPid) +
                    L" | " +
                    ProcName(e.dwOwningPid)
                );
            }
        }
    }

    // UDP IPv4

    AddLiveLine(
        L"--- UDP IPv4 (listeners/endpoints) ---"
    );

    size = 0;

    GetExtendedUdpTable(
        nullptr,
        &size,
        FALSE,
        AF_INET,
        UDP_TABLE_OWNER_PID,
        0
    );

    if (size)
    {
        std::vector<BYTE> buf(size);

        auto t =
            (PMIB_UDPTABLE_OWNER_PID)buf.data();

        if (
            GetExtendedUdpTable(
                t,
                &size,
                FALSE,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0
            ) == NO_ERROR
        )
        {
            for (
                DWORD i = 0;
                i < t->dwNumEntries;
                i++
            )
            {
                auto& e = t->table[i];

                wchar_t port[16];

                swprintf(
                    port,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwLocalPort)
                );

                AddLiveLine(
                    L"UDP | " +
                    IPv4Text(e.dwLocalAddr) +
                    L":" +
                    port +
                    L" | PID " +
                    std::to_wstring(e.dwOwningPid) +
                    L" | " +
                    ProcName(e.dwOwningPid)
                );
            }
        }
    }

    // UDP IPv6

    AddLiveLine(L"--- UDP IPv6 ---");

    size = 0;

    GetExtendedUdpTable(
        nullptr,
        &size,
        FALSE,
        AF_INET6,
        UDP_TABLE_OWNER_PID,
        0
    );

    if (size)
    {
        std::vector<BYTE> buf(size);

        auto t =
            (PMIB_UDP6TABLE_OWNER_PID)buf.data();

        if (
            GetExtendedUdpTable(
                t,
                &size,
                FALSE,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0
            ) == NO_ERROR
        )
        {
            for (
                DWORD i = 0;
                i < t->dwNumEntries;
                i++
            )
            {
                auto& e = t->table[i];

                wchar_t port[16];

                swprintf(
                    port,
                    16,
                    L"%u",
                    ntohs((u_short)e.dwLocalPort)
                );

                AddLiveLine(
                    L"UDP6 | [" +
                    IPv6Text(e.ucLocalAddr) +
                    L"]:" +
                    port +
                    L" | PID " +
                    std::to_wstring(e.dwOwningPid) +
                    L" | " +
                    ProcName(e.dwOwningPid)
                );
            }
        }
    }

    AddLiveLine(L"");

    AddLiveLine(
        L"تحديث تلقائي كل 3 ثوانٍ. "
        L"هذه قائمة اتصالات الجهاز وليست فحصاً لمحتوى البيانات."
    );
}

// ================= LIVE WINDOW =================

LRESULT CALLBACK LiveWndProc(
    HWND hwnd,
    UINT msg,
    WPARAM wp,
    LPARAM lp
)
{
    switch (msg)
    {
        case WM_CREATE:

            g_hLiveList = CreateWindowW(
                L"LISTBOX",
                L"",
                WS_CHILD |
                WS_VISIBLE |
                WS_VSCROLL |
                WS_HSCROLL |
                LBS_NOINTEGRALHEIGHT,
                8,
                8,
                850,
                520,
                hwnd,
                (HMENU)201,
                nullptr,
                nullptr
            );

            SetTimer(hwnd, 1, 3000, nullptr);

            RefreshLiveConnections();

            return 0;

        case WM_TIMER:

            RefreshLiveConnections();

            return 0;

        case WM_SIZE:

            if (g_hLiveList)
            {
                MoveWindow(
                    g_hLiveList,
                    8,
                    8,
                    LOWORD(lp) - 16,
                    HIWORD(lp) - 16,
                    TRUE
                );
            }

            return 0;

        case WM_DESTROY:

            KillTimer(hwnd, 1);

            g_hLiveList = nullptr;
            g_hLiveWindow = nullptr;

            return 0;
    }

    return DefWindowProcW(
        hwnd,
        msg,
        wp,
        lp
    );
}

void OpenLiveMonitor()
{
    if (g_hLiveWindow)
    {
        ShowWindow(g_hLiveWindow, SW_SHOW);

        SetForegroundWindow(g_hLiveWindow);

        return;
    }

    WNDCLASSW wc = {};

    wc.lpfnWndProc = LiveWndProc;

    wc.hInstance = GetModuleHandleW(nullptr);

    wc.lpszClassName = L"ProMaxLiveConnections";

    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    wc.hbrBackground =
        (HBRUSH)(COLOR_WINDOW + 1);

    RegisterClassW(&wc);

    g_hLiveWindow = CreateWindowW(
        wc.lpszClassName,
        L"ProMaxAnalyzer | الاتصالات الحية",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        900,
        580,
        g_hMain,
        nullptr,
        wc.hInstance,
        nullptr
    );

    ShowWindow(g_hLiveWindow, SW_SHOW);

    UpdateWindow(g_hLiveWindow);
}

// ================= FILE SELECT =================

void OnSelectFile()
{
    wchar_t filename[MAX_PATH] = L"";

    OPENFILENAMEW ofn = { sizeof(ofn) };

    ofn.hwndOwner = g_hMain;

    ofn.lpstrFile = filename;

    ofn.nMaxFile = MAX_PATH;

    ofn.lpstrFilter =
        L"Executables and files (*.exe;*.dll)\0"
        L"*.exe;*.dll\0"
        L"All files\0"
        L"*.*\0";

    ofn.Flags =
        OFN_FILEMUSTEXIST |
        OFN_PATHMUSTEXIST;

    if (GetOpenFileNameW(&ofn))
    {
        g_selectedFile = filename;

        SetWindowTextW(
            g_hEditPath,
            filename
        );
    }
}

// ================= ANALYZE =================

void OnAnalyze()
{
    if (g_selectedFile.empty())
    {
        MessageBoxW(
            g_hMain,
            L"يرجى اختيار ملف أولاً.",
            L"تنبيه",
            MB_ICONWARNING
        );

        return;
    }

    SetWindowTextW(
        g_hResult,
        L"[*] جاري التحليل الثابت... يرجى الانتظار.\n"
    );

    SendMessageW(
        g_hProgress,
        PBM_SETPOS,
        25,
        0
    );

    std::wstring report =
        AnalyzeFile(g_selectedFile);

    SetWindowTextW(
        g_hResult,
        report.c_str()
    );

    SendMessageW(
        g_hProgress,
        PBM_SETPOS,
        100,
        0
    );
}

// ================= MAIN WINDOW =================

LRESULT CALLBACK WndProc(
    HWND hwnd,
    UINT msg,
    WPARAM wp,
    LPARAM lp
)
{
    switch (msg)
    {
        case WM_CREATE:

            CreateWindowW(
                L"STATIC",
                L"أداة الفحص العميق (Pro Max Analyzer)",
                WS_CHILD |
                WS_VISIBLE |
                SS_CENTER,
                10,
                10,
                580,
                30,
                hwnd,
                nullptr,
                nullptr,
                nullptr
            );

            g_hEditPath = CreateWindowW(
                L"EDIT",
                L"",
                WS_CHILD |
                WS_VISIBLE |
                WS_BORDER |
                ES_READONLY |
                SS_LEFT,
                10,
                50,
                450,
                25,
                hwnd,
                nullptr,
                nullptr,
                nullptr
            );

            g_hBtnSelect = CreateWindowW(
                L"BUTTON",
                L"اختيار ملف...",
                WS_CHILD |
                WS_VISIBLE |
                BS_PUSHBUTTON,
                470,
                48,
                120,
                30,
                hwnd,
                (HMENU)101,
                nullptr,
                nullptr
            );

            g_hBtnAnalyze = CreateWindowW(
                L"BUTTON",
                L"بدء التحليل العميق",
                WS_CHILD |
                WS_VISIBLE |
                BS_PUSHBUTTON,
                10,
                85,
                580,
                35,
                hwnd,
                (HMENU)102,
                nullptr,
                nullptr
            );

            g_hProgress = CreateWindowW(
                PROGRESS_CLASSW,
                nullptr,
                WS_CHILD |
                WS_VISIBLE |
                PBS_SMOOTH,
                10,
                125,
                580,
                20,
                hwnd,
                nullptr,
                nullptr,
                nullptr
            );

            g_hResult = CreateWindowW(
                L"EDIT",
                L"",
                WS_CHILD |
                WS_VISIBLE |
                WS_BORDER |
                ES_MULTILINE |
                ES_READONLY |
                WS_VSCROLL |
                WS_HSCROLL,
                10,
                155,
                580,
                270,
                hwnd,
                nullptr,
                nullptr,
                nullptr
            );

            g_hBtnLive = CreateWindowW(
                L"BUTTON",
                L"مراقبة الاتصالات الحية",
                WS_CHILD |
                WS_VISIBLE |
                BS_PUSHBUTTON,
                10,
                435,
                580,
                30,
                hwnd,
                (HMENU)103,
                nullptr,
                nullptr
            );

            HFONT f = CreateFontW(
                16,
                0,
                0,
                0,
                FW_NORMAL,
                FALSE,
                FALSE,
                FALSE,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH,
                L"Segoe UI"
            );

            for (
                HWND h :
                {
                    g_hEditPath,
                    g_hResult,
                    g_hBtnSelect,
                    g_hBtnAnalyze,
                    g_hBtnLive
                }
            )
            {
                SendMessageW(
                    h,
                    WM_SETFONT,
                    (WPARAM)f,
                    TRUE
                );
            }

            DragAcceptFiles(hwnd, TRUE);

            return 0;

        case WM_DROPFILES:
        {
            HDROP drop = (HDROP)wp;

            wchar_t path[MAX_PATH];

            if (
                DragQueryFileW(
                    drop,
                    0,
                    path,
                    MAX_PATH
                )
            )
            {
                g_selectedFile = path;

                SetWindowTextW(
                    g_hEditPath,
                    path
                );

                OnAnalyze();
            }

            DragFinish(drop);

            return 0;
        }

        case WM_COMMAND:

            if (LOWORD(wp) == 101)
                OnSelectFile();

            else if (LOWORD(wp) == 102)
                OnAnalyze();

            else if (LOWORD(wp) == 103)
                OpenLiveMonitor();

            return 0;

        case WM_DESTROY:

            PostQuitMessage(0);

            return 0;
    }

    return DefWindowProcW(
        hwnd,
        msg,
        wp,
        lp
    );
}

// ================= ENTRY POINT =================

int WINAPI wWinMain(
    HINSTANCE hInst,
    HINSTANCE,
    PWSTR,
    int
)
{
    InitCommonControls();

    WNDCLASSW wc = {};

    wc.lpfnWndProc = WndProc;

    wc.hInstance = hInst;

    wc.lpszClassName = L"ProMaxAnalyzer";

    wc.hbrBackground =
        (HBRUSH)(COLOR_WINDOW + 1);

    wc.hCursor = LoadCursor(
        nullptr,
        IDC_ARROW
    );

    RegisterClassW(&wc);

    int W = 620;
    int H = 500;

    int x =
        (GetSystemMetrics(SM_CXSCREEN) - W) / 2;

    int y =
        (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    g_hMain = CreateWindowExW(
        0,
        L"ProMaxAnalyzer",
        L"Pro Max Deep Analyzer",
        WS_OVERLAPPEDWINDOW &
        ~WS_MAXIMIZEBOX &
        ~WS_THICKFRAME,
        x,
        y,
        W,
        H,
        nullptr,
        nullptr,
        hInst,
        nullptr
    );

    ShowWindow(g_hMain, SW_SHOW);

    UpdateWindow(g_hMain);

    MSG msg;

    while (
        GetMessageW(
            &msg,
            nullptr,
            0,
            0
        )
    )
    {
        TranslateMessage(&msg);

        DispatchMessageW(&msg);
    }

    return 0;
}
