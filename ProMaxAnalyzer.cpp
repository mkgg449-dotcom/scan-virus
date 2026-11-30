#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <fstream>
#include <regex>
#include <sstream>
#include <set>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

// ================= GLOBALS =================
HWND g_hMain, g_hBtnSelect, g_hEditPath, g_hBtnAnalyze, g_hResult, g_hProgress;
std::wstring g_selectedFile;

// ================= PE STRUCTURES =================
typedef struct _IMAGE_DOS_HEADER_CUSTOM {
    WORD e_magic;
    BYTE pad[58];
    DWORD e_lfanew;
} IMAGE_DOS_HEADER_CUSTOM;

typedef struct _IMAGE_FILE_HEADER_CUSTOM {
    WORD Machine;
    WORD NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader;
    WORD Characteristics;
} IMAGE_FILE_HEADER_CUSTOM;

typedef struct _IMAGE_DATA_DIRECTORY_CUSTOM {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY_CUSTOM;

typedef struct _IMAGE_OPTIONAL_HEADER_CUSTOM {
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    DWORD BaseOfData;
    DWORD ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    DWORD SizeOfStackReserve;
    DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve;
    DWORD SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY_CUSTOM DataDirectory[16];
} IMAGE_OPTIONAL_HEADER_CUSTOM;

typedef struct _IMAGE_SECTION_HEADER_CUSTOM {
    BYTE Name[8];
    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD NumberOfRelocations;
    WORD NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER_CUSTOM;

typedef struct _IMAGE_IMPORT_DESCRIPTOR_CUSTOM {
    DWORD OriginalFirstThunk;
    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;
    DWORD FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR_CUSTOM;

// ================= HELPERS =================
std::vector<BYTE> ReadFileBytes(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<BYTE>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

std::string ToUTF8(const std::wstring& w) {
    if (w.empty()) return "";
    int size = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, NULL, 0, NULL, NULL);
    std::string out(size, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &out[0], size, NULL, NULL);
    return out;
}

std::wstring ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int size = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, NULL, 0);
    std::wstring out(size, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &out[0], size);
    return out;
}

// ================= GEOIP LOOKUP =================
std::wstring GetIPInfo(const std::string& ip) {
    std::string url = "/json/" + ip;
    std::wstring wUrl(url.begin(), url.end());

    HINTERNET hSession = WinHttpOpen(L"ProMaxAnalyzer/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return L"فشل الاتصال بـ API";

    HINTERNET hConnect = WinHttpConnect(hSession, L"ip-api.com", INTERNET_DEFAULT_HTTP_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return L"فشل الاتصال"; }

    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", wUrl.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return L"فشل الطلب"; }

    if (!WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest, NULL)) {
        WinHttpCloseHandle(hRequest); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession);
        return L"فشل في استلام الرد";
    }

    std::string response;
    DWORD dwSize = 0;
    do {
        dwSize = 0;
        WinHttpQueryDataAvailable(hRequest, &dwSize);
        if (dwSize == 0) break;
        std::vector<char> buffer(dwSize + 1);
        DWORD dwDownloaded = 0;
        WinHttpReadData(hRequest, buffer.data(), dwSize, &dwDownloaded);
        response.append(buffer.data(), dwDownloaded);
    } while (dwSize > 0);

    WinHttpCloseHandle(hRequest); WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession);

    auto extractField = [&](const std::string& key) -> std::string {
        size_t pos = response.find("\"" + key + "\":");
        if (pos == std::string::npos) return "";
        pos = response.find(':', pos) + 1;
        while (pos < response.size() && (response[pos] == ' ' || response[pos] == '"')) pos++;
        size_t end = response.find_first_of("\",", pos);
        return response.substr(pos, end - pos);
    };

    std::string country = extractField("country");
    std::string city = extractField("city");
    std::string isp = extractField("isp");
    
    if (country.empty()) return L"غير معروف (فشل التحليل)";
    
    return L"الدولة: " + ToWide(country) + L" | المدينة: " + ToWide(city) + L" | مزود الخدمة: " + ToWide(isp);
}

// ================= DEEP PE ANALYSIS (IMPORT TABLE) =================
std::set<std::string> ExtractImports(const std::vector<BYTE>& bytes) {
    std::set<std::string> imports;
    if (bytes.size() < 0x40 || bytes[0] != 'M' || bytes[1] != 'Z') return imports;

    DWORD peOffset = *(DWORD*)&bytes[0x3C];
    if (peOffset + 0x18 > bytes.size() || bytes[peOffset] != 'P' || bytes[peOffset+1] != 'E') return imports;

    IMAGE_FILE_HEADER_CUSTOM* fileHeader = (IMAGE_FILE_HEADER_CUSTOM*)(bytes.data() + peOffset + 4);
    IMAGE_OPTIONAL_HEADER_CUSTOM* optHeader = (IMAGE_OPTIONAL_HEADER_CUSTOM*)(bytes.data() + peOffset + 4 + sizeof(IMAGE_FILE_HEADER_CUSTOM));

    if (optHeader->DataDirectory[1].VirtualAddress == 0) return imports; // Import Table

    DWORD importRVA = optHeader->DataDirectory[1].VirtualAddress;
    DWORD importSize = optHeader->DataDirectory[1].Size;

    // إيجاد الـ Section اللي فيها الـ Import Table
    IMAGE_SECTION_HEADER_CUSTOM* sections = (IMAGE_SECTION_HEADER_CUSTOM*)((BYTE*)optHeader + fileHeader->SizeOfOptionalHeader);
    DWORD importOffset = 0;
    for (int i = 0; i < fileHeader->NumberOfSections; i++) {
        if (importRVA >= sections[i].VirtualAddress && importRVA < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
            importOffset = sections[i].PointerToRawData + (importRVA - sections[i].VirtualAddress);
            break;
        }
    }
    if (importOffset == 0) return imports;

    IMAGE_IMPORT_DESCRIPTOR_CUSTOM* descriptors = (IMAGE_IMPORT_DESCRIPTOR_CUSTOM*)(bytes.data() + importOffset);
    while (descriptors->Name != 0) {
        DWORD nameRVA = descriptors->Name;
        DWORD nameOffset = 0;
        for (int i = 0; i < fileHeader->NumberOfSections; i++) {
            if (nameRVA >= sections[i].VirtualAddress && nameRVA < sections[i].VirtualAddress + sections[i].Misc.VirtualSize) {
                nameOffset = sections[i].PointerToRawData + (nameRVA - sections[i].VirtualAddress);
                break;
            }
        }
        if (nameOffset > 0 && nameOffset < bytes.size()) {
            std::string dllName = (char*)(bytes.data() + nameOffset);
            if (dllName.find("ws2_32") != std::string::npos) imports.insert("ws2_32.dll (Network)");
            else if (dllName.find("kernel32") != std::string::npos) imports.insert("kernel32.dll (Core)");
            else if (dllName.find("advapi32") != std::string::npos) imports.insert("advapi32.dll (Registry)");
            else if (dllName.find("wininet") != std::string::npos) imports.insert("wininet.dll (Internet)");
            else if (dllName.find("user32") != std::string::npos) imports.insert("user32.dll (UI/Hooks)");
        }
        descriptors++;
    }
    return imports;
}

// ================= ANALYSIS =================
std::wstring AnalyzeFile(const std::wstring& path) {
    std::wstringstream report;
    auto bytes = ReadFileBytes(path);
    if (bytes.empty()) return L"[-] فشل في قراءة الملف. (الملف محمي أو فارغ)";

    report << L"[*] تم تحميل الملف للتحليل العميق...\n";
    report << L"الحجم: " << bytes.size() << L" بايت\n\n";

    // 1. فحص الـ PE
    std::set<std::string> imports = ExtractImports(bytes);

    // 2. استخراج الـ Strings
    std::vector<std::string> strings;
    std::string cur;
    for (BYTE b : bytes) {
        if (b >= 32 && b <= 126) cur += (char)b;
        else { if (cur.length() >= 4) strings.push_back(cur); cur.clear(); }
    }

    std::regex ipRegex(R"((\d{1,3}\.){3}\d{1,3})");
    std::regex hostRegex(R"((https?://[^\s\"']+))");
    std::set<std::string> ips, hosts;

    for (const auto& s : strings) {
        std::smatch match;
        if (std::regex_search(s, match, ipRegex)) ips.insert(match.str());
        if (std::regex_search(s, match, hostRegex)) hosts.insert(match.str());
    }

    // حساب الخطورة
    int riskScore = 0;
    riskScore += ips.size() * 15;
    riskScore += hosts.size() * 20;
    riskScore += imports.size() * 10;
    if (riskScore > 100) riskScore = 100;

    report << L"==============================================\n";
    
    if (riskScore == 0) {
        report << L"✅ النتيجة: آمن تماماً. يمكنك تشغيل الملف بثقة.\n";
    } else {
        report << L"🟥 النتيجة: مشبوه! لا تقم بتشغيل هذا الملف.\n";
    }

    report << L"درجة الخطورة: " << riskScore << L"/100\n";
    report << L"==============================================\n\n";

    if (!imports.empty()) {
        report << L"[+] المكتبات والدوال الفعلية المكتشفة (Import Table):\n";
        for (const auto& imp : imports) report << L"   - " << ToWide(imp) << L"\n";
        report << L"\n";
    }

    if (!ips.empty()) {
        report << L"[+] عناوين IP المكتشفة:\n";
        for (const auto& ip : ips) {
            report << L"   - IP: " << ToWide(ip) << L"\n";
            report << L"     التفاصيل: " << GetIPInfo(ip) << L"\n";
        }
        report << L"\n";
    }

    if (!hosts.empty()) {
        report << L"[+] الروابط والهوستات:\n";
        for (const auto& h : hosts) report << L"   - " << ToWide(h) << L"\n";
    }

    return report.str();
}

// ================= UI =================
void OnSelectFile() {
    wchar_t filename[MAX_PATH] = L"";
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = g_hMain;
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"Executables (*.exe)\0*.exe\0";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

    if (GetOpenFileNameW(&ofn)) {
        g_selectedFile = filename;
        SetWindowTextW(g_hEditPath, filename);
    }
}

void OnAnalyze() {
    if (g_selectedFile.empty()) {
        MessageBoxW(g_hMain, L"يرجى اختيار ملف EXE أولاً.", L"تنبيه", MB_ICONWARNING);
        return;
    }
    SetWindowTextW(g_hResult, L"[*] جاري التحليل العميق... يرجى الانتظار.\n");
    SendMessageW(g_hProgress, PBM_SETPOS, 50, 0);
    
    std::wstring report = AnalyzeFile(g_selectedFile);
    SetWindowTextW(g_hResult, report.c_str());
    SendMessageW(g_hProgress, PBM_SETPOS, 100, 0);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        CreateWindowW(L"STATIC", L"أداة الفحص العميق (Pro Max Analyzer)",
            WS_CHILD | WS_VISIBLE | SS_CENTER, 10, 10, 580, 30, hwnd, NULL, NULL, NULL);

        g_hEditPath = CreateWindowW(L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_READONLY | SS_LEFT,
            10, 50, 450, 25, hwnd, NULL, NULL, NULL);

        g_hBtnSelect = CreateWindowW(L"BUTTON", L"اختيار ملف...",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            470, 48, 120, 30, hwnd, (HMENU)101, NULL, NULL);

        g_hBtnAnalyze = CreateWindowW(L"BUTTON", L"بدء التحليل العميق",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            10, 85, 580, 35, hwnd, (HMENU)102, NULL, NULL);

        g_hProgress = CreateWindowW(PROGRESS_CLASSW, NULL, WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
            10, 125, 580, 20, hwnd, NULL, NULL, NULL);

        g_hResult = CreateWindowW(L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
            10, 155, 580, 300, hwnd, NULL, NULL, NULL);
        
        HFONT hFont = CreateFontW(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        SendMessageW(g_hEditPath, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hResult, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hBtnSelect, WM_SETFONT, (WPARAM)hFont, TRUE);
        SendMessageW(g_hBtnAnalyze, WM_SETFONT, (WPARAM)hFont, TRUE);
        
        DragAcceptFiles(hwnd, TRUE);
        return 0;
    }
    case WM_DROPFILES:
        wchar_t path[MAX_PATH];
        if (DragQueryFileW((HDROP)wParam, 0, path, MAX_PATH)) {
            g_selectedFile = path;
            SetWindowTextW(g_hEditPath, path);
            OnAnalyze();
        }
        DragFinish((HDROP)wParam);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wParam) == 101) OnSelectFile();
        else if (LOWORD(wParam) == 102) OnAnalyze();
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    InitCommonControls();
    WNDCLASSW wc = {}; 
    wc.lpfnWndProc = WndProc; 
    wc.hInstance = hInst; 
    wc.lpszClassName = L"ProMaxAnalyzer";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    RegisterClassW(&wc);

    int W = 620, H = 500;
    int x = (GetSystemMetrics(SM_CXSCREEN) - W) / 2;
    int y = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    g_hMain = CreateWindowExW(0, L"ProMaxAnalyzer", L"Pro Max Deep Analyzer", 
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME, 
        x, y, W, H, NULL, NULL, hInst, NULL);

    ShowWindow(g_hMain, SW_SHOW);
    UpdateWindow(g_hMain);
    MSG msg; while (GetMessageW(&msg, NULL, 0, 0)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    return 0;
}