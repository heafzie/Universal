#include <jni.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <android/log.h>
#include <android/input.h>
#include <android/keycodes.h>
#include <pthread.h>

#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <cstdint>
#include <algorithm>

#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_impl_opengl3.h"

#define LOG_TAG "UniversalTool"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

// ============================================================================
// 0. SAFE ARM64 INLINE HOOK WITH PC-RELATIVE INSTRUCTION RELOCATION
// ============================================================================
static inline int64_t SignExtend64(uint64_t val, int bits) {
    uint64_t shift = 64 - bits;
    return static_cast<int64_t>(val << shift) >> shift;
}

bool InstallArm64Hook(void* targetAddr, void* replaceFunc, void** origFuncOut) {
    if (!targetAddr || !replaceFunc || !origFuncOut) return false;

    size_t pageSize = sysconf(_SC_PAGESIZE);
    void* trampoline = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trampoline == MAP_FAILED) return false;

    uint32_t* src = reinterpret_cast<uint32_t*>(targetAddr);
    uint32_t* out = reinterpret_cast<uint32_t*>(trampoline);

    // Relokasi 4 instruksi pertama (16 byte) agar ADRP/ADR/B/BL/CBZ/LDR-literal tetap valid
    for (int i = 0; i < 4; ++i) {
        uint32_t inst = src[i];
        uintptr_t origPC = reinterpret_cast<uintptr_t>(&src[i]);

        if ((inst & 0x9F000000) == 0x90000000) {
            // ADRP Xd, label
            uint32_t rd = inst & 0x1F;
            uint64_t immlo = (inst >> 29) & 0x3;
            uint64_t immhi = (inst >> 5) & 0x7FFFF;
            int64_t imm = SignExtend64((immhi << 2) | immlo, 21) << 12;
            uint64_t targetPage = (origPC & ~0xFFFULL) + imm;

            *out++ = 0x58000040 | rd; // LDR Xd, #8
            *out++ = 0x14000003;      // B #12
            *out++ = static_cast<uint32_t>(targetPage & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(targetPage >> 32);
        } else if ((inst & 0x9F000000) == 0x10000000) {
            // ADR Xd, label
            uint32_t rd = inst & 0x1F;
            uint64_t immlo = (inst >> 29) & 0x3;
            uint64_t immhi = (inst >> 5) & 0x7FFFF;
            int64_t imm = SignExtend64((immhi << 2) | immlo, 21);
            uint64_t dest = origPC + imm;

            *out++ = 0x58000040 | rd; // LDR Xd, #8
            *out++ = 0x14000003;      // B #12
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7C000000) == 0x14000000) {
            // B / BL label
            bool isBL = (inst & 0x80000000) != 0;
            int64_t imm26 = SignExtend64(inst & 0x03FFFFFF, 26) << 2;
            uint64_t dest = origPC + imm26;

            *out++ = 0x58000050;                          // LDR X16, #8
            *out++ = isBL ? 0xD63F0200 : 0xD61F0200;      // BLR X16 / BR X16
            *out++ = 0x14000003;                          // B #12
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0xFF000010) == 0x54000000) {
            // B.cond label
            uint32_t cond = inst & 0xF;
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t dest = origPC + imm19;

            *out++ = 0x54000040 | cond; // B.cond #8
            *out++ = 0x14000005;        // B #20
            *out++ = 0x58000050;        // LDR X16, #8
            *out++ = 0xD61F0200;        // BR X16
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7E000000) == 0x34000000) {
            // CBZ / CBNZ label
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t dest = origPC + imm19;

            *out++ = (inst & 0xFF00001F) | (2U << 5); // CBZ/CBNZ Rt, #8
            *out++ = 0x14000005;                      // B #20
            *out++ = 0x58000050;                      // LDR X16, #8
            *out++ = 0xD61F0200;                      // BR X16
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7E000000) == 0x36000000) {
            // TBZ / TBNZ label
            int64_t imm14 = SignExtend64((inst >> 5) & 0x3FFF, 14) << 2;
            uint64_t dest = origPC + imm14;

            *out++ = (inst & 0xFFF8001F) | (2U << 5); // TBZ/TBNZ Rt, #bit, #8
            *out++ = 0x14000005;                      // B #20
            *out++ = 0x58000050;                      // LDR X16, #8
            *out++ = 0xD61F0200;                      // BR X16
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x3B000000) == 0x18000000) {
            // LDR (literal)
            uint32_t opc = (inst >> 30) & 0x3;
            uint32_t v   = (inst >> 26) & 0x1;
            uint32_t rt  = inst & 0x1F;
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t litAddr = origPC + imm19;

            uint32_t loadInst = 0xF9400200 | rt; // default LDR Xt, [X16]
            if (v == 0) {
                if (opc == 0) loadInst = 0xB9400200 | rt;      // LDR Wt, [X16]
                else if (opc == 1) loadInst = 0xF9400200 | rt; // LDR Xt, [X16]
                else if (opc == 2) loadInst = 0xB9800200 | rt; // LDRSW Xt, [X16]
            } else {
                if (opc == 0) loadInst = 0xBD400200 | rt;      // LDR St, [X16]
                else if (opc == 1) loadInst = 0xFD400200 | rt; // LDR Dt, [X16]
                else if (opc == 2) loadInst = 0x3DC00200 | rt; // LDR Qt, [X16]
            }

            *out++ = 0x58000070; // LDR X16, #12
            *out++ = loadInst;   // LDR Rt, [X16]
            *out++ = 0x14000003; // B #12
            *out++ = static_cast<uint32_t>(litAddr & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(litAddr >> 32);
        } else {
            *out++ = inst;
        }
    }

    // Lompatan akhir kembali ke targetAddr + 16
    uint64_t returnAddr = reinterpret_cast<uint64_t>(src + 4);
    *out++ = 0x58000050; // LDR X16, #8
    *out++ = 0xD61F0200; // BR X16
    *out++ = static_cast<uint32_t>(returnAddr & 0xFFFFFFFFULL);
    *out++ = static_cast<uint32_t>(returnAddr >> 32);

    __builtin___clear_cache(reinterpret_cast<char*>(trampoline), reinterpret_cast<char*>(out));
    *origFuncOut = trampoline;

    uintptr_t targetPage = reinterpret_cast<uintptr_t>(src) & ~(pageSize - 1);
    size_t protectSize = ((reinterpret_cast<uintptr_t>(src) + 16 - targetPage + pageSize - 1) / pageSize) * pageSize;

    if (mprotect(reinterpret_cast<void*>(targetPage), protectSize, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return false;
    }

    uint64_t hookAddr = reinterpret_cast<uint64_t>(replaceFunc);
    src[0] = 0x58000050; // LDR X16, #8
    src[1] = 0xD61F0200; // BR X16
    src[2] = static_cast<uint32_t>(hookAddr & 0xFFFFFFFFULL);
    src[3] = static_cast<uint32_t>(hookAddr >> 32);

    __builtin___clear_cache(reinterpret_cast<char*>(src), reinterpret_cast<char*>(src + 4));
    return true;
}

// ============================================================================
// 1. JNI HELPER UNTUK ANDROID SOFT KEYBOARD (INPUTMETHODMANAGER)
// ============================================================================
static JavaVM* g_JavaVM = nullptr;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    g_JavaVM = vm;
    return JNI_VERSION_1_6;
}

JavaVM* GetAndroidJavaVM() {
    if (g_JavaVM) return g_JavaVM;
    typedef jint (*JNI_GetCreatedJavaVMs_t)(JavaVM**, jsize, jsize*);
    auto fn = reinterpret_cast<JNI_GetCreatedJavaVMs_t>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    if (fn) {
        JavaVM* vms[1] = {nullptr};
        jsize count = 0;
        if (fn(vms, 1, &count) == JNI_OK && count > 0) {
            g_JavaVM = vms[0];
        }
    }
    return g_JavaVM;
}

void ToggleAndroidSystemKeyboard(bool show) {
    JavaVM* vm = GetAndroidJavaVM();
    if (!vm) return;

    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }

    jclass activityThreadClass = env->FindClass("android/app/ActivityThread");
    if (activityThreadClass) {
        jmethodID currentAppMethod = env->GetStaticMethodID(
            activityThreadClass, "currentApplication", "()Landroid/app/Application;");
        if (currentAppMethod) {
            jobject appObj = env->CallStaticObjectMethod(activityThreadClass, currentAppMethod);
            if (appObj) {
                jclass contextClass = env->FindClass("android/content/Context");
                jmethodID getSysService = env->GetMethodID(
                    contextClass, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
                jstring serviceName = env->NewStringUTF("input_method");
                jobject immObj = env->CallObjectMethod(appObj, getSysService, serviceName);

                if (immObj) {
                    jclass immClass = env->GetObjectClass(immObj);
                    jmethodID toggleMethod = env->GetMethodID(immClass, "toggleSoftInput", "(II)V");
                    if (toggleMethod) {
                        // SHOW_FORCED = 2
                        env->CallVoidMethod(immObj, toggleMethod, show ? 2 : 0, 0);
                    }
                    env->DeleteLocalRef(immClass);
                    env->DeleteLocalRef(immObj);
                }
                env->DeleteLocalRef(serviceName);
                env->DeleteLocalRef(contextClass);
                env->DeleteLocalRef(appObj);
            }
        }
        env->DeleteLocalRef(activityThreadClass);
    }

    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) vm->DetachCurrentThread();
}

// ============================================================================
// 2. DETEKTOR ENGINE & LIBRARY GAME OTOMATIS
// ============================================================================
struct LoadedLib {
    std::string name;
    uintptr_t baseAddress;
    uintptr_t endAddress;
    std::string perms;
};

static std::string g_DetectedEngine = "Mendeteksi...";
static std::string g_MainLibName = "Tidak ditemukan";
static uintptr_t g_EngineBase = 0;
static std::vector<LoadedLib> g_LoadedLibs;
static std::string g_StatusMsg = "Siap. Ketuk kolom input untuk membuka keyboard.";

void ScanLoadedLibraries() {
    g_LoadedLibs.clear();
    std::ifstream maps("/proc/self/maps");
    std::string line;

    while (std::getline(maps, line)) {
        uintptr_t start = 0, end = 0;
        char perms[5] = {0};
        char path[512] = {0};

        if (sscanf(line.c_str(), "%lx-%lx %4s %*s %*s %*s %511[^\n]", &start, &end, perms, path) >= 3) {
            std::string libPath(path);
            if (libPath.find(".so") != std::string::npos && std::string(perms).find('x') != std::string::npos) {
                size_t slash = libPath.find_last_of('/');
                std::string shortName = (slash != std::string::npos) ? libPath.substr(slash + 1) : libPath;
                g_LoadedLibs.push_back({shortName, start, end, std::string(perms)});
            }
        }
    }

    struct EngineSig { const char* lib; const char* engineName; };
    EngineSig signatures[] = {
        {"libil2cpp.so",        "Unity (IL2CPP)"},
        {"libmono.so",          "Unity (Mono)"},
        {"libmonobdwgc-2.0.so", "Unity (Mono)"},
        {"libUE4.so",           "Unreal Engine 4"},
        {"libUnreal.so",        "Unreal Engine 5"},
        {"libcocos2dcpp.so",    "Cocos2d-x (C++)"},
        {"libcocos2djs.so",     "Cocos2d-JS / Creator"},
        {"libgodot_android.so", "Godot Engine"},
        {"libgdx.so",           "libGDX"}
    };

    g_DetectedEngine = "Native C++ / Custom Engine";
    g_MainLibName = "-";
    g_EngineBase = 0;

    for (const auto& lib : g_LoadedLibs) {
        for (const auto& sig : signatures) {
            if (lib.name == sig.lib) {
                g_DetectedEngine = sig.engineName;
                g_MainLibName = lib.name;
                g_EngineBase = lib.baseAddress;
                return;
            }
        }
    }
}

// ============================================================================
// 3. UNIVERSAL MEMORY SCANNER (INT32, INT64, FLOAT)
// ============================================================================
enum class ScanType { INT32, INT64, FLOAT };
static ScanType g_ScanType = ScanType::INT32;
static char g_SearchValueStr[64] = "100";
static char g_EditValueStr[64] = "99999";
static std::vector<uintptr_t> g_ScanResults;

bool IsSafeMemoryRegion(const std::string& line, uintptr_t& start, uintptr_t& end) {
    char perms[5] = {0};
    char path[256] = {0};
    int parsed = sscanf(line.c_str(), "%lx-%lx %4s %*s %*s %*s %255[^\n]", &start, &end, perms, path);
    if (parsed < 3) return false;
    if (strcmp(perms, "rw-p") != 0) return false;

    std::string p(parsed == 4 ? path : "");
    if (p.find("/dev/") != std::string::npos || p.find("kgsl") != std::string::npos) return false;
    return (end > start) && ((end - start) <= 64 * 1024 * 1024);
}

void FirstScan() {
    g_ScanResults.clear();
    std::ifstream maps("/proc/self/maps");
    std::string line;
    size_t step = (g_ScanType == ScanType::INT64) ? 8 : 4;

    int32_t target32 = static_cast<int32_t>(std::strtol(g_SearchValueStr, nullptr, 10));
    int64_t target64 = static_cast<int64_t>(std::strtoll(g_SearchValueStr, nullptr, 10));
    float targetFloat = std::strtof(g_SearchValueStr, nullptr);

    while (std::getline(maps, line)) {
        uintptr_t start = 0, end = 0;
        if (!IsSafeMemoryRegion(line, start, end)) continue;

        for (uintptr_t addr = start; addr + step <= end; addr += 4) {
            if (g_ScanType == ScanType::INT32) {
                if (*reinterpret_cast<int32_t*>(addr) == target32) g_ScanResults.push_back(addr);
            } else if (g_ScanType == ScanType::INT64) {
                if (*reinterpret_cast<int64_t*>(addr) == target64) g_ScanResults.push_back(addr);
            } else {
                float val = *reinterpret_cast<float*>(addr);
                if (std::abs(val - targetFloat) < 0.01f) g_ScanResults.push_back(addr);
            }
            if (g_ScanResults.size() >= 50000) {
                g_StatusMsg = "Dibatasi 50.000 hasil. Ubah nilai di game lalu Next Scan.";
                return;
            }
        }
    }
    g_StatusMsg = "First Scan: " + std::to_string(g_ScanResults.size()) + " alamat ditemukan.";
}

void NextScan() {
    std::vector<uintptr_t> filtered;
    int32_t target32 = static_cast<int32_t>(std::strtol(g_SearchValueStr, nullptr, 10));
    int64_t target64 = static_cast<int64_t>(std::strtoll(g_SearchValueStr, nullptr, 10));
    float targetFloat = std::strtof(g_SearchValueStr, nullptr);

    for (uintptr_t addr : g_ScanResults) {
        if (g_ScanType == ScanType::INT32) {
            if (*reinterpret_cast<int32_t*>(addr) == target32) filtered.push_back(addr);
        } else if (g_ScanType == ScanType::INT64) {
            if (*reinterpret_cast<int64_t*>(addr) == target64) filtered.push_back(addr);
        } else {
            float val = *reinterpret_cast<float*>(addr);
            if (std::abs(val - targetFloat) < 0.01f) filtered.push_back(addr);
        }
    }
    g_ScanResults = std::move(filtered);
    g_StatusMsg = "Next Scan: " + std::to_string(g_ScanResults.size()) + " alamat tersisa.";
}

void WriteEditedValue(uintptr_t addr) {
    if (g_ScanType == ScanType::INT32) {
        *reinterpret_cast<int32_t*>(addr) = static_cast<int32_t>(std::strtol(g_EditValueStr, nullptr, 10));
    } else if (g_ScanType == ScanType::INT64) {
        *reinterpret_cast<int64_t*>(addr) = static_cast<int64_t>(std::strtoll(g_EditValueStr, nullptr, 10));
    } else {
        *reinterpret_cast<float*>(addr) = std::strtof(g_EditValueStr, nullptr);
    }
}

// ============================================================================
// 4. UNIVERSAL AOB SCANNER & ARM64 CODE PATCHER
// ============================================================================
static char g_TargetLibInput[128] = "libUE4.so";
static char g_OffsetHexInput[64] = "0x123456";
static char g_AobPatternInput[256] = "E0 03 1F 2A C0 03 5F D6";
static char g_PatchBytesInput[256] = "20 00 80 52 C0 03 5F D6";
static std::vector<uintptr_t> g_AobResults;

std::vector<int> ParseHexPattern(const std::string& pattern) {
    std::vector<int> bytes;
    std::istringstream iss(pattern);
    std::string token;
    while (iss >> token) {
        if (token == "?" || token == "??") bytes.push_back(-1);
        else bytes.push_back(static_cast<int>(std::strtol(token.c_str(), nullptr, 16)));
    }
    return bytes;
}

uintptr_t GetLibraryBase(const std::string& libName) {
    for (const auto& lib : g_LoadedLibs) {
        if (lib.name == libName) return lib.baseAddress;
    }
    return 0;
}

void ScanAOBInLibrary(const std::string& libName, const std::string& patternStr) {
    g_AobResults.clear();
    std::vector<int> pattern = ParseHexPattern(patternStr);
    if (pattern.empty()) {
        g_StatusMsg = "Pola hex tidak valid.";
        return;
    }

    for (const auto& lib : g_LoadedLibs) {
        if (lib.name != libName) continue;
        uint8_t* start = reinterpret_cast<uint8_t*>(lib.baseAddress);
        size_t size = lib.endAddress - lib.baseAddress;

        for (size_t i = 0; i + pattern.size() <= size; ++i) {
            bool match = true;
            for (size_t j = 0; j < pattern.size(); ++j) {
                if (pattern[j] != -1 && start[i + j] != static_cast<uint8_t>(pattern[j])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                g_AobResults.push_back(lib.baseAddress + i);
                if (g_AobResults.size() >= 100) break;
            }
        }
    }
    g_StatusMsg = "Pencarian AOB: " + std::to_string(g_AobResults.size()) + " cocok.";
}

bool PatchMemoryBytes(uintptr_t address, const std::string& hexBytesStr) {
    std::vector<int> patchBytes = ParseHexPattern(hexBytesStr);
    if (patchBytes.empty() || address == 0) return false;

    size_t pageSize = sysconf(_SC_PAGESIZE);
    uintptr_t pageStart = address & ~(pageSize - 1);
    size_t protectLen = ((address + patchBytes.size() - pageStart + pageSize - 1) / pageSize) * pageSize;

    if (mprotect(reinterpret_cast<void*>(pageStart), protectLen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return false;
    }

    uint8_t* target = reinterpret_cast<uint8_t*>(address);
    for (size_t i = 0; i < patchBytes.size(); ++i) {
        if (patchBytes[i] != -1) target[i] = static_cast<uint8_t>(patchBytes[i]);
    }

    __builtin___clear_cache(reinterpret_cast<char*>(address), reinterpret_cast<char*>(address + patchBytes.size()));
    return true;
}

// ============================================================================
// 5. ANTARMUKA IMGUI: RESIZE LANGSUNG + ANDROID KEYBOARD + TOUCH KEYPAD
// ============================================================================
static bool g_ImGuiInitialized = false;
static bool g_ShowMenu = true;
static bool g_ShowTouchKeypad = true;
static bool g_KeyboardWasOpen = false;
static int g_ScreenWidth = 1080;
static int g_ScreenHeight = 1920;

static float g_WinWidth = 680.0f;
static float g_WinHeight = 520.0f;
static float g_UiScale = 1.65f;
static float g_LastAppliedScale = 1.65f;

void ApplyDynamicUiScale() {
    if (std::abs(g_UiScale - g_LastAppliedScale) > 0.01f) {
        float ratio = g_UiScale / g_LastAppliedScale;
        ImGui::GetStyle().ScaleAllSizes(ratio);
        ImGui::GetIO().FontGlobalScale = g_UiScale;
        g_LastAppliedScale = g_UiScale;
    }
}

void InjectCharToActiveInput(unsigned int c) {
    ImGuiIO& io = ImGui::GetIO();
    io.AddInputCharacter(c);
}

void InjectKeyToActiveInput(ImGuiKey key) {
    ImGuiIO& io = ImGui::GetIO();
    io.AddKeyEvent(key, true);
    io.AddKeyEvent(key, false);
}

void RenderTouchscreenKeypad() {
    ImGuiIO& io = ImGui::GetIO();
    if (!io.WantTextInput || !g_ShowTouchKeypad) return;

    ImGui::SetNextWindowPos(ImVec2(20.0f, io.DisplaySize.y - 250.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(std::min(740.0f, io.DisplaySize.x - 40.0f), 0.0f), ImGuiCond_Always);

    ImGuiWindowFlags kFlags = ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoCollapse;
    if (ImGui::Begin("Keyboard Sentuh (Ketik Langsung)", &g_ShowTouchKeypad, kFlags)) {
        const char* row1 = "1234567890";
        const char* row2 = "ABCDEF.x- ";

        float btnW = (ImGui::GetContentRegionAvail().x - 9.0f * 4.0f) / 10.0f;
        float btnH = 44.0f;

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[4] = { row1[i], 0 };
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                InjectCharToActiveInput(static_cast<unsigned int>(row1[i]));
            }
        }

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[8];
            if (row2[i] == ' ') snprintf(lbl, sizeof(lbl), "Spasi");
            else snprintf(lbl, sizeof(lbl), "%c", row2[i]);
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                InjectCharToActiveInput(static_cast<unsigned int>(row2[i]));
            }
        }

        float actionW = (ImGui::GetContentRegionAvail().x - 3.0f * 6.0f) / 4.0f;
        if (ImGui::Button("<- Hapus", ImVec2(actionW, btnH))) {
            InjectKeyToActiveInput(ImGuiKey_Backspace);
        }
        ImGui::SameLine(0.0f, 6.0f);
        if (ImGui::Button("Keyboard HP", ImVec2(actionW, btnH))) {
            ToggleAndroidSystemKeyboard(true);
        }
        ImGui::SameLine(0.0f, 6.0f);
        if (ImGui::Button("Selesai", ImVec2(actionW * 2.0f, btnH))) {
            ImGui::ClearActiveID();
            ToggleAndroidSystemKeyboard(false);
        }
    }
    ImGui::End();
}

void RenderUniversalMenu() {
    ImGuiIO& io = ImGui::GetIO();
    ApplyDynamicUiScale();

    // Otomatis panggil/tutup keyboard Android bawaan saat kolom input aktif
    if (io.WantTextInput != g_KeyboardWasOpen) {
        ToggleAndroidSystemKeyboard(io.WantTextInput);
        g_KeyboardWasOpen = io.WantTextInput;
    }

    // Tombol mengambang untuk buka/tutup menu
    ImGui::SetNextWindowPos(ImVec2(25, 25), ImGuiCond_FirstUseEver);
    ImGui::Begin("ToggleBtn", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize);
    if (ImGui::Button(g_ShowMenu ? "Sembunyikan" : "Buka Tool")) {
        g_ShowMenu = !g_ShowMenu;
    }
    ImGui::End();

    if (!g_ShowMenu) return;

    // Batasi ukuran agar tidak keluar layar
    float maxW = std::max(320.0f, io.DisplaySize.x - 20.0f);
    float maxH = std::max(260.0f, io.DisplaySize.y - 20.0f);
    g_WinWidth = std::clamp(g_WinWidth, 320.0f, maxW);
    g_WinHeight = std::clamp(g_WinHeight, 260.0f, maxH);

    ImGui::SetNextWindowPos(ImVec2(40, 90), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(g_WinWidth, g_WinHeight), ImGuiCond_Always);

    if (ImGui::Begin("Universal Game Inspector", &g_ShowMenu, ImGuiWindowFlags_NoResize)) {
        // Baris kontrol ukuran & skala langsung di bagian atas
        ImGui::SetNextItemWidth(150.0f);
        ImGui::SliderFloat("Skala", &g_UiScale, 0.9f, 2.4f, "%.1fx");
        ImGui::SameLine();
        if (ImGui::SmallButton("Kecil")) { g_WinWidth = maxW * 0.55f; g_WinHeight = maxH * 0.55f; }
        ImGui::SameLine();
        if (ImGui::SmallButton("Sedang")) { g_WinWidth = maxW * 0.78f; g_WinHeight = maxH * 0.72f; }
        ImGui::SameLine();
        if (ImGui::SmallButton("Besar")) { g_WinWidth = maxW * 0.95f; g_WinHeight = maxH * 0.88f; }
        ImGui::SameLine();
        ImGui::Checkbox("Keypad", &g_ShowTouchKeypad);

        ImGui::TextColored(ImVec4(0.4f, 0.95f, 0.55f, 1.0f), "%s", g_StatusMsg.c_str());
        ImGui::Separator();

        // Sisakan ruang bawah untuk handle drag resize
        float footerReserve = 38.0f;
        ImGui::BeginChild("MainContentArea", ImVec2(0, -footerReserve), false);

        if (ImGui::BeginTabBar("MainTabs")) {

            // TAB 1: INFO ENGINE & LIBRARY
            if (ImGui::BeginTabItem("Engine & Libs")) {
                ImGui::Text("Engine : %s", g_DetectedEngine.c_str());
                ImGui::Text("Lib    : %s (0x%lx)", g_MainLibName.c_str(), g_EngineBase);
                if (ImGui::Button("Segarkan Daftar Library")) {
                    ScanLoadedLibraries();
                    g_StatusMsg = "Daftar library diperbarui.";
                }
                ImGui::Separator();

                ImGui::BeginChild("LibList", ImVec2(0, 0), true);
                for (size_t i = 0; i < g_LoadedLibs.size(); ++i) {
                    const auto& lib = g_LoadedLibs[i];
                    ImGui::Text("%s | 0x%lx", lib.name.c_str(), lib.baseAddress);
                    ImGui::SameLine();
                    std::string selBtn = "Pilih##" + std::to_string(i);
                    if (ImGui::SmallButton(selBtn.c_str())) {
                        strncpy(g_TargetLibInput, lib.name.c_str(), sizeof(g_TargetLibInput) - 1);
                        g_StatusMsg = "Target: " + lib.name;
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            // TAB 2: RAM SCANNER (BISA DIEDIT DENGAN KEYBOARD SENTUH)
            if (ImGui::BeginTabItem("RAM Scanner")) {
                int typeIdx = static_cast<int>(g_ScanType);
                if (ImGui::Combo("Tipe", &typeIdx, "Int32 (4 Byte)\0Int64 (8 Byte)\0Float (Desimal)\0")) {
                    g_ScanType = static_cast<ScanType>(typeIdx);
                    g_ScanResults.clear();
                }

                ImGui::InputText("Nilai Dicari", g_SearchValueStr, sizeof(g_SearchValueStr));
                ImGui::InputText("Nilai Ubah", g_EditValueStr, sizeof(g_EditValueStr));

                if (ImGui::Button("First Scan")) FirstScan();
                ImGui::SameLine();
                if (ImGui::Button("Next Scan")) NextScan();
                ImGui::SameLine();
                if (ImGui::Button("Ubah Semua")) {
                    for (uintptr_t addr : g_ScanResults) WriteEditedValue(addr);
                    g_StatusMsg = "Semua hasil diubah menjadi " + std::string(g_EditValueStr);
                }

                ImGui::Text("Hasil: %zu alamat", g_ScanResults.size());
                ImGui::Separator();

                ImGui::BeginChild("ScanResultsList", ImVec2(0, 0), true);
                size_t displayCount = std::min<size_t>(g_ScanResults.size(), 100);
                for (size_t i = 0; i < displayCount; ++i) {
                    uintptr_t addr = g_ScanResults[i];
                    if (g_ScanType == ScanType::INT32) {
                        ImGui::Text("[0x%lx] = %d", addr, *reinterpret_cast<int32_t*>(addr));
                    } else if (g_ScanType == ScanType::INT64) {
                        ImGui::Text("[0x%lx] = %lld", addr, (long long)*reinterpret_cast<int64_t*>(addr));
                    } else {
                        ImGui::Text("[0x%lx] = %.2f", addr, *reinterpret_cast<float*>(addr));
                    }
                    ImGui::SameLine();
                    std::string btnLabel = "Set##" + std::to_string(i);
                    if (ImGui::SmallButton(btnLabel.c_str())) {
                        WriteEditedValue(addr);
                        g_StatusMsg = "Alamat diubah menjadi " + std::string(g_EditValueStr);
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            // TAB 3: AOB & OFFSET PATCHER
            if (ImGui::BeginTabItem("AOB & Patcher")) {
                ImGui::InputText("Library (.so)", g_TargetLibInput, sizeof(g_TargetLibInput));
                ImGui::InputText("Byte Patch", g_PatchBytesInput, sizeof(g_PatchBytesInput));
                ImGui::Separator();

                ImGui::InputText("Offset Hex", g_OffsetHexInput, sizeof(g_OffsetHexInput));
                if (ImGui::Button("Patch Offset")) {
                    uintptr_t base = GetLibraryBase(g_TargetLibInput);
                    uintptr_t offset = static_cast<uintptr_t>(std::strtoull(g_OffsetHexInput, nullptr, 16));
                    if (base != 0 && PatchMemoryBytes(base + offset, g_PatchBytesInput)) {
                        g_StatusMsg = "Berhasil patch offset pada " + std::string(g_TargetLibInput);
                    } else {
                        g_StatusMsg = "Gagal patch offset.";
                    }
                }

                ImGui::Separator();
                ImGui::InputText("Pola AOB", g_AobPatternInput, sizeof(g_AobPatternInput));
                if (ImGui::Button("Cari AOB")) {
                    ScanAOBInLibrary(g_TargetLibInput, g_AobPatternInput);
                }

                ImGui::Text("Cocok: %zu", g_AobResults.size());
                ImGui::BeginChild("AobList", ImVec2(0, 0), true);
                uintptr_t targetBase = GetLibraryBase(g_TargetLibInput);
                for (size_t i = 0; i < g_AobResults.size(); ++i) {
                    uintptr_t addr = g_AobResults[i];
                    ImGui::Text("0x%lx (+0x%lx)", addr, targetBase ? (addr - targetBase) : 0);
                    ImGui::SameLine();
                    std::string patchBtn = "Patch##" + std::to_string(i);
                    if (ImGui::SmallButton(patchBtn.c_str())) {
                        if (PatchMemoryBytes(addr, g_PatchBytesInput)) g_StatusMsg = "Berhasil patch AOB.";
                        else g_StatusMsg = "Gagal patch AOB.";
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            ImGui::EndTabBar();
        }
        ImGui::EndChild();

        // Handle drag pojok kanan bawah untuk mengubah ukuran jendela secara langsung dengan jari
        ImGui::Separator();
        ImGui::Text("Ukuran: %.0fx%.0f", g_WinWidth, g_WinHeight);
        ImGui::SameLine(ImGui::GetWindowWidth() - 145.0f);
        ImGui::Button("[Geser Ukuran]", ImVec2(135.0f, 30.0f));
        if (ImGui::IsItemActive()) {
            g_WinWidth += io.MouseDelta.x;
            g_WinHeight += io.MouseDelta.y;
        }
    }
    ImGui::End();

    RenderTouchscreenKeypad();
}

// ============================================================================
// 6. SAFE TOUCH & KEYBOARD HOOK (TANPA ANativeWindow NULL CRASH)
// ============================================================================
typedef int32_t (*AMotionEvent_getAction_t)(const AInputEvent*);
typedef float   (*AMotionEvent_getX_t)(const AInputEvent*, size_t);
typedef float   (*AMotionEvent_getY_t)(const AInputEvent*, size_t);
typedef int32_t (*AKeyEvent_getAction_t)(const AInputEvent*);
typedef int32_t (*AKeyEvent_getKeyCode_t)(const AInputEvent*);
typedef int32_t (*AKeyEvent_getMetaState_t)(const AInputEvent*);

static AMotionEvent_getAction_t pAMotionEvent_getAction = nullptr;
static AMotionEvent_getX_t      pAMotionEvent_getX      = nullptr;
static AMotionEvent_getY_t      pAMotionEvent_getY      = nullptr;
static AKeyEvent_getAction_t    pAKeyEvent_getAction    = nullptr;
static AKeyEvent_getKeyCode_t   pAKeyEvent_getKeyCode   = nullptr;
static AKeyEvent_getMetaState_t pAKeyEvent_getMetaState = nullptr;

void ResolveAndroidInputSymbols() {
    void* androidLib = dlopen("libandroid.so", RTLD_NOW);
    if (!androidLib) return;
    pAMotionEvent_getAction = reinterpret_cast<AMotionEvent_getAction_t>(dlsym(androidLib, "AMotionEvent_getAction"));
    pAMotionEvent_getX      = reinterpret_cast<AMotionEvent_getX_t>(dlsym(androidLib, "AMotionEvent_getX"));
    pAMotionEvent_getY      = reinterpret_cast<AMotionEvent_getY_t>(dlsym(androidLib, "AMotionEvent_getY"));
    pAKeyEvent_getAction    = reinterpret_cast<AKeyEvent_getAction_t>(dlsym(androidLib, "AKeyEvent_getAction"));
    pAKeyEvent_getKeyCode   = reinterpret_cast<AKeyEvent_getKeyCode_t>(dlsym(androidLib, "AKeyEvent_getKeyCode"));
    pAKeyEvent_getMetaState = reinterpret_cast<AKeyEvent_getMetaState_t>(dlsym(androidLib, "AKeyEvent_getMetaState"));
}

void HandleSafeMotionEvent(const AInputEvent* event) {
    if (!g_ImGuiInitialized || !event || !pAMotionEvent_getAction || !pAMotionEvent_getX || !pAMotionEvent_getY) return;

    ImGuiIO& io = ImGui::GetIO();
    int32_t actionRaw = pAMotionEvent_getAction(event);
    int32_t action = actionRaw & AMOTION_EVENT_ACTION_MASK;
    size_t ptrIdx = static_cast<size_t>((actionRaw & AMOTION_EVENT_ACTION_POINTER_INDEX_MASK) >> AMOTION_EVENT_ACTION_POINTER_INDEX_SHIFT);

    float x = pAMotionEvent_getX(event, ptrIdx);
    float y = pAMotionEvent_getY(event, ptrIdx);

    io.AddMouseSourceEvent(ImGuiMouseSource_TouchScreen);
    io.AddMousePosEvent(x, y);

    if (action == AMOTION_EVENT_ACTION_DOWN || action == AMOTION_EVENT_ACTION_POINTER_DOWN) {
        io.AddMouseButtonEvent(0, true);
    } else if (action == AMOTION_EVENT_ACTION_UP || action == AMOTION_EVENT_ACTION_POINTER_UP || action == AMOTION_EVENT_ACTION_CANCEL) {
        io.AddMouseButtonEvent(0, false);
    }
}

void HandleSafeKeyEvent(const AInputEvent* event) {
    if (!g_ImGuiInitialized || !event || !pAKeyEvent_getAction || !pAKeyEvent_getKeyCode) return;

    int32_t action = pAKeyEvent_getAction(event);
    int32_t keyCode = pAKeyEvent_getKeyCode(event);
    int32_t meta = pAKeyEvent_getMetaState ? pAKeyEvent_getMetaState(event) : 0;
    bool down = (action == AKEY_EVENT_ACTION_DOWN);

    ImGuiIO& io = ImGui::GetIO();
    if (keyCode == AKEYCODE_DEL) {
        io.AddKeyEvent(ImGuiKey_Backspace, down);
        return;
    }
    if (keyCode == AKEYCODE_ENTER || keyCode == AKEYCODE_NUMPAD_ENTER) {
        io.AddKeyEvent(ImGuiKey_Enter, down);
        return;
    }
    if (keyCode == AKEYCODE_DPAD_LEFT) {
        io.AddKeyEvent(ImGuiKey_LeftArrow, down);
        return;
    }
    if (keyCode == AKEYCODE_DPAD_RIGHT) {
        io.AddKeyEvent(ImGuiKey_RightArrow, down);
        return;
    }

    if (!down) return;

    bool shift = (meta & AMETA_SHIFT_ON) != 0;
    if (keyCode >= AKEYCODE_0 && keyCode <= AKEYCODE_9) {
        io.AddInputCharacter(static_cast<unsigned int>('0' + (keyCode - AKEYCODE_0)));
    } else if (keyCode >= AKEYCODE_A && keyCode <= AKEYCODE_Z) {
        char base = shift ? 'A' : 'a';
        io.AddInputCharacter(static_cast<unsigned int>(base + (keyCode - AKEYCODE_A)));
    } else if (keyCode == AKEYCODE_SPACE) {
        io.AddInputCharacter(' ');
    } else if (keyCode == AKEYCODE_PERIOD || keyCode == AKEYCODE_NUMPAD_DOT) {
        io.AddInputCharacter('.');
    } else if (keyCode == AKEYCODE_MINUS || keyCode == AKEYCODE_NUMPAD_SUBTRACT) {
        io.AddInputCharacter('-');
    }
}

// ============================================================================
// 7. HOOK EGLSWAPBUFFERS & LIBINPUT
// ============================================================================
static EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface) = nullptr;

EGLBoolean hook_eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    eglQuerySurface(dpy, surface, EGL_WIDTH, &g_ScreenWidth);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &g_ScreenHeight);

    if (!g_ImGuiInitialized && g_ScreenWidth > 0 && g_ScreenHeight > 0) {
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(static_cast<float>(g_ScreenWidth), static_cast<float>(g_ScreenHeight));
        io.IniFilename = nullptr;
        io.ConfigFlags |= ImGuiConfigFlags_IsTouchScreen;

        ImGui::StyleColorsDark();
        ImGuiStyle& style = ImGui::GetStyle();
        style.WindowRounding = 8.0f;
        style.FrameRounding = 5.0f;
        style.GrabMinSize = 26.0f;
        style.ScrollbarSize = 28.0f;
        style.ScaleAllSizes(g_UiScale);
        io.FontGlobalScale = g_UiScale;

        g_WinWidth = std::min(720.0f, g_ScreenWidth * 0.80f);
        g_WinHeight = std::min(540.0f, g_ScreenHeight * 0.75f);

        ImGui_ImplOpenGL3_Init("#version 300 es");
        ScanLoadedLibraries();
        if (g_MainLibName != "-") {
            strncpy(g_TargetLibInput, g_MainLibName.c_str(), sizeof(g_TargetLibInput) - 1);
        }
        g_ImGuiInitialized = true;
        LOGI("ImGui Universal siap pada layar %dx%d", g_ScreenWidth, g_ScreenHeight);
    }

    if (g_ImGuiInitialized) {
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(static_cast<float>(g_ScreenWidth), static_cast<float>(g_ScreenHeight));

        ImGui_ImplOpenGL3_NewFrame();
        ImGui::NewFrame();
        RenderUniversalMenu();
        ImGui::Render();
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    }

    return orig_eglSwapBuffers(dpy, surface);
}

static void (*orig_initializeMotionEvent)(void* thiz, void* event, void* msg) = nullptr;
void hook_initializeMotionEvent(void* thiz, void* event, void* msg) {
    if (orig_initializeMotionEvent) {
        orig_initializeMotionEvent(thiz, event, msg);
    }
    if (event != nullptr) {
        HandleSafeMotionEvent(reinterpret_cast<const AInputEvent*>(event));
    }
}

static void (*orig_initializeKeyEvent)(void* thiz, void* event, void* msg) = nullptr;
void hook_initializeKeyEvent(void* thiz, void* event, void* msg) {
    if (orig_initializeKeyEvent) {
        orig_initializeKeyEvent(thiz, event, msg);
    }
    if (event != nullptr) {
        HandleSafeKeyEvent(reinterpret_cast<const AInputEvent*>(event));
    }
}

void* InitThread(void*) {
    ResolveAndroidInputSymbols();

    void* eglHandle = nullptr;
    while ((eglHandle = dlopen("libEGL.so", RTLD_NOLOAD)) == nullptr) {
        usleep(100000);
    }

    void* swapBuffersAddr = dlsym(eglHandle, "eglSwapBuffers");
    if (swapBuffersAddr) {
        InstallArm64Hook(swapBuffersAddr, reinterpret_cast<void*>(hook_eglSwapBuffers),
                         reinterpret_cast<void**>(&orig_eglSwapBuffers));
    }

    void* inputHandle = dlopen("libinput.so", RTLD_NOLOAD);
    if (inputHandle) {
        void* motionAddr = dlsym(inputHandle, "_ZN7android13InputConsumer21initializeMotionEventEPNS_11MotionEventEPKNS_12InputMessageE");
        if (motionAddr) {
            InstallArm64Hook(motionAddr, reinterpret_cast<void*>(hook_initializeMotionEvent),
                             reinterpret_cast<void**>(&orig_initializeMotionEvent));
        }

        void* keyAddr = dlsym(inputHandle, "_ZN7android13InputConsumer18initializeKeyEventEPNS_8KeyEventEPKNS_12InputMessageE");
        if (keyAddr) {
            InstallArm64Hook(keyAddr, reinterpret_cast<void*>(hook_initializeKeyEvent),
                             reinterpret_cast<void**>(&orig_initializeKeyEvent));
        }
    }

    return nullptr;
}

__attribute__((constructor))
void OnLibraryLoaded() {
    pthread_t ptid;
    pthread_create(&ptid, nullptr, InitThread, nullptr);
}
