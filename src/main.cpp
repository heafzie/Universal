#include <jni.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <android/log.h>
#include <android/input.h>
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
#include "imgui_impl_opengl3.h"
#include "imgui_impl_android.h"

#define LOG_TAG "UniversalTool"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

// ============================================================================
// 0. BUILT-IN ARM64 INLINE HOOK (TANPA DEPENDENSI EKSTERNAL)
// ============================================================================
bool InstallArm64Hook(void* targetAddr, void* replaceFunc, void** origFuncOut) {
    if (!targetAddr || !replaceFunc || !origFuncOut) return false;

    size_t pageSize = sysconf(_SC_PAGESIZE);

    // Alokasikan memori executable untuk trampoline (32 byte)
    void* trampoline = mmap(nullptr, pageSize, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trampoline == MAP_FAILED) return false;

    uint8_t* src = reinterpret_cast<uint8_t*>(targetAddr);
    uint8_t* tramp = reinterpret_cast<uint8_t*>(trampoline);

    // Salin 4 instruksi pertama (16 byte) dari fungsi asli ke trampoline
    memcpy(tramp, src, 16);

    // Tambahkan lompatan balik ke (targetAddr + 16):
    // LDR X16, #8  (0x58000050)
    // BR  X16      (0xD61F0200)
    // .quad (targetAddr + 16)
    uint32_t ldrX16 = 0x58000050;
    uint32_t brX16  = 0xD61F0200;
    uint64_t returnAddr = reinterpret_cast<uint64_t>(src + 16);

    memcpy(tramp + 16, &ldrX16, 4);
    memcpy(tramp + 20, &brX16, 4);
    memcpy(tramp + 24, &returnAddr, 8);

    __builtin___clear_cache(reinterpret_cast<char*>(tramp), reinterpret_cast<char*>(tramp + 32));
    *origFuncOut = trampoline;

    // Ubah izin memori fungsi target menjadi RWX lalu tulis trampoline menuju replaceFunc
    uintptr_t targetPage = reinterpret_cast<uintptr_t>(src) & ~(pageSize - 1);
    size_t protectSize = ((reinterpret_cast<uintptr_t>(src) + 16 - targetPage + pageSize - 1) / pageSize) * pageSize;

    if (mprotect(reinterpret_cast<void*>(targetPage), protectSize, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return false;
    }

    uint64_t hookAddr = reinterpret_cast<uint64_t>(replaceFunc);
    memcpy(src, &ldrX16, 4);
    memcpy(src + 4, &brX16, 4);
    memcpy(src + 8, &hookAddr, 8);

    __builtin___clear_cache(reinterpret_cast<char*>(src), reinterpret_cast<char*>(src + 16));
    return true;
}

// ============================================================================
// 1. DETEKTOR ENGINE & LIBRARY GAME OTOMATIS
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
static std::string g_StatusMsg = "Siap digunakan.";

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
// 2. UNIVERSAL MEMORY SCANNER (INT32, INT64, FLOAT)
// ============================================================================
enum class ScanType { INT32, INT64, FLOAT };
static ScanType g_ScanType = ScanType::INT32;
static int32_t g_SearchInt32 = 100;
static int32_t g_EditInt32 = 99999;
static int64_t g_SearchInt64 = 100;
static int64_t g_EditInt64 = 99999;
static float g_SearchFloat = 100.0f;
static float g_EditFloat = 99999.0f;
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

    while (std::getline(maps, line)) {
        uintptr_t start = 0, end = 0;
        if (!IsSafeMemoryRegion(line, start, end)) continue;

        for (uintptr_t addr = start; addr + step <= end; addr += 4) {
            if (g_ScanType == ScanType::INT32) {
                if (*reinterpret_cast<int32_t*>(addr) == g_SearchInt32) {
                    g_ScanResults.push_back(addr);
                }
            } else if (g_ScanType == ScanType::INT64) {
                if (*reinterpret_cast<int64_t*>(addr) == g_SearchInt64) {
                    g_ScanResults.push_back(addr);
                }
            } else {
                float val = *reinterpret_cast<float*>(addr);
                if (std::abs(val - g_SearchFloat) < 0.01f) {
                    g_ScanResults.push_back(addr);
                }
            }
            if (g_ScanResults.size() >= 50000) {
                g_StatusMsg = "First Scan dibatasi 50.000 hasil. Ubah nilai di game lalu Next Scan.";
                return;
            }
        }
    }
    g_StatusMsg = "First Scan selesai: " + std::to_string(g_ScanResults.size()) + " alamat.";
}

void NextScan() {
    std::vector<uintptr_t> filtered;
    for (uintptr_t addr : g_ScanResults) {
        if (g_ScanType == ScanType::INT32) {
            if (*reinterpret_cast<int32_t*>(addr) == g_SearchInt32) filtered.push_back(addr);
        } else if (g_ScanType == ScanType::INT64) {
            if (*reinterpret_cast<int64_t*>(addr) == g_SearchInt64) filtered.push_back(addr);
        } else {
            float val = *reinterpret_cast<float*>(addr);
            if (std::abs(val - g_SearchFloat) < 0.01f) filtered.push_back(addr);
        }
    }
    g_ScanResults = std::move(filtered);
    g_StatusMsg = "Next Scan selesai: " + std::to_string(g_ScanResults.size()) + " alamat tersisa.";
}

// ============================================================================
// 3. UNIVERSAL AOB SCANNER & ARM64 CODE PATCHER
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
    g_StatusMsg = "Pencarian AOB selesai: " + std::to_string(g_AobResults.size()) + " cocok.";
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
// 4. ANTARMUKA IMGUI UNIVERSAL
// ============================================================================
static bool g_ImGuiInitialized = false;
static bool g_ShowMenu = true;
static int g_ScreenWidth = 1080;
static int g_ScreenHeight = 1920;

void RenderUniversalMenu() {
    ImGuiIO& io = ImGui::GetIO();

    ImGui::SetNextWindowPos(ImVec2(30, 80), ImGuiCond_FirstUseEver);
    ImGui::Begin("ToggleBtn", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize);
    if (ImGui::Button(g_ShowMenu ? "Sembunyikan Tool" : "Buka Universal Tool")) {
        g_ShowMenu = !g_ShowMenu;
    }
    ImGui::End();

    if (!g_ShowMenu) return;

    ImGui::SetNextWindowSize(ImVec2(std::min(760.0f, io.DisplaySize.x * 0.92f), 580.0f), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Universal Game Inspector (All Engines)", &g_ShowMenu)) {
        ImGui::TextColored(ImVec4(0.4f, 0.9f, 0.5f, 1.0f), "Status: %s", g_StatusMsg.c_str());
        ImGui::Separator();

        if (ImGui::BeginTabBar("MainTabs")) {

            // TAB 1: INFO ENGINE & LIBRARY
            if (ImGui::BeginTabItem("Engine & Libs")) {
                ImGui::Text("Engine Terdeteksi : %s", g_DetectedEngine.c_str());
                ImGui::Text("Library Utama     : %s", g_MainLibName.c_str());
                ImGui::Text("Base Address      : 0x%lx", g_EngineBase);
                if (ImGui::Button("Segarkan Daftar Library")) {
                    ScanLoadedLibraries();
                    g_StatusMsg = "Daftar library diperbarui.";
                }
                ImGui::Separator();

                ImGui::BeginChild("LibList", ImVec2(0, 0), true);
                for (size_t i = 0; i < g_LoadedLibs.size(); ++i) {
                    const auto& lib = g_LoadedLibs[i];
                    ImGui::Text("%s | Base: 0x%lx", lib.name.c_str(), lib.baseAddress);
                    ImGui::SameLine();
                    std::string selBtn = "Pilih##" + std::to_string(i);
                    if (ImGui::SmallButton(selBtn.c_str())) {
                        strncpy(g_TargetLibInput, lib.name.c_str(), sizeof(g_TargetLibInput) - 1);
                        g_StatusMsg = "Target library diset ke: " + lib.name;
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            // TAB 2: MEMORY SCANNER
            if (ImGui::BeginTabItem("RAM Scanner")) {
                int typeIdx = static_cast<int>(g_ScanType);
                if (ImGui::Combo("Tipe Data", &typeIdx, "Int32 (4 Byte)\0Int64 (8 Byte)\0Float (Desimal)\0")) {
                    g_ScanType = static_cast<ScanType>(typeIdx);
                    g_ScanResults.clear();
                }

                if (g_ScanType == ScanType::INT32) {
                    ImGui::InputInt("Nilai Dicari", &g_SearchInt32);
                    ImGui::InputInt("Nilai Ubah", &g_EditInt32);
                } else if (g_ScanType == ScanType::INT64) {
                    ImGui::InputScalar("Nilai Dicari", ImGuiDataType_S64, &g_SearchInt64);
                    ImGui::InputScalar("Nilai Ubah", ImGuiDataType_S64, &g_EditInt64);
                } else {
                    ImGui::InputFloat("Nilai Dicari", &g_SearchFloat);
                    ImGui::InputFloat("Nilai Ubah", &g_EditFloat);
                }

                if (ImGui::Button("First Scan")) FirstScan();
                ImGui::SameLine();
                if (ImGui::Button("Next Scan")) NextScan();
                ImGui::SameLine();
                if (ImGui::Button("Ubah Semua Hasil")) {
                    for (uintptr_t addr : g_ScanResults) {
                        if (g_ScanType == ScanType::INT32) *reinterpret_cast<int32_t*>(addr) = g_EditInt32;
                        else if (g_ScanType == ScanType::INT64) *reinterpret_cast<int64_t*>(addr) = g_EditInt64;
                        else *reinterpret_cast<float*>(addr) = g_EditFloat;
                    }
                    g_StatusMsg = "Semua alamat hasil pemindaian berhasil diubah.";
                }

                ImGui::Text("Hasil Ditemukan: %zu alamat", g_ScanResults.size());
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
                        if (g_ScanType == ScanType::INT32) *reinterpret_cast<int32_t*>(addr) = g_EditInt32;
                        else if (g_ScanType == ScanType::INT64) *reinterpret_cast<int64_t*>(addr) = g_EditInt64;
                        else *reinterpret_cast<float*>(addr) = g_EditFloat;
                        g_StatusMsg = "Alamat berhasil diubah.";
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            // TAB 3: AOB & OFFSET PATCHER
            if (ImGui::BeginTabItem("AOB & Offset Patcher")) {
                ImGui::InputText("Target Library (.so)", g_TargetLibInput, sizeof(g_TargetLibInput));
                ImGui::InputText("Byte Pengganti (Hex)", g_PatchBytesInput, sizeof(g_PatchBytesInput));
                ImGui::Separator();

                ImGui::Text("Patch Langsung via Offset:");
                ImGui::InputText("Offset Hex", g_OffsetHexInput, sizeof(g_OffsetHexInput));
                if (ImGui::Button("Patch Offset Sekarang")) {
                    uintptr_t base = GetLibraryBase(g_TargetLibInput);
                    uintptr_t offset = static_cast<uintptr_t>(std::strtoull(g_OffsetHexInput, nullptr, 16));
                    if (base != 0 && PatchMemoryBytes(base + offset, g_PatchBytesInput)) {
                        g_StatusMsg = "Berhasil patch offset pada " + std::string(g_TargetLibInput);
                    } else {
                        g_StatusMsg = "Gagal patch offset (periksa nama library / offset).";
                    }
                }

                ImGui::Separator();
                ImGui::Text("Cari & Patch Pola AOB:");
                ImGui::InputText("Pola Hex (AOB)", g_AobPatternInput, sizeof(g_AobPatternInput));
                if (ImGui::Button("Cari Pola AOB")) {
                    ScanAOBInLibrary(g_TargetLibInput, g_AobPatternInput);
                }

                ImGui::Text("Alamat Cocok: %zu", g_AobResults.size());
                ImGui::BeginChild("AobList", ImVec2(0, 0), true);
                uintptr_t targetBase = GetLibraryBase(g_TargetLibInput);
                for (size_t i = 0; i < g_AobResults.size(); ++i) {
                    uintptr_t addr = g_AobResults[i];
                    ImGui::Text("0x%lx (Offset: 0x%lx)", addr, targetBase ? (addr - targetBase) : 0);
                    ImGui::SameLine();
                    std::string patchBtn = "Patch##" + std::to_string(i);
                    if (ImGui::SmallButton(patchBtn.c_str())) {
                        if (PatchMemoryBytes(addr, g_PatchBytesInput)) {
                            g_StatusMsg = "Berhasil patch alamat AOB.";
                        } else {
                            g_StatusMsg = "Gagal patch alamat AOB.";
                        }
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            ImGui::EndTabBar();
        }
    }
    ImGui::End();
}

// ============================================================================
// 5. HOOK RENDERING (EGL) & SENTUHAN (LIBINPUT) UNIVERSAL
// ============================================================================
static EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface) = nullptr;

EGLBoolean hook_eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    eglQuerySurface(dpy, surface, EGL_WIDTH, &g_ScreenWidth);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &g_ScreenHeight);

    if (!g_ImGuiInitialized && g_ScreenWidth > 0 && g_ScreenHeight > 0) {
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2((float)g_ScreenWidth, (float)g_ScreenHeight);
        io.IniFilename = nullptr;

        ImGui::StyleColorsDark();
        ImGui::GetStyle().ScaleAllSizes(2.2f);
        io.FontGlobalScale = 2.0f;

        ImGui_ImplOpenGL3_Init("#version 300 es");
        ScanLoadedLibraries();
        if (g_MainLibName != "-") {
            strncpy(g_TargetLibInput, g_MainLibName.c_str(), sizeof(g_TargetLibInput) - 1);
        }
        g_ImGuiInitialized = true;
        LOGI("ImGui Universal berhasil diinisialisasi pada layar %dx%d", g_ScreenWidth, g_ScreenHeight);
    }

    if (g_ImGuiInitialized) {
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2((float)g_ScreenWidth, (float)g_ScreenHeight);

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
    orig_initializeMotionEvent(thiz, event, msg);
    if (g_ImGuiInitialized && event != nullptr) {
        ImGui_ImplAndroid_HandleInputEvent(reinterpret_cast<const AInputEvent*>(event));
    }
}

void* InitThread(void*) {
    void* eglHandle = nullptr;
    while ((eglHandle = dlopen("libEGL.so", RTLD_NOLOAD)) == nullptr) {
        usleep(100000);
    }

    void* swapBuffersAddr = dlsym(eglHandle, "eglSwapBuffers");
    if (swapBuffersAddr) {
        InstallArm64Hook(swapBuffersAddr, (void*)hook_eglSwapBuffers, (void**)&orig_eglSwapBuffers);
    }

    void* inputHandle = dlopen("libinput.so", RTLD_NOLOAD);
    if (inputHandle) {
        void* motionAddr = dlsym(inputHandle, "_ZN7android13InputConsumer21initializeMotionEventEPNS_11MotionEventEPKNS_12InputMessageE");
        if (motionAddr) {
            InstallArm64Hook(motionAddr, (void*)hook_initializeMotionEvent, (void**)&orig_initializeMotionEvent);
        }
    }

    return nullptr;
}

__attribute__((constructor))
void OnLibraryLoaded() {
    pthread_t ptid;
    pthread_create(&ptid, nullptr, InitThread, nullptr);
}
