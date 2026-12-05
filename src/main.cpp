#include <jni.h>
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <EGL/egl.h>
#include <GLES3/gl3.h>
#include <android/log.h>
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
#include <mutex>
#include <atomic>

#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_impl_opengl3.h"
#include "callback_dex.h"

#define LOG_TAG "UniversalTool"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

// ============================================================================
// 0. SAFE ARM64 INLINE HOOK (HANYA UNTUK eglSwapBuffers)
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

    for (int i = 0; i < 4; ++i) {
        uint32_t inst = src[i];
        uintptr_t origPC = reinterpret_cast<uintptr_t>(&src[i]);

        if ((inst & 0x9F000000) == 0x90000000) {
            uint32_t rd = inst & 0x1F;
            uint64_t immlo = (inst >> 29) & 0x3;
            uint64_t immhi = (inst >> 5) & 0x7FFFF;
            int64_t imm = SignExtend64((immhi << 2) | immlo, 21) << 12;
            uint64_t targetPage = (origPC & ~0xFFFULL) + imm;

            *out++ = 0x58000040 | rd;
            *out++ = 0x14000003;
            *out++ = static_cast<uint32_t>(targetPage & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(targetPage >> 32);
        } else if ((inst & 0x9F000000) == 0x10000000) {
            uint32_t rd = inst & 0x1F;
            uint64_t immlo = (inst >> 29) & 0x3;
            uint64_t immhi = (inst >> 5) & 0x7FFFF;
            int64_t imm = SignExtend64((immhi << 2) | immlo, 21);
            uint64_t dest = origPC + imm;

            *out++ = 0x58000040 | rd;
            *out++ = 0x14000003;
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7C000000) == 0x14000000) {
            bool isBL = (inst & 0x80000000) != 0;
            int64_t imm26 = SignExtend64(inst & 0x03FFFFFF, 26) << 2;
            uint64_t dest = origPC + imm26;

            *out++ = 0x58000050;
            *out++ = isBL ? 0xD63F0200 : 0xD61F0200;
            *out++ = 0x14000003;
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0xFF000010) == 0x54000000) {
            uint32_t cond = inst & 0xF;
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t dest = origPC + imm19;

            *out++ = 0x54000040 | cond;
            *out++ = 0x14000005;
            *out++ = 0x58000050;
            *out++ = 0xD61F0200;
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7E000000) == 0x34000000) {
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t dest = origPC + imm19;

            *out++ = (inst & 0xFF00001F) | (2U << 5);
            *out++ = 0x14000005;
            *out++ = 0x58000050;
            *out++ = 0xD61F0200;
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x7E000000) == 0x36000000) {
            int64_t imm14 = SignExtend64((inst >> 5) & 0x3FFF, 14) << 2;
            uint64_t dest = origPC + imm14;

            *out++ = (inst & 0xFFF8001F) | (2U << 5);
            *out++ = 0x14000005;
            *out++ = 0x58000050;
            *out++ = 0xD61F0200;
            *out++ = static_cast<uint32_t>(dest & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(dest >> 32);
        } else if ((inst & 0x3B000000) == 0x18000000) {
            uint32_t opc = (inst >> 30) & 0x3;
            uint32_t v   = (inst >> 26) & 0x1;
            uint32_t rt  = inst & 0x1F;
            int64_t imm19 = SignExtend64((inst >> 5) & 0x7FFFF, 19) << 2;
            uint64_t litAddr = origPC + imm19;

            uint32_t loadInst = 0xF9400200 | rt;
            if (v == 0) {
                if (opc == 0) loadInst = 0xB9400200 | rt;
                else if (opc == 1) loadInst = 0xF9400200 | rt;
                else if (opc == 2) loadInst = 0xB9800200 | rt;
            } else {
                if (opc == 0) loadInst = 0xBD400200 | rt;
                else if (opc == 1) loadInst = 0xFD400200 | rt;
                else if (opc == 2) loadInst = 0x3DC00200 | rt;
            }

            *out++ = 0x58000070;
            *out++ = loadInst;
            *out++ = 0x14000003;
            *out++ = static_cast<uint32_t>(litAddr & 0xFFFFFFFFULL);
            *out++ = static_cast<uint32_t>(litAddr >> 32);
        } else {
            *out++ = inst;
        }
    }

    uint64_t returnAddr = reinterpret_cast<uint64_t>(src + 4);
    *out++ = 0x58000050;
    *out++ = 0xD61F0200;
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
    src[0] = 0x58000050;
    src[1] = 0xD61F0200;
    src[2] = static_cast<uint32_t>(hookAddr & 0xFFFFFFFFULL);
    src[3] = static_cast<uint32_t>(hookAddr >> 32);

    __builtin___clear_cache(reinterpret_cast<char*>(src), reinterpret_cast<char*>(src + 4));
    return true;
}

// ============================================================================
// 1. THREAD-SAFE INPUT QUEUE & HIT-TEST RECTS (UI THREAD -> RENDER THREAD)
// ============================================================================
enum class InputEventType {
    TOUCH_DOWN,
    TOUCH_UP,
    TOUCH_MOVE,
    KEY_CHAR,
    KEY_BACKSPACE,
    KEY_ENTER
};

struct QueuedInput {
    InputEventType type;
    float x = 0.0f;
    float y = 0.0f;
    unsigned int ch = 0;
};

struct UiRect {
    float x1 = 0.0f;
    float y1 = 0.0f;
    float x2 = 0.0f;
    float y2 = 0.0f;
    bool visible = false;

    bool Contains(float x, float y) const {
        return visible && x >= x1 && x <= x2 && y >= y1 && y <= y2;
    }
};

static std::mutex g_InputMutex;
static std::vector<QueuedInput> g_InputQueue;

static std::mutex g_RectMutex;
static UiRect g_ToggleRect;
static UiRect g_MainMenuRect;
static UiRect g_KeypadRect;

static std::atomic<bool> g_WantCaptureMouse{false};
static std::atomic<bool> g_WantTextInput{false};
static std::atomic<bool> g_TouchCapturedByMenu{false};

static std::atomic<int> g_ScreenWidth{1080};
static std::atomic<int> g_ScreenHeight{1920};

// Pelacak kolom input aktif agar Keypad Sentuh & Gboard selalu mengetik ke kolom target
static char* g_ActiveInputBuf = nullptr;
static size_t g_ActiveInputBufSize = 0;
static std::string g_ActiveInputLabel = "Nilai Dicari";
static ImGuiID g_ActiveInputId = 0;
static bool g_KeypadPinnedOpen = false;

void AppendCharToActiveInput(unsigned int ch) {
    if (ch < 32 || ch > 126) return;
    ImGuiIO& io = ImGui::GetIO();
    if (io.WantTextInput && g_ActiveInputId != 0 && ImGui::GetActiveID() == g_ActiveInputId) {
        io.AddInputCharacter(ch);
    } else if (g_ActiveInputBuf && g_ActiveInputBufSize > 1) {
        size_t len = std::strlen(g_ActiveInputBuf);
        if (len + 1 < g_ActiveInputBufSize) {
            g_ActiveInputBuf[len] = static_cast<char>(ch);
            g_ActiveInputBuf[len + 1] = '\0';
        }
    }
}

void BackspaceActiveInput() {
    ImGuiIO& io = ImGui::GetIO();
    if (io.WantTextInput && g_ActiveInputId != 0 && ImGui::GetActiveID() == g_ActiveInputId) {
        io.AddKeyEvent(ImGuiKey_Backspace, true);
        io.AddKeyEvent(ImGuiKey_Backspace, false);
    } else if (g_ActiveInputBuf && g_ActiveInputBufSize > 0) {
        size_t len = std::strlen(g_ActiveInputBuf);
        if (len > 0) {
            g_ActiveInputBuf[len - 1] = '\0';
        }
    }
}

bool IsPointInsideImGui(float x, float y) {
    std::lock_guard<std::mutex> lock(g_RectMutex);
    return g_ToggleRect.Contains(x, y) ||
           g_MainMenuRect.Contains(x, y) ||
           g_KeypadRect.Contains(x, y);
}

void PushInputEvent(const QueuedInput& ev) {
    std::lock_guard<std::mutex> lock(g_InputMutex);
    if (g_InputQueue.size() < 512) {
        g_InputQueue.push_back(ev);
    }
}

void DrainInputQueueToImGui() {
    std::vector<QueuedInput> localQueue;
    {
        std::lock_guard<std::mutex> lock(g_InputMutex);
        if (g_InputQueue.empty()) return;
        localQueue.swap(g_InputQueue);
    }

    ImGuiIO& io = ImGui::GetIO();
    for (const auto& ev : localQueue) {
        switch (ev.type) {
            case InputEventType::TOUCH_DOWN:
                io.AddMouseSourceEvent(ImGuiMouseSource_TouchScreen);
                io.AddMousePosEvent(ev.x, ev.y);
                io.AddMouseButtonEvent(0, true);
                break;
            case InputEventType::TOUCH_UP:
                io.AddMouseSourceEvent(ImGuiMouseSource_TouchScreen);
                io.AddMousePosEvent(ev.x, ev.y);
                io.AddMouseButtonEvent(0, false);
                break;
            case InputEventType::TOUCH_MOVE:
                io.AddMouseSourceEvent(ImGuiMouseSource_TouchScreen);
                io.AddMousePosEvent(ev.x, ev.y);
                break;
            case InputEventType::KEY_CHAR:
                if (ev.ch > 0) AppendCharToActiveInput(ev.ch);
                break;
            case InputEventType::KEY_BACKSPACE:
                BackspaceActiveInput();
                break;
            case InputEventType::KEY_ENTER:
                io.AddKeyEvent(ImGuiKey_Enter, true);
                io.AddKeyEvent(ImGuiKey_Enter, false);
                break;
        }
    }
}

// ============================================================================
// 2. PURE-JAVA WINDOW.CALLBACK & INPUTCONNECTION BRIDGE (GBOARD + KEYPAD)
// ============================================================================
static JavaVM* g_JavaVM = nullptr;
static jclass g_CallbackClass = nullptr;
static jmethodID g_AttachMethod = nullptr;
static jmethodID g_ToggleKbMethod = nullptr;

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

JNIEXPORT jboolean JNICALL nativeOnTouch(JNIEnv*, jclass, jint actionMasked, jfloat rawX, jfloat rawY, jint decorW, jint decorH) {
    float sx = rawX;
    float sy = rawY;
    int sw = g_ScreenWidth.load();
    int sh = g_ScreenHeight.load();
    if (decorW > 0 && decorH > 0 && sw > 0 && sh > 0) {
        sx = rawX * (static_cast<float>(sw) / static_cast<float>(decorW));
        sy = rawY * (static_cast<float>(sh) / static_cast<float>(decorH));
    }

    if (actionMasked == 0 || actionMasked == 5) {
        PushInputEvent({InputEventType::TOUCH_DOWN, sx, sy, 0});
        bool inside = IsPointInsideImGui(sx, sy) || g_WantCaptureMouse.load();
        g_TouchCapturedByMenu.store(inside);
        return inside ? JNI_TRUE : JNI_FALSE;
    }
    if (actionMasked == 2) {
        PushInputEvent({InputEventType::TOUCH_MOVE, sx, sy, 0});
        bool captured = g_TouchCapturedByMenu.load() || g_WantCaptureMouse.load();
        return captured ? JNI_TRUE : JNI_FALSE;
    }
    if (actionMasked == 1 || actionMasked == 6 || actionMasked == 3) {
        PushInputEvent({InputEventType::TOUCH_UP, sx, sy, 0});
        bool wasCaptured = g_TouchCapturedByMenu.exchange(false) || g_WantCaptureMouse.load();
        return wasCaptured ? JNI_TRUE : JNI_FALSE;
    }

    return JNI_FALSE;
}

JNIEXPORT jboolean JNICALL nativeOnKey(JNIEnv*, jclass, jint action, jint keyCode, jint uniChar) {
    if (action == 0) {
        if (keyCode == 67) { // KEYCODE_DEL
            PushInputEvent({InputEventType::KEY_BACKSPACE, 0, 0, 0});
        } else if (keyCode == 66 || keyCode == 160) { // KEYCODE_ENTER
            PushInputEvent({InputEventType::KEY_ENTER, 0, 0, 0});
        } else if (uniChar > 0) {
            PushInputEvent({InputEventType::KEY_CHAR, 0, 0, static_cast<unsigned int>(uniChar)});
        }
    }
    return (g_WantTextInput.load() || g_KeypadPinnedOpen) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL nativeOnText(JNIEnv* env, jclass, jstring jText) {
    if (!env || !jText) return;
    jsize len = env->GetStringLength(jText);
    if (len <= 0) return;
    const jchar* chars = env->GetStringChars(jText, nullptr);
    if (chars) {
        for (jsize i = 0; i < len; ++i) {
            unsigned int ch = static_cast<unsigned int>(chars[i]);
            if (ch == 10 || ch == 13) {
                PushInputEvent({InputEventType::KEY_ENTER, 0, 0, 0});
            } else if (ch >= 32) {
                PushInputEvent({InputEventType::KEY_CHAR, 0, 0, ch});
            }
        }
        env->ReleaseStringChars(jText, chars);
    }
}

JNIEXPORT void JNICALL nativeOnBackspace(JNIEnv*, jclass, jint count) {
    int n = std::clamp(static_cast<int>(count), 1, 32);
    for (int i = 0; i < n; ++i) {
        PushInputEvent({InputEventType::KEY_BACKSPACE, 0, 0, 0});
    }
}

bool InitJavaCallbackBridge(JNIEnv* env) {
    if (g_CallbackClass != nullptr) return true;
    if (!env) return false;

    jobject dexBuffer = env->NewDirectByteBuffer(kCallbackDex, static_cast<jlong>(kCallbackDex_len));
    if (!dexBuffer) return false;

    jclass clClass = env->FindClass("java/lang/ClassLoader");
    jmethodID getSysCL = env->GetStaticMethodID(clClass, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject sysCL = env->CallStaticObjectMethod(clClass, getSysCL);

    jclass dexClClass = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    jmethodID dexClCtor = env->GetMethodID(dexClClass, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    jobject dexLoader = env->NewObject(dexClClass, dexClCtor, dexBuffer, sysCL);

    jmethodID loadClassMethod = env->GetMethodID(dexClClass, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring className = env->NewStringUTF("com.universal.inspector.UniversalWindowCallback");
    jclass localCls = static_cast<jclass>(env->CallObjectMethod(dexLoader, loadClassMethod, className));

    env->DeleteLocalRef(className);
    env->DeleteLocalRef(dexLoader);
    env->DeleteLocalRef(dexClClass);
    env->DeleteLocalRef(sysCL);
    env->DeleteLocalRef(clClass);
    env->DeleteLocalRef(dexBuffer);

    if (env->ExceptionCheck() || !localCls) {
        env->ExceptionClear();
        return false;
    }

    JNINativeMethod methods[] = {
        {"nativeOnTouch",     "(IFFII)Z",              reinterpret_cast<void*>(nativeOnTouch)},
        {"nativeOnKey",       "(III)Z",                reinterpret_cast<void*>(nativeOnKey)},
        {"nativeOnText",      "(Ljava/lang/String;)V", reinterpret_cast<void*>(nativeOnText)},
        {"nativeOnBackspace", "(I)V",                  reinterpret_cast<void*>(nativeOnBackspace)}
    };
    if (env->RegisterNatives(localCls, methods, 4) != JNI_OK) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(localCls);
        return false;
    }

    g_CallbackClass = static_cast<jclass>(env->NewGlobalRef(localCls));
    env->DeleteLocalRef(localCls);

    g_AttachMethod   = env->GetStaticMethodID(g_CallbackClass, "attach", "()V");
    g_ToggleKbMethod = env->GetStaticMethodID(g_CallbackClass, "toggleKeyboard", "(Z)V");

    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return false;
    }

    LOGI("UniversalWindowCallback + InputConnection berhasil dimuat!");
    return true;
}

void EnsureWindowCallbackHooked(JNIEnv* env) {
    if (!InitJavaCallbackBridge(env)) return;
    if (g_CallbackClass && g_AttachMethod) {
        env->CallStaticVoidMethod(g_CallbackClass, g_AttachMethod);
        if (env->ExceptionCheck()) env->ExceptionClear();
    }
}

void ToggleAndroidSystemKeyboard(bool show) {
    JavaVM* vm = GetAndroidJavaVM();
    if (!vm || !g_CallbackClass || !g_ToggleKbMethod) return;

    JNIEnv* env = nullptr;
    bool attached = false;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return;
        attached = true;
    }

    env->CallStaticVoidMethod(g_CallbackClass, g_ToggleKbMethod, show ? JNI_TRUE : JNI_FALSE);
    if (env->ExceptionCheck()) env->ExceptionClear();
    if (attached) vm->DetachCurrentThread();
}

// ============================================================================
// 3. DETEKTOR ENGINE & LIBRARY GAME OTOMATIS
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
static std::string g_StatusMsg = "Siap. Ketuk kolom input untuk mengetik.";

void ScanLoadedLibraries() {
    g_LoadedLibs.clear();
    std::ifstream maps("/proc/self/maps");
    std::string line;

    while (std::getline(maps, line)) {
        uintptr_t start = 0, end = 0;
        char perms[5] = {0};
        char path[512] = {0};

        if (sscanf(line.c_str(), "%lx-%lx %4s %*s %*s %*s %511[^\r\n]", &start, &end, perms, path) >= 3) {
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
// 4. UNIVERSAL MEMORY SCANNER (INT32, INT64, FLOAT)
// ============================================================================
enum class ScanType { INT32, INT64, FLOAT };
static ScanType g_ScanType = ScanType::INT32;
static char g_SearchValueStr[64] = "100";
static char g_EditValueStr[64] = "99999";
static std::vector<uintptr_t> g_ScanResults;

bool IsSafeMemoryRegion(const std::string& line, uintptr_t& start, uintptr_t& end) {
    char perms[5] = {0};
    char path[256] = {0};
    int parsed = sscanf(line.c_str(), "%lx-%lx %4s %*s %*s %*s %255[^\r\n]", &start, &end, perms, path);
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
// 5. UNIVERSAL AOB SCANNER & ARM64 CODE PATCHER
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
// 6. KUSTOMISASI TEMA & WARNA UI (PRESET + COLOR PICKER + TRANSPARANSI)
// ============================================================================
static float g_ThemeAccent[4] = { 0.16f, 0.52f, 0.96f, 1.00f };
static float g_ThemeBg[4]     = { 0.08f, 0.09f, 0.12f, 0.94f };
static float g_ThemeText[4]   = { 0.95f, 0.96f, 0.98f, 1.00f };
static float g_WindowOpacity  = 0.94f;
static int   g_SelectedPreset = 0;

void ApplyCustomTheme() {
    ImGuiStyle& style = ImGui::GetStyle();
    ImVec4* colors = style.Colors;

    ImVec4 bg      = ImVec4(g_ThemeBg[0], g_ThemeBg[1], g_ThemeBg[2], g_WindowOpacity);
    ImVec4 childBg = ImVec4(g_ThemeBg[0] * 0.85f, g_ThemeBg[1] * 0.85f, g_ThemeBg[2] * 0.85f, g_WindowOpacity * 0.90f);
    ImVec4 frameBg = ImVec4(
        std::min(1.0f, g_ThemeBg[0] + 0.09f),
        std::min(1.0f, g_ThemeBg[1] + 0.09f),
        std::min(1.0f, g_ThemeBg[2] + 0.11f),
        0.95f
    );

    ImVec4 acc       = ImVec4(g_ThemeAccent[0], g_ThemeAccent[1], g_ThemeAccent[2], 0.85f);
    ImVec4 accHover  = ImVec4(std::min(1.0f, g_ThemeAccent[0] * 1.18f), std::min(1.0f, g_ThemeAccent[1] * 1.18f), std::min(1.0f, g_ThemeAccent[2] * 1.18f), 0.95f);
    ImVec4 accActive = ImVec4(std::min(1.0f, g_ThemeAccent[0] * 1.32f), std::min(1.0f, g_ThemeAccent[1] * 1.32f), std::min(1.0f, g_ThemeAccent[2] * 1.32f), 1.00f);
    ImVec4 accDim    = ImVec4(g_ThemeAccent[0] * 0.65f, g_ThemeAccent[1] * 0.65f, g_ThemeAccent[2] * 0.65f, 0.85f);

    colors[ImGuiCol_Text]                 = ImVec4(g_ThemeText[0], g_ThemeText[1], g_ThemeText[2], 1.00f);
    colors[ImGuiCol_TextDisabled]         = ImVec4(g_ThemeText[0] * 0.55f, g_ThemeText[1] * 0.55f, g_ThemeText[2] * 0.55f, 1.00f);
    colors[ImGuiCol_WindowBg]             = bg;
    colors[ImGuiCol_ChildBg]              = childBg;
    colors[ImGuiCol_PopupBg]              = bg;
    colors[ImGuiCol_Border]               = ImVec4(g_ThemeAccent[0], g_ThemeAccent[1], g_ThemeAccent[2], 0.82f);
    colors[ImGuiCol_FrameBg]              = frameBg;
    colors[ImGuiCol_FrameBgHovered]       = accDim;
    colors[ImGuiCol_FrameBgActive]        = acc;
    colors[ImGuiCol_TitleBg]              = ImVec4(g_ThemeBg[0] * 0.7f, g_ThemeBg[1] * 0.7f, g_ThemeBg[2] * 0.7f, 0.98f);
    colors[ImGuiCol_TitleBgActive]        = accDim;
    colors[ImGuiCol_TitleBgCollapsed]     = bg;
    colors[ImGuiCol_ScrollbarBg]          = childBg;
    colors[ImGuiCol_ScrollbarGrab]        = accDim;
    colors[ImGuiCol_ScrollbarGrabHovered] = acc;
    colors[ImGuiCol_ScrollbarGrabActive]  = accActive;
    colors[ImGuiCol_CheckMark]            = accActive;
    colors[ImGuiCol_SliderGrab]           = acc;
    colors[ImGuiCol_SliderGrabActive]     = accActive;
    colors[ImGuiCol_Button]               = acc;
    colors[ImGuiCol_ButtonHovered]        = accHover;
    colors[ImGuiCol_ButtonActive]         = accActive;
    colors[ImGuiCol_Header]               = acc;
    colors[ImGuiCol_HeaderHovered]        = accHover;
    colors[ImGuiCol_HeaderActive]         = accActive;
    colors[ImGuiCol_Separator]            = ImVec4(g_ThemeAccent[0], g_ThemeAccent[1], g_ThemeAccent[2], 0.50f);
    colors[ImGuiCol_Tab]                  = frameBg;
    colors[ImGuiCol_TabHovered]           = accHover;
#if IMGUI_VERSION_NUM >= 19100
    colors[ImGuiCol_TabSelected]          = acc;
    colors[ImGuiCol_TabDimmed]            = frameBg;
    colors[ImGuiCol_TabDimmedSelected]    = accDim;
#else
    colors[ImGuiCol_TabActive]            = acc;
    colors[ImGuiCol_TabUnfocused]         = frameBg;
    colors[ImGuiCol_TabUnfocusedActive]   = accDim;
#endif
    colors[ImGuiCol_TextSelectedBg]       = accHover;
}

void SelectThemePreset(int idx) {
    g_SelectedPreset = idx;
    switch (idx) {
        case 0: // Cyber Dark (Biru)
            g_ThemeAccent[0] = 0.16f; g_ThemeAccent[1] = 0.52f; g_ThemeAccent[2] = 0.96f;
            g_ThemeBg[0]     = 0.08f; g_ThemeBg[1]     = 0.09f; g_ThemeBg[2]     = 0.12f;
            g_ThemeText[0]   = 0.95f; g_ThemeText[1]   = 0.96f; g_ThemeText[2]   = 0.98f;
            break;
        case 1: // Emerald Hacker (Hijau Matrix)
            g_ThemeAccent[0] = 0.06f; g_ThemeAccent[1] = 0.78f; g_ThemeAccent[2] = 0.42f;
            g_ThemeBg[0]     = 0.05f; g_ThemeBg[1]     = 0.10f; g_ThemeBg[2]     = 0.07f;
            g_ThemeText[0]   = 0.90f; g_ThemeText[1]   = 0.98f; g_ThemeText[2]   = 0.92f;
            break;
        case 2: // Crimson Red (Merah Neon)
            g_ThemeAccent[0] = 0.90f; g_ThemeAccent[1] = 0.18f; g_ThemeAccent[2] = 0.25f;
            g_ThemeBg[0]     = 0.12f; g_ThemeBg[1]     = 0.06f; g_ThemeBg[2]     = 0.07f;
            g_ThemeText[0]   = 0.98f; g_ThemeText[1]   = 0.93f; g_ThemeText[2]   = 0.94f;
            break;
        case 3: // Royal Purple (Ungu Neon)
            g_ThemeAccent[0] = 0.62f; g_ThemeAccent[1] = 0.28f; g_ThemeAccent[2] = 0.95f;
            g_ThemeBg[0]     = 0.09f; g_ThemeBg[1]     = 0.06f; g_ThemeBg[2]     = 0.14f;
            g_ThemeText[0]   = 0.96f; g_ThemeText[1]   = 0.93f; g_ThemeText[2]   = 0.99f;
            break;
        case 4: // Ocean Cyan (Biru Cyan)
            g_ThemeAccent[0] = 0.00f; g_ThemeAccent[1] = 0.76f; g_ThemeAccent[2] = 0.86f;
            g_ThemeBg[0]     = 0.05f; g_ThemeBg[1]     = 0.11f; g_ThemeBg[2]     = 0.14f;
            g_ThemeText[0]   = 0.92f; g_ThemeText[1]   = 0.98f; g_ThemeText[2]   = 0.99f;
            break;
        case 5: // Gold Amber (Emas)
            g_ThemeAccent[0] = 0.94f; g_ThemeAccent[1] = 0.68f; g_ThemeAccent[2] = 0.12f;
            g_ThemeBg[0]     = 0.11f; g_ThemeBg[1]     = 0.10f; g_ThemeBg[2]     = 0.07f;
            g_ThemeText[0]   = 0.99f; g_ThemeText[1]   = 0.96f; g_ThemeText[2]   = 0.88f;
            break;
        case 6: // Light Mode (Terang)
            g_ThemeAccent[0] = 0.14f; g_ThemeAccent[1] = 0.48f; g_ThemeAccent[2] = 0.92f;
            g_ThemeBg[0]     = 0.92f; g_ThemeBg[1]     = 0.94f; g_ThemeBg[2]     = 0.96f;
            g_ThemeText[0]   = 0.08f; g_ThemeText[1]   = 0.10f; g_ThemeText[2]   = 0.12f;
            break;
    }
    ApplyCustomTheme();
}

// ============================================================================
// 7. ANTARMUKA IMGUI: RESIZE + KEYBOARD SENTUH + GBOARD + TEMA WARNA
// ============================================================================
static bool g_ImGuiInitialized = false;
static bool g_ShowMenu = true;
static bool g_ShowTouchKeypad = true;
static bool g_AutoSystemKeyboard = true;
static bool g_KeyboardWasOpen = false;

static float g_WinWidth = 680.0f;
static float g_WinHeight = 520.0f;
static float g_UiScale = 1.55f;
static float g_LastAppliedScale = 1.55f;
static ImGuiStyle g_BaseStyle;
static bool g_BaseStyleSaved = false;

void ApplyDynamicUiScale() {
    if (!g_BaseStyleSaved) return;
    if (std::abs(g_UiScale - g_LastAppliedScale) > 0.01f) {
        ImGuiStyle& style = ImGui::GetStyle();
        style = g_BaseStyle;
        style.ScaleAllSizes(g_UiScale);
        style.WindowBorderSize = std::max(1.5f, 1.5f * g_UiScale);
        style.ChildBorderSize  = std::max(1.2f, 1.2f * g_UiScale);
        style.FrameBorderSize  = std::max(1.0f, 1.0f * g_UiScale);
        style.PopupBorderSize  = std::max(1.2f, 1.2f * g_UiScale);
        ImGui::GetIO().FontGlobalScale = g_UiScale;
        ApplyCustomTheme();
        g_LastAppliedScale = g_UiScale;
    }
}

void UpdateRect(UiRect& target, bool isVisible) {
    std::lock_guard<std::mutex> lock(g_RectMutex);
    target.visible = isVisible;
    if (isVisible) {
        ImVec2 pos = ImGui::GetWindowPos();
        ImVec2 size = ImGui::GetWindowSize();
        target.x1 = pos.x;
        target.y1 = pos.y;
        target.x2 = pos.x + size.x;
        target.y2 = pos.y + size.y;
    }
}

bool InputTextWithClear(const char* label, const char* idSuffix, char* buf, size_t bufSize) {
    std::string clearBtn = std::string("X##clr_") + idSuffix;
    if (ImGui::SmallButton(clearBtn.c_str())) {
        std::memset(buf, 0, bufSize);
        g_ActiveInputBuf = buf;
        g_ActiveInputBufSize = bufSize;
        g_ActiveInputLabel = label;
        g_KeypadPinnedOpen = true;
    }
    ImGui::SameLine(0.0f, 6.0f);
    bool changed = ImGui::InputText(label, buf, bufSize);
    if (ImGui::IsItemActivated()) {
        g_ActiveInputBuf = buf;
        g_ActiveInputBufSize = bufSize;
        g_ActiveInputLabel = label;
        g_ActiveInputId = ImGui::GetItemID();
        g_KeypadPinnedOpen = true;
        if (g_AutoSystemKeyboard) {
            ToggleAndroidSystemKeyboard(true);
            g_KeyboardWasOpen = true;
        }
    } else if (ImGui::IsItemActive()) {
        g_ActiveInputBuf = buf;
        g_ActiveInputBufSize = bufSize;
        g_ActiveInputLabel = label;
        g_ActiveInputId = ImGui::GetItemID();
    }
    return changed;
}

void RenderTouchscreenKeypad() {
    ImGuiIO& io = ImGui::GetIO();
    if (!g_ShowTouchKeypad || !g_KeypadPinnedOpen) {
        std::lock_guard<std::mutex> lock(g_RectMutex);
        g_KeypadRect.visible = false;
        return;
    }

    float keypadW = std::min(560.0f, io.DisplaySize.x - 40.0f);
    ImGui::SetNextWindowPos(ImVec2(std::max(20.0f, (io.DisplaySize.x - keypadW) * 0.5f), 20.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(keypadW, 0.0f), ImGuiCond_Always);

    ImGuiWindowFlags kFlags = ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoCollapse;
    if (ImGui::Begin("Keypad Sentuh", &g_KeypadPinnedOpen, kFlags)) {
        UpdateRect(g_KeypadRect, true);

        ImGui::Text("Target: %s | %s", g_ActiveInputLabel.c_str(), g_ActiveInputBuf ? g_ActiveInputBuf : "");
        ImGui::Separator();

        const char* row1 = "1234567890";
        const char* row2 = "ABCDEF.x- ";

        float btnW = (ImGui::GetContentRegionAvail().x - 9.0f * 4.0f) / 10.0f;
        float btnH = 38.0f;

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[4] = { row1[i], 0 };
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                AppendCharToActiveInput(static_cast<unsigned int>(row1[i]));
            }
        }

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[8];
            if (row2[i] == ' ') snprintf(lbl, sizeof(lbl), "_");
            else snprintf(lbl, sizeof(lbl), "%c", row2[i]);
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                AppendCharToActiveInput(static_cast<unsigned int>(row2[i]));
            }
        }

        float actionW = (ImGui::GetContentRegionAvail().x - 3.0f * 6.0f) / 4.0f;
        if (ImGui::Button("<- Hapus", ImVec2(actionW, btnH))) {
            BackspaceActiveInput();
        }
        ImGui::SameLine(0.0f, 6.0f);
        if (ImGui::Button("KB HP", ImVec2(actionW, btnH))) {
            ToggleAndroidSystemKeyboard(true);
            g_KeyboardWasOpen = true;
        }
        ImGui::SameLine(0.0f, 6.0f);
        if (ImGui::Button("Selesai", ImVec2(actionW * 2.0f, btnH))) {
            g_KeypadPinnedOpen = false;
            ImGui::ClearActiveID();
            ToggleAndroidSystemKeyboard(false);
            g_KeyboardWasOpen = false;
        }
    } else {
        UpdateRect(g_KeypadRect, false);
    }
    ImGui::End();

    if (!g_KeypadPinnedOpen) {
        UpdateRect(g_KeypadRect, false);
        ToggleAndroidSystemKeyboard(false);
        g_KeyboardWasOpen = false;
    }
}

void RenderUniversalMenu() {
    ImGuiIO& io = ImGui::GetIO();
    ApplyDynamicUiScale();

    if (io.WantTextInput && !g_KeyboardWasOpen && g_AutoSystemKeyboard) {
        ToggleAndroidSystemKeyboard(true);
        g_KeyboardWasOpen = true;
    }

    ImGui::SetNextWindowPos(ImVec2(25, 25), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("ToggleBtn", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize)) {
        UpdateRect(g_ToggleRect, true);
        if (ImGui::Button(g_ShowMenu ? "Sembunyikan" : "Buka Tool")) {
            g_ShowMenu = !g_ShowMenu;
            if (!g_ShowMenu) {
                g_KeypadPinnedOpen = false;
                ToggleAndroidSystemKeyboard(false);
                g_KeyboardWasOpen = false;
            }
        }
    }
    ImGui::End();

    if (!g_ShowMenu) {
        UpdateRect(g_MainMenuRect, false);
        UpdateRect(g_KeypadRect, false);
        return;
    }

    float maxW = std::max(320.0f, io.DisplaySize.x - 20.0f);
    float maxH = std::max(260.0f, io.DisplaySize.y - 20.0f);
    g_WinWidth = std::clamp(g_WinWidth, 320.0f, maxW);
    g_WinHeight = std::clamp(g_WinHeight, 260.0f, maxH);

    ImGui::SetNextWindowPos(ImVec2(40, 85), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(g_WinWidth, g_WinHeight), ImGuiCond_Always);

    if (ImGui::Begin("Universal Game Inspector", &g_ShowMenu, ImGuiWindowFlags_NoResize)) {
        UpdateRect(g_MainMenuRect, true);

        ImGui::SetNextItemWidth(130.0f);
        ImGui::SliderFloat("Skala", &g_UiScale, 0.9f, 2.3f, "%.1fx");
        ImGui::SameLine();
        if (ImGui::SmallButton("Kecil")) { g_WinWidth = maxW * 0.55f; g_WinHeight = maxH * 0.55f; }
        ImGui::SameLine();
        if (ImGui::SmallButton("Sedang")) { g_WinWidth = maxW * 0.78f; g_WinHeight = maxH * 0.72f; }
        ImGui::SameLine();
        if (ImGui::SmallButton("Besar")) { g_WinWidth = maxW * 0.95f; g_WinHeight = maxH * 0.88f; }

        ImGui::Checkbox("Keypad Sentuh", &g_ShowTouchKeypad);
        ImGui::SameLine();
        ImGui::Checkbox("Auto KB HP", &g_AutoSystemKeyboard);

        ImGui::TextColored(ImVec4(0.45f, 0.95f, 0.58f, 1.0f), "%s", g_StatusMsg.c_str());
        ImGui::Separator();

        float footerReserve = 36.0f;
        ImGui::BeginChild("MainContentArea", ImVec2(0, -footerReserve), false);

        if (ImGui::BeginTabBar("MainTabs")) {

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
                        std::strncpy(g_TargetLibInput, lib.name.c_str(), sizeof(g_TargetLibInput) - 1);
                        g_TargetLibInput[sizeof(g_TargetLibInput) - 1] = 0;
                        g_StatusMsg = "Target: " + lib.name;
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("RAM Scanner")) {
                int typeIdx = static_cast<int>(g_ScanType);
                const char* scanTypeItems[] = { "Int32 (4 Byte)", "Int64 (8 Byte)", "Float (Desimal)" };
                if (ImGui::Combo("Tipe", &typeIdx, scanTypeItems, 3)) {
                    g_ScanType = static_cast<ScanType>(typeIdx);
                    g_ScanResults.clear();
                }

                InputTextWithClear("Nilai Dicari", "search", g_SearchValueStr, sizeof(g_SearchValueStr));
                InputTextWithClear("Nilai Ubah", "edit", g_EditValueStr, sizeof(g_EditValueStr));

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

            if (ImGui::BeginTabItem("AOB & Patcher")) {
                InputTextWithClear("Library (.so)", "lib", g_TargetLibInput, sizeof(g_TargetLibInput));
                InputTextWithClear("Byte Patch", "patch", g_PatchBytesInput, sizeof(g_PatchBytesInput));
                ImGui::Separator();

                InputTextWithClear("Offset Hex", "offset", g_OffsetHexInput, sizeof(g_OffsetHexInput));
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
                InputTextWithClear("Pola AOB", "aob", g_AobPatternInput, sizeof(g_AobPatternInput));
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

            if (ImGui::BeginTabItem("Tema & Warna")) {
                ImGui::Text("Preset Tema Cepat:");
                if (ImGui::Button("Biru Cyber"))   SelectThemePreset(0);
                ImGui::SameLine();
                if (ImGui::Button("Hijau Matrix")) SelectThemePreset(1);
                ImGui::SameLine();
                if (ImGui::Button("Merah Neon"))   SelectThemePreset(2);

                if (ImGui::Button("Ungu Royal"))   SelectThemePreset(3);
                ImGui::SameLine();
                if (ImGui::Button("Biru Cyan"))    SelectThemePreset(4);
                ImGui::SameLine();
                if (ImGui::Button("Emas Amber"))   SelectThemePreset(5);
                ImGui::SameLine();
                if (ImGui::Button("Terang"))       SelectThemePreset(6);

                ImGui::Separator();
                ImGui::Text("Kustomisasi Warna Manual:");

                bool changed = false;
                changed |= ImGui::ColorEdit3("Warna Aksen / Tombol", g_ThemeAccent);
                changed |= ImGui::ColorEdit3("Warna Latar Menu", g_ThemeBg);
                changed |= ImGui::ColorEdit3("Warna Teks", g_ThemeText);
                changed |= ImGui::SliderFloat("Transparansi", &g_WindowOpacity, 0.35f, 1.00f, "%.2f");

                if (changed) {
                    ApplyCustomTheme();
                }

                if (ImGui::Button("Reset Warna Default")) {
                    g_WindowOpacity = 0.94f;
                    SelectThemePreset(0);
                    g_StatusMsg = "Warna UI dikembalikan ke default.";
                }

                ImGui::EndTabItem();
            }

            ImGui::EndTabBar();
        }
        ImGui::EndChild();

        ImGui::Separator();
        ImGui::Text("Ukuran: %.0fx%.0f", g_WinWidth, g_WinHeight);
        ImGui::SameLine(ImGui::GetWindowWidth() - 145.0f);
        ImGui::Button("[Geser Ukuran]", ImVec2(135.0f, 30.0f));
        if (ImGui::IsItemActive()) {
            g_WinWidth += io.MouseDelta.x;
            g_WinHeight += io.MouseDelta.y;
        }
    } else {
        UpdateRect(g_MainMenuRect, false);
    }
    ImGui::End();

    RenderTouchscreenKeypad();
}

// ============================================================================
// 8. HOOK EGLSWAPBUFFERS
// ============================================================================
static EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface) = nullptr;
static int g_FrameCounter = 0;

EGLBoolean hook_eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    int sw = 0, sh = 0;
    eglQuerySurface(dpy, surface, EGL_WIDTH, &sw);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &sh);
    if (sw > 0) g_ScreenWidth.store(sw);
    if (sh > 0) g_ScreenHeight.store(sh);

    JavaVM* vm = GetAndroidJavaVM();
    JNIEnv* env = nullptr;
    if (vm && vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        vm->AttachCurrentThread(&env, nullptr);
    }

    int curW = g_ScreenWidth.load();
    int curH = g_ScreenHeight.load();

    if (!g_ImGuiInitialized && curW > 0 && curH > 0) {
        IMGUI_CHECKVERSION();
        ImGui::CreateContext();
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(static_cast<float>(curW), static_cast<float>(curH));
        io.IniFilename = nullptr;
        io.ConfigFlags |= ImGuiConfigFlags_IsTouchScreen;

        ImGui::StyleColorsDark();
        ImGuiStyle& style = ImGui::GetStyle();
        style.WindowRounding = 8.0f;
        style.FrameRounding = 5.0f;
        style.ChildRounding = 5.0f;
        style.WindowBorderSize = 1.5f;
        style.ChildBorderSize = 1.2f;
        style.FrameBorderSize = 1.0f;
        style.PopupBorderSize = 1.2f;
        style.GrabMinSize = 26.0f;
        style.ScrollbarSize = 28.0f;

        g_BaseStyle = style;
        g_BaseStyleSaved = true;

        style.ScaleAllSizes(g_UiScale);
        style.WindowBorderSize = std::max(1.5f, 1.5f * g_UiScale);
        style.ChildBorderSize  = std::max(1.2f, 1.2f * g_UiScale);
        style.FrameBorderSize  = std::max(1.0f, 1.0f * g_UiScale);
        style.PopupBorderSize  = std::max(1.2f, 1.2f * g_UiScale);
        io.FontGlobalScale = g_UiScale;

        SelectThemePreset(0);
        g_ActiveInputBuf = g_SearchValueStr;
        g_ActiveInputBufSize = sizeof(g_SearchValueStr);

        g_WinWidth = std::min(720.0f, curW * 0.80f);
        g_WinHeight = std::min(540.0f, curH * 0.75f);

        ImGui_ImplOpenGL3_Init("#version 300 es");
        ScanLoadedLibraries();
        if (g_MainLibName != "-") {
            std::strncpy(g_TargetLibInput, g_MainLibName.c_str(), sizeof(g_TargetLibInput) - 1);
            g_TargetLibInput[sizeof(g_TargetLibInput) - 1] = 0;
        }

        if (env) EnsureWindowCallbackHooked(env);
        g_ImGuiInitialized = true;
        LOGI("ImGui Universal V5-Fixed2 siap pada layar %dx%d", curW, curH);
    }

    if (g_ImGuiInitialized) {
        if (env && (++g_FrameCounter % 60 == 0)) {
            EnsureWindowCallbackHooked(env);
        }

        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(static_cast<float>(curW), static_cast<float>(curH));

        DrainInputQueueToImGui();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui::NewFrame();

        g_WantCaptureMouse.store(io.WantCaptureMouse);
        g_WantTextInput.store(io.WantTextInput || g_KeypadPinnedOpen);

        RenderUniversalMenu();
        ImGui::Render();
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    }

    return orig_eglSwapBuffers(dpy, surface);
}

void* InitThread(void*) {
    void* eglHandle = nullptr;
    while ((eglHandle = dlopen("libEGL.so", RTLD_NOLOAD)) == nullptr) {
        usleep(100000);
    }

    void* swapBuffersAddr = dlsym(eglHandle, "eglSwapBuffers");
    if (swapBuffersAddr) {
        InstallArm64Hook(swapBuffersAddr, reinterpret_cast<void*>(hook_eglSwapBuffers),
                         reinterpret_cast<void**>(&orig_eglSwapBuffers));
    }

    return nullptr;
}

__attribute__((constructor))
void OnLibraryLoaded() {
    pthread_t ptid;
    pthread_create(&ptid, nullptr, InitThread, nullptr);
}
