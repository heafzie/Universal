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
#include "handler_dex.h"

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
// 1. THREAD-SAFE INPUT QUEUE (UI THREAD -> RENDER THREAD)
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

static std::mutex g_InputMutex;
static std::vector<QueuedInput> g_InputQueue;
static std::atomic<bool> g_WantCaptureMouse{false};
static std::atomic<bool> g_WantTextInput{false};

static int g_ScreenWidth = 1080;
static int g_ScreenHeight = 1920;
static std::atomic<int> g_DecorWidth{0};
static std::atomic<int> g_DecorHeight{0};

void PushInputEvent(const QueuedInput& ev) {
    std::lock_guard<std::mutex> lock(g_InputMutex);
    g_InputQueue.push_back(ev);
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
                if (ev.ch > 0) io.AddInputCharacter(ev.ch);
                break;
            case InputEventType::KEY_BACKSPACE:
                io.AddKeyEvent(ImGuiKey_Backspace, true);
                io.AddKeyEvent(ImGuiKey_Backspace, false);
                break;
            case InputEventType::KEY_ENTER:
                io.AddKeyEvent(ImGuiKey_Enter, true);
                io.AddKeyEvent(ImGuiKey_Enter, false);
                break;
        }
    }
}

// ============================================================================
// 2. JNI JAVA WINDOW.CALLBACK PROXY & SOFT KEYBOARD (100% ANTI-CRASH)
// ============================================================================
static JavaVM* g_JavaVM = nullptr;
static jclass g_HandlerClass = nullptr;
static jmethodID g_HandlerCtor = nullptr;
static jfieldID g_OrigCallbackField = nullptr;

static jclass g_BooleanClass = nullptr;
static jmethodID g_BooleanValueOf = nullptr;

static jmethodID g_MethodGetName = nullptr;
static jmethodID g_MethodInvoke = nullptr;

static jmethodID g_ME_getActionMasked = nullptr;
static jmethodID g_ME_getActionIndex = nullptr;
static jmethodID g_ME_getX = nullptr;
static jmethodID g_ME_getY = nullptr;

static jmethodID g_KE_getAction = nullptr;
static jmethodID g_KE_getKeyCode = nullptr;
static jmethodID g_KE_getUnicodeChar = nullptr;

static jobject g_CurrentDecorView = nullptr;
static jobject g_CurrentActivity = nullptr;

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

jobject ForwardToOriginalCallback(JNIEnv* env, jobject thiz, jobject method, jobjectArray args) {
    jobject orig = env->GetObjectField(thiz, g_OrigCallbackField);
    if (!orig) return nullptr;
    jobject res = env->CallObjectMethod(method, g_MethodInvoke, orig, args);
    env->DeleteLocalRef(orig);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return nullptr;
    }
    return res;
}

JNIEXPORT jobject JNICALL nativeInvoke(JNIEnv* env, jobject thiz, jobject proxy, jobject method, jobjectArray args) {
    if (!method) return nullptr;

    jstring nameStr = static_cast<jstring>(env->CallObjectMethod(method, g_MethodGetName));
    if (!nameStr) return ForwardToOriginalCallback(env, thiz, method, args);

    const char* nameChars = env->GetStringUTFChars(nameStr, nullptr);
    std::string methodName(nameChars ? nameChars : "");
    if (nameChars) env->ReleaseStringUTFChars(nameStr, nameChars);
    env->DeleteLocalRef(nameStr);

    if (methodName == "equals") {
        jboolean eq = JNI_FALSE;
        if (args && env->GetArrayLength(args) >= 1) {
            jobject other = env->GetObjectArrayElement(args, 0);
            eq = env->IsSameObject(proxy, other);
            if (other) env->DeleteLocalRef(other);
        }
        return env->CallStaticObjectMethod(g_BooleanClass, g_BooleanValueOf, eq);
    }
    if (methodName == "hashCode") {
        jclass sysClass = env->FindClass("java/lang/System");
        jmethodID idHash = env->GetStaticMethodID(sysClass, "identityHashCode", "(Ljava/lang/Object;)I");
        jint h = env->CallStaticIntMethod(sysClass, idHash, proxy);
        env->DeleteLocalRef(sysClass);
        jclass intClass = env->FindClass("java/lang/Integer");
        jmethodID intValOf = env->GetStaticMethodID(intClass, "valueOf", "(I)Ljava/lang/Integer;");
        jobject res = env->CallStaticObjectMethod(intClass, intValOf, h);
        env->DeleteLocalRef(intClass);
        return res;
    }
    if (methodName == "toString") {
        return env->NewStringUTF("UniversalWindowCallbackProxy");
    }

    if (methodName == "dispatchTouchEvent" && args && env->GetArrayLength(args) >= 1) {
        jobject motionEvent = env->GetObjectArrayElement(args, 0);
        if (motionEvent) {
            jint actionMasked = env->CallIntMethod(motionEvent, g_ME_getActionMasked);
            jint actionIndex  = env->CallIntMethod(motionEvent, g_ME_getActionIndex);
            jfloat rawX = env->CallFloatMethod(motionEvent, g_ME_getX, actionIndex);
            jfloat rawY = env->CallFloatMethod(motionEvent, g_ME_getY, actionIndex);
            env->DeleteLocalRef(motionEvent);

            float sx = rawX;
            float sy = rawY;
            int dw = g_DecorWidth.load();
            int dh = g_DecorHeight.load();
            if (dw > 0 && dh > 0 && g_ScreenWidth > 0 && g_ScreenHeight > 0) {
                sx = rawX * (static_cast<float>(g_ScreenWidth) / static_cast<float>(dw));
                sy = rawY * (static_cast<float>(g_ScreenHeight) / static_cast<float>(dh));
            }

            // 0 = ACTION_DOWN, 5 = ACTION_POINTER_DOWN
            if (actionMasked == 0 || actionMasked == 5) {
                PushInputEvent({InputEventType::TOUCH_DOWN, sx, sy, 0});
            }
            // 1 = ACTION_UP, 6 = ACTION_POINTER_UP, 3 = ACTION_CANCEL
            else if (actionMasked == 1 || actionMasked == 6 || actionMasked == 3) {
                PushInputEvent({InputEventType::TOUCH_UP, sx, sy, 0});
            }
            // 2 = ACTION_MOVE
            else if (actionMasked == 2) {
                PushInputEvent({InputEventType::TOUCH_MOVE, sx, sy, 0});
            }
        }

        if (g_WantCaptureMouse.load()) {
            return env->CallStaticObjectMethod(g_BooleanClass, g_BooleanValueOf, JNI_TRUE);
        }
        return ForwardToOriginalCallback(env, thiz, method, args);
    }

    if (methodName == "dispatchKeyEvent" && args && env->GetArrayLength(args) >= 1) {
        jobject keyEvent = env->GetObjectArrayElement(args, 0);
        if (keyEvent) {
            jint action  = env->CallIntMethod(keyEvent, g_KE_getAction);
            jint keyCode = env->CallIntMethod(keyEvent, g_KE_getKeyCode);
            jint uniChar = env->CallIntMethod(keyEvent, g_KE_getUnicodeChar);
            env->DeleteLocalRef(keyEvent);

            // 0 = ACTION_DOWN
            if (action == 0) {
                if (keyCode == 67) { // KEYCODE_DEL
                    PushInputEvent({InputEventType::KEY_BACKSPACE, 0, 0, 0});
                } else if (keyCode == 66 || keyCode == 160) { // KEYCODE_ENTER
                    PushInputEvent({InputEventType::KEY_ENTER, 0, 0, 0});
                } else if (uniChar > 0) {
                    PushInputEvent({InputEventType::KEY_CHAR, 0, 0, static_cast<unsigned int>(uniChar)});
                }
            }
        }

        if (g_WantTextInput.load()) {
            return env->CallStaticObjectMethod(g_BooleanClass, g_BooleanValueOf, JNI_TRUE);
        }
        return ForwardToOriginalCallback(env, thiz, method, args);
    }

    return ForwardToOriginalCallback(env, thiz, method, args);
}

bool InitJniBridge(JNIEnv* env) {
    if (g_HandlerClass != nullptr) return true;

    jclass boolCls = env->FindClass("java/lang/Boolean");
    g_BooleanClass = static_cast<jclass>(env->NewGlobalRef(boolCls));
    g_BooleanValueOf = env->GetStaticMethodID(g_BooleanClass, "valueOf", "(Z)Ljava/lang/Boolean;");
    env->DeleteLocalRef(boolCls);

    jclass methodCls = env->FindClass("java/lang/reflect/Method");
    g_MethodGetName = env->GetMethodID(methodCls, "getName", "()Ljava/lang/String;");
    g_MethodInvoke  = env->GetMethodID(methodCls, "invoke", "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;");
    env->DeleteLocalRef(methodCls);

    jclass meCls = env->FindClass("android/view/MotionEvent");
    g_ME_getActionMasked = env->GetMethodID(meCls, "getActionMasked", "()I");
    g_ME_getActionIndex  = env->GetMethodID(meCls, "getActionIndex", "()I");
    g_ME_getX            = env->GetMethodID(meCls, "getX", "(I)F");
    g_ME_getY            = env->GetMethodID(meCls, "getY", "(I)F");
    env->DeleteLocalRef(meCls);

    jclass keCls = env->FindClass("android/view/KeyEvent");
    g_KE_getAction      = env->GetMethodID(keCls, "getAction", "()I");
    g_KE_getKeyCode     = env->GetMethodID(keCls, "getKeyCode", "()I");
    g_KE_getUnicodeChar = env->GetMethodID(keCls, "getUnicodeChar", "()I");
    env->DeleteLocalRef(keCls);

    // Muat UniversalInvocationHandler dari DEX tertanam menggunakan InMemoryDexClassLoader
    jobject dexBuffer = env->NewDirectByteBuffer(kHandlerDex, static_cast<jlong>(kHandlerDex_len));
    if (!dexBuffer) return false;

    jclass clClass = env->FindClass("java/lang/ClassLoader");
    jmethodID getSysCL = env->GetStaticMethodID(clClass, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject sysCL = env->CallStaticObjectMethod(clClass, getSysCL);

    jclass dexClClass = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    jmethodID dexClCtor = env->GetMethodID(dexClClass, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V");
    jobject dexLoader = env->NewObject(dexClClass, dexClCtor, dexBuffer, sysCL);

    jmethodID loadClassMethod = env->GetMethodID(dexClClass, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring className = env->NewStringUTF("com.universal.inspector.UniversalInvocationHandler");
    jclass localHandlerCls = static_cast<jclass>(env->CallObjectMethod(dexLoader, loadClassMethod, className));

    env->DeleteLocalRef(className);
    env->DeleteLocalRef(dexLoader);
    env->DeleteLocalRef(dexClClass);
    env->DeleteLocalRef(sysCL);
    env->DeleteLocalRef(clClass);
    env->DeleteLocalRef(dexBuffer);

    if (env->ExceptionCheck() || !localHandlerCls) {
        env->ExceptionClear();
        return false;
    }

    g_HandlerClass = static_cast<jclass>(env->NewGlobalRef(localHandlerCls));
    env->DeleteLocalRef(localHandlerCls);

    JNINativeMethod methods[] = {
        {"invoke", "(Ljava/lang/Object;Ljava/lang/reflect/Method;[Ljava/lang/Object;)Ljava/lang/Object;", reinterpret_cast<void*>(nativeInvoke)}
    };
    if (env->RegisterNatives(g_HandlerClass, methods, 1) != JNI_OK) {
        return false;
    }

    g_HandlerCtor = env->GetMethodID(g_HandlerClass, "<init>", "(Ljava/lang/Object;)V");
    g_OrigCallbackField = env->GetFieldID(g_HandlerClass, "originalCallback", "Ljava/lang/Object;");

    LOGI("JNI Window.Callback Proxy berhasil diinisialisasi!");
    return true;
}

jobject FindForegroundActivity(JNIEnv* env) {
    jclass atClass = env->FindClass("android/app/ActivityThread");
    if (!atClass) return nullptr;

    jmethodID curAtMethod = env->GetStaticMethodID(atClass, "currentActivityThread", "()Landroid/app/ActivityThread;");
    jobject atObj = env->CallStaticObjectMethod(atClass, curAtMethod);
    if (!atObj) {
        env->DeleteLocalRef(atClass);
        return nullptr;
    }

    jfieldID mActivitiesField = env->GetFieldID(atClass, "mActivities", "Landroid/util/ArrayMap;");
    jobject activitiesMap = env->GetObjectField(atObj, mActivitiesField);
    env->DeleteLocalRef(atObj);
    env->DeleteLocalRef(atClass);

    if (!activitiesMap) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    jclass mapClass = env->GetObjectClass(activitiesMap);
    jmethodID valuesMethod = env->GetMethodID(mapClass, "values", "()Ljava/util/Collection;");
    jobject valuesColl = env->CallObjectMethod(activitiesMap, valuesMethod);
    env->DeleteLocalRef(mapClass);
    env->DeleteLocalRef(activitiesMap);

    jclass collClass = env->GetObjectClass(valuesColl);
    jmethodID iterMethod = env->GetMethodID(collClass, "iterator", "()Ljava/util/Iterator;");
    jobject iterObj = env->CallObjectMethod(valuesColl, iterMethod);
    env->DeleteLocalRef(collClass);
    env->DeleteLocalRef(valuesColl);

    jclass iterClass = env->GetObjectClass(iterObj);
    jmethodID hasNextMethod = env->GetMethodID(iterClass, "hasNext", "()Z");
    jmethodID nextMethod = env->GetMethodID(iterClass, "next", "()Ljava/lang/Object;");

    jobject foundActivity = nullptr;
    while (env->CallBooleanMethod(iterObj, hasNextMethod)) {
        jobject record = env->CallObjectMethod(iterObj, nextMethod);
        if (!record) continue;

        jclass recClass = env->GetObjectClass(record);
        jfieldID pausedField = env->GetFieldID(recClass, "paused", "Z");
        jfieldID actField = env->GetFieldID(recClass, "activity", "Landroid/app/Activity;");

        jboolean paused = env->GetBooleanField(record, pausedField);
        jobject act = env->GetObjectField(record, actField);

        env->DeleteLocalRef(recClass);
        env->DeleteLocalRef(record);

        if (act) {
            if (!paused) {
                if (foundActivity) env->DeleteLocalRef(foundActivity);
                foundActivity = act;
                break;
            }
            if (!foundActivity) foundActivity = act;
            else env->DeleteLocalRef(act);
        }
    }

    env->DeleteLocalRef(iterClass);
    env->DeleteLocalRef(iterObj);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return foundActivity;
}

void EnsureWindowCallbackHooked(JNIEnv* env) {
    if (!InitJniBridge(env)) return;

    jobject activity = FindForegroundActivity(env);
    if (!activity) return;

    if (g_CurrentActivity) env->DeleteGlobalRef(g_CurrentActivity);
    g_CurrentActivity = env->NewGlobalRef(activity);

    jclass actClass = env->GetObjectClass(activity);
    jmethodID getWindowMethod = env->GetMethodID(actClass, "getWindow", "()Landroid/view/Window;");
    jobject window = env->CallObjectMethod(activity, getWindowMethod);
    env->DeleteLocalRef(actClass);
    env->DeleteLocalRef(activity);

    if (!window) return;

    jclass winClass = env->GetObjectClass(window);

    // Perbarui ukuran DecorView untuk kalibrasi koordinat sentuhan
    jmethodID getDecorMethod = env->GetMethodID(winClass, "getDecorView", "()Landroid/view/View;");
    jobject decorView = env->CallObjectMethod(window, getDecorMethod);
    if (decorView) {
        if (g_CurrentDecorView) env->DeleteGlobalRef(g_CurrentDecorView);
        g_CurrentDecorView = env->NewGlobalRef(decorView);

        jclass viewClass = env->GetObjectClass(decorView);
        jmethodID getW = env->GetMethodID(viewClass, "getWidth", "()I");
        jmethodID getH = env->GetMethodID(viewClass, "getHeight", "()I");
        g_DecorWidth.store(env->CallIntMethod(decorView, getW));
        g_DecorHeight.store(env->CallIntMethod(decorView, getH));
        env->DeleteLocalRef(viewClass);
        env->DeleteLocalRef(decorView);
    }

    jmethodID getCbMethod = env->GetMethodID(winClass, "getCallback", "()Landroid/view/Window$Callback;");
    jobject origCb = env->CallObjectMethod(window, getCbMethod);

    // Periksa apakah Window.Callback sudah dibungkus oleh proxy kita
    bool alreadyWrapped = false;
    jclass proxyClass = env->FindClass("java/lang/reflect/Proxy");
    if (origCb && proxyClass) {
        jmethodID isProxyMethod = env->GetStaticMethodID(proxyClass, "isProxyClass", "(Ljava/lang/Class;)Z");
        jclass cbCls = env->GetObjectClass(origCb);
        if (env->CallStaticBooleanMethod(proxyClass, isProxyMethod, cbCls)) {
            jmethodID getInvMethod = env->GetStaticMethodID(
                proxyClass, "getInvocationHandler", "(Ljava/lang/Object;)Ljava/lang/reflect/InvocationHandler;");
            jobject invHandler = env->CallStaticObjectMethod(proxyClass, getInvMethod, origCb);
            if (invHandler) {
                if (env->IsInstanceOf(invHandler, g_HandlerClass)) {
                    alreadyWrapped = true;
                }
                env->DeleteLocalRef(invHandler);
            }
        }
        env->DeleteLocalRef(cbCls);
    }

    if (!alreadyWrapped && origCb) {
        jobject handlerInstance = env->NewObject(g_HandlerClass, g_HandlerCtor, origCb);

        jclass winCbInterface = env->FindClass("android/view/Window$Callback");
        jclass classCls = env->FindClass("java/lang/Class");
        jmethodID getClMethod = env->GetMethodID(classCls, "getClassLoader", "()Ljava/lang/ClassLoader;");
        jobject cbLoader = env->CallObjectMethod(winCbInterface, getClMethod);

        jobjectArray interfaces = env->NewObjectArray(1, classCls, winCbInterface);
        jmethodID newProxyMethod = env->GetStaticMethodID(
            proxyClass, "newProxyInstance",
            "(Ljava/lang/ClassLoader;[Ljava/lang/Class;Ljava/lang/reflect/InvocationHandler;)Ljava/lang/Object;");

        jobject proxyCb = env->CallStaticObjectMethod(proxyClass, newProxyMethod, cbLoader, interfaces, handlerInstance);
        if (proxyCb) {
            jmethodID setCbMethod = env->GetMethodID(winClass, "setCallback", "(Landroid/view/Window$Callback;)V");
            env->CallVoidMethod(window, setCbMethod, proxyCb);
            env->DeleteLocalRef(proxyCb);
            LOGI("Window.Callback berhasil di-hook untuk input sentuhan & keyboard!");
        }

        env->DeleteLocalRef(interfaces);
        env->DeleteLocalRef(cbLoader);
        env->DeleteLocalRef(classCls);
        env->DeleteLocalRef(winCbInterface);
        env->DeleteLocalRef(handlerInstance);
    }

    if (proxyClass) env->DeleteLocalRef(proxyClass);
    if (origCb) env->DeleteLocalRef(origCb);
    env->DeleteLocalRef(winClass);
    env->DeleteLocalRef(window);
    if (env->ExceptionCheck()) env->ExceptionClear();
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

    jclass atClass = env->FindClass("android/app/ActivityThread");
    jmethodID curAppMethod = env->GetStaticMethodID(atClass, "currentApplication", "()Landroid/app/Application;");
    jobject appObj = env->CallStaticObjectMethod(atClass, curAppMethod);
    env->DeleteLocalRef(atClass);

    if (appObj) {
        jclass ctxClass = env->FindClass("android/content/Context");
        jmethodID getSysService = env->GetMethodID(ctxClass, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
        jstring serviceName = env->NewStringUTF("input_method");
        jobject immObj = env->CallObjectMethod(appObj, getSysService, serviceName);

        if (immObj) {
            jclass immClass = env->GetObjectClass(immObj);
            if (show && g_CurrentDecorView) {
                jclass viewClass = env->GetObjectClass(g_CurrentDecorView);
                jmethodID setFocusable = env->GetMethodID(viewClass, "setFocusableInTouchMode", "(Z)V");
                jmethodID reqFocus = env->GetMethodID(viewClass, "requestFocus", "()Z");
                env->CallVoidMethod(g_CurrentDecorView, setFocusable, JNI_TRUE);
                env->CallBooleanMethod(g_CurrentDecorView, reqFocus);
                env->DeleteLocalRef(viewClass);

                jmethodID showMethod = env->GetMethodID(immClass, "showSoftInput", "(Landroid/view/View;I)Z");
                jboolean ok = env->CallBooleanMethod(immObj, showMethod, g_CurrentDecorView, 2);
                if (!ok) {
                    jmethodID toggleMethod = env->GetMethodID(immClass, "toggleSoftInput", "(II)V");
                    env->CallVoidMethod(immObj, toggleMethod, 2, 0);
                }
            } else if (!show && g_CurrentDecorView) {
                jclass viewClass = env->GetObjectClass(g_CurrentDecorView);
                jmethodID getToken = env->GetMethodID(viewClass, "getWindowToken", "()Landroid/os/IBinder;");
                jobject token = env->CallObjectMethod(g_CurrentDecorView, getToken);
                if (token) {
                    jmethodID hideMethod = env->GetMethodID(immClass, "hideSoftInputFromWindow", "(Landroid/os/IBinder;I)Z");
                    env->CallBooleanMethod(immObj, hideMethod, token, 0);
                    env->DeleteLocalRef(token);
                }
                env->DeleteLocalRef(viewClass);
            }
            env->DeleteLocalRef(immClass);
            env->DeleteLocalRef(immObj);
        }
        env->DeleteLocalRef(serviceName);
        env->DeleteLocalRef(ctxClass);
        env->DeleteLocalRef(appObj);
    }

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
// 6. ANTARMUKA IMGUI: RESIZE LANGSUNG + KEYBOARD SENTUH + KEYBOARD HP
// ============================================================================
static bool g_ImGuiInitialized = false;
static bool g_ShowMenu = true;
static bool g_ShowTouchKeypad = true;
static bool g_KeyboardWasOpen = false;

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

void RenderTouchscreenKeypad() {
    ImGuiIO& io = ImGui::GetIO();
    if (!io.WantTextInput || !g_ShowTouchKeypad) return;

    ImGui::SetNextWindowPos(ImVec2(20.0f, io.DisplaySize.y - 260.0f), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(std::min(740.0f, io.DisplaySize.x - 40.0f), 0.0f), ImGuiCond_Always);

    ImGuiWindowFlags kFlags = ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoCollapse;
    if (ImGui::Begin("Keyboard Sentuh (Ketik Langsung)", &g_ShowTouchKeypad, kFlags)) {
        const char* row1 = "1234567890";
        const char* row2 = "ABCDEF.x- ";

        float btnW = (ImGui::GetContentRegionAvail().x - 9.0f * 4.0f) / 10.0f;
        float btnH = 46.0f;

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[4] = { row1[i], 0 };
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                io.AddInputCharacter(static_cast<unsigned int>(row1[i]));
            }
        }

        for (int i = 0; i < 10; ++i) {
            if (i > 0) ImGui::SameLine(0.0f, 4.0f);
            char lbl[8];
            if (row2[i] == ' ') snprintf(lbl, sizeof(lbl), "Spasi");
            else snprintf(lbl, sizeof(lbl), "%c", row2[i]);
            if (ImGui::Button(lbl, ImVec2(btnW, btnH))) {
                io.AddInputCharacter(static_cast<unsigned int>(row2[i]));
            }
        }

        float actionW = (ImGui::GetContentRegionAvail().x - 3.0f * 6.0f) / 4.0f;
        if (ImGui::Button("<- Hapus", ImVec2(actionW, btnH))) {
            io.AddKeyEvent(ImGuiKey_Backspace, true);
            io.AddKeyEvent(ImGuiKey_Backspace, false);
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

    if (io.WantTextInput != g_KeyboardWasOpen) {
        ToggleAndroidSystemKeyboard(io.WantTextInput);
        g_KeyboardWasOpen = io.WantTextInput;
    }

    ImGui::SetNextWindowPos(ImVec2(25, 25), ImGuiCond_FirstUseEver);
    ImGui::Begin("ToggleBtn", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_AlwaysAutoResize);
    if (ImGui::Button(g_ShowMenu ? "Sembunyikan" : "Buka Tool")) {
        g_ShowMenu = !g_ShowMenu;
    }
    ImGui::End();

    if (!g_ShowMenu) return;

    float maxW = std::max(320.0f, io.DisplaySize.x - 20.0f);
    float maxH = std::max(260.0f, io.DisplaySize.y - 20.0f);
    g_WinWidth = std::clamp(g_WinWidth, 320.0f, maxW);
    g_WinHeight = std::clamp(g_WinHeight, 260.0f, maxH);

    ImGui::SetNextWindowPos(ImVec2(40, 90), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowSize(ImVec2(g_WinWidth, g_WinHeight), ImGuiCond_Always);

    if (ImGui::Begin("Universal Game Inspector", &g_ShowMenu, ImGuiWindowFlags_NoResize)) {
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

        float footerReserve = 38.0f;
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
                        strncpy(g_TargetLibInput, lib.name.c_str(), sizeof(g_TargetLibInput) - 1);
                        g_StatusMsg = "Target: " + lib.name;
                    }
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }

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
// 7. HOOK EGLSWAPBUFFERS
// ============================================================================
static EGLBoolean (*orig_eglSwapBuffers)(EGLDisplay dpy, EGLSurface surface) = nullptr;
static int g_FrameCounter = 0;

EGLBoolean hook_eglSwapBuffers(EGLDisplay dpy, EGLSurface surface) {
    eglQuerySurface(dpy, surface, EGL_WIDTH, &g_ScreenWidth);
    eglQuerySurface(dpy, surface, EGL_HEIGHT, &g_ScreenHeight);

    JavaVM* vm = GetAndroidJavaVM();
    JNIEnv* env = nullptr;
    if (vm && vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        vm->AttachCurrentThread(&env, nullptr);
    }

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

        if (env) EnsureWindowCallbackHooked(env);
        g_ImGuiInitialized = true;
        LOGI("ImGui Universal siap pada layar %dx%d", g_ScreenWidth, g_ScreenHeight);
    }

    if (g_ImGuiInitialized) {
        // Pastikan Window.Callback tetap terpasang meski Activity berpindah
        if (env && (++g_FrameCounter % 60 == 0)) {
            EnsureWindowCallbackHooked(env);
        }

        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(static_cast<float>(g_ScreenWidth), static_cast<float>(g_ScreenHeight));

        DrainInputQueueToImGui();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui::NewFrame();

        g_WantCaptureMouse.store(io.WantCaptureMouse);
        g_WantTextInput.store(io.WantTextInput);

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
