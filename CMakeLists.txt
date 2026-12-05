cmake_minimum_required(VERSION 3.22.1)
project(UniversalInspector LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O2 -fvisibility=hidden -Wall")

add_compile_definitions(IMGUI_IMPL_OPENGL_ES3)

# Direktori dependensi pihak ketiga (otomatis diisi oleh GitHub Actions atau manual)
set(IMGUI_DIR "${CMAKE_SOURCE_DIR}/third_party/imgui")
set(DOBBY_DIR "${CMAKE_SOURCE_DIR}/third_party/Dobby")

if(NOT EXISTS "${IMGUI_DIR}/imgui.cpp")
    message(FATAL_ERROR "Dear ImGui tidak ditemukan di ${IMGUI_DIR}. Jalankan: git clone --depth 1 https://github.com/ocornut/imgui.git third_party/imgui")
endif()

if(NOT EXISTS "${DOBBY_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "Dobby tidak ditemukan di ${DOBBY_DIR}. Jalankan: git clone --depth 1 https://github.com/jmpews/Dobby.git third_party/Dobby")
endif()

set(DOBBY_GENERATE_SHARED OFF CACHE BOOL "" FORCE)
set(DOBBY_DEBUG OFF CACHE BOOL "" FORCE)
add_subdirectory(${DOBBY_DIR} ${CMAKE_BINARY_DIR}/dobby_build EXCLUDE_FROM_ALL)

include_directories(
    ${CMAKE_SOURCE_DIR}/src
    ${IMGUI_DIR}
    ${IMGUI_DIR}/backends
    ${DOBBY_DIR}/include
)

set(IMGUI_SOURCES
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
    ${IMGUI_DIR}/backends/imgui_impl_android.cpp
)

add_library(UniversalTool SHARED
    src/main.cpp
    ${IMGUI_SOURCES}
)

target_link_libraries(UniversalTool
    dobby
    EGL
    GLESv3
    android
    log
)
