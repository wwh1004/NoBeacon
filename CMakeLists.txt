cmake_minimum_required(VERSION 3.15)
project(NoBeacon LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Collect source files
# Recursively collect all source and header files under src (including subdirectories)
# CONFIGURE_DEPENDS makes CMake re-evaluate the glob when files are added/removed
file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/src/*.cc"
    "${CMAKE_SOURCE_DIR}/src/*.cxx"
    "${CMAKE_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_SOURCE_DIR}/src/*.c"
)
file(GLOB_RECURSE HEADERS CONFIGURE_DEPENDS
    "${CMAKE_SOURCE_DIR}/src/*.h"
    "${CMAKE_SOURCE_DIR}/src/*.hpp"
)

add_executable(NoBeacon ${SOURCES} ${HEADERS})

# Include project headers
target_include_directories(NoBeacon PRIVATE ${CMAKE_SOURCE_DIR})

target_compile_definitions(NoBeacon PRIVATE UNICODE _UNICODE)

if(MSVC)
    target_link_options(NoBeacon PRIVATE /MANIFESTUAC:level='requireAdministrator')
    set_property(TARGET NoBeacon PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
