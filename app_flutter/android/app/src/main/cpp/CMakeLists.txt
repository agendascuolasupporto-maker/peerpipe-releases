cmake_minimum_required(VERSION 3.22.1)
project("p2pvault_jni" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(
    p2pvault_jni
    SHARED
    p2pvault_jni.cpp
)

target_compile_options(
    p2pvault_jni
    PRIVATE
    -fvisibility=hidden
    -Wall
    -Wextra
    -Werror
)

# Android 15+ 16 KB page-size alignment compliance.
target_link_options(
    p2pvault_jni
    PRIVATE
    "-Wl,-z,max-page-size=16384"
)

target_link_libraries(
    p2pvault_jni
    dl
)
