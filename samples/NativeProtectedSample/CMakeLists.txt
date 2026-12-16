cmake_minimum_required(VERSION 3.24)

project(UmveilNativeProtectedSample LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "This sample uses the Windows CNG (BCrypt) API.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
foreach(config Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${config}" config_upper)
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${config_upper}
        "${CMAKE_BINARY_DIR}/bin/${config}")
endforeach()

add_library(UmveilProtectedSample SHARED ProtectedSample.cpp)
target_link_libraries(UmveilProtectedSample PRIVATE bcrypt)
set_target_properties(UmveilProtectedSample PROPERTIES
    OUTPUT_NAME "UmveilProtectedSample")

add_executable(ProtectedSampleHost SampleHost.cpp)

if(MSVC)
    foreach(target UmveilProtectedSample ProtectedSampleHost)
        target_compile_options(${target} PRIVATE
            /W4 /WX /GS /sdl /guard:cf /permissive-)
        target_link_options(${target} PRIVATE /guard:cf)
    endforeach()
endif()
