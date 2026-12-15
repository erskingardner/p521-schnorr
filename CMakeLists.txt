cmake_minimum_required(VERSION 3.16)
project(p521_schnorr VERSION 0.3.0 LANGUAGES C)
include(GNUInstallDirs)

# The public header also works without CMake. Never package a stale version.
set(P521_HEADER "${CMAKE_CURRENT_SOURCE_DIR}/include/p521_schnorr.h")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${P521_HEADER}")
file(STRINGS "${P521_HEADER}" P521_VERSION_LINE REGEX "^#define P521_SCHNORR_VERSION ")
if(NOT P521_VERSION_LINE STREQUAL "#define P521_SCHNORR_VERSION \"${PROJECT_VERSION}\"")
    message(FATAL_ERROR "p521_schnorr.h and CMake project versions differ")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(P521_BUILD_TESTS "Build unit and protocol tests" ON)
option(P521_ENABLE_SANITIZERS "Enable ASan and UBSan on test builds" OFF)
option(P521_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(P521_BUILD_CTIME_TEST "Build Valgrind constant-time test (requires valgrind/memcheck.h)" OFF)

# Zero external dependencies on POSIX; link Windows CNG (bcrypt) only on Win32.
add_library(p521_platform_dep INTERFACE)
if(WIN32)
    target_link_libraries(p521_platform_dep INTERFACE bcrypt)
endif()

set(P521_SOURCES
    src/backend.c
    src/scalar.c
    src/hash.c
    src/schnorr.c
    src/tweak.c
    src/musig2.c
    src/frost.c
    src/bip32.c
)

add_library(p521_schnorr STATIC ${P521_SOURCES})
set_target_properties(p521_schnorr PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    PUBLIC_HEADER "${P521_HEADER}"
)
target_include_directories(p521_schnorr
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p521_schnorr PRIVATE p521_platform_dep)
install(TARGETS p521_schnorr
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    PUBLIC_HEADER DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

set(P521_WARN_AND_HARDEN_FLAGS
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes
    -Wvla -Wformat=2 -fno-strict-overflow -fstack-protector-strong
)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(p521_schnorr PRIVATE
        ${P521_WARN_AND_HARDEN_FLAGS}
        -Wno-unused-parameter
    )
    if(P521_ENABLE_SANITIZERS)
        target_compile_options(p521_schnorr PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(p521_schnorr PUBLIC -fsanitize=address,undefined)
    endif()
endif()

if(P521_BUILD_TESTS)
    enable_testing()
    find_package(Threads QUIET)

    # Compile internal test objects with P521_INTERNAL_TESTING=1 so shipped
    # libp521_schnorr.a never exports deterministic nonce-gen test hooks.
    add_library(p521_schnorr_test_objs OBJECT ${P521_SOURCES})
    target_include_directories(p521_schnorr_test_objs PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(p521_schnorr_test_objs PRIVATE P521_INTERNAL_TESTING=1)
    target_link_libraries(p521_schnorr_test_objs PRIVATE p521_platform_dep)

    add_executable(test_p521_schnorr tests/test_all.c $<TARGET_OBJECTS:p521_schnorr_test_objs>)
    target_include_directories(test_p521_schnorr PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(test_p521_schnorr PRIVATE P521_INTERNAL_TESTING=1)
    target_link_libraries(test_p521_schnorr PRIVATE p521_platform_dep)
    if(Threads_FOUND)
        target_link_libraries(test_p521_schnorr PRIVATE Threads::Threads)
        target_compile_definitions(test_p521_schnorr PRIVATE P521_HAVE_THREADS=1)
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(p521_schnorr_test_objs PRIVATE
            ${P521_WARN_AND_HARDEN_FLAGS}
            -Wno-unused-parameter
        )
        target_compile_options(test_p521_schnorr PRIVATE ${P521_WARN_AND_HARDEN_FLAGS})
        if(P521_ENABLE_SANITIZERS)
            target_compile_options(p521_schnorr_test_objs PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_compile_options(test_p521_schnorr PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(test_p521_schnorr PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
    add_test(NAME p521_schnorr_unit COMMAND test_p521_schnorr)

    # Exercise the shipped archive separately from the deterministic test objects.
    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_executable(p521_archive_vectors tests/archive_vectors.c)
        target_include_directories(p521_archive_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        target_link_libraries(p521_archive_vectors PRIVATE p521_schnorr)
        if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
            target_compile_options(p521_archive_vectors PRIVATE ${P521_WARN_AND_HARDEN_FLAGS})
        endif()
        add_test(NAME p521_archive_crosscheck
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/verification/check_archive.py"
                    $<TARGET_FILE:p521_archive_vectors>)
    else()
        message(STATUS "Python 3.10+ unavailable, skipping archive cross-check")
    endif()
endif()

if(P521_BUILD_FUZZERS)
    add_executable(fuzz_p521_verify tests/fuzz_verify.c ${P521_SOURCES})
    target_include_directories(fuzz_p521_verify PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(fuzz_p521_verify PRIVATE p521_platform_dep)
    target_compile_options(fuzz_p521_verify PRIVATE
        ${P521_WARN_AND_HARDEN_FLAGS}
        -Wno-unused-parameter
        -fsanitize=fuzzer
        -fno-omit-frame-pointer
    )
    target_link_options(fuzz_p521_verify PRIVATE -fsanitize=fuzzer)
    if(P521_ENABLE_SANITIZERS)
        target_compile_options(fuzz_p521_verify PRIVATE -fsanitize=address,undefined)
        target_link_options(fuzz_p521_verify PRIVATE -fsanitize=address,undefined)
    endif()
endif()

if(P521_BUILD_CTIME_TEST)
    add_executable(valgrind_ctime_p521 tests/valgrind_ctime.c ${P521_SOURCES})
    target_include_directories(valgrind_ctime_p521 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(valgrind_ctime_p521 PRIVATE P521_VALGRIND_CTIME=1)
    target_link_libraries(valgrind_ctime_p521 PRIVATE p521_platform_dep)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(valgrind_ctime_p521 PRIVATE
            ${P521_WARN_AND_HARDEN_FLAGS}
            -Wno-unused-parameter
        )
    endif()
endif()
