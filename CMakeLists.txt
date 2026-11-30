cmake_minimum_required(VERSION 3.16)

project(telnet LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W3)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

add_library(telnet_util STATIC src/bytebuf.c)
target_include_directories(telnet_util PUBLIC src)

add_library(telnet_proto STATIC src/telnet.c)
target_include_directories(telnet_proto PUBLIC src)
target_link_libraries(telnet_proto PUBLIC telnet_util)

add_library(telnet_utf8 STATIC src/utf8.c)
target_include_directories(telnet_utf8 PUBLIC src)

add_library(telnet_special STATIC src/special.c)
target_include_directories(telnet_special PUBLIC src)
target_link_libraries(telnet_special PUBLIC telnet_util)

if(WIN32)
    add_library(telnet_port STATIC src/port_win32.c)
else()
    add_library(telnet_port STATIC src/port_posix.c)
endif()
target_include_directories(telnet_port PUBLIC src)

if(WIN32)
    # Schannel is part of Windows; no third-party dependency is needed.
    add_library(telnet_tls STATIC src/tls_win32.c)
    target_link_libraries(telnet_tls PUBLIC telnet_port secur32)
else()
    find_package(OpenSSL REQUIRED)
    add_library(telnet_tls STATIC src/tls_posix.c)
    target_include_directories(telnet_tls PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(telnet_tls PUBLIC telnet_port OpenSSL::SSL OpenSSL::Crypto)
endif()
target_include_directories(telnet_tls PUBLIC src)

add_executable(telnet src/main.c)
target_link_libraries(telnet PRIVATE telnet_proto telnet_port telnet_tls telnet_utf8 telnet_special)

if(WIN32)
    set(TELNET_RESOURCE_FILE "${CMAKE_CURRENT_BINARY_DIR}/telnet.rc")
    configure_file(src/telnet.rc.in "${TELNET_RESOURCE_FILE}" @ONLY)
    target_sources(telnet PRIVATE "${TELNET_RESOURCE_FILE}")
    target_link_libraries(telnet PRIVATE ws2_32)
endif()

enable_testing()
add_executable(test_telnet tests/test_telnet.c)
target_link_libraries(test_telnet PRIVATE telnet_proto)
add_test(NAME telnet_protocol COMMAND test_telnet)

add_executable(test_utf8 tests/test_utf8.c)
target_link_libraries(test_utf8 PRIVATE telnet_utf8)
add_test(NAME telnet_utf8 COMMAND test_utf8)

add_executable(test_special tests/test_special.c)
target_link_libraries(test_special PRIVATE telnet_special)
add_test(NAME telnet_special COMMAND test_special)
