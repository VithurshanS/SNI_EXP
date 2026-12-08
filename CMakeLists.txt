cmake_minimum_required(VERSION 3.20)
project(sni_visibility_experiment LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

message(STATUS "Found OpenSSL ${OPENSSL_VERSION}")

add_library(common STATIC
    src/common/util.cpp
    src/common/protocol.cpp
)
target_include_directories(common PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(common PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
target_compile_options(common PRIVATE -Wall -Wextra -Wpedantic)

add_executable(sni_server
    src/server/main.cpp
)
target_link_libraries(sni_server PRIVATE common)
target_compile_options(sni_server PRIVATE -Wall -Wextra -Wpedantic)
if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.5.0")
    target_compile_definitions(sni_server PRIVATE SNI_EXP_HAS_QUIC_SERVER=1)
    message(STATUS "OpenSSL >= 3.5.0: QUIC server support ENABLED")
else()
    message(STATUS "OpenSSL < 3.5.0: QUIC server support DISABLED (TCP/TLS enabled)")
endif()

add_executable(sni_client
    src/client/main.cpp
    src/client/frag_bio.cpp
)
target_link_libraries(sni_client PRIVATE common)
target_compile_options(sni_client PRIVATE -Wall -Wextra -Wpedantic)
if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.2.0")
    target_compile_definitions(sni_client PRIVATE SNI_EXP_HAS_QUIC_CLIENT=1)
    message(STATUS "OpenSSL >= 3.2.0: QUIC client support ENABLED")
else()
    message(STATUS "OpenSSL < 3.2.0: QUIC client support DISABLED (TCP/TLS enabled)")
endif()

enable_testing()
add_executable(test_common
    tests/test_common.cpp
)
target_link_libraries(test_common PRIVATE common)
target_compile_options(test_common PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME test_common COMMAND test_common)
