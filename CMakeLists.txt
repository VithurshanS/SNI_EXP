cmake_minimum_required(VERSION 3.20)
project(sni_visibility_experiment LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL 3.5 REQUIRED)
find_package(Threads REQUIRED)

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

add_executable(sni_client
    src/client/main.cpp
    src/client/frag_bio.cpp
)
target_link_libraries(sni_client PRIVATE common)
target_compile_options(sni_client PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(test_common
    tests/test_common.cpp
)
target_link_libraries(test_common PRIVATE common)
target_compile_options(test_common PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME test_common COMMAND test_common)
