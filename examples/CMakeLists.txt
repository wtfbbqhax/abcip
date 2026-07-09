cmake_minimum_required(VERSION 3.16)

project(abcip_examples LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(abcip CONFIG REQUIRED)

foreach(demo
    wire_demo
    node_demo
    vi_demo
    pool_demo
    program_demo
    multi_demo
)
    add_executable(${demo} ../src/app/${demo}.cc)
    target_link_libraries(${demo} PRIVATE abcip::abc)
endforeach()
