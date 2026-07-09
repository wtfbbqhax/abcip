cmake_minimum_required(VERSION 3.16)

project(abcip_examples LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(abcip CONFIG REQUIRED)

add_executable(wire_demo ../src/app/wire_demo.cc)
target_link_libraries(wire_demo PRIVATE abcip::abc)

add_executable(node_demo ../src/app/node_demo.cc)
target_link_libraries(node_demo PRIVATE abcip::abc)
