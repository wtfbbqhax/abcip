cmake_minimum_required(VERSION 3.16)

execute_process(
    COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/build-aux/git-version-gen" .tarball-version
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    OUTPUT_VARIABLE ABCIP_VERSION
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT ABCIP_VERSION)
    set(ABCIP_VERSION "UNKNOWN")
endif()

project(abcip
    VERSION 0.0.0
    DESCRIPTION "A simple packet crafting tool"
    LANGUAGES CXX
)
set(PROJECT_VERSION "${ABCIP_VERSION}")

include(CheckCXXSymbolExists)
include(CheckIncludeFileCXX)
include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

option(ENABLE_ADDRESS_SANITIZER "Enable address sanitizer support" OFF)
option(ENABLE_DAQ "Build the abcip DAQ module when LibDAQ headers are available" ON)
set(LIBDAQ_INCLUDE_DIR "" CACHE PATH "Path to LibDAQ headers")

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

check_include_file_cxx("arpa/inet.h" HAVE_ARPA_INET_H)
check_include_file_cxx("netinet/in.h" HAVE_NETINET_IN_H)
check_cxx_symbol_exists(gettimeofday "sys/time.h" HAVE_GETTIMEOFDAY)
check_cxx_symbol_exists(memset "cstring" HAVE_MEMSET)
check_cxx_symbol_exists(strcasecmp "strings.h" HAVE_STRCASECMP)
check_cxx_symbol_exists(strncasecmp "strings.h" HAVE_STRNCASECMP)
check_cxx_symbol_exists(strtol "cstdlib" HAVE_STRTOL)

find_path(PCAP_INCLUDE_DIR pcap.h)
find_library(PCAP_LIBRARY NAMES pcap)
if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
    message(FATAL_ERROR "Missing libpcap >= 1.0.0")
endif()
add_library(Pcap::Pcap UNKNOWN IMPORTED)
set_target_properties(Pcap::Pcap PROPERTIES
    IMPORTED_LOCATION "${PCAP_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${PCAP_INCLUDE_DIR}"
)

if(LIBDAQ_INCLUDE_DIR)
    find_path(DAQ_INCLUDE_DIR daq_module_api.h PATHS "${LIBDAQ_INCLUDE_DIR}" NO_DEFAULT_PATH)
else()
    find_path(DAQ_INCLUDE_DIR daq_module_api.h)
endif()
if(ENABLE_DAQ AND DAQ_INCLUDE_DIR)
    set(BUILD_DAQ ON)
else()
    set(BUILD_DAQ OFF)
    if(ENABLE_DAQ)
        message(STATUS "LibDAQ headers not found; DAQ module disabled")
    endif()
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/config.h"
)

add_library(abcip_warnings INTERFACE)
target_compile_options(abcip_warnings INTERFACE
    -Wall -Wextra -Wformat -Wformat-security -pedantic
)
if(ENABLE_ADDRESS_SANITIZER)
    target_compile_options(abcip_warnings INTERFACE -fsanitize=address -fno-omit-frame-pointer)
    target_link_options(abcip_warnings INTERFACE -fsanitize=address)
endif()

set(PROTO_HEADERS
    src/protos/arp.h
    src/protos/eth.h
    src/protos/frag6.h
    src/protos/gre.h
    src/protos/icmp4.h
    src/protos/icmp6.h
    src/protos/ip4.h
    src/protos/ip6.h
    src/protos/modbus.h
    src/protos/mpls.h
    src/protos/opt6.h
    src/protos/phy.h
    src/protos/pimp.h
    src/protos/ppp.h
    src/protos/pppoe.h
    src/protos/protocol.h
    src/protos/prototool.h
    src/protos/raw.h
    src/protos/rte6.h
    src/protos/tcp.h
    src/protos/tcp_receiver.h
    src/protos/udp.h
    src/protos/vlan.h
)
set(PROTOTOOL_INC "${CMAKE_CURRENT_BINARY_DIR}/src/protos/prototool-inc.h")
set(PROTOTOOL_NEW "${CMAKE_CURRENT_BINARY_DIR}/src/protos/prototool-new.h")
add_custom_command(
    OUTPUT "${PROTOTOOL_INC}" "${PROTOTOOL_NEW}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/src/protos"
    COMMAND /bin/sh -c "grep -h -A 2 '__PROTOTOOL_TAG__' '${CMAKE_CURRENT_SOURCE_DIR}'/src/protos/*.h | sort -u | grep include | grep -iv xyz > '${PROTOTOOL_INC}'"
    COMMAND /bin/sh -c "grep -h -A 2 '__PROTOTOOL_TAG__' '${CMAKE_CURRENT_SOURCE_DIR}'/src/protos/*.h | sort -u | grep PROTOTOOL_NEW | grep -iv xyz > '${PROTOTOOL_NEW}'"
    DEPENDS ${PROTO_HEADERS}
    VERBATIM
)
add_custom_target(generate_prototool_headers
    DEPENDS "${PROTOTOOL_INC}" "${PROTOTOOL_NEW}"
)

add_library(abc_proto_obj OBJECT
    src/protos/arp.cc
    src/protos/eth.cc
    src/protos/frag6.cc
    src/protos/gre.cc
    src/protos/icmp4.cc
    src/protos/icmp6.cc
    src/protos/ip4.cc
    src/protos/ip6.cc
    src/protos/modbus.cc
    src/protos/mpls.cc
    src/protos/opt6.cc
    src/protos/phy.cc
    src/protos/pimp.cc
    src/protos/ppp.cc
    src/protos/pppoe.cc
    src/protos/protocol.cc
    src/protos/prototool.cc
    src/protos/raw.cc
    src/protos/rte6.cc
    src/protos/tcp.cc
    src/protos/tcp_receiver.cc
    src/protos/udp.cc
    src/protos/vlan.cc
    ${PROTO_HEADERS}
    "${PROTOTOOL_INC}"
    "${PROTOTOOL_NEW}"
)
add_dependencies(abc_proto_obj generate_prototool_headers)
target_compile_definitions(abc_proto_obj PRIVATE HAVE_CONFIG_H)
target_include_directories(abc_proto_obj PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${CMAKE_CURRENT_BINARY_DIR}/src/protos"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/common"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/protos"
)
target_link_libraries(abc_proto_obj PRIVATE abcip_warnings)

add_library(abc_common_obj OBJECT
    src/common/abc_io.cc
    src/common/abc_io.h
    src/common/abc_ip.cc
    src/common/abc_ip.h
    src/common/attribute.cc
    src/common/attribute.h
    src/common/cake.cc
    src/common/cake.h
    src/common/client_pool.cc
    src/common/client_pool.h
    src/common/cmd_parser.cc
    src/common/cmd_parser.h
    src/common/command.h
    src/common/data.cc
    src/common/data.h
    src/common/data_parser.cc
    src/common/data_parser.h
    src/common/dumb_user.cc
    src/common/dumb_user.h
    src/common/endpoint_node.cc
    src/common/endpoint_node.h
    src/common/field.cc
    src/common/field.h
    src/common/flow_program.cc
    src/common/flow_program.h
    src/common/mbuf_policy.h
    src/common/net_endpoint.cc
    src/common/net_endpoint.h
    src/common/packet.h
    src/common/parser.h
    src/common/pile.cc
    src/common/pile.h
    src/common/pseudo_hdr.cc
    src/common/pseudo_hdr.h
    src/common/reader.h
    src/common/status.cc
    src/common/status.h
    src/common/stream_reader.cc
    src/common/stream_reader.h
    src/common/user.cc
    src/common/user.h
    src/common/virtual_interface.cc
    src/common/virtual_interface.h
    src/common/writer.h
)
target_compile_definitions(abc_common_obj PRIVATE HAVE_CONFIG_H)
target_include_directories(abc_common_obj PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/common"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/protos"
)
target_link_libraries(abc_common_obj PRIVATE abcip_warnings)

add_library(abc SHARED
    $<TARGET_OBJECTS:abc_proto_obj>
    $<TARGET_OBJECTS:abc_common_obj>
)
add_library(abc_static STATIC
    $<TARGET_OBJECTS:abc_proto_obj>
    $<TARGET_OBJECTS:abc_common_obj>
)
add_library(abcip::abc ALIAS abc)
add_library(abcip::abc_static ALIAS abc_static)
set_target_properties(abc PROPERTIES
    OUTPUT_NAME abc
    SOVERSION 0
)
set_target_properties(abc_static PROPERTIES
    OUTPUT_NAME abc
)
foreach(target abc abc_static)
    target_include_directories(${target}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/common>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/abcip>
        PRIVATE
            "${CMAKE_CURRENT_BINARY_DIR}"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/protos"
    )
endforeach()
if(ENABLE_ADDRESS_SANITIZER)
    target_link_options(abc PRIVATE -fsanitize=address)
    target_link_options(abc_static INTERFACE -fsanitize=address)
endif()

add_executable(abcip
    src/app/main.cc
    src/app/pcap_writer.cc
    src/app/pcap_writer.h
)
target_compile_definitions(abcip PRIVATE HAVE_CONFIG_H)
target_include_directories(abcip PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/protos"
)
target_link_libraries(abcip PRIVATE abc Pcap::Pcap)

function(add_abcip_demo name)
    add_executable(${name} src/app/${name}.cc)
    target_compile_definitions(${name} PRIVATE HAVE_CONFIG_H)
    target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(${name} PRIVATE abc)
endfunction()

add_abcip_demo(wire_demo)
add_abcip_demo(node_demo)
add_abcip_demo(vi_demo)
add_abcip_demo(pool_demo)
add_abcip_demo(program_demo)
add_abcip_demo(multi_demo)
add_abcip_demo(timeline_demo)

if(BUILD_DAQ)
    add_library(daq_abc MODULE
        src/daq/abc_daq.cc
        src/daq/abc_daq.h
        src/daq/base_daq.cc
        src/daq/base_daq.h
        src/daq/daq_lib.cc
        src/daq/daq_lib.h
        src/daq/daq_writer.cc
        src/daq/daq_writer.h
        src/daq/abc_daq_ioctl.h
    )
    target_compile_definitions(daq_abc PRIVATE HAVE_CONFIG_H)
    target_include_directories(daq_abc PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}"
        "${DAQ_INCLUDE_DIR}"
    )
    target_link_libraries(daq_abc PRIVATE abc)
    set_target_properties(daq_abc PROPERTIES
        PREFIX ""
        OUTPUT_NAME "daq_abc"
    )
    install(TARGETS daq_abc LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/abcip")
endif()

install(TARGETS abc abc_static
    EXPORT abcipTargets
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(TARGETS
    abcip
    wire_demo
    node_demo
    vi_demo
    pool_demo
    program_demo
    multi_demo
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES
    src/common/client_pool.h
    src/common/endpoint_node.h
    src/common/flow_program.h
    src/common/mbuf_policy.h
    src/common/net_endpoint.h
    src/common/virtual_interface.h
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/abcip"
)

install(EXPORT abcipTargets
    FILE abcipTargets.cmake
    NAMESPACE abcip::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/abcip"
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/abcipConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/abcipConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/abcip"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/abcipConfigVersion.cmake"
    VERSION "${CMAKE_PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/abcipConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/abcipConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/abcip"
)

enable_testing()
find_program(BASH_EXECUTABLE bash)
find_program(TCPDUMP_EXECUTABLE tcpdump)
if(BASH_EXECUTABLE AND TCPDUMP_EXECUTABLE)
    add_test(
        NAME check
        COMMAND "${CMAKE_COMMAND}" -E env "ABCIP=$<TARGET_FILE:abcip>" "${BASH_EXECUTABLE}" check.sh
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/test"
    )
else()
    message(STATUS "bash or tcpdump not found; test/check.sh will not be registered")
endif()
