# CMake generated Testfile for 
# Source directory: /Users/viroemer/co/wtfbbqhax/abcip
# Build directory: /Users/viroemer/co/wtfbbqhax/abcip/build
# 
# This file includes the relevant testing commands required for 
# testing this directory and lists subdirectories to be tested as well.
add_test(check "/opt/homebrew/bin/cmake" "-E" "env" "ABCIP=/Users/viroemer/co/wtfbbqhax/abcip/build/abcip" "/bin/bash" "check.sh")
set_tests_properties(check PROPERTIES  WORKING_DIRECTORY "/Users/viroemer/co/wtfbbqhax/abcip/test" _BACKTRACE_TRIPLES "/Users/viroemer/co/wtfbbqhax/abcip/CMakeLists.txt;312;add_test;/Users/viroemer/co/wtfbbqhax/abcip/CMakeLists.txt;0;")
