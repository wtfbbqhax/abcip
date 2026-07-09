#----------------------------------------------------------------
# Generated CMake target import file for configuration "Debug".
#----------------------------------------------------------------

# Commands may need to know the format version.
set(CMAKE_IMPORT_FILE_VERSION 1)

# Import target "abcip::abc" for configuration "Debug"
set_property(TARGET abcip::abc APPEND PROPERTY IMPORTED_CONFIGURATIONS DEBUG)
set_target_properties(abcip::abc PROPERTIES
  IMPORTED_LOCATION_DEBUG "${_IMPORT_PREFIX}/lib/libabc.0.dylib"
  IMPORTED_SONAME_DEBUG "@rpath/libabc.0.dylib"
  )

list(APPEND _cmake_import_check_targets abcip::abc )
list(APPEND _cmake_import_check_files_for_abcip::abc "${_IMPORT_PREFIX}/lib/libabc.0.dylib" )

# Commands beyond this point should not need to know the version.
set(CMAKE_IMPORT_FILE_VERSION)
