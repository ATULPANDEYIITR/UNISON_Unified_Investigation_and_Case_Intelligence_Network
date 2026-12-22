cmake_minimum_required(VERSION 3.20)

project(UNISON_Unified_Investigation_and_Case_Intelligence_Network VERSION 1.1.0 LANGUAGES CXX)

add_executable(main main.cpp)
target_compile_features(main PRIVATE cxx_std_17)
target_compile_definitions(main PRIVATE UNISON_VERSION="${PROJECT_VERSION}")

include(CTest)
if(BUILD_TESTING)
    add_test(NAME native_version COMMAND main --version)
    add_test(NAME native_help COMMAND main --help)
endif()
