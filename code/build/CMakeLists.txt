# cmake --preset default && cmake --build --preset default
cmake_minimum_required(VERSION 3.25)
project(greet VERSION 1.0.0 LANGUAGES C)

option(GREET_SHARED "Build libgreet as a shared library" OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(GREET_SHARED)
  add_library(greet SHARED src/greet.c)
else()
  add_library(greet STATIC src/greet.c)
endif()
target_include_directories(greet PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_compile_definitions(greet PRIVATE GREET_VERSION="${PROJECT_VERSION}")

add_executable(greet_cli src/main.c)
set_target_properties(greet_cli PROPERTIES OUTPUT_NAME greet)
target_link_libraries(greet_cli PRIVATE greet)

include(CTest)
add_test(NAME greet_runs COMMAND greet_cli cmake)
set_tests_properties(greet_runs PROPERTIES PASS_REGULAR_EXPRESSION "hello, cmake")

install(TARGETS greet greet_cli)
