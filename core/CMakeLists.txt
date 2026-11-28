cmake_minimum_required(VERSION 3.16)
project(drobo_esa LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

add_library(drobo_esa STATIC src/esa.cpp)
target_include_directories(drobo_esa PUBLIC include)

enable_testing()
add_executable(test_esa test/test_esa.cpp)
target_link_libraries(test_esa PRIVATE drobo_esa)
add_test(NAME esa_conformance COMMAND test_esa)
