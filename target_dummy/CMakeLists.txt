cmake_minimum_required(VERSION 3.20)
project(target_dummy LANGUAGES CXX)

set(TARGET_DUMMY_SOURCES src/main.cpp)
if (WIN32)
    list(APPEND TARGET_DUMMY_SOURCES ../assets/nce_app.rc)
endif()

add_executable(target_dummy ${TARGET_DUMMY_SOURCES})

if (WIN32)
    target_link_libraries(target_dummy PRIVATE)
endif()

