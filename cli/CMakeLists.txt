cmake_minimum_required(VERSION 3.20)
project(memscan_cli LANGUAGES CXX)

set(MEMSCAN_CLI_SOURCES
    src/main.cpp
)
if (WIN32)
    list(APPEND MEMSCAN_CLI_SOURCES ../assets/nce_app.rc)
endif()

add_executable(memscan_cli ${MEMSCAN_CLI_SOURCES})

target_link_libraries(memscan_cli PRIVATE engine)

