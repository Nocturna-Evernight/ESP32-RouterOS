cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS
    "${CMAKE_SOURCE_DIR}/external/microlink/components/microlink"
    "${CMAKE_SOURCE_DIR}/external/microlink/components/microlink/components/wireguard_lwip"
)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32s3_wrt_router)
