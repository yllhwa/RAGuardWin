cmake_minimum_required(VERSION 3.24)
project(RAGuardWin LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(WINDIVERT_ROOT ${CMAKE_SOURCE_DIR}/third_party/windivert)
set(WINDIVERT_INCLUDE_DIR ${WINDIVERT_ROOT}/include)
set(WINDIVERT_LIB ${WINDIVERT_ROOT}/x64/WinDivert.lib)

add_executable(RAGuardWin WIN32 src/main.cpp)
target_include_directories(RAGuardWin PRIVATE ${WINDIVERT_INCLUDE_DIR})
target_link_libraries(RAGuardWin PRIVATE Ws2_32 Iphlpapi Shell32 ${WINDIVERT_LIB})
set_target_properties(RAGuardWin PROPERTIES
    LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
)

add_custom_command(TARGET RAGuardWin POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          ${WINDIVERT_ROOT}/x64/WinDivert.dll $<TARGET_FILE_DIR:RAGuardWin>
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
          ${WINDIVERT_ROOT}/x64/WinDivert64.sys $<TARGET_FILE_DIR:RAGuardWin>
)