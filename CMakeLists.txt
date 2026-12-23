cmake_minimum_required(VERSION 3.19)

file(READ "${CMAKE_SOURCE_DIR}/VERSION" VER_RAW)
string(STRIP ${VER_RAW} HYPRTAVERN_VERSION)

add_compile_definitions(HYPRTAVERN_VERSION="${HYPRTAVERN_VERSION}")

project(
  hyprtavern
  VERSION ${HYPRTAVERN_VERSION}
  DESCRIPTION "A modern, simple and consistent session bus for IPC discovery.")

include(CTest)
include(GNUInstallDirs)

# also required by hyprtavern-client.pc
set(HYPRUTILS_MIN_VERSION 0.10.4)
set(HYPRWIRE_MIN_VERSION 0.3.1)

find_package(PkgConfig REQUIRED)
pkg_check_modules(
  deps
  REQUIRED
  IMPORTED_TARGET
  hyprutils>=${HYPRUTILS_MIN_VERSION}
  hyprwire>=${HYPRWIRE_MIN_VERSION}
  hyprwire-protocols
)

find_package(glaze CONFIG QUIET)
if (NOT glaze_FOUND)
    set(GLAZE_VERSION v6.1.0)
    message(STATUS "glaze dependency not found, retrieving ${GLAZE_VERSION} with FetchContent")
    include(FetchContent)
    FetchContent_Declare(
        glaze
        GIT_REPOSITORY https://github.com/stephenberry/glaze.git
        GIT_TAG ${GLAZE_VERSION}
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(glaze)
endif()

set(CMAKE_CXX_STANDARD 23)
add_compile_options(
  -Wall
  -Wextra
  -Wno-unused-parameter
  -Wno-unused-value
  -Wno-missing-field-initializers
  -Wpedantic)
set(CMAKE_EXPORT_COMPILE_COMMANDS TRUE)

if(CMAKE_BUILD_TYPE MATCHES Debug OR CMAKE_BUILD_TYPE MATCHES DEBUG)
  message(STATUS "Configuring hyprtavern in Debug")
  add_compile_definitions(HYPRTAVERN_DEBUG)
  set(BUILD_TESTING ON)
else()
  add_compile_options(-O3)
  message(STATUS "Configuring hyprtavern in Release")
  set(BUILD_TESTING OFF)
endif()

include(cmake/Protocols.cmake)

# shared between the tavern, barmaids and tools
file(GLOB COMMON_SRCFILES CONFIGURE_DEPENDS "common/*.cpp")
add_library(hyprtavern_common STATIC ${COMMON_SRCFILES})
target_include_directories(hyprtavern_common PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(hyprtavern_common PUBLIC PkgConfig::deps)

# linked into the shared client library, which must not export it
set_target_properties(
  hyprtavern_common
  PROPERTIES POSITION_INDEPENDENT_CODE ON
             CXX_VISIBILITY_PRESET hidden
             VISIBILITY_INLINES_HIDDEN ON)

# the tavern, as a library so tests can link it
file(GLOB_RECURSE SRCFILES CONFIGURE_DEPENDS "src/*.cpp")
list(REMOVE_ITEM SRCFILES "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")
add_library(hyprtavern_lib STATIC ${SRCFILES})
target_link_libraries(hyprtavern_lib PUBLIC hyprtavern_common glaze::glaze)

hyprwire_protocol(hyprtavern_lib hp_hyprtavern_core_v1 SERVER)
hyprwire_protocol(hyprtavern_lib hp_hyprtavern_barmaid_v1 CLIENT)
hyprwire_protocol(hyprtavern_lib hp_hyprtavern_kv_store_v1 CLIENT)
hyprwire_protocol(hyprtavern_lib hp_hyprtavern_permission_authentication_v1 CLIENT)

add_executable(hyprtavern src/main.cpp)
target_link_libraries(hyprtavern hyprtavern_lib)

add_subdirectory(client)
add_subdirectory(barmaids)
add_subdirectory(tools/hyprtavern-spy)
add_subdirectory(tools/hyprtavern-env)

if(BUILD_TESTING)
  message(STATUS "building tests is enabled")

  find_package(GTest CONFIG REQUIRED)
  include(GoogleTest)
  file(GLOB_RECURSE TESTFILES CONFIGURE_DEPENDS "tests/*.cpp")
  add_executable(hyprtavern_tests ${TESTFILES})
  target_include_directories(hyprtavern_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
  target_link_libraries(hyprtavern_tests PRIVATE hyprtavern_lib hyprtavern_kv_store hyprtavern_pd_core hyprtavern-client GTest::gtest_main)
  gtest_discover_tests(hyprtavern_tests)
else()
  message(STATUS "building tests is disabled")
endif()

install(TARGETS hyprtavern)
