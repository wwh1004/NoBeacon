cmake_minimum_required(VERSION 3.15)
project(NoBeacon LANGUAGES CXX)

# C++ standard
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# MSVC runtime library configuration
# Debug: MDd (Dynamic Debug)
# Release: MT (Static Release)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:DebugDLL>")
  # Disable RTTI globally (remove default /GR flag)
  string(REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /GR-")
endif()

# Add spdlog as subdirectory
add_subdirectory(spdlog EXCLUDE_FROM_ALL)

# Source files
set(NOBEACON_SOURCES
  src/main.cc
  # Detection
  src/detection/callstack_detector.cc
  src/detection/detection_service.cc
  src/detection/detector.cc
  src/detection/execvm_detector.cc
  src/detection/memory_pe_detector.cc
  src/detection/network_traffic_detector.cc
  # Process
  src/process/process_service.cc
  src/process/trace_graph.cc
  # Telemetry
  src/telemetry/dns_client_source.cc
  src/telemetry/etwti_source.cc
  src/telemetry/image_load_source.cc
  src/telemetry/network_tcpip_source.cc
  src/telemetry/pagefault_source.cc
  src/telemetry/process_source.cc
  src/telemetry/profile_source.cc
  src/telemetry/telemetry_service.cc
  src/telemetry/telemetry_source.cc
  src/telemetry/telemetry_statistics.cc
  src/telemetry/thread_source.cc
  src/telemetry/etw/etw_session.cc
  # Utilities
  src/util/entropy.cc
  src/util/logger.cc
  src/util/process_utils.cc
  src/util/string_utils.cc
  src/util/time_utils.cc
)

set(NOBEACON_HEADERS
  # Detection
  src/detection/callstack_detector.h
  src/detection/detection_reason.h
  src/detection/detection_service.h
  src/detection/detector.h
  src/detection/execvm_detector.h
  src/detection/memory_pe_detector.h
  src/detection/network_traffic_detector.h
  # Process
  src/process/process_service.h
  src/process/process_state.h
  src/process/trace_graph.h
  # Telemetry
  src/telemetry/dns_client_source.h
  src/telemetry/etwti_source.h
  src/telemetry/image_load_source.h
  src/telemetry/network_tcpip_source.h
  src/telemetry/pagefault_source.h
  src/telemetry/process_source.h
  src/telemetry/profile_source.h
  src/telemetry/telemetry_event.h
  src/telemetry/telemetry_service.h
  src/telemetry/telemetry_source.h
  src/telemetry/telemetry_statistics.h
  src/telemetry/thread_source.h
  src/telemetry/etw/etw_session.h
  src/telemetry/etw/etw_source.h
  # Utilities
  src/util/callback_list.h
  src/util/delayed_blocking_queue.h
  src/util/entropy.h
  src/util/logger.h
  src/util/process_utils.h
  src/util/string_utils.h
  src/util/time_utils.h
  src/util/windows.h
)

# NoBeacon executable
add_executable(NoBeacon
  ${NOBEACON_SOURCES}
  ${NOBEACON_HEADERS}
)

# Include directories
target_include_directories(NoBeacon PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/krabsetw
)

# Compile definitions
target_compile_definitions(NoBeacon PRIVATE
  UNICODE
  _UNICODE
)

# Link libraries
target_link_libraries(NoBeacon PRIVATE
  spdlog::spdlog_header_only
  ws2_32  # Winsock 2 for inet_addr
)

# MSVC specific settings
if(MSVC)
  # Warning level and optimizations (for non-Debug builds)
  target_compile_options(NoBeacon PRIVATE
    /W4
    $<$<NOT:$<CONFIG:Debug>>:/GL>       # Whole program optimization
  )

  # Require administrator privilege
  target_link_options(NoBeacon PRIVATE
    /MANIFESTUAC:level='requireAdministrator'
    $<$<NOT:$<CONFIG:Debug>>:/LTCG>     # Link-time code generation
    $<$<NOT:$<CONFIG:Debug>>:/OPT:REF>  # Remove unreferenced code
    $<$<NOT:$<CONFIG:Debug>>:/OPT:ICF>  # Identical COMDAT folding
  )
endif()
