// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_TELEMETRY_EVENT_H_
#define NOBEACON_TELEMETRY_TELEMETRY_EVENT_H_

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

namespace nobeacon {
namespace telemetry {

// Forward declarations
struct TelemetryEvent;

// Callback function type for telemetry events.
using TelemetryCallback = std::function<void(TelemetryEvent* event)>;

// Event type enumeration.
enum class TelemetryType {
  kCreateProcess,
  kCreateThread,
  kLoadImage,
  kCpuSampling,
  kAllocVm,
  kAllocExecVm,    // EtwTi source only
  kProtectExecVm,  // EtwTi source only
  kMapExecView,    // EtwTi source only
  kConnectTcp4,
  kQueryDns,
  kMax
};

// Base telemetry event structure.
struct TelemetryEvent {
  TelemetryType type;
  std::chrono::milliseconds timestamp;
  uint32_t source_process_id;
  uint32_t source_thread_id;
  bool is_dc_start;  // True if this is a DC_START (data collection start) event
  uint64_t call_stack[10];
};

// Process creation event.
struct CreateProcessEvent : public TelemetryEvent {
  uint32_t target_process_id;
  std::wstring process_name;  // Extracted from file_path
  std::wstring file_path;
  std::wstring command_line;
};

// Thread creation event.
struct CreateThreadEvent : public TelemetryEvent {
  uint32_t target_process_id;
  uint32_t target_thread_id;
  uint64_t start_address;
};

// Image load event.
struct LoadImageEvent : public TelemetryEvent {
  uint64_t image_base;
  uint64_t image_size;
  std::wstring image_name;  // Extracted from file_path
  std::wstring file_path;
};

// CPU sampling event.
struct CpuSamplingEvent : public TelemetryEvent {
  uint64_t ip;
  uint16_t count;
};

// Virtual memory allocation event.
struct AllocVmEvent : public TelemetryEvent {
  uint32_t target_process_id;
  uint64_t address;
  uint64_t size;
  bool is_exec;
};

// Executable virtual memory allocation event.
struct AllocExecVmEvent : public TelemetryEvent {
  uint32_t target_process_id;
  uint64_t address;
  uint64_t size;
};

// Executable virtual memory protection event.
struct ProtectExecVmEvent : public TelemetryEvent {
  uint32_t target_process_id;
  uint64_t address;
  uint64_t size;
};

// Executable view mapping event.
struct MapExecViewEvent : public TelemetryEvent {
  uint32_t target_process_id;
  uint64_t address;
  uint64_t size;
};

// TCP IPv4 connection event.
struct ConnectTcp4Event : public TelemetryEvent {
  uint32_t source_ip;
  uint16_t source_port;
  uint32_t destination_ip;
  uint16_t destination_port;
};

// DNS query event.
struct QueryDnsEvent : public TelemetryEvent {
  std::wstring domain_name;
  uint32_t ipv4_results[8];
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_TELEMETRY_EVENT_H_
