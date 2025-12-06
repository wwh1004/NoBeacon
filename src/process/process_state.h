#ifndef NOBEACON_PROCESS_PROCESS_STATE_H_
#define NOBEACON_PROCESS_PROCESS_STATE_H_

#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "src/detection/detection_reason.h"

namespace nobeacon {
namespace process {

// Forward declarations
struct ProcessState;
struct MemoryInfo;

// Unique identifier for nodes in the threat graph
using NodeId = uint64_t;

struct MemoryRegion {
  uint64_t start;
  uint64_t end;
};

enum ExecVmDetectResults : uint8_t {
  kExecVmNone = 0,
  kExecVmNoExec =
      1 << 0,  // Set if CPU execution from non-executable memory detected
  kExecVmEncrypted =
      1 << 1,  // Set if CPU execution from encrypted memory detected
};

struct ExecVmDetectInfo {
  std::chrono::milliseconds first_detect_time;  // Time of first detection
  std::chrono::milliseconds
      second_detect_time;  // Time of second detection (0 if not yet)
  uint8_t results;  // Cached results from detection (ExecVmDetectResults)
};

struct InjectedMemoryInfo {
  MemoryRegion pages;  // Memory range of the injected pages
  std::weak_ptr<ProcessState>
      source_process;  // Source process that injected the pages
  std::chrono::milliseconds inject_time;  // Time when the pages were injected
};

// Memory information for tracking allocations in ThreatGraphV2
struct MemoryInfo {
  NodeId node_id;
  std::chrono::milliseconds alloc_time;  // local memory's alloc_time is always 0
  MemoryRegion region;
  std::weak_ptr<ProcessState>
      remote_allocator;  // null for local memory, has value for remote alloc
};

struct ProcessState {
  // Mutex to protect mutable state within ProcessState
  std::mutex state_mu;

  // Node ID for threat graph
  NodeId node_id;

  // Process information
  uint32_t id;
  uint32_t parent_id;
  std::chrono::milliseconds create_time;
  std::wstring name;
  std::wstring path;
  std::map<uint64_t, MemoryRegion> loaded_images;
  std::weak_ptr<ProcessState> parent;
  std::vector<std::shared_ptr<ProcessState>> children;
  bool is_protected_process;
  bool is_explorer;
  bool is_from_explorer;

  // Detection states
  bool detections[static_cast<size_t>(detection::DetectionReason::kMax)];
  bool is_threat;
  std::map<uint64_t, ExecVmDetectInfo> execvm_detect_cache;
  // std::unordered_map<ProcessState*, uint32_t>
  //     injection_counts;  // Count of injections from current process to
  //     target
  //                        // (key: target process, value: count)
  std::vector<std::shared_ptr<ProcessState>>
      injection_targets;  // Processes that this process has injected into
  std::map<uint64_t, InjectedMemoryInfo>
      injected_pages;  // The injected memory pages from other processes (key:
                       // base address, value: info)
  std::chrono::milliseconds last_network_activity_time;

  // Memory tracking for ThreatGraphV2
  // Remote memory: full tracking, key is region.start
  std::map<uint64_t, std::shared_ptr<MemoryInfo>> remote_memory_infos;
  // Local memory: only added when suspicious, key is region.start
  std::map<uint64_t, std::shared_ptr<MemoryInfo>> local_memory_infos;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_STATE_H_
