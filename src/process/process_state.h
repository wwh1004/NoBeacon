#ifndef NOBEACON_PROCESS_PROCESS_STATE_H_
#define NOBEACON_PROCESS_PROCESS_STATE_H_

#include <cstdint>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "src/process/detection_reason.h"

namespace nobeacon {
namespace process {

// Forward declarations
struct ProcessState;

struct MemoryRange {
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
  std::time_t first_detect_time;   // Time of first detection
  std::time_t second_detect_time;  // Time of second detection (0 if not yet)
  uint8_t results;  // Cached results from detection (ExecVmDetectResults)
};

struct InjectedMemoryInfo {
  MemoryRange pages;  // Memory range of the injected pages
  std::weak_ptr<ProcessState>
      source_process;       // Source process that injected the pages
  std::time_t inject_time;  // Time when the pages were injected
};

struct ProcessState {
  // Mutex to protect mutable state within ProcessState
  std::mutex state_mu;

  // Process information
  uint32_t id;
  uint32_t parent_id;
  std::time_t create_time;
  std::shared_ptr<ProcessState> parent;
  std::wstring name;
  std::wstring path;
  std::map<uint64_t, MemoryRange> loaded_images;
  bool is_protected_process;
  bool is_explorer;
  bool is_from_explorer;

  // Detection states
  bool detections[static_cast<size_t>(detection::DetectionReason::kMax)];
  std::map<uint64_t, ExecVmDetectInfo> execvm_detect_cache;
  std::unordered_map<ProcessState*, uint32_t>
      injection_counts;  // Count of injections from current process to target
                         // (key: target process, value: count)
  std::map<uint64_t, InjectedMemoryInfo>
      injected_pages;  // The injected memory pages from other processes (key:
                       // base address, value: info)
  std::time_t last_network_activity_time;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_STATE_H_
