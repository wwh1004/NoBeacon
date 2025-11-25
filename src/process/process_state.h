#ifndef NOBEACON_PROCESS_PROCESS_STATE_H_
#define NOBEACON_PROCESS_PROCESS_STATE_H_

#include <cstdint>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <string>

#include "src/process/detection_reason.h"

namespace nobeacon {
namespace process {

struct MemoryRange {
  uint64_t start;
  uint64_t end;
};

struct ExecVmDetectInfo {
  std::time_t first_detect_time;   // Time of first detection
  std::time_t second_detect_time;  // Time of second detection (0 if not yet)
  bool is_encrypted;               // Cached result: true if encrypted
};

struct ProcessState {
  std::mutex state_mu;
  uint32_t id;
  uint32_t parent_id;
  std::wstring name;
  std::wstring path;
  std::map<uint64_t, MemoryRange> loaded_images;
  bool is_explorer;
  bool is_from_explorer;
  bool detections[static_cast<size_t>(DetectionReason::kMax)];
  std::map<uint64_t, ExecVmDetectInfo> execvm_detect_cache;
  std::map<uint64_t, MemoryRange> injected_pages;
  std::time_t last_network_activity_time;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_STATE_H_
