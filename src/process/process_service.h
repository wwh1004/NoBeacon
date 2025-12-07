#ifndef NOBEACON_PROCESS_PROCESS_SERVICE_H_
#define NOBEACON_PROCESS_PROCESS_SERVICE_H_

#include <cstdint>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

#include "src/process/process_state.h"
#include "src/process/trace_graph.h"
#include "src/telemetry/telemetry_service.h"

namespace nobeacon {
namespace process {

class ProcessService {
 public:
  explicit ProcessService(
      std::shared_ptr<telemetry::TelemetryService> telemetry_service);

  // Starts the process service and registers event callbacks
  bool Start();

  // Stops the process service and removes event callbacks
  bool Stop();

  bool IsFromExplorer(uint32_t process_id);
  bool IsUnbackedMemory(uint32_t process_id, uint64_t address);
  std::shared_ptr<ProcessState> TryGet(uint32_t process_id);

  // Get process ID from thread ID using cached mapping
  std::optional<uint32_t> TryGetProcessIdFromThreadId(uint32_t thread_id);

  // Get the real-time trace graph
  TraceGraph& GetGraph() { return *trace_graph_; }

 private:
  void HandleEvent(telemetry::TelemetryEvent* event);
  void HandleCreateProcessEvent(telemetry::CreateProcessEvent* event);
  void HandleCreateThreadEvent(telemetry::CreateThreadEvent* event);
  void HandleLoadImageEvent(telemetry::LoadImageEvent* event);
  void HandleAllocVmEvent(telemetry::TelemetryEvent* event);

  // Process AllocVm event for a target process
  void ProcessMemoryInfo(std::shared_ptr<ProcessState> target_state,
                         std::shared_ptr<MemoryInfo> memory_info);

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  telemetry::TelemetryService::CallbackHandle callback_handle_ = 0;

  // Process states
  std::unordered_map<uint32_t, std::shared_ptr<ProcessState>> states_;
  std::vector<std::shared_ptr<ProcessState>> terminated_states_;
  mutable std::shared_mutex states_mu_;

  // Thread ID to Process ID mapping
  std::unordered_map<uint32_t, uint32_t> thread_to_process_;
  mutable std::shared_mutex thread_map_mu_;

  // Pending LoadImage events for processes not yet created
  std::unordered_map<uint32_t, std::vector<MemoryRegion>> pending_images_;

  // Pending AllocVm events for target processes not yet created
  std::unordered_map<uint32_t, std::vector<std::shared_ptr<MemoryInfo>>>
      pending_memory_infos_;

  // Real-time trace graph (must be after states_mu_ for initialization order)
  std::unique_ptr<TraceGraph> trace_graph_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_SERVICE_H_
