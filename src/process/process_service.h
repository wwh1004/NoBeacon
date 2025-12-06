#ifndef NOBEACON_PROCESS_PROCESS_SERVICE_H_
#define NOBEACON_PROCESS_PROCESS_SERVICE_H_

#include <cstdint>
#include <memory>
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

  // Get the real-time trace graph
  TraceGraph& GetGraph() { return *trace_graph_; }

 private:
  void HandleEvent(telemetry::TelemetryEvent* event);

  // Check if garbage collection should be triggered and run if needed
  void MaybeCollectGarbage();

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  telemetry::TelemetryService::CallbackHandle callback_handle_ = 0;

  std::unordered_map<uint32_t, std::shared_ptr<ProcessState>> states_;
  std::vector<std::shared_ptr<ProcessState>> terminated_states_;
  mutable std::shared_mutex states_mu_;

  // Real-time trace graph (must be after states_mu_ for initialization order)
  std::unique_ptr<TraceGraph> trace_graph_;

  // Threshold for triggering garbage collection
  static constexpr size_t kGarbageCollectionThreshold = 100;
  size_t terminated_since_last_gc_ = 0;

  // Pending LoadImage events for processes not yet created
  std::unordered_map<uint32_t, std::vector<MemoryRegion>> pending_images_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_SERVICE_H_
