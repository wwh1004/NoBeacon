#ifndef NOBEACON_PROCESS_PROCESS_SERVICE_H_
#define NOBEACON_PROCESS_PROCESS_SERVICE_H_

#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

#include "src/process/process_state.h"
#include "src/process/threat_graph.h"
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

  // Create a threat graph for the given threat process
  std::unique_ptr<ThreatGraph> CreateGraph(
      std::shared_ptr<ProcessState> threat);

 private:
  void HandleEvent(telemetry::TelemetryEvent* event);

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  std::unordered_map<uint32_t, std::shared_ptr<ProcessState>> states_;
  std::vector<std::shared_ptr<ProcessState>> terminated_states_;
  mutable std::shared_mutex states_mu_;

  // Callback handle for TelemetryService
  telemetry::TelemetryService::CallbackHandle callback_handle_ = 0;

  // Pending LoadImage events for processes not yet created
  // Note: Only accessed from HandleEvent which is single-threaded, no mutex
  // needed
  std::unordered_map<uint32_t, std::vector<MemoryRange>> pending_images_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_SERVICE_H_
