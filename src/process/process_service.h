#ifndef NOBEACON_PROCESS_PROCESS_SERVICE_H_
#define NOBEACON_PROCESS_PROCESS_SERVICE_H_

#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <unordered_map>

#include "src/process/process_state.h"
#include "src/telemetry/telemetry_service.h"

namespace nobeacon {
namespace process {

class ProcessService {
 public:
  explicit ProcessService(
      std::shared_ptr<telemetry::TelemetryService> telemetry_service);
  ~ProcessService();

  bool IsFromExplorer(uint32_t process_id);
  bool IsUnbackedMemory(uint32_t process_id, uint64_t address);
  std::shared_ptr<ProcessState> TryGet(uint32_t process_id);

 private:
  void HandleEvent(telemetry::TelemetryEvent* event);

  std::shared_ptr<telemetry::TelemetryService> telemetry_service_;
  std::unordered_map<uint32_t, std::shared_ptr<ProcessState>> states_;
  mutable std::shared_mutex states_mu_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_PROCESS_SERVICE_H_
