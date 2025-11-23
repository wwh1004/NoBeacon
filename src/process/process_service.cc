#include "src/process/process_service.h"

#include <functional>

namespace nobeacon {
namespace process {

ProcessService::ProcessService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service) {
  // Register event handler with telemetry service
  telemetry_service_->AddCallback(
      std::bind(&ProcessService::HandleEvent, this, std::placeholders::_1));
}

ProcessService::~ProcessService() {}

bool ProcessService::IsFromExplorer(uint32_t process_id) {
  auto it = states_.find(process_id);
  if (it == states_.end()) {
    return false;
  }
  return it->second.is_from_explorer;
}

bool ProcessService::IsUnbackedMemory(uint32_t process_id, uint64_t address) {
  auto it = states_.find(process_id);
  if (it == states_.end()) {
    return false;
  }

  ProcessState& state = it->second;
  std::lock_guard<std::mutex> lock(state.state_mu);

  // Check if address is in loaded images
  for (const auto& [base, range] : state.loaded_images) {
    if (address >= range.start && address < range.end) {
      return false;
    }
  }

  // Not in any loaded image, so it's unbacked
  return true;
}

ProcessState* ProcessService::TryGet(uint32_t process_id) {
  auto it = states_.find(process_id);
  if (it == states_.end()) {
    return nullptr;
  }
  return &it->second;
}

void ProcessService::HandleEvent(telemetry::TelemetryEvent* event) {
  // TODO: Implement event handling logic
  // Handle CreateProcessEvent, LoadImageEvent, etc.
}

}  // namespace process
}  // namespace nobeacon
