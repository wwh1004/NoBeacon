#include "src/process/process_service.h"

#include <functional>

#include "src/util/logger.h"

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
  auto state_ptr = TryGet(process_id);
  return state_ptr ? state_ptr->is_from_explorer : false;
}

bool ProcessService::IsUnbackedMemory(uint32_t process_id, uint64_t address) {
  auto state_ptr = TryGet(process_id);
  if (!state_ptr) {
    return false;
  }

  std::lock_guard<std::mutex> lock(state_ptr->state_mu);

  // Check if address is in loaded images
  for (const auto& [base, range] : state_ptr->loaded_images) {
    if (address >= range.start && address < range.end) {
      return false;
    }
  }

  // Not in any loaded image, so it's unbacked
  return true;
}

std::shared_ptr<ProcessState> ProcessService::TryGet(uint32_t process_id) {
  std::shared_lock<std::shared_mutex> lock(states_mu_);
  auto it = states_.find(process_id);
  if (it == states_.end()) {
    return nullptr;
  }
  return it->second;
}

void ProcessService::HandleEvent(telemetry::TelemetryEvent* event) {
  switch (event->type) {
    case telemetry::TelemetryType::kCreateProcess: {
      auto* e = static_cast<telemetry::CreateProcessEvent*>(event);
      
      // Try to get existing state
      auto state_ptr = TryGet(e->target_process_id);
      
      // If state doesn't exist, create new one
      if (!state_ptr) {
        state_ptr = std::make_shared<ProcessState>();
      }
      
      // Update state fields
      {
        ProcessState& state = *state_ptr;
        std::lock_guard<std::mutex> lock(state.state_mu);

        state.id = e->target_process_id;
        state.parent_id = e->source_process_id;
        state.name = e->process_name;
        state.path = e->file_path;

        // Check if this is explorer.exe (case-insensitive)
        state.is_explorer = (_wcsicmp(state.name.c_str(), L"explorer.exe") == 0);

        // Check if parent is from explorer
        auto parent_ptr = TryGet(e->source_process_id);
        if (parent_ptr) {
          state.is_from_explorer = parent_ptr->is_from_explorer || 
                                   parent_ptr->is_explorer;
        } else {
          state.is_from_explorer = false;
        }

        // Initialize detection flags
        for (size_t i = 0; i < static_cast<size_t>(DetectionReason::kMax); ++i) {
          state.detections[i] = false;
        }

        state.last_network_activity_time = 0;
      }
      
      // Insert or update state in map
      {
        std::unique_lock<std::shared_mutex> states_lock(states_mu_);
        states_[e->target_process_id] = state_ptr;
      }
      
      break;
    }
    
    case telemetry::TelemetryType::kLoadImage: {
      auto* e = static_cast<telemetry::LoadImageEvent*>(event);
      
      auto state_ptr = TryGet(e->source_process_id);
      if (!state_ptr) {
        LOG_WARN("LoadImage event for unknown process {}", e->source_process_id);
        break;
      }
      
      std::lock_guard<std::mutex> lock(state_ptr->state_mu);
      
      // Add loaded image to the map
      MemoryRange range;
      range.start = e->image_base;
      range.end = e->image_base + e->image_size;
      state_ptr->loaded_images[e->image_base] = range;
      
      break;
    }
    
    default:
      // Other event types not handled by ProcessService
      break;
  }
}

}  // namespace process
}  // namespace nobeacon
