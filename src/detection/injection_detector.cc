#include "src/detection/injection_detector.h"

#include "src/util/logger.h"

namespace nobeacon {
namespace detection {

// Detects cross-process memory injection by monitoring AllocExecVm,
// ProtectExecVm, and MapExecVm events. For cross-process operations:
// - Always records the injected memory region in target process's injected_pages
// - If source process is from explorer, marks target process as from_explorer
void InjectionDetector::HandleEvent(telemetry::TelemetryEvent* event) {
  // Only handle AllocExecVm, ProtectExecVm, MapExecVm events
  if (event->type != telemetry::TelemetryType::kAllocExecVm &&
      event->type != telemetry::TelemetryType::kProtectExecVm &&
      event->type != telemetry::TelemetryType::kMapExecView) {
    return;
  }

  uint32_t source_pid = event->source_process_id;
  uint32_t target_pid = 0;

  // Extract target process ID based on event type
  switch (event->type) {
    case telemetry::TelemetryType::kAllocExecVm: {
      auto* e = static_cast<telemetry::AllocExecVmEvent*>(event);
      target_pid = e->target_process_id;
      break;
    }
    case telemetry::TelemetryType::kProtectExecVm: {
      auto* e = static_cast<telemetry::ProtectExecVmEvent*>(event);
      target_pid = e->target_process_id;
      break;
    }
    case telemetry::TelemetryType::kMapExecView: {
      auto* e = static_cast<telemetry::MapExecViewEvent*>(event);
      target_pid = e->target_process_id;
      break;
    }
    default:
      return;
  }

  // Ignore if source and target are the same process
  if (source_pid == target_pid) {
    return;
  }

  // Get target process state
  auto target_state = process_service_->TryGet(target_pid);
  if (!target_state) {
    LOG_WARN("Target process {} not found for injection detection", target_pid);
    return;
  }

  // Get source process state to update injection counts
  auto source_state = process_service_->TryGet(source_pid);
  if (!source_state) {
    LOG_WARN("Source process {} not found for injection detection", source_pid);
    return;
  }

  // // Update source process injection counts
  // uint32_t injection_count = 0;
  // {
  //   std::lock_guard<std::mutex> lock(source_state->state_mu);

  //   // Increment injection count for this target process
  //   injection_count = ++source_state->injection_counts[target_state.get()];
  // }

  // Update source process injection targets
  {
    std::lock_guard<std::mutex> lock(source_state->state_mu);

    source_state->injection_targets.push_back(target_state);
  }

  // Extract memory region from event
  process::MemoryRegion region;
  switch (event->type) {
    case telemetry::TelemetryType::kAllocExecVm: {
      auto* e = static_cast<telemetry::AllocExecVmEvent*>(event);
      region.start = e->address;
      region.end = e->address + e->size;
      break;
    }
    case telemetry::TelemetryType::kProtectExecVm: {
      auto* e = static_cast<telemetry::ProtectExecVmEvent*>(event);
      region.start = e->address;
      region.end = e->address + e->size;
      break;
    }
    case telemetry::TelemetryType::kMapExecView: {
      auto* e = static_cast<telemetry::MapExecViewEvent*>(event);
      region.start = e->address;
      region.end = e->address + e->size;
      break;
    }
    default:
      return;
  }

  // Update target process state
  {
    std::lock_guard<std::mutex> lock(target_state->state_mu);

    // Always update injected_pages
    process::InjectedMemoryInfo info;
    info.pages = region;
    info.source_process = source_state;
    info.inject_time = event->timestamp;
    target_state->injected_pages[region.start] = info;

    // If source process is from explorer, mark target as from explorer too
    if (process_service_->IsFromExplorer(source_pid)) {
      target_state->is_from_explorer = true;
    }
  }

  LOG_INFO("Injection detected: PID {} -> PID {}, address: 0x{:X}-0x{:X}",
           source_pid, target_pid, region.start, region.end);
}

}  // namespace detection
}  // namespace nobeacon
