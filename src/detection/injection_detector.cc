#include "src/detection/injection_detector.h"

#include "src/util/logger.h"

namespace nobeacon {
namespace detection {

// Detects cross-process memory injection by monitoring AllocExecVm,
// ProtectExecVm, and MapExecVm events. For cross-process operations:
// - Always records the injected memory range in target process's injected_pages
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

  // Extract memory range from event
  process::MemoryRange range;
  switch (event->type) {
    case telemetry::TelemetryType::kAllocExecVm: {
      auto* e = static_cast<telemetry::AllocExecVmEvent*>(event);
      range.start = e->address;
      range.end = e->address + e->size;
      break;
    }
    case telemetry::TelemetryType::kProtectExecVm: {
      auto* e = static_cast<telemetry::ProtectExecVmEvent*>(event);
      range.start = e->address;
      range.end = e->address + e->size;
      break;
    }
    case telemetry::TelemetryType::kMapExecView: {
      auto* e = static_cast<telemetry::MapExecViewEvent*>(event);
      range.start = e->address;
      range.end = e->address + e->size;
      break;
    }
    default:
      return;
  }

  // Update target process state
  {
    std::lock_guard<std::mutex> lock(target_state->state_mu);

    // Always update injected_pages
    target_state->injected_pages[range.start] = range;

    // If source process is from explorer, mark target as from explorer too
    if (process_service_->IsFromExplorer(source_pid)) {
      target_state->is_from_explorer = true;
    }
  }

  LOG_DEBUG(
      "Injection detected: PID {} (from explorer) -> PID {}, address: "
      "0x{:X}-0x{:X}",
      source_pid, target_pid, range.start, range.end);
}

}  // namespace detection
}  // namespace nobeacon
