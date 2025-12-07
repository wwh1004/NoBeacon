#include "src/detection/detection_service.h"

#include <chrono>

#include "src/detection/detector.h"
#include "src/process/trace_graph.h"
#include "src/util/logger.h"
#include "src/util/process_utils.h"

namespace nobeacon {
namespace detection {

namespace {
constexpr size_t kPageSize = 0x1000;
}  // namespace

DetectionService::DetectionService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service,
    std::shared_ptr<process::ProcessService> process_service)
    : telemetry_service_(telemetry_service),
      process_service_(process_service) {}

void DetectionService::Register(
    std::unique_ptr<Detector> detector,
    std::shared_ptr<process::ProcessService> process_service) {
  if (!detector) {
    return;
  }

  // Register the service with the detector before transferring ownership.
  detector->OnRegister(weak_from_this(), process_service);

  // Transfer ownership to the service.
  detectors_.push_back(std::move(detector));
}

bool DetectionService::Start() {
  // Start delayed mark worker thread
  delayed_mark_thread_ =
      std::thread(&DetectionService::DelayedMarkWorker, this);

  // Register callback with TelemetryService
  callback_handle_ = telemetry_service_->AddCallback(
      [this](telemetry::TelemetryEvent* event) { HandleEvent(event); });

  // Start all detectors
  for (auto& detector : detectors_) {
    if (!detector->Start()) {
      return false;
    }
  }
  return true;
}

bool DetectionService::Stop() {
  // Stop delayed mark queue and wait for worker thread
  delayed_mark_queue_.stop();
  if (delayed_mark_thread_.joinable()) {
    delayed_mark_thread_.join();
  }

  // Remove callback from TelemetryService
  if (callback_handle_) {
    telemetry_service_->RemoveCallback(callback_handle_);
    callback_handle_ = 0;
  }

  // Stop all detectors
  bool all_stopped = true;
  for (auto& detector : detectors_) {
    if (!detector->Stop()) {
      all_stopped = false;
    }
  }
  return all_stopped;
}

void DetectionService::HandleEvent(telemetry::TelemetryEvent* event) {
  // Dispatch event to all registered detectors
  for (auto& detector : detectors_) {
    detector->HandleEvent(event);
  }
}

void DetectionService::Report(std::shared_ptr<process::ProcessState> process,
                              uint64_t address, DetectionReason reason) {
  // Log the detection
  if (address != 0) {
    LOG_INFO("Detection [{}]: PID {}, Address 0x{:X}", static_cast<int>(reason),
             process->id, address);
  } else {
    LOG_INFO("Detection [{}]: PID {}", static_cast<int>(reason), process->id);
  }

  {
    std::unique_lock<std::shared_mutex> lock(process->state_mu);

    // Mark the detection in the process state
    process->detections[static_cast<size_t>(reason)] = true;

    // Mark process as threat for certain detection reasons
    if (reason == DetectionReason::kEncryptedExecVm ||
        reason == DetectionReason::kNoExecVm) {
      // Mark as threat
      process->is_threat = true;

      // Upgrade process trace level to Threat
      auto& graph = process_service_->GetGraph();
      graph.UpgradeTraceLevel(process->node_id, process::TraceLevel::kThreat);
    }
  }

  // Try to find and mark MemoryInfo as threat if address is provided
  if (address != 0) {
    if (!TryMarkMemoryAsThreat(process, address)) {
      // Not found, queue for delayed retry
      delayed_mark_queue_.push({process, address}, std::chrono::seconds(1));
    }
  }
}

bool DetectionService::TryMarkMemoryAsThreat(
    std::shared_ptr<process::ProcessState> process, uint64_t address) {
  std::shared_ptr<process::MemoryInfo> memory_info;
  bool found_in_remote = false;
  bool found_in_local = false;

  {
    std::shared_lock<std::shared_mutex> lock(process->state_mu);

    // Check remote_memory_infos
    auto it = process->remote_memory_infos.upper_bound(address);
    if (it != process->remote_memory_infos.begin()) {
      --it;
      if (address >= it->second->region.start &&
          address < it->second->region.end) {
        memory_info = it->second;
        found_in_remote = true;
      }
    }

    // Check local_memory_infos if not found in remote
    if (!found_in_remote) {
      it = process->local_memory_infos.upper_bound(address);
      if (it != process->local_memory_infos.begin()) {
        --it;
        if (address >= it->second->region.start &&
            address < it->second->region.end) {
          memory_info = it->second;
          found_in_local = true;
        }
      }
    }
  }

  if (!memory_info) {
    return false;
  }

  // Check if already marked as threat
  if (memory_info->is_threat) {
    return true;  // Already marked, nothing to do
  }

  // Mark as threat
  memory_info->is_threat = true;
  process_service_->GetGraph().UpgradeTraceLevel(memory_info->node_id,
                                                 process::TraceLevel::kThreat);

  return true;
}

void DetectionService::DelayedMarkWorker() {
  DelayedMarkItem item;
  while (delayed_mark_queue_.pop(item)) {
    auto& [process, address] = item;

    if (TryMarkMemoryAsThreat(process, address)) {
      // Successfully marked
      continue;
    }

    auto& graph = process_service_->GetGraph();
    auto process_node = graph.FindNode(process->node_id);
    if (!process_node) {
      LOG_WARN(
          "Process node not found in TraceGraph for PID {} during delayed "
          "marking",
          process->id);
      continue;
    }

    // Failed to find, try to query actual memory info from the process
    auto memory_info = std::make_shared<process::MemoryInfo>();
    memory_info->node_id = graph.GenerateNodeId();
    memory_info->alloc_time = std::chrono::milliseconds(0);
    memory_info->is_threat = true;

    auto queried_info =
        util::ProcessUtils::QueryMemoryInfo(process->id, address);
    if (queried_info) {
      memory_info->region = queried_info->region;
      memory_info->is_exec = queried_info->is_exec;
    } else {
      LOG_WARN(
          "Failed to query memory info for PID {} at address 0x{:X}, using "
          "4K page alignment",
          process->id, address);
      // Fall back to page-aligned region
      uint64_t page_base = address & ~(kPageSize - 1);
      memory_info->region.start = page_base;
      memory_info->region.end = page_base + kPageSize;
      memory_info->is_exec = true;
    }

    // Try to merge with existing memory regions
    std::shared_ptr<process::MemoryInfo> merged_memory;
    {
      std::unique_lock<std::shared_mutex> lock(process->state_mu);

      // Find all potentially overlapping or adjacent regions
      // Use upper_bound to find first region that starts after our region
      // starts
      auto it =
          process->local_memory_infos.upper_bound(memory_info->region.start);

      // Check previous entry (region that starts at or before our start)
      if (it != process->local_memory_infos.begin()) {
        auto prev_it = std::prev(it);
        auto& existing = prev_it->second;

        // Check if overlapping or adjacent
        // Adjacent: existing.end == new.start
        // Overlapping: existing.end > new.start
        if (existing->region.end >= memory_info->region.start) {
          // Merge with previous
          uint64_t old_end = existing->region.end;
          existing->region.end =
              std::max(existing->region.end, memory_info->region.end);
          existing->is_exec = existing->is_exec || memory_info->is_exec;
          existing->is_threat = true;
          merged_memory = existing;

          LOG_DEBUG(
              "Merged memory region for PID {} at address 0x{:X}: "
              "extended existing [0x{:X}-0x{:X}] to [0x{:X}-0x{:X}]",
              process->id, address, prev_it->first, old_end,
              existing->region.start, existing->region.end);
        }
      }

      // Check next entry (region that starts at or after our start)
      // Only if we didn't merge with previous
      if (!merged_memory && it != process->local_memory_infos.end()) {
        auto existing = it->second;

        // Check if overlapping or adjacent
        // Adjacent: new.end == existing.start
        // Overlapping: new.end > existing.start
        if (memory_info->region.end >= existing->region.start) {
          // Merge with next
          uint64_t old_start = existing->region.start;
          uint64_t old_end = existing->region.end;
          existing->region.start =
              std::min(existing->region.start, memory_info->region.start);
          existing->region.end =
              std::max(existing->region.end, memory_info->region.end);
          existing->is_exec = existing->is_exec || memory_info->is_exec;
          existing->is_threat = true;

          // Update map key if start changed
          if (existing->region.start != old_start) {
            process->local_memory_infos.erase(it);
            process->local_memory_infos[existing->region.start] = existing;
          }

          merged_memory = existing;

          LOG_DEBUG(
              "Merged memory region for PID {} at address 0x{:X}: "
              "extended existing [0x{:X}-0x{:X}] to [0x{:X}-0x{:X}]",
              process->id, address, old_start, old_end, existing->region.start,
              existing->region.end);
        }
      }

      // No merge found, insert new region
      if (!merged_memory) {
        process->local_memory_infos[memory_info->region.start] = memory_info;
      }
    }

    // If merged, just mark the existing memory as threat
    if (merged_memory) {
      graph.UpgradeTraceLevel(merged_memory->node_id,
                              process::TraceLevel::kThreat);
      continue;
    }

    // Create node in trace graph for new memory
    auto memory_node = std::make_shared<process::TraceNode>();
    memory_node->value = std::weak_ptr<process::MemoryInfo>(memory_info);
    graph.AddNode(memory_info->node_id, memory_node);

    // Add edge: process -> memory (kAllocVmLocal)
    auto edge = std::make_shared<process::TraceEdge>();
    edge->type = process::TraceEdgeType::kAllocVmLocal;
    edge->source = process_node;
    edge->target = memory_node;
    graph.AddEdge(edge);

    // Mark memory node as Threat
    graph.UpgradeTraceLevel(memory_info->node_id, process::TraceLevel::kThreat);

    LOG_DEBUG(
        "Created local MemoryInfo for PID {} at address 0x{:X} after "
        "delayed lookup failed",
        process->id, address);
  }
}

}  // namespace detection
}  // namespace nobeacon
