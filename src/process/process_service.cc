#include "src/process/process_service.h"

#include <functional>

#include "src/util/logger.h"
#include "src/util/process_utils.h"

namespace nobeacon {
namespace process {

namespace {

// Extract target process ID and memory region from VM-related events
// Returns false if the event type is not handled
bool ExtractVmEventInfo(telemetry::TelemetryEvent* event, uint32_t& target_pid,
                        MemoryRegion& region) {
  switch (event->type) {
    case telemetry::TelemetryType::kAllocVm: {
      auto* e = static_cast<telemetry::AllocVmEvent*>(event);
      target_pid = e->target_process_id;
      region.start = e->address;
      region.end = e->address + e->size;
      return true;
    }
    case telemetry::TelemetryType::kAllocExecVm: {
      auto* e = static_cast<telemetry::AllocExecVmEvent*>(event);
      target_pid = e->target_process_id;
      region.start = e->address;
      region.end = e->address + e->size;
      return true;
    }
    case telemetry::TelemetryType::kProtectExecVm: {
      auto* e = static_cast<telemetry::ProtectExecVmEvent*>(event);
      target_pid = e->target_process_id;
      region.start = e->address;
      region.end = e->address + e->size;
      return true;
    }
    case telemetry::TelemetryType::kMapExecView: {
      auto* e = static_cast<telemetry::MapExecViewEvent*>(event);
      target_pid = e->target_process_id;
      region.start = e->address;
      region.end = e->address + e->size;
      return true;
    }
    default:
      return false;
  }
}

}  // namespace

ProcessService::ProcessService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service),
      trace_graph_(std::make_unique<TraceGraph>(states_mu_)) {}

bool ProcessService::Start() {
  // Register callback with TelemetryService
  callback_handle_ = telemetry_service_->AddCallback(
      [this](telemetry::TelemetryEvent* event) { HandleEvent(event); });
  return true;
}

bool ProcessService::Stop() {
  // Remove callback from TelemetryService
  if (callback_handle_) {
    telemetry_service_->RemoveCallback(callback_handle_);
    callback_handle_ = 0;
  }
  return true;
}

bool ProcessService::IsFromExplorer(uint32_t process_id) {
  auto state_ptr = TryGet(process_id);
  return state_ptr ? state_ptr->is_from_explorer : false;
}

bool ProcessService::IsUnbackedMemory(uint32_t process_id, uint64_t address) {
  auto state_ptr = TryGet(process_id);
  if (!state_ptr) {
    return false;
  }

  std::shared_lock<std::shared_mutex> lock(state_ptr->state_mu);

  // Binary search to find the image containing this address
  // loaded_images is a map ordered by base address
  auto it = state_ptr->loaded_images.upper_bound(address);
  if (it != state_ptr->loaded_images.begin()) {
    --it;
    // Check if address falls within this region
    const auto& region = it->second;
    if (address >= region.start && address < region.end) {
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

std::optional<uint32_t> ProcessService::TryGetProcessIdFromThreadId(
    uint32_t thread_id) {
  std::shared_lock<std::shared_mutex> lock(thread_map_mu_);
  auto it = thread_to_process_.find(thread_id);
  if (it == thread_to_process_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void ProcessService::HandleEvent(telemetry::TelemetryEvent* event) {
  switch (event->type) {
    case telemetry::TelemetryType::kCreateProcess:
      HandleCreateProcessEvent(
          static_cast<telemetry::CreateProcessEvent*>(event));
      break;

    case telemetry::TelemetryType::kCreateThread:
      HandleCreateThreadEvent(
          static_cast<telemetry::CreateThreadEvent*>(event));
      break;

    case telemetry::TelemetryType::kLoadImage:
      HandleLoadImageEvent(static_cast<telemetry::LoadImageEvent*>(event));
      break;

    case telemetry::TelemetryType::kAllocVm:
    case telemetry::TelemetryType::kAllocExecVm:
    case telemetry::TelemetryType::kProtectExecVm:
    case telemetry::TelemetryType::kMapExecView:
      HandleAllocVmEvent(event);
      break;

    default:
      // Other event types not handled by ProcessService
      break;
  }
}

void ProcessService::HandleCreateProcessEvent(
    telemetry::CreateProcessEvent* e) {
  // Create new ProcessState
  auto state_ptr = std::make_shared<ProcessState>();
  ProcessState& state = *state_ptr;

  // Assign a unique node ID for the trace graph
  state.node_id = trace_graph_->GenerateNodeId();

  state.id = e->target_process_id;
  state.parent_id = e->source_process_id;
  state.name = e->process_name;
  state.path = e->file_path;
  // At this time, the process may have already exited, and it will
  // fail to retrieve the process creation time. Therefore, for
  // convenience, event time is used.
  state.create_time = e->timestamp
      /*util::ProcessUtils::GetProcessCreationTime(e->target_process_id)*/;

  // Process any pending LoadImage events for this process
  auto pending_images_it = pending_images_.find(e->target_process_id);
  if (pending_images_it != pending_images_.end()) {
    for (const auto& region : pending_images_it->second) {
      state_ptr->loaded_images[region.start] = region;
    }
    LOG_DEBUG(
        "Processed {} pending LoadImage events for process {}, remaining "
        "{} processes in queue",
        pending_images_it->second.size(), e->target_process_id,
        pending_images_.size() - 1);
    pending_images_.erase(pending_images_it);
  }

  // Set parent process
  state.parent = TryGet(e->source_process_id);
  auto parent_ptr = state.parent.lock();
  if (parent_ptr) {
    std::unique_lock<std::shared_mutex> lock(parent_ptr->state_mu);
    parent_ptr->children.push_back(state_ptr);
  }

  // Check if process is protected
  state.is_protected_process =
      util::ProcessUtils::IsProtectedProcess(e->target_process_id);

  // Check if this is explorer.exe (case-insensitive) or from explorer.exe
  state.is_explorer = (_wcsicmp(state.name.c_str(), L"explorer.exe") == 0);
  if (parent_ptr) {
    state.is_from_explorer =
        parent_ptr->is_from_explorer || parent_ptr->is_explorer;
  }

  LOG_DEBUG("Created ProcessState for PID {} (Parent PID: {})",
            e->target_process_id, e->source_process_id);

  // Insert or update state in map
  {
    std::unique_lock<std::shared_mutex> states_lock(states_mu_);

    // Check if there's an existing process with this PID (PID reuse)
    auto [it, inserted] = states_.try_emplace(e->target_process_id, state_ptr);
    if (!inserted) {
      // PID reused, move the old process to terminated_states_
      auto old = it->second;
      terminated_states_.push_back(old);
      LOG_DEBUG(
          "PID {} reused, moved old process '{}' to terminated_states_ "
          "(total terminated: {})",
          e->target_process_id, old->name, terminated_states_.size());
      it->second = state_ptr;
    }
  }

  // Update TraceGraph
  {
    // Add new process to TraceGraph
    auto node = std::make_shared<TraceNode>();
    node->value = std::weak_ptr<ProcessState>(state_ptr);
    trace_graph_->AddNode(state.node_id, node);

    // Add edge from parent if available
    if (parent_ptr) {
      auto parent_node = trace_graph_->FindNode(parent_ptr->node_id);
      if (parent_node) {
        auto edge = std::make_shared<TraceEdge>();
        edge->type = TraceEdgeType::kCreateProcess;
        edge->source = parent_node;
        edge->target = node;
        trace_graph_->AddEdge(edge);
      }
    }
  }

  // Process any pending AllocVm events for this process
  auto pending_memory_infos_it =
      pending_memory_infos_.find(e->target_process_id);
  if (pending_memory_infos_it != pending_memory_infos_.end()) {
    for (const auto& memory_info : pending_memory_infos_it->second) {
      ProcessMemoryInfo(state_ptr, memory_info);
    }
    LOG_DEBUG(
        "Processed {} pending AllocVm events for process {}, remaining "
        "{} processes in queue",
        pending_memory_infos_it->second.size(), e->target_process_id,
        pending_memory_infos_.size() - 1);
    pending_memory_infos_.erase(pending_memory_infos_it);
  }
}

void ProcessService::HandleCreateThreadEvent(telemetry::CreateThreadEvent* e) {
  // Update thread to process mapping
  std::unique_lock<std::shared_mutex> lock(thread_map_mu_);
  thread_to_process_[e->target_thread_id] = e->target_process_id;
}

void ProcessService::HandleLoadImageEvent(telemetry::LoadImageEvent* e) {
  // Create memory region
  MemoryRegion region;
  region.start = e->image_base;
  region.end = e->image_base + e->image_size;

  auto state_ptr = TryGet(e->source_process_id);
  if (!state_ptr) {
    // Process not found, add to pending images
    pending_images_[e->source_process_id].push_back(region);
    LOG_DEBUG("LoadImage event for unknown process {}, added to pending queue",
              e->source_process_id);
    return;
  }

  // Add loaded image to the map
  std::unique_lock<std::shared_mutex> lock(state_ptr->state_mu);
  state_ptr->loaded_images[region.start] = region;
}

void ProcessService::HandleAllocVmEvent(telemetry::TelemetryEvent* event) {
  // Handle remote memory allocation events
  uint32_t source_pid = event->source_process_id;
  uint32_t target_pid = 0;
  MemoryRegion region;

  // Extract target process ID and memory region based on event type
  bool success = ExtractVmEventInfo(event, target_pid, region);
  assert(success);

  // Ignore if source and target are the same process (local allocation)
  if (source_pid == target_pid) {
    return;
  }

  // Get source process state
  auto source_state = TryGet(source_pid);
  if (!source_state) {
    LOG_WARN("Source process {} not found for remote memory event", source_pid);
    return;
  }

  // Create MemoryInfo
  auto memory_info = std::make_shared<MemoryInfo>();
  memory_info->node_id = trace_graph_->GenerateNodeId();
  memory_info->alloc_time = event->timestamp;
  memory_info->region = region;
  memory_info->remote_allocator = source_state;
  memory_info->is_exec =
      event->type == telemetry::TelemetryType::kAllocVm
          ? static_cast<telemetry::AllocVmEvent*>(event)->is_exec
          : true;  // ExecVm allocations are always exec

  // Get target process state
  auto target_state = TryGet(target_pid);
  if (!target_state) {
    // Target process not found, add to pending queue
    pending_memory_infos_[target_pid].push_back(memory_info);
    LOG_DEBUG(
        "AllocVm event for unknown target process {}, added to pending queue",
        target_pid);
    return;
  }

  ProcessMemoryInfo(target_state, memory_info);

  LOG_DEBUG(
      "Remote memory allocation: PID {} -> PID {}, address: "
      "0x{:X}-0x{:X}",
      source_pid, target_pid, region.start, region.end);
}

void ProcessService::ProcessMemoryInfo(
    std::shared_ptr<ProcessState> target_state,
    std::shared_ptr<MemoryInfo> memory_info) {
  auto source_state = memory_info->remote_allocator.lock();
  if (!source_state) {
    LOG_WARN("Source process expired for pending AllocVm event");
    return;
  }

  // Update target process state (holder of remote memory)
  {
    std::unique_lock<std::shared_mutex> lock(target_state->state_mu);
    auto [it, inserted] = target_state->remote_memory_infos.try_emplace(
        memory_info->region.start, memory_info);
    if (!inserted) {
      // TODO: Handle VirtualFree events?
      LOG_DEBUG(
          "Remote MemoryInfo for PID {} at address 0x{:X} already exists, "
          "skipping insertion",
          target_state->id, memory_info->region.start);
      return;
    }

    // If source process is from explorer, mark target as from explorer too
    if (source_state->is_from_explorer && memory_info->is_exec) {
      target_state->is_from_explorer = true;
    }
  }

  // Update TraceGraph
  {
    // Create memory node
    auto memory_node = std::make_shared<TraceNode>();
    memory_node->value = std::weak_ptr<MemoryInfo>(memory_info);
    trace_graph_->AddNode(memory_info->node_id, memory_node);

    // Find source and target process nodes
    auto source_node = trace_graph_->FindNode(source_state->node_id);
    auto target_node = trace_graph_->FindNode(target_state->node_id);

    assert(source_node && "Source process node should exist in TraceGraph");
    assert(target_node && "Target process node should exist in TraceGraph");

    // Add edge: source (allocator) -> memory (kAllocVmRemote)
    auto alloc_edge = std::make_shared<TraceEdge>();
    alloc_edge->type = TraceEdgeType::kAllocVmRemote;
    alloc_edge->source = source_node;
    alloc_edge->target = memory_node;
    trace_graph_->AddEdge(alloc_edge);

    // Add edge: target (holder) -> memory (kHoldVmRemote)
    auto hold_edge = std::make_shared<TraceEdge>();
    hold_edge->type = TraceEdgeType::kHoldVmRemote;
    hold_edge->source = target_node;
    hold_edge->target = memory_node;
    trace_graph_->AddEdge(hold_edge);
  }
}

}  // namespace process
}  // namespace nobeacon
