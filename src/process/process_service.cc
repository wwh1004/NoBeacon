#include "src/process/process_service.h"

#include <functional>

#include "src/process/threat_graph.h"
#include "src/process/threat_graph_v2.h"
#include "src/util/logger.h"
#include "src/util/process_utils.h"

namespace nobeacon {
namespace process {

ProcessService::ProcessService(
    std::shared_ptr<telemetry::TelemetryService> telemetry_service)
    : telemetry_service_(telemetry_service),
      threat_graph_(std::make_shared<ThreatGraphV2>()) {}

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

  std::lock_guard<std::mutex> lock(state_ptr->state_mu);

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

std::unique_ptr<ThreatGraph> ProcessService::CreateGraph(
    std::shared_ptr<ProcessState> threat) {
  if (!threat) {
    return nullptr;
  }

  // Create the threat graph with the lock
  auto graph =
      ThreatGraph::Create(std::unique_lock<std::shared_mutex>(states_mu_));

  // Add the threat process to the graph
  graph->AddProcess(threat, ThreatGraph::Level::kThreat);

  // Sort nodes and edges for consistent output
  graph->SortNodes();
  graph->SortEdges();

  return graph;
}

ThreatGraphHolder ProcessService::AcquireGraph() {
  std::unique_lock<std::shared_mutex> states_lock(states_mu_);
  std::unique_lock<std::shared_mutex> nodes_lock(threat_graph_->nodes_mu_);
  return ThreatGraphHolder(std::move(states_lock), std::move(nodes_lock),
                           threat_graph_);
}

void ProcessService::MaybeCollectGarbage() {
  if (terminated_since_last_gc_ >= kGarbageCollectionThreshold) {
    LOG_DEBUG(
        "ProcessService: Triggering garbage collection after {} terminated "
        "processes",
        terminated_since_last_gc_);
    threat_graph_->CollectGarbage();
    terminated_since_last_gc_ = 0;
  }
}

void ProcessService::HandleEvent(telemetry::TelemetryEvent* event) {
  switch (event->type) {
    case telemetry::TelemetryType::kCreateProcess: {
      auto* e = static_cast<telemetry::CreateProcessEvent*>(event);

      // Create new ProcessState
      auto state_ptr = std::make_shared<ProcessState>();
      ProcessState& state = *state_ptr;

      // Assign a unique node ID for the threat graph
      state.node_id = threat_graph_->GenerateNodeId();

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
      auto pending_it = pending_images_.find(e->target_process_id);
      if (pending_it != pending_images_.end()) {
        for (const auto& region : pending_it->second) {
          state_ptr->loaded_images[region.start] = region;
        }
        LOG_WARN(
            "Processed {} pending LoadImage events for process {}, remaining "
            "{} processes in queue",
            pending_it->second.size(), e->target_process_id,
            pending_images_.size() - 1);
        pending_images_.erase(pending_it);
      }

      // Set parent process
      state.parent = TryGet(e->source_process_id);
      auto parent_ptr = state.parent.lock();
      if (parent_ptr) {
        std::lock_guard<std::mutex> lock(parent_ptr->state_mu);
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
        auto [it, inserted] =
            states_.try_emplace(e->target_process_id, state_ptr);
        if (!inserted) {
          // PID reused, move the old process to terminated_states_
          auto old = it->second;
          terminated_states_.push_back(old);
          terminated_since_last_gc_++;
          LOG_DEBUG(
              "PID {} reused, moved old process '{}' to terminated_states_ "
              "(total terminated: {})",
              e->target_process_id, old->name, terminated_states_.size());
          it->second = state_ptr;
        }

        // Add new process to ThreatGraphV2
        auto node = std::make_shared<ThreatNode>();
        node->value = std::weak_ptr<ProcessState>(state_ptr);
        threat_graph_->AddNode(state.node_id, node);

        // Add edge from parent if available
        if (parent_ptr && !parent_ptr->is_protected_process) {
          auto parent_node = threat_graph_->FindNode(parent_ptr->node_id);
          if (parent_node) {
            auto edge = std::make_shared<ThreatEdge>();
            edge->type = ThreatEdgeType::kCreateProcess;
            edge->source = parent_node;
            edge->target = node;
            threat_graph_->AddEdge(edge);
          }
        }

        // Check if garbage collection should be triggered
        MaybeCollectGarbage();
      }

      break;
    }

    case telemetry::TelemetryType::kLoadImage: {
      auto* e = static_cast<telemetry::LoadImageEvent*>(event);

      // Create memory region
      MemoryRegion region;
      region.start = e->image_base;
      region.end = e->image_base + e->image_size;

      auto state_ptr = TryGet(e->source_process_id);
      if (!state_ptr) {
        // Process not found, add to pending images
        pending_images_[e->source_process_id].push_back(region);
        LOG_WARN(
            "LoadImage event for unknown process {}, added to pending queue",
            e->source_process_id);
        break;
      }

      // Add loaded image to the map
      std::lock_guard<std::mutex> lock(state_ptr->state_mu);
      state_ptr->loaded_images[region.start] = region;

      break;
    }

    default:
      // Other event types not handled by ProcessService
      break;
  }
}

}  // namespace process
}  // namespace nobeacon
