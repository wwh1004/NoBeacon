#include "src/process/trace_graph.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "src/util/logger.h"
#include "src/util/string_utils.h"

namespace nobeacon {
namespace process {

namespace {
// Helper function to format time as YYYY:MM:DD HH:MM:SS:MS
std::string FormatTime(std::chrono::milliseconds ms) {
  auto time_point = std::chrono::system_clock::time_point(ms);
  auto time_t = std::chrono::system_clock::to_time_t(time_point);
  auto milliseconds = ms.count() % 1000;

  std::tm tm_buf;
  localtime_s(&tm_buf, &time_t);

  std::ostringstream oss;
  oss << std::put_time(&tm_buf, "%Y:%m:%d %H:%M:%S") << ":" << std::setfill('0')
      << std::setw(2) << (milliseconds / 10);
  return oss.str();
}
}  // namespace

TraceGraph::TraceGraph(std::shared_mutex& states_mu)
    : states_mu_(states_mu) {}

void TraceGraph::AddNode(NodeId id, std::shared_ptr<TraceNode> node) {
  std::unique_lock<std::shared_mutex> lock(nodes_mu_);
  nodes_[id] = std::move(node);
}

void TraceGraph::AddEdge(std::shared_ptr<TraceEdge> edge) {
  if (!edge || !edge->source || !edge->target) {
    return;
  }

  // Edges are stored in nodes, no separate storage needed
  edge->source->out_edges.push_back(edge);
  edge->target->in_edges.push_back(edge);
}

std::shared_ptr<TraceNode> TraceGraph::FindNode(NodeId id) const {
  std::shared_lock<std::shared_mutex> lock(nodes_mu_);
  auto it = nodes_.find(id);
  if (it != nodes_.end()) {
    return it->second;
  }
  return nullptr;
}

NodeId TraceGraph::GenerateNodeId() {
  return next_node_id_.fetch_add(1, std::memory_order_relaxed);
}

void TraceGraph::CollectGarbage() {
  // Lock both mutexes to prevent race with process state changes
  std::unique_lock<std::shared_mutex> states_lock(states_mu_);
  std::unique_lock<std::shared_mutex> nodes_lock(nodes_mu_);

  // Step 1: Find all nodes with expired weak_ptr values and collect their
  // pointers for O(1) lookup
  std::vector<NodeId> garbage_node_ids;
  std::unordered_set<TraceNode*> garbage_node_ptrs;
  for (const auto& [id, node] : nodes_) {
    bool is_expired = std::visit(
        [](const auto& weak_ptr) { return weak_ptr.expired(); }, node->value);
    if (is_expired) {
      garbage_node_ids.push_back(id);
      garbage_node_ptrs.insert(node.get());
    }
  }

  if (garbage_node_ids.empty()) {
    return;
  }

  LOG_DEBUG("TraceGraph: Collecting {} garbage nodes",
            garbage_node_ids.size());

  // Step 2: Remove edges connected to garbage nodes from all nodes
  for (auto& [id, node] : nodes_) {
    // Check if edge source or target is a garbage node (O(1) lookup)
    auto should_remove_edge =
        [&garbage_node_ptrs](const std::shared_ptr<TraceEdge>& edge) {
          if (!edge) {
            return true;
          }
          return garbage_node_ptrs.contains(edge->source.get()) ||
                 garbage_node_ptrs.contains(edge->target.get());
        };

    node->out_edges.erase(
        std::remove_if(node->out_edges.begin(), node->out_edges.end(),
                       should_remove_edge),
        node->out_edges.end());

    node->in_edges.erase(
        std::remove_if(node->in_edges.begin(), node->in_edges.end(),
                       should_remove_edge),
        node->in_edges.end());
  }

  // Step 3: Remove garbage nodes from the map
  for (NodeId id : garbage_node_ids) {
    nodes_.erase(id);
  }

  LOG_DEBUG("TraceGraph: Garbage collection complete, {} nodes remaining",
            nodes_.size());
}

std::string TraceGraph::ToDot() const {
  // Lock both mutexes to ensure consistent state
  std::shared_lock<std::shared_mutex> states_lock(states_mu_);
  std::shared_lock<std::shared_mutex> nodes_lock(nodes_mu_);

  std::ostringstream oss;

  oss << "digraph TraceGraph {\n";
  oss << "    node [penwidth=3, fontname=\"Helvetica-Bold\"];\n";
  oss << "    edge [penwidth=3, fontname=\"Helvetica\"];\n\n";

  // Track node IDs for processes and memory
  std::unordered_map<const TraceNode*, std::string> node_ids;
  int process_counter = 0;
  int memory_counter = 0;

  // Collect edges by type for grouping
  std::vector<std::pair<const TraceNode*, const TraceNode*>>
      create_process_edges;
  std::vector<std::pair<const TraceNode*, const TraceNode*>>
      alloc_local_edges;
  std::vector<std::pair<const TraceNode*, const TraceNode*>>
      hold_remote_edges;
  std::vector<std::pair<const TraceNode*, const TraceNode*>>
      alloc_remote_edges;

  // -------------------------
  // Process Nodes
  // -------------------------
  oss << "    // -------------------------\n";
  oss << "    // Process Nodes\n";
  oss << "    // -------------------------\n";
  oss << "    node [shape=circle, color=\"#1e1e1e\", fontcolor=\"#1e1e1e\"];\n";

  for (const auto& [id, node] : nodes_) {
    if (std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
      auto process_weak = std::get<std::weak_ptr<ProcessState>>(node->value);
      auto process = process_weak.lock();
      if (!process) {
        continue;  // Skip expired nodes
      }

      std::string node_id = "proc_" + std::to_string(process_counter++);
      node_ids[node.get()] = node_id;

      // Convert wstring name to UTF-8 string
      std::string name = util::WideToUtf8(process->name);

      // TODO: Check if process is marked as threat (need is_threat field
      // access)
      bool is_threat = false;
      {
        std::lock_guard<std::mutex> lock(process->state_mu);
        is_threat = process->is_threat;
      }

      // Format: {name} - {PID}\n{create_time}
      std::string time_str = FormatTime(process->create_time);
      oss << "    " << node_id << " [label=\"" << name << " - " << process->id
          << "\\n"
          << time_str << "\"";
      if (is_threat) {
        oss << ", color=\"#e03131\", fontcolor=\"#e03131\"";
      }
      oss << "];\n";

      // Collect edges from this node
      for (const auto& edge : node->out_edges) {
        if (!edge || !edge->target) continue;
        switch (edge->type) {
          case TraceEdgeType::kCreateProcess:
            create_process_edges.emplace_back(node.get(), edge->target.get());
            break;
          case TraceEdgeType::kAllocVmLocal:
            alloc_local_edges.emplace_back(node.get(), edge->target.get());
            break;
          case TraceEdgeType::kHoldVmRemote:
            hold_remote_edges.emplace_back(node.get(), edge->target.get());
            break;
          case TraceEdgeType::kAllocVmRemote:
            alloc_remote_edges.emplace_back(node.get(), edge->target.get());
            break;
        }
      }
    }
  }

  // -------------------------
  // Memory Nodes
  // -------------------------
  oss << "\n    // -------------------------\n";
  oss << "    // Memory Nodes\n";
  oss << "    // -------------------------\n";
  oss << "    node [shape=box, color=\"#1971c2\", fontcolor=\"#1971c2\"];\n";

  for (const auto& [id, node] : nodes_) {
    if (std::holds_alternative<std::weak_ptr<MemoryInfo>>(node->value)) {
      auto memory_weak = std::get<std::weak_ptr<MemoryInfo>>(node->value);
      auto memory = memory_weak.lock();
      if (!memory) {
        continue;  // Skip expired nodes
      }

      std::string node_id = "mem_" + std::to_string(memory_counter++);
      node_ids[node.get()] = node_id;

      // Determine if local or remote memory
      bool is_remote = !memory->remote_allocator.expired();
      const char* label_prefix = is_remote ? "RemoteVm" : "LocalVm";

      // Format: RemoteVm/LocalVm(0xADDRESS, 0xSIZE)\n{alloc_time}
      char addr_info[128];
      snprintf(addr_info, sizeof(addr_info), "%s(0x%08llx, 0x%llx)",
               label_prefix, memory->region.start,
               memory->region.end - memory->region.start);

      std::string time_str = FormatTime(memory->alloc_time);
      oss << "    " << node_id << " [label=\"" << addr_info << "\\n"
          << time_str << "\"];\n";
    }
  }

  // -------------------------
  // Edges
  // -------------------------

  // kCreateProcess: Parent -> Child
  if (!create_process_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // kCreateProcess: Parent -> Child\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Create\", fontsize=14, color=\"#1e1e1e\", "
           "fontcolor=\"#1e1e1e\", style=solid];\n";

    for (const auto& [source, target] : create_process_edges) {
      auto src_it = node_ids.find(source);
      auto tgt_it = node_ids.find(target);
      if (src_it != node_ids.end() && tgt_it != node_ids.end()) {
        oss << "    " << src_it->second << " -> " << tgt_it->second << ";\n";
      }
    }
  }

  // kHoldVmRemote: Holder -> Memory
  if (!hold_remote_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // kHoldVmRemote: Holder -> Memory\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Hold\", style=dashed, fontsize=14, "
           "color=\"#1e1e1e\", fontcolor=\"#1e1e1e\"];\n";

    for (const auto& [source, target] : hold_remote_edges) {
      auto src_it = node_ids.find(source);
      auto tgt_it = node_ids.find(target);
      if (src_it != node_ids.end() && tgt_it != node_ids.end()) {
        oss << "    " << src_it->second << " -> " << tgt_it->second << ";\n";
      }
    }
  }

  // kAllocVmRemote: Allocator -> Memory
  if (!alloc_remote_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // kAllocVmRemote: Allocator -> Memory\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Alloc\", style=dashed, fontsize=14, "
           "color=\"#f08c00\", fontcolor=\"#f08c00\"];\n";

    for (const auto& [source, target] : alloc_remote_edges) {
      auto src_it = node_ids.find(source);
      auto tgt_it = node_ids.find(target);
      if (src_it != node_ids.end() && tgt_it != node_ids.end()) {
        oss << "    " << src_it->second << " -> " << tgt_it->second << ";\n";
      }
    }
  }

  // kAllocVmLocal: Process -> Memory
  if (!alloc_local_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // kAllocVmLocal: Process -> Memory\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"AllocLocal\", style=dashed, fontsize=14, "
           "color=\"#2f9e44\", fontcolor=\"#2f9e44\"];\n";

    for (const auto& [source, target] : alloc_local_edges) {
      auto src_it = node_ids.find(source);
      auto tgt_it = node_ids.find(target);
      if (src_it != node_ids.end() && tgt_it != node_ids.end()) {
        oss << "    " << src_it->second << " -> " << tgt_it->second << ";\n";
      }
    }
  }

  oss << "}\n";

  return oss.str();
}

}  // namespace process
}  // namespace nobeacon
