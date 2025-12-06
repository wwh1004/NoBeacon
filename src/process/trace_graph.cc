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

TraceGraph::TraceGraph(std::shared_mutex& states_mu) : states_mu_(states_mu) {}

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

bool TraceGraph::SetTraceLevel(NodeId id, TraceLevel level) {
  std::unique_lock<std::shared_mutex> lock(nodes_mu_);
  auto it = nodes_.find(id);
  if (it == nodes_.end()) {
    return false;
  }

  auto& node = it->second;
  // Only upgrade the level (kBasic < kSuspicious < kThreat)
  if (level > node->level) {
    node->level = level;
    return true;
  }
  return false;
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

  LOG_DEBUG("TraceGraph: Collecting {} garbage nodes", garbage_node_ids.size());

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

std::unique_ptr<TraceGraph> TraceGraph::CreateThreatGraph(
    std::shared_ptr<TraceNode> root) const {
  // Lock both mutexes to ensure consistent state
  std::shared_lock<std::shared_mutex> states_lock(states_mu_);
  std::shared_lock<std::shared_mutex> nodes_lock(nodes_mu_);

  // Create subgraph with same states_mu_ reference
  // Subgraph lifetime must be <= parent graph lifetime
  auto threat_graph = std::unique_ptr<TraceGraph>(new TraceGraph(states_mu_));

  // Step 1: Collect root nodes (TraceLevel > kBasic)
  std::unordered_set<TraceNode*> selected_nodes;

  if (root) {
    // Start from the provided root node
    selected_nodes.insert(root.get());
  } else {
    // Collect all nodes with TraceLevel > kBasic
    for (const auto& [id, node] : nodes_) {
      if (node->level > TraceLevel::kBasic) {
        selected_nodes.insert(node.get());
      }
    }
  }

  // Step 2: For process nodes in selected set, add all ancestor and descendant
  // processes (recursively)
  std::unordered_set<TraceNode*> nodes_to_add;
  std::vector<TraceNode*> work_queue(selected_nodes.begin(),
                                     selected_nodes.end());

  while (!work_queue.empty()) {
    TraceNode* node = work_queue.back();
    work_queue.pop_back();

    if (!std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
      continue;  // Skip non-process nodes
    }

    // Add parent processes via incoming kCreateProcess edges (ancestors)
    for (const auto& edge : node->in_edges) {
      if (edge && edge->type == TraceEdgeType::kCreateProcess && edge->source) {
        TraceNode* parent = edge->source.get();
        if (!selected_nodes.contains(parent) &&
            !nodes_to_add.contains(parent)) {
          nodes_to_add.insert(parent);
          work_queue.push_back(parent);  // Continue to find grandparents
        }
      }
    }

    // Add child processes via outgoing kCreateProcess edges (descendants)
    for (const auto& edge : node->out_edges) {
      if (edge && edge->type == TraceEdgeType::kCreateProcess && edge->target) {
        TraceNode* child = edge->target.get();
        if (!selected_nodes.contains(child) && !nodes_to_add.contains(child)) {
          nodes_to_add.insert(child);
          work_queue.push_back(child);  // Continue to find grandchildren
        }
      }
    }
  }
  selected_nodes.insert(nodes_to_add.begin(), nodes_to_add.end());

  // Step 3: For kThreat process nodes, add all in/out connected nodes
  nodes_to_add.clear();
  for (TraceNode* node : selected_nodes) {
    if (node->level != TraceLevel::kThreat) {
      continue;
    }
    if (!std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
      continue;  // Only process nodes
    }

    // Add all nodes connected via incoming edges
    for (const auto& edge : node->in_edges) {
      if (edge && edge->source) {
        nodes_to_add.insert(edge->source.get());
      }
    }

    // Add all nodes connected via outgoing edges
    for (const auto& edge : node->out_edges) {
      if (edge && edge->target) {
        nodes_to_add.insert(edge->target.get());
      }
    }
  }
  selected_nodes.insert(nodes_to_add.begin(), nodes_to_add.end());

  // Step 4: Create a mapping from old NodeId to new TraceNode
  // and copy nodes with their values
  std::unordered_map<TraceNode*, std::shared_ptr<TraceNode>> node_mapping;
  std::unordered_map<TraceNode*, NodeId> node_id_mapping;

  for (const auto& [id, node] : nodes_) {
    if (selected_nodes.contains(node.get())) {
      auto new_node = std::make_shared<TraceNode>();
      new_node->value = node->value;  // Copy the weak_ptr
      new_node->level = node->level;
      // Edges will be added later
      node_mapping[node.get()] = new_node;
      node_id_mapping[node.get()] = id;
      threat_graph->nodes_[id] = new_node;
    }
  }

  // Step 5: Copy edges between selected nodes
  for (TraceNode* old_node : selected_nodes) {
    auto new_node_it = node_mapping.find(old_node);
    if (new_node_it == node_mapping.end()) {
      continue;
    }
    auto& new_node = new_node_it->second;

    // Copy outgoing edges where both source and target are in selected set
    for (const auto& old_edge : old_node->out_edges) {
      if (!old_edge || !old_edge->target) {
        continue;
      }

      auto target_it = node_mapping.find(old_edge->target.get());
      if (target_it == node_mapping.end()) {
        continue;  // Target not in selected set
      }

      auto new_edge = std::make_shared<TraceEdge>();
      new_edge->type = old_edge->type;
      new_edge->source = new_node;
      new_edge->target = target_it->second;

      new_node->out_edges.push_back(new_edge);
      target_it->second->in_edges.push_back(new_edge);
    }
  }

  return threat_graph;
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
  std::vector<std::pair<const TraceNode*, const TraceNode*>> alloc_local_edges;
  std::vector<std::pair<const TraceNode*, const TraceNode*>> hold_remote_edges;
  std::vector<std::pair<const TraceNode*, const TraceNode*>> alloc_remote_edges;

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
