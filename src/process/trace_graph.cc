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

// Helper function to convert TraceLevel to string
const char* TraceLevelToString(TraceLevel level) {
  switch (level) {
    case TraceLevel::kBasic:
      return "Basic";
    case TraceLevel::kSuspicious:
      return "Suspicious";
    case TraceLevel::kThreat:
      return "Threat";
    default:
      return "Unknown";
  }
}

// Helper function to format a node for DOT output
// Format: {node_id} [label="{node_label}\n{time}"{color}]; // {level}
std::string FormatNodeForDot(const std::string& node_id,
                             const std::string& node_label,
                             const std::string& time_str, TraceLevel level) {
  std::ostringstream oss;
  oss << "    " << node_id << " [label=\"" << node_label << "\\n"
      << time_str << "\"";
  if (level == TraceLevel::kThreat) {
    oss << ", color=\"#e03131\", fontcolor=\"#e03131\"";
  } else if (level == TraceLevel::kSuspicious) {
    oss << ", color=\"#f08c00\", fontcolor=\"#f08c00\"";
  }
  oss << "]; // " << TraceLevelToString(level) << "\n";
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

  {
    // Lock both source and target nodes
    std::unique_lock<std::shared_mutex> source_lock(edge->source->node_mu);
    std::unique_lock<std::shared_mutex> target_lock(edge->target->node_mu);

    // Edges are stored in nodes, no separate storage needed
    edge->source->out_edges.push_back(edge);
    edge->target->in_edges.push_back(edge);
  }

  // Invoke callbacks after adding edge
  edge_callbacks_.Invoke(edge, edge->type);
}

std::shared_ptr<TraceNode> TraceGraph::FindNode(NodeId id) const {
  std::shared_lock<std::shared_mutex> lock(nodes_mu_);
  auto it = nodes_.find(id);
  if (it != nodes_.end()) {
    return it->second;
  }
  return nullptr;
}

bool TraceGraph::UpgradeTraceLevel(NodeId id, TraceLevel level) {
  auto node = FindNode(id);
  if (!node) {
    return false;
  }
  return UpgradeTraceLevel(node, level);
}

bool TraceGraph::UpgradeTraceLevel(std::shared_ptr<TraceNode> node,
                                   TraceLevel level) {
  if (!node) {
    return false;
  }

  bool upgraded = false;
  {
    std::unique_lock<std::shared_mutex> node_lock(node->node_mu);
    // Only upgrade the level (kBasic < kSuspicious < kThreat)
    if (level > node->level) {
      node->level = level;
      upgraded = true;
    }
  }

  if (!upgraded) {
    return false;
  }

  // Invoke callbacks after successful upgrade
  upgrade_callbacks_.Invoke(node, level);

  // Apply propagation rules based on node type and level
  if (level == TraceLevel::kThreat) {
    // Check if this is a Memory node
    if (std::holds_alternative<std::weak_ptr<MemoryInfo>>(node->value)) {
      // Rule 1: Memory+Threat -> allocator process and holder process are
      // Threat
      std::shared_lock<std::shared_mutex> node_lock(node->node_mu);
      for (const auto& edge : node->in_edges) {
        if (!edge || !edge->source) {
          continue;
        }

        // Allocator process or holder process
        auto source_node = edge->source;
        if (!std::holds_alternative<std::weak_ptr<ProcessState>>(
                source_node->value)) {
          continue;
        }

        // Recursively upgrade the process node to Threat
        UpgradeTraceLevel(source_node, TraceLevel::kThreat);
      }
    }
    // Check if this is a Process node
    else if (std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
      // Rule 2: Process+Threat -> outgoing kHoldVmRemote with is_exec=true ->
      // allocator is Suspicious
      std::shared_lock<std::shared_mutex> node_lock(node->node_mu);
      for (const auto& edge : node->out_edges) {
        if (!edge || edge->type != TraceEdgeType::kHoldVmRemote ||
            !edge->target) {
          continue;
        }

        // Held memory node
        auto memory_node = edge->target;
        if (!std::holds_alternative<std::weak_ptr<MemoryInfo>>(
                memory_node->value)) {
          continue;
        }

        auto memory_weak =
            std::get<std::weak_ptr<MemoryInfo>>(memory_node->value);
        auto memory = memory_weak.lock();
        if (!memory || !memory->is_exec) {
          continue;
        }

        // Find the allocator (source of kAllocVmRemote edge to this memory)
        std::shared_lock<std::shared_mutex> memory_node_lock(
            memory_node->node_mu);
        for (const auto& in_edge : memory_node->in_edges) {
          if (!in_edge || in_edge->type != TraceEdgeType::kAllocVmRemote ||
              !in_edge->source) {
            continue;
          }

          // Allocator process node
          auto allocator_node = in_edge->source;
          if (!std::holds_alternative<std::weak_ptr<ProcessState>>(
                  allocator_node->value)) {
            continue;
          }

          // Recursively mark allocator as Suspicious
          UpgradeTraceLevel(allocator_node, TraceLevel::kSuspicious);
        }
      }
    }
  }

  return true;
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

    std::unique_lock<std::shared_mutex> node_lock(node->node_mu);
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
  std::vector<TraceNode*> children_work_queue;
  std::vector<TraceNode*> parents_work_queue;

  if (root) {
    // Start from the provided root node
    selected_nodes.insert(root.get());
  } else {
    // Collect all nodes with TraceLevel > kBasic
    for (const auto& [id, node] : nodes_) {
      if (node->level > TraceLevel::kBasic) {
        selected_nodes.insert(node.get());
        if (std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
          // Add to work queue for further processing
          if (node->level == TraceLevel::kThreat) {
            children_work_queue.push_back(node.get());
          } else if (node->level == TraceLevel::kSuspicious) {
            parents_work_queue.push_back(node.get());
          }
        }
      }
    }
  }

  // Step 2: For process nodes in selected set:
  // - kThreat: add all ancestor and descendant processes (recursively)
  // - kSuspicious: add only ancestor processes (recursively)
  std::unordered_set<TraceNode*> nodes_to_add;

  // Lambda to process edges (for kCreateProcess edges)
  auto process_create_edges =
      [&](const std::vector<std::shared_ptr<TraceEdge>>& edges, bool is_in,
          std::vector<TraceNode*>& work_queue) {
        for (const auto& edge : edges) {
          if (edge && edge->type == TraceEdgeType::kCreateProcess) {
            TraceNode* related_node =
                is_in ? edge->source.get() : edge->target.get();
            if (related_node && !selected_nodes.contains(related_node) &&
                !nodes_to_add.contains(related_node)) {
              nodes_to_add.insert(related_node);
              work_queue.push_back(related_node);
            }
          }
        }
      };

  // Process kThreat nodes: add both ancestors and descendants
  while (!children_work_queue.empty()) {
    TraceNode* node = children_work_queue.back();
    children_work_queue.pop_back();

    // Add parent processes (ancestors)
    process_create_edges(node->in_edges, true, parents_work_queue);

    // Add child processes (descendants)
    process_create_edges(node->out_edges, false, children_work_queue);
  }

  // Process kSuspicious nodes: add only ancestors
  while (!parents_work_queue.empty()) {
    TraceNode* node = parents_work_queue.back();
    parents_work_queue.pop_back();

    // Add parent processes (ancestors only)
    process_create_edges(node->in_edges, true, parents_work_queue);
    // Do NOT add descendants for kSuspicious nodes
  }

  selected_nodes.insert(nodes_to_add.begin(), nodes_to_add.end());

  // Step 3: For kThreat process nodes, add all in/out connected nodes
  // (excludes memory nodes with is_exec=false)
  nodes_to_add.clear();

  // Lambda to process edges and filter out non-executable memory nodes
  auto process_edges_filter_memory =
      [&](const std::vector<std::shared_ptr<TraceEdge>>& edges, bool is_in) {
        for (const auto& edge : edges) {
          if (edge) {
            TraceNode* related_node =
                is_in ? edge->source.get() : edge->target.get();
            if (related_node) {
              // Check if related node is a memory node with is_exec=false
              if (std::holds_alternative<std::weak_ptr<MemoryInfo>>(
                      related_node->value)) {
                auto memory_weak =
                    std::get<std::weak_ptr<MemoryInfo>>(related_node->value);
                auto memory = memory_weak.lock();
                if (memory && !memory->is_exec) {
                  continue;  // Skip non-executable memory nodes
                }
              }
              nodes_to_add.insert(related_node);
            }
          }
        }
      };

  for (TraceNode* node : selected_nodes) {
    if (node->level != TraceLevel::kThreat) {
      continue;
    }
    if (!std::holds_alternative<std::weak_ptr<ProcessState>>(node->value)) {
      continue;  // Only process nodes
    }

    // Add all nodes connected via incoming and outgoing edges
    process_edges_filter_memory(node->in_edges, true);
    process_edges_filter_memory(node->out_edges, false);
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

      // Format: {name} - {PID}\n{create_time}
      std::string node_label = name + " - " + std::to_string(process->id);
      std::string time_str = FormatTime(process->create_time);
      oss << FormatNodeForDot(node_id, node_label, time_str, node->level);

      // Collect edges from this node
      for (const auto& edge : node->out_edges) {
        if (!edge || !edge->target) {
          continue;
        }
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
      oss << FormatNodeForDot(node_id, addr_info, time_str, node->level);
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
    oss << "    edge [label=\"AllocRemote\", style=dashed, fontsize=14, "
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
           "color=\"#1971c2\", fontcolor=\"#1971c2\"];\n";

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

TraceGraph::UpgradeCallbackHandle TraceGraph::AddUpgradeCallback(
    UpgradeCallback callback) {
  return upgrade_callbacks_.Add(std::move(callback));
}

bool TraceGraph::RemoveUpgradeCallback(UpgradeCallbackHandle handle) {
  return upgrade_callbacks_.Remove(handle);
}

TraceGraph::AddEdgeCallbackHandle TraceGraph::AddAddEdgeCallback(
    AddEdgeCallback callback) {
  return edge_callbacks_.Add(std::move(callback));
}

bool TraceGraph::RemoveAddEdgeCallback(AddEdgeCallbackHandle handle) {
  return edge_callbacks_.Remove(handle);
}

uint64_t TraceGraph::ComputeHash() const {
  std::shared_lock<std::shared_mutex> lock(nodes_mu_);

  // Use FNV-1a hash algorithm
  constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
  constexpr uint64_t kFnvPrime = 1099511628211ULL;

  uint64_t hash = kFnvOffsetBasis;

  // Hash node IDs in insertion order (using std::map's sorted order)
  for (const auto& [id, node] : nodes_) {
    hash ^= id;
    hash *= kFnvPrime;

    // Hash node level
    hash ^= static_cast<uint64_t>(node->level);
    hash *= kFnvPrime;

    // Hash edge count and types
    std::shared_lock<std::shared_mutex> node_lock(node->node_mu);
    hash ^= node->out_edges.size();
    hash *= kFnvPrime;

    for (const auto& edge : node->out_edges) {
      if (edge && edge->target) {
        // Hash edge type
        hash ^= static_cast<uint64_t>(edge->type);
        hash *= kFnvPrime;
      }
    }
  }

  return hash;
}

}  // namespace process
}  // namespace nobeacon
