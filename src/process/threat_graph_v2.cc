#include "src/process/threat_graph_v2.h"

#include <algorithm>
#include <unordered_set>
#include <vector>

#include "src/util/logger.h"

namespace nobeacon {
namespace process {

void ThreatGraphV2::AddNode(NodeId id, std::shared_ptr<ThreatNode> node) {
  std::unique_lock<std::shared_mutex> lock(nodes_mu_);
  nodes_[id] = std::move(node);
}

void ThreatGraphV2::AddEdge(std::shared_ptr<ThreatEdge> edge) {
  if (!edge || !edge->source || !edge->target) {
    return;
  }

  // Edges are stored in nodes, no separate storage needed
  edge->source->out_edges.push_back(edge);
  edge->target->in_edges.push_back(edge);
}

std::shared_ptr<ThreatNode> ThreatGraphV2::FindNode(NodeId id) const {
  std::shared_lock<std::shared_mutex> lock(nodes_mu_);
  auto it = nodes_.find(id);
  if (it != nodes_.end()) {
    return it->second;
  }
  return nullptr;
}

NodeId ThreatGraphV2::GenerateNodeId() {
  return next_node_id_.fetch_add(1, std::memory_order_relaxed);
}

void ThreatGraphV2::CollectGarbage() {
  std::unique_lock<std::shared_mutex> lock(nodes_mu_);

  // Step 1: Find all nodes with expired weak_ptr values and collect their
  // pointers for O(1) lookup
  std::vector<NodeId> garbage_node_ids;
  std::unordered_set<ThreatNode*> garbage_node_ptrs;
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

  LOG_DEBUG("ThreatGraphV2: Collecting {} garbage nodes",
            garbage_node_ids.size());

  // Step 2: Remove edges connected to garbage nodes from all nodes
  for (auto& [id, node] : nodes_) {
    // Check if edge source or target is a garbage node (O(1) lookup)
    auto should_remove_edge =
        [&garbage_node_ptrs](const std::shared_ptr<ThreatEdge>& edge) {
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

  LOG_DEBUG("ThreatGraphV2: Garbage collection complete, {} nodes remaining",
            nodes_.size());
}

ThreatGraphHolder::ThreatGraphHolder(
    std::unique_lock<std::shared_mutex> states_lock,
    std::unique_lock<std::shared_mutex> nodes_lock,
    std::shared_ptr<ThreatGraphV2> graph)
    : states_lock_(std::move(states_lock)),
      nodes_lock_(std::move(nodes_lock)),
      graph_(std::move(graph)) {}

}  // namespace process
}  // namespace nobeacon
