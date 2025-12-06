#ifndef NOBEACON_PROCESS_TRACE_GRAPH_H_
#define NOBEACON_PROCESS_TRACE_GRAPH_H_

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <variant>
#include <vector>

#include "src/process/process_state.h"

namespace nobeacon {
namespace process {

// Forward declarations
class ProcessService;
struct TraceNode;
struct TraceEdge;

// Edge types in the trace graph
enum class TraceEdgeType {
  kCreateProcess,  // Parent process creates child process
  kAllocVmLocal,   // Process allocates local memory
  kHoldVmRemote,   // Process holds remote memory
  kAllocVmRemote,  // Process allocates remote memory
};

// Edge in the trace graph
struct TraceEdge {
  TraceEdgeType type;
  std::shared_ptr<TraceNode> source;
  std::shared_ptr<TraceNode> target;
};

// Node in the trace graph
struct TraceNode {
  using Value =
      std::variant<std::weak_ptr<ProcessState>, std::weak_ptr<MemoryInfo>>;

  Value value;
  std::vector<std::shared_ptr<TraceEdge>> out_edges;
  std::vector<std::shared_ptr<TraceEdge>> in_edges;
};

// Real-time trace graph that lives with ProcessService
class TraceGraph {
 public:
  // Constructor requires a reference to states_mu_ from ProcessService
  explicit TraceGraph(std::shared_mutex& states_mu);
  ~TraceGraph() = default;

  // Disable copy and move operations
  TraceGraph(const TraceGraph&) = delete;
  TraceGraph& operator=(const TraceGraph&) = delete;
  TraceGraph(TraceGraph&&) = delete;
  TraceGraph& operator=(TraceGraph&&) = delete;

  // Get all nodes in the graph (requires external lock)
  const std::map<NodeId, std::shared_ptr<TraceNode>>& nodes() const {
    return nodes_;
  }

  // Garbage collection: removes nodes with expired weak_ptr values
  // and cleans up associated edges
  void CollectGarbage();

  // Generate a new unique node ID
  NodeId GenerateNodeId();

  // Generate DOT format representation of the graph
  std::string ToDot() const;

 private:
  friend class ProcessService;

  // Add a node to the graph (called by ProcessService)
  void AddNode(NodeId id, std::shared_ptr<TraceNode> node);

  // Add an edge between two nodes (called by ProcessService)
  void AddEdge(std::shared_ptr<TraceEdge> edge);

  // Find a node by its ID
  std::shared_ptr<TraceNode> FindNode(NodeId id) const;

  std::shared_mutex& states_mu_;  // Reference to ProcessService's states_mu_
  mutable std::shared_mutex nodes_mu_;
  std::map<NodeId, std::shared_ptr<TraceNode>> nodes_;
  std::atomic<NodeId> next_node_id_{1};
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_TRACE_GRAPH_H_
