#ifndef NOBEACON_PROCESS_TRACE_GRAPH_H_
#define NOBEACON_PROCESS_TRACE_GRAPH_H_

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_set>
#include <variant>
#include <vector>

#include "src/process/process_state.h"
#include "src/util/callback_list.h"

namespace nobeacon {

// Forward declaration
namespace detection {
class DetectionService;
}  // namespace detection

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

// Represents the trace level for adding processes to the graph
enum class TraceLevel {
  kBasic,       // Not a threat
  kSuspicious,  // The process that AllocVmRemote to a threat process
  kThreat       // a) The memory region is marked as threat
                // b) The process is marked as threat or owns threat memory
};

// Node in the trace graph
struct TraceNode {
  using Value =
      std::variant<std::weak_ptr<ProcessState>, std::weak_ptr<MemoryInfo>>;

  mutable std::shared_mutex node_mu;
  Value value;
  TraceLevel level = TraceLevel::kBasic;
  std::vector<std::shared_ptr<TraceEdge>> out_edges;
  std::vector<std::shared_ptr<TraceEdge>> in_edges;
};

// Real-time trace graph that lives with ProcessService
class TraceGraph {
 public:
  // Callback invoked when UpgradeTraceLevel successfully changes a node's level
  // Parameters: (node, new_level)
  using UpgradeCallback =
      std::function<void(std::shared_ptr<TraceNode>, TraceLevel)>;
  using UpgradeCallbackHandle = util::CallbackList<UpgradeCallback>::Handle;

  // Callback invoked when AddEdge successfully adds an edge
  // Parameters: (edge, edge_type)
  using AddEdgeCallback =
      std::function<void(std::shared_ptr<TraceEdge>, TraceEdgeType)>;
  using AddEdgeCallbackHandle = util::CallbackList<AddEdgeCallback>::Handle;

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

  // Set the TraceLevel of a node by its ID
  // Only upgrades the level (kBasic -> kSuspicious -> kThreat)
  // Returns true if the node was found and level was changed
  //
  // Propagation rules when upgrading to kThreat:
  // 1. Memory+Threat -> allocator and holder processes become Threat
  //    (upgrades process node to Threat)
  // 2. Process+Threat -> outgoing kHoldVmRemote edges with is_exec=true
  //    -> allocator process (via kAllocVmRemote edge to that memory) becomes
  //    Suspicious
  bool UpgradeTraceLevel(NodeId id, TraceLevel level);

  // Overload that accepts a shared_ptr<TraceNode> directly
  // Returns true if the level was changed
  bool UpgradeTraceLevel(std::shared_ptr<TraceNode> node, TraceLevel level);

  // Garbage collection: removes nodes with expired weak_ptr values
  // and cleans up associated edges
  void CollectGarbage();

  // Generate a new unique node ID
  NodeId GenerateNodeId();

  // Create a ThreatGraph (subgraph) from this TraceGraph
  // If root is nullptr, starts from all nodes with TraceLevel > kBasic
  // If root is provided, starts from that specific node
  // Returns a new TraceGraph containing:
  // 1. All nodes with TraceLevel > kBasic (or the root node)
  // 2. For process nodes in selected set:
  //    - kThreat: Add all ancestor and descendant processes (recursively)
  //    - kSuspicious: Add only ancestor processes (recursively)
  // 3. All in/out connected nodes for kThreat process nodes
  //    (excludes memory nodes with is_exec=false)
  std::unique_ptr<TraceGraph> CreateThreatGraph(
      std::shared_ptr<TraceNode> root = nullptr) const;

  // Generate DOT format representation of the graph
  std::string ToDot() const;

  // Add a callback to be invoked when UpgradeTraceLevel succeeds
  // Returns a handle that can be used to remove the callback
  UpgradeCallbackHandle AddUpgradeCallback(UpgradeCallback callback);

  // Remove an upgrade callback by handle
  // Returns true if successful, false if handle not found
  bool RemoveUpgradeCallback(UpgradeCallbackHandle handle);

  // Add a callback to be invoked when AddEdge succeeds
  // Returns a handle that can be used to remove the callback
  AddEdgeCallbackHandle AddAddEdgeCallback(AddEdgeCallback callback);

  // Remove an add edge callback by handle
  // Returns true if successful, false if handle not found
  bool RemoveAddEdgeCallback(AddEdgeCallbackHandle handle);

  // Compute a hash of the graph structure
  // Hash is based on node insertion order and edge addition order
  // (does not consider different orderings of same content)
  uint64_t ComputeHash() const;

 private:
  friend class ProcessService;
  friend class detection::DetectionService;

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
  util::CallbackList<UpgradeCallback> upgrade_callbacks_;
  util::CallbackList<AddEdgeCallback> edge_callbacks_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_TRACE_GRAPH_H_
