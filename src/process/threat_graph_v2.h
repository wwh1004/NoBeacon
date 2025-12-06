#ifndef NOBEACON_PROCESS_THREAT_GRAPH_V2_H_
#define NOBEACON_PROCESS_THREAT_GRAPH_V2_H_

#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <variant>
#include <vector>

#include "src/process/process_state.h"

namespace nobeacon {
namespace process {

// Forward declarations
class ProcessService;
struct ThreatNode;
struct ThreatEdge;

// Edge types in the threat graph
enum class ThreatEdgeType {
  kCreateProcess,  // Parent process creates child process
  kAllocVmLocal,   // Process allocates local memory
  kHoldVmRemote,   // Process holds remote memory
  kAllocVmRemote,  // Process allocates remote memory
};

// Edge in the threat graph
struct ThreatEdge {
  ThreatEdgeType type;
  std::shared_ptr<ThreatNode> source;
  std::shared_ptr<ThreatNode> target;
};

// Node in the threat graph
struct ThreatNode {
  using Value =
      std::variant<std::weak_ptr<ProcessState>, std::weak_ptr<MemoryInfo>>;

  Value value;
  std::vector<std::shared_ptr<ThreatEdge>> out_edges;
  std::vector<std::shared_ptr<ThreatEdge>> in_edges;
};

// Real-time threat graph that lives with ProcessService
class ThreatGraphV2 {
 public:
  ThreatGraphV2() = default;
  ~ThreatGraphV2() = default;

  // Disable copy and move operations
  ThreatGraphV2(const ThreatGraphV2&) = delete;
  ThreatGraphV2& operator=(const ThreatGraphV2&) = delete;
  ThreatGraphV2(ThreatGraphV2&&) = delete;
  ThreatGraphV2& operator=(ThreatGraphV2&&) = delete;

  // Get all nodes in the graph (requires external lock)
  const std::map<NodeId, std::shared_ptr<ThreatNode>>& nodes() const {
    return nodes_;
  }

  // Garbage collection: removes nodes with expired weak_ptr values
  // and cleans up associated edges
  // Should be called when terminated processes exceed threshold
  void CollectGarbage();

  // Generate a new unique node ID
  NodeId GenerateNodeId();

 private:
  friend class ProcessService;

  // Add a node to the graph (called by ProcessService)
  void AddNode(NodeId id, std::shared_ptr<ThreatNode> node);

  // Add an edge between two nodes (called by ProcessService)
  void AddEdge(std::shared_ptr<ThreatEdge> edge);

  // Find a node by its ID
  std::shared_ptr<ThreatNode> FindNode(NodeId id) const;

  mutable std::shared_mutex nodes_mu_;
  std::map<NodeId, std::shared_ptr<ThreatNode>> nodes_;
  std::atomic<NodeId> next_node_id_{1};
};

// RAII holder for accessing ThreatGraphV2 with proper locking
class ThreatGraphHolder {
 public:
  ThreatGraphHolder(std::unique_lock<std::shared_mutex> states_lock,
                    std::unique_lock<std::shared_mutex> nodes_lock,
                    std::shared_ptr<ThreatGraphV2> graph);

  ~ThreatGraphHolder() = default;

  // Disable copy operations
  ThreatGraphHolder(const ThreatGraphHolder&) = delete;
  ThreatGraphHolder& operator=(const ThreatGraphHolder&) = delete;

  // Allow move operations
  ThreatGraphHolder(ThreatGraphHolder&&) = default;
  ThreatGraphHolder& operator=(ThreatGraphHolder&&) = default;

  // Access the graph
  ThreatGraphV2* operator->() const { return graph_.get(); }
  ThreatGraphV2& operator*() const { return *graph_; }
  ThreatGraphV2* get() const { return graph_.get(); }

 private:
  std::unique_lock<std::shared_mutex> states_lock_;
  std::unique_lock<std::shared_mutex> nodes_lock_;
  std::shared_ptr<ThreatGraphV2> graph_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_THREAT_GRAPH_V2_H_
