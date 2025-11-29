#ifndef NOBEACON_PROCESS_THREAT_GRAPH_H_
#define NOBEACON_PROCESS_THREAT_GRAPH_H_

#include <chrono>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <variant>
#include <vector>

#include "src/process/process_state.h"

namespace nobeacon {
namespace process {

class ThreatGraph {
 public:
  // Represents a memory allocation in the threat graph
  struct Memory {
    MemoryRange pages;
    std::shared_ptr<ProcessState> holder;
    std::shared_ptr<ProcessState> allocator;
    std::chrono::milliseconds alloc_time;
  };

  // Represents the threat level for adding processes to the graph
  enum class Level {
    kBasic,       // Add only the process and its parent
    kSuspicious,  // Basic + injected memory pages
    kThreat       // Suspicious + children processes
  };

  // Node type in the threat graph (either a process or memory)
  using Node =
      std::variant<std::shared_ptr<ProcessState>, std::shared_ptr<Memory>>;

  // Represents an edge between two nodes in the threat graph
  struct Edge {
    Node source;
    Node target;
  };

  // Hash and equality for Edge (used internally)
  struct EdgeHashEqual {
    size_t operator()(const Edge& edge) const;
    bool operator()(const Edge& a, const Edge& b) const;
  };

  // Factory method to create ThreatGraph
  static std::unique_ptr<ThreatGraph> Create(
      std::unique_lock<std::shared_mutex> states_lock);

  // Disable copy and move operations.
  ThreatGraph(const ThreatGraph&) = delete;
  ThreatGraph& operator=(const ThreatGraph&) = delete;
  ThreatGraph(ThreatGraph&&) = delete;
  ThreatGraph& operator=(ThreatGraph&&) = delete;

  // Get nodes in the graph
  std::vector<Node>& nodes() { return nodes_; }
  const std::vector<Node>& nodes() const { return nodes_; }

  // Get edges in the graph
  std::vector<Edge>& edges() { return edges_; }
  const std::vector<Edge>& edges() const { return edges_; }

  // Add a process and its related nodes/edges based on the threat level
  // Returns the number of nodes + edges added/updated
  int AddProcess(std::shared_ptr<ProcessState> process, Level level);

  // Compare two nodes for sorting
  // Returns true if node a should come before node b
  static bool CompareNodes(const Node& a, const Node& b);

  // Compare two edges for sorting
  // Returns true if edge a should come before edge b
  static bool CompareEdges(const Edge& a, const Edge& b);

  // Sort nodes according to CompareNodes
  void SortNodes();

  // Sort edges according to CompareEdges
  void SortEdges();

  // Generate DOT format representation of the graph
  // TODO: Implementation pending
  std::string ToDot();

 private:
  ThreatGraph() = default;

  // Helper function to get raw pointer from a Node variant
  static const void* GetNodePtr(const Node& node) {
    if (std::holds_alternative<std::shared_ptr<ProcessState>>(node)) {
      return std::get<std::shared_ptr<ProcessState>>(node).get();
    } else {
      return std::get<std::shared_ptr<Memory>>(node).get();
    }
  }

  std::vector<Node> nodes_;
  std::unordered_map<ProcessState*, Level> visited_processes_;
  std::vector<Edge> edges_;
  std::unordered_set<Edge, EdgeHashEqual, EdgeHashEqual> visited_edges_;
  std::unique_lock<std::shared_mutex> states_lock_;
};

}  // namespace process
}  // namespace nobeacon

#endif  // NOBEACON_PROCESS_THREAT_GRAPH_H_
