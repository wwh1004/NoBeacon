#include "src/process/threat_graph.h"

#include <algorithm>
#include <cassert>

namespace nobeacon {
namespace process {

std::unique_ptr<ThreatGraph> ThreatGraph::Create(
    std::unique_lock<std::shared_mutex> states_lock) {
  auto graph = std::unique_ptr<ThreatGraph>(new ThreatGraph());
  graph->states_lock_ = std::move(states_lock);
  return graph;
}

size_t ThreatGraph::EdgeHashEqual::operator()(const Edge& edge) const {
  size_t h1 = edge.source.index();
  size_t h2 = edge.target.index();

  const void* p1 = ThreatGraph::GetNodePtr(edge.source);
  const void* p2 = ThreatGraph::GetNodePtr(edge.target);

  return h1 ^ (h2 << 1) ^ std::hash<const void*>{}(p1) ^
         (std::hash<const void*>{}(p2) << 2);
}

bool ThreatGraph::EdgeHashEqual::operator()(const Edge& a,
                                            const Edge& b) const {
  if (a.source.index() != b.source.index() ||
      a.target.index() != b.target.index()) {
    return false;
  }

  const void* p1_a = ThreatGraph::GetNodePtr(a.source);
  const void* p1_b = ThreatGraph::GetNodePtr(b.source);
  const void* p2_a = ThreatGraph::GetNodePtr(a.target);
  const void* p2_b = ThreatGraph::GetNodePtr(b.target);

  return p1_a == p1_b && p2_a == p2_b;
}

int ThreatGraph::AddProcess(std::shared_ptr<ProcessState> process,
                            Level level) {
  if (!process) {
    return 0;
  }

  // Protected processes are trusted, don't add them
  if (process->is_protected_process) {
    return 0;
  }

  int added_count = 0;

  // Get current level for this process
  auto it = visited_processes_.find(process.get());
  Level old_level = Level::kBasic;
  bool first_visit = (it == visited_processes_.end());

  if (!first_visit) {
    old_level = it->second;
  }

  // If requested level is not higher than current level, nothing to do
  if (!first_visit && level <= old_level) {
    return 0;
  }

  // Process kBasic
  if (first_visit) {
    // Add the process node
    nodes_.push_back(process);
    added_count++;

    visited_processes_[process.get()] = Level::kBasic;
    old_level = Level::kBasic;

    // Add parent process
    auto parent_ptr = process->parent.lock();
    if (parent_ptr) {
      added_count += AddProcess(parent_ptr, Level::kBasic);

      // Add edge from parent to this process
      Edge edge{parent_ptr, process};
      if (visited_edges_.find(edge) == visited_edges_.end()) {
        edges_.push_back(edge);
        visited_edges_.insert(edge);
        added_count++;
      }
    }
  }

  if (level <= Level::kBasic) {
    return added_count;
  }

  // Process kSuspicious
  if (old_level < Level::kSuspicious) {
    std::lock_guard<std::mutex> lock(process->state_mu);

    for (const auto& [base_addr, inject_info] : process->injected_pages) {
      // Ensure source process is added
      auto source_ptr = inject_info.source_process.lock();
      if (source_ptr) {
        added_count += AddProcess(source_ptr, Level::kSuspicious);
      }

      // Create Memory node
      auto memory = std::make_shared<Memory>();
      memory->pages = inject_info.pages;
      memory->holder = process;
      memory->allocator = source_ptr;
      memory->alloc_time = inject_info.inject_time;

      nodes_.push_back(memory);
      added_count++;

      // Add edge: holder -> memory
      Edge holder_edge{process, memory};
      assert(visited_edges_.find(holder_edge) == visited_edges_.end() &&
             "Memory holder edge should not exist");
      edges_.push_back(holder_edge);
      visited_edges_.insert(holder_edge);
      added_count++;

      // Add edge: allocator -> memory
      if (source_ptr) {
        Edge allocator_edge{source_ptr, memory};
        assert(visited_edges_.find(allocator_edge) == visited_edges_.end() &&
               "Memory allocator edge should not exist");
        edges_.push_back(allocator_edge);
        visited_edges_.insert(allocator_edge);
        added_count++;
      }
    }

    visited_processes_[process.get()] = Level::kSuspicious;
    old_level = Level::kSuspicious;
  }

  if (level <= Level::kSuspicious) {
    return added_count;
  }

  // Process kThreat
  if (old_level < Level::kThreat) {
    std::lock_guard<std::mutex> lock(process->state_mu);

    // Recursively add all child processes
    for (const auto& child_ptr : process->children) {
      if (child_ptr) {
        added_count += AddProcess(child_ptr, Level::kThreat);

        // Add edge from this process to child
        Edge edge{process, child_ptr};
        if (visited_edges_.find(edge) == visited_edges_.end()) {
          edges_.push_back(edge);
          visited_edges_.insert(edge);
          added_count++;
        }
      }
    }

    visited_processes_[process.get()] = Level::kThreat;
  }

  return added_count;
}

bool ThreatGraph::CompareNodes(const Node& a, const Node& b) {
  auto get_time = [](const Node& node) -> std::chrono::milliseconds {
    if (std::holds_alternative<std::shared_ptr<ProcessState>>(node)) {
      return std::get<std::shared_ptr<ProcessState>>(node)->create_time;
    } else {
      auto mem = std::get<std::shared_ptr<Memory>>(node);
      if (mem->alloc_time.count() == 0 && mem->allocator) {
        return mem->allocator->create_time;
      }
      return mem->alloc_time;
    }
  };

  auto time_a = get_time(a);
  auto time_b = get_time(b);

  // a. Compare by time (earlier first)
  if (time_a != time_b) {
    return time_a < time_b;
  }

  bool a_is_process = std::holds_alternative<std::shared_ptr<ProcessState>>(a);
  bool b_is_process = std::holds_alternative<std::shared_ptr<ProcessState>>(b);

  // b. Process < Memory
  if (a_is_process != b_is_process) {
    return a_is_process;  // true if a is process, false if a is memory
  }

  // c. If both are Memory, compare by pages.start
  if (!a_is_process) {
    auto mem_a = std::get<std::shared_ptr<Memory>>(a);
    auto mem_b = std::get<std::shared_ptr<Memory>>(b);
    if (mem_a->pages.start != mem_b->pages.start) {
      return mem_a->pages.start < mem_b->pages.start;
    }
  }

  // d. Should not reach here for valid distinct nodes
  assert(false && "Unexpected node comparison case");
  return false;
}

bool ThreatGraph::CompareEdges(const Edge& a, const Edge& b) {
  // a. Compare source nodes
  if (GetNodePtr(a.source) != GetNodePtr(b.source)) {
    return CompareNodes(a.source, b.source);
  }

  // b. Compare target nodes
  if (GetNodePtr(a.target) != GetNodePtr(b.target)) {
    return CompareNodes(a.target, b.target);
  }

  // c. Should not reach here for valid distinct edges
  assert(false && "Unexpected edge comparison case");
  return false;
}

void ThreatGraph::SortNodes() {
  std::sort(nodes_.begin(), nodes_.end(), CompareNodes);
}

void ThreatGraph::SortEdges() {
  std::sort(edges_.begin(), edges_.end(), CompareEdges);
}

std::string ThreatGraph::ToDot() {
  // TODO: Implement DOT format generation
  return "";
}

}  // namespace process
}  // namespace nobeacon
