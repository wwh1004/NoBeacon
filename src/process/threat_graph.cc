#include "src/process/threat_graph.h"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>
#include <string>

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

  // If process is marked as threat, upgrade level to kThreat
  if (process->is_threat) {
    level = Level::kThreat;
  }

  // If requested level is not higher than current level, nothing to do
  if (!first_visit && level <= old_level) {
    return 0;
  }

  // Update visited level
  visited_processes_[process.get()] = level;

  // Process kBasic
  if (first_visit) {
    // Add the process node
    nodes_.push_back(process);
    added_count++;

    // visited_processes_[process.get()] = Level::kBasic;
    old_level = Level::kBasic;

    // Add parent process
    auto parent_ptr = process->parent.lock();
    if (parent_ptr) {
      // Parent may be a protected process which can't be an edge source
      int t = AddProcess(parent_ptr, Level::kBasic);
      if (t > 0) {
        added_count += t;

        // Add edge from parent to this process
        Edge edge{parent_ptr, process};
        if (visited_edges_.find(edge) == visited_edges_.end()) {
          edges_.push_back(edge);
          visited_edges_.insert(edge);
          added_count++;
        }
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

    // visited_processes_[process.get()] = Level::kSuspicious;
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

    // Recursively add all injected processes
    for (const auto& target_ptr : process->injection_targets) {
      if (target_ptr) {
        added_count += AddProcess(target_ptr, Level::kThreat);

        // Add edge from this process to injected process
        Edge edge{process, target_ptr};
        if (visited_edges_.find(edge) == visited_edges_.end()) {
          edges_.push_back(edge);
          visited_edges_.insert(edge);
          added_count++;
        }
      }
    }

    // visited_processes_[process.get()] = Level::kThreat;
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
  std::ostringstream oss;

  oss << "digraph ThreatGraph {\n";
  // oss << "    layout=neato;\n";
  // oss << "    overlap=scale;\n";
  // oss << "    normalize=true;\n";
  // oss << "    mode=\"ipsep\";\n";
  // oss << "    sep=0.2;\n";
  oss << "    node [penwidth=3, fontname=\"Helvetica-Bold\"];\n";
  oss << "    edge [penwidth=3, fontname=\"Helvetica\"];\n\n";

  // Track node IDs for processes and memory
  std::unordered_map<const void*, std::string> node_ids;
  int process_counter = 0;
  int memory_counter = 0;

  // -------------------------
  // Process Nodes
  // -------------------------
  oss << "    // -------------------------\n";
  oss << "    // Process Nodes\n";
  oss << "    // -------------------------\n";
  oss << "    node [shape=circle, color=\"#1e1e1e\", fontcolor=\"#1e1e1e\"];\n";

  for (const auto& node : nodes_) {
    if (std::holds_alternative<std::shared_ptr<ProcessState>>(node)) {
      auto process = std::get<std::shared_ptr<ProcessState>>(node);
      std::string node_id = "proc_" + std::to_string(process_counter++);
      node_ids[process.get()] = node_id;

      // Convert wstring name to UTF-8 string
      std::string name = util::WideToUtf8(process->name);

      // Check if process is marked as threat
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
    }
  }

  // -------------------------
  // Memory Nodes
  // -------------------------
  oss << "\n    // -------------------------\n";
  oss << "    // Memory Nodes\n";
  oss << "    // -------------------------\n";
  oss << "    node [shape=box, color=\"#1971c2\", fontcolor=\"#1971c2\"];\n";

  for (const auto& node : nodes_) {
    if (std::holds_alternative<std::shared_ptr<Memory>>(node)) {
      auto memory = std::get<std::shared_ptr<Memory>>(node);
      std::string node_id = "mem_" + std::to_string(memory_counter++);
      node_ids[memory.get()] = node_id;

      // Format: RemoteVm(0xADDRESS, 0xSIZE)\n{alloc_time}
      char addr_info[128];
      snprintf(addr_info, sizeof(addr_info), "RemoteVm(0x%08llx, 0x%llx)",
               memory->pages.start, memory->pages.end - memory->pages.start);

      std::string time_str = FormatTime(memory->alloc_time);
      oss << "    " << node_id << " [label=\"" << addr_info << "\\n"
          << time_str << "\"];\n";
    }
  }

  // -------------------------
  // Edges
  // -------------------------
  // Group edges by type for better organization
  std::vector<Edge> parent_child_edges;
  std::vector<Edge> holder_memory_edges;
  std::vector<Edge> allocator_memory_edges;

  for (const auto& edge : edges_) {
    bool source_is_process =
        std::holds_alternative<std::shared_ptr<ProcessState>>(edge.source);
    bool target_is_process =
        std::holds_alternative<std::shared_ptr<ProcessState>>(edge.target);

    if (source_is_process && target_is_process) {
      // Parent -> Child
      parent_child_edges.push_back(edge);
    } else if (source_is_process && !target_is_process) {
      // Process -> Memory (either holder or allocator)
      auto source_process =
          std::get<std::shared_ptr<ProcessState>>(edge.source);
      auto target_memory = std::get<std::shared_ptr<Memory>>(edge.target);

      if (target_memory->holder.get() == source_process.get()) {
        holder_memory_edges.push_back(edge);
      } else {
        allocator_memory_edges.push_back(edge);
      }
    }
  }

  // Parent -> Child relationships
  if (!parent_child_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // Parent -> Child relationships\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Create\", fontsize=14, color=\"#1e1e1e\", "
           "fontcolor=\"#1e1e1e\"];\n";

    for (const auto& edge : parent_child_edges) {
      auto source_ptr = GetNodePtr(edge.source);
      auto target_ptr = GetNodePtr(edge.target);
      oss << "    " << node_ids[source_ptr] << " -> " << node_ids[target_ptr]
          << ";\n";
    }
  }

  // Holder -> Memory relationships
  if (!holder_memory_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // Holder -> Memory relationships\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Hold\", style=dashed, fontsize=14, "
           "color=\"#1e1e1e\", fontcolor=\"#1e1e1e\"];\n";

    for (const auto& edge : holder_memory_edges) {
      auto source_ptr = GetNodePtr(edge.source);
      auto target_ptr = GetNodePtr(edge.target);
      oss << "    " << node_ids[source_ptr] << " -> " << node_ids[target_ptr]
          << ";\n";
    }
  }

  // Allocator -> Memory relationships
  if (!allocator_memory_edges.empty()) {
    oss << "\n    // -------------------------\n";
    oss << "    // Allocator -> Memory relationships\n";
    oss << "    // -------------------------\n";
    oss << "    edge [label=\"Alloc\", style=dashed, fontsize=14, "
           "color=\"#f08c00\", fontcolor=\"#f08c00\"];\n";

    for (const auto& edge : allocator_memory_edges) {
      auto source_ptr = GetNodePtr(edge.source);
      auto target_ptr = GetNodePtr(edge.target);
      oss << "    " << node_ids[source_ptr] << " -> " << node_ids[target_ptr]
          << ";\n";
    }
  }

  oss << "}\n";

  return oss.str();
}

}  // namespace process
}  // namespace nobeacon
