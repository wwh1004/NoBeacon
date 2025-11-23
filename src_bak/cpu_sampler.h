#pragma once

#include <atomic>
#include <cstdint>
#include <krabs.hpp>
#include <mutex>
#include <ostream>
#include <thread>
#include <unordered_map>
#include <vector>

// Lightweight, sharded sampler accumulator for frequent updates.
// Maintains map<pid, map<ip, count>> with striped locking for performance.
class CPUSampler {
 public:
  static CPUSampler &Instance();

  // record one sample
  void Add(uint32_t pid, uint64_t ip) noexcept;

  // dump aggregated results to an output stream
  void Dump(std::ostream &os) const;

  // start/stop the kernel sampling trace
  void Start();
  void Stop();

 private:
  CPUSampler();
  ~CPUSampler();

  inline uint64_t GetPerformanceCounterPeriodNs() {
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    return 1'000'000'000 / frequency.QuadPart;
  }

  // number of stripes (power of two for modulo via mask)
  static constexpr size_t kStripes = 4096;

  // stripe mutexes
  std::vector<std::mutex> stripes_;

  // data: pid -> (ip -> count)
  std::unordered_map<uint32_t, std::unordered_map<uint64_t, uint64_t>> data_;

  // krabs-related members (opaque forward declarations in header)
  std::unique_ptr<krabs::kernel_trace> kernel_trace_;
  std::unique_ptr<krabs::kernel::profile_provider> profile_provider_;
  std::thread kernel_thread_;
  std::mutex start_stop_mutex_;
  std::atomic<bool> running_{false};
};
