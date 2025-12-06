// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_
#define NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#include "krabs/krabs.hpp"

namespace nobeacon {
namespace telemetry {
namespace etw {

// EtwSession manages an ETW trace session with reference counting.
// Template parameter T should be krabs::details::kt or krabs::details::ut.
template <typename T>
class EtwSession {
 public:
  using ProviderType = typename T::provider_type;

  // Creates an ETW session with the given name.
  explicit EtwSession(const std::wstring& name);

  // Destructor stops the session if still running.
  ~EtwSession();

  // Disable copy and move operations.
  EtwSession(const EtwSession&) = delete;
  EtwSession& operator=(const EtwSession&) = delete;
  EtwSession(EtwSession&&) = delete;
  EtwSession& operator=(EtwSession&&) = delete;

  // Enables a provider for this trace session.
  void Enable(const ProviderType& provider);

  // Sets the trace properties.
  // Must be called before Start().
  void SetProperties(uint32_t buffer_size, uint32_t minimum_buffers,
                     uint32_t maximum_buffers, uint32_t flush_timer);

  // Starts the trace session.
  // Increments reference count and starts if not already running.
  // Returns true if successful, false otherwise.
  bool Start();

  // Stops the trace session.
  // Decrements reference count and stops when count reaches zero.
  // Returns true if successful, false otherwise.
  bool Stop();

  // Gets the underlying trace object.
  krabs::trace<T>& trace() { return trace_; }
  const krabs::trace<T>& trace() const { return trace_; }

  // Returns the name of the session.
  const std::string& name() const { return name_; }

  // Sets the perfmon interval.
  // Default is 5000ms (5 seconds).
  void set_perfmon_interval(std::chrono::milliseconds interval) {
    perfmon_interval_ = interval;
  }

  // Returns the latest trace statistics from the perfmon worker.
  // Returns std::nullopt if no stats have been collected yet.
  std::optional<krabs::trace_stats> stats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
  }

 private:
  // Worker thread function that runs the trace.
  void Worker();

  // Starts the perfmon timer thread.
  void StartPerfmon();

  // Stops the perfmon timer thread and waits for callback completion.
  void StopPerfmon();

  // Perfmon worker thread function.
  void PerfmonWorker();

  krabs::trace<T> trace_;
  std::string name_;
  std::thread worker_thread_;
  uint32_t ref_count_ = 0;
  bool is_running_ = false;

  // Perfmon related members.
  std::chrono::milliseconds perfmon_interval_{5000};  // Default 5 seconds.
  std::atomic<bool> perfmon_stop_flag_{false};
  std::mutex perfmon_mutex_;
  std::condition_variable perfmon_cv_;
  std::thread perfmon_thread_;
  mutable std::mutex stats_mutex_;
  std::optional<krabs::trace_stats> stats_;
};

// Type aliases for kernel and user ETW sessions.
using KernelEtwSession = EtwSession<krabs::details::kt>;
using UserEtwSession = EtwSession<krabs::details::ut>;

}  // namespace etw
}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_
