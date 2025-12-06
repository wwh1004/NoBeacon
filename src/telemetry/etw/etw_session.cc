// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/etw/etw_session.h"

#include "src/util/logger.h"
#include "src/util/string_utils.h"

namespace nobeacon {
namespace telemetry {
namespace etw {

template <typename T>
EtwSession<T>::EtwSession(const std::wstring& name)
    : trace_(name),
      name_(util::WideToUtf8(name)),
      stats_(krabs::trace_stats(0, {})) {}

template <typename T>
EtwSession<T>::~EtwSession() {
  if (is_running_) {
    Stop();
  }
}

template <typename T>
void EtwSession<T>::Enable(const ProviderType& provider) {
  trace_.enable(provider);
}

template <typename T>
void EtwSession<T>::SetProperties(uint32_t buffer_size,
                                  uint32_t minimum_buffers,
                                  uint32_t maximum_buffers,
                                  uint32_t flush_timer) {
  EVENT_TRACE_PROPERTIES properties{};
  properties.BufferSize = buffer_size;
  properties.MinimumBuffers = minimum_buffers;
  properties.MaximumBuffers = maximum_buffers;
  properties.FlushTimer = flush_timer;
  trace_.set_trace_properties(&properties);
}

template <typename T>
void EtwSession<T>::Worker() {
  try {
    trace_.start();
  } catch (...) {
    // Trace stopped or encountered an error
  }
}

template <typename T>
void EtwSession<T>::StartPerfmon() {
  perfmon_stop_flag_.store(false, std::memory_order_release);
  perfmon_thread_ = std::thread(&EtwSession<T>::PerfmonWorker, this);
}

template <typename T>
void EtwSession<T>::StopPerfmon() {
  perfmon_stop_flag_.store(true, std::memory_order_release);
  perfmon_cv_.notify_all();

  if (perfmon_thread_.joinable()) {
    perfmon_thread_.join();
  }
}

template <typename T>
void EtwSession<T>::PerfmonWorker() {
  uint32_t last_events_lost = 0;

  while (true) {
    std::unique_lock<std::mutex> lock(perfmon_mutex_);
    if (perfmon_cv_.wait_for(lock, perfmon_interval_, [this] {
          return perfmon_stop_flag_.load(std::memory_order_acquire);
        })) {
      // Stop flag was set, exit the loop.
      break;
    }

    // Check for event loss.
    std::optional<krabs::trace_stats> stats;
    try {
      stats.emplace(trace_.query_stats());
    } catch (...) {
      LOG_ERROR("Failed to query {} ETW session stats", name_);
      continue;
    }

    uint32_t events_lost = stats->eventsLost;
    {
      std::lock_guard<std::mutex> stats_lock(stats_mutex_);
      stats_.emplace(std::move(*stats));
    }
    if (events_lost > last_events_lost) {
      uint32_t delta_lost = events_lost - last_events_lost;
      LOG_CRITICAL("Event loss detected in {} ETW session: {} events lost",
                   name_, delta_lost);
      last_events_lost = events_lost;
    }
  }
}

template <typename T>
bool EtwSession<T>::Start() {
  ++ref_count_;

  if (is_running_) {
    return true;
  }

  try {
    // Start the trace in a separate thread to avoid blocking
    worker_thread_ = std::thread(&EtwSession<T>::Worker, this);
    is_running_ = true;
    StartPerfmon();
    return true;
  } catch (...) {
    --ref_count_;
    return false;
  }
}

template <typename T>
bool EtwSession<T>::Stop() {
  if (ref_count_ > 0) {
    --ref_count_;
  }

  if (!is_running_ || ref_count_ > 0) {
    return true;
  }

  try {
    // Stop perfmon timer first, ensuring callback completes.
    StopPerfmon();

    // Stop the trace (this will cause worker thread to exit)
    trace_.stop();
    is_running_ = false;

    // Wait for worker thread to finish
    if (worker_thread_.joinable()) {
      worker_thread_.join();
    }

    return true;
  } catch (...) {
    return false;
  }
}

// Explicit template instantiations.
template class EtwSession<krabs::details::kt>;
template class EtwSession<krabs::details::ut>;

}  // namespace etw
}  // namespace telemetry
}  // namespace nobeacon
