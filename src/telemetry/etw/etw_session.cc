// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/etw/etw_session.h"

namespace nobeacon {
namespace telemetry {
namespace etw {

template <typename T>
EtwSession<T>::EtwSession(const std::wstring& name) : trace_(name) {}

template <typename T>
EtwSession<T>::~EtwSession() {
  if (is_running_) {
    Stop();
  }
}

template <typename T>
void EtwSession<T>::Enable(const ProviderType& provider) {
  std::lock_guard<std::mutex> lock(mutex_);
  trace_.enable(provider);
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
bool EtwSession<T>::Start() {
  std::lock_guard<std::mutex> lock(mutex_);
  
  ++ref_count_;

  if (is_running_) {
    return true;
  }

  try {
    // Start the trace in a separate thread to avoid blocking
    worker_thread_ = std::thread(&EtwSession<T>::Worker, this);
    is_running_ = true;
    return true;
  } catch (...) {
    --ref_count_;
    return false;
  }
}

template <typename T>
bool EtwSession<T>::Stop() {
  std::lock_guard<std::mutex> lock(mutex_);
  
  if (ref_count_ > 0) {
    --ref_count_;
  }

  if (!is_running_ || ref_count_ > 0) {
    return true;
  }

  try {
    // Stop the trace (this will cause worker thread to exit)
    trace_.stop();
    is_running_ = false;
    
    // Wait for worker thread to finish
    if (worker_thread_.joinable()) {
      // Unlock during join to avoid deadlock
      mutex_.unlock();
      worker_thread_.join();
      mutex_.lock();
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
