// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_
#define NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_

#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>

#include "krabsetw/krabs/krabs.hpp"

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

 private:
  // Worker thread function that runs the trace.
  void Worker();

  krabs::trace<T> trace_;
  std::thread worker_thread_;
  std::mutex mutex_;
  uint32_t ref_count_ = 0;
  bool is_running_ = false;
};

// Type aliases for kernel and user ETW sessions.
using KernelEtwSession = EtwSession<krabs::details::kt>;
using UserEtwSession = EtwSession<krabs::details::ut>;

}  // namespace etw
}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETW_ETW_SESSION_H_
