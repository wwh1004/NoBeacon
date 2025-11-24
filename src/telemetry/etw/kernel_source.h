// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETW_KERNEL_SOURCE_H_
#define NOBEACON_TELEMETRY_ETW_KERNEL_SOURCE_H_

#include <memory>
#include <tuple>

#include "krabs/krabs.hpp"
#include "src/telemetry/etw/etw_session.h"
#include "src/telemetry/telemetry_source.h"
#include "src/util/logger.h"

namespace nobeacon {
namespace telemetry {
namespace etw {

// KernelSource manages kernel ETW event collection.
// Uses CRTP pattern - T is the derived class.
// Template parameters:
//   T: Derived class type (CRTP)
//   Provider: Kernel provider type
//   Events: Event template types
// Derived classes must implement:
//   void OnRawEvent(const EVENT_RECORD& record,
//                   const krabs::trace_context& trace_context)
template <typename T, typename Provider, typename... Events>
class KernelSource : public TelemetrySource {
 public:
  // Creates a kernel source with the given ETW session.
  explicit KernelSource(std::shared_ptr<KernelEtwSession> etw_session);

  // Destructor stops the source.
  ~KernelSource();

  // Disable copy and move operations.
  KernelSource(const KernelSource&) = delete;
  KernelSource& operator=(const KernelSource&) = delete;
  KernelSource(KernelSource&&) = delete;
  KernelSource& operator=(KernelSource&&) = delete;

  // Starts event collection.
  bool Start() override;

  // Stops event collection.
  bool Stop() override;

 protected:
  std::shared_ptr<KernelEtwSession> etw_session_;
  Provider provider_;
  std::tuple<Events...> event_templates_;

 private:
  bool is_started_ = false;
};

// Template implementation

template <typename T, typename Provider, typename... Events>
KernelSource<T, Provider, Events...>::KernelSource(
    std::shared_ptr<KernelEtwSession> etw_session)
    : etw_session_(etw_session) {
  // Register callback with the provider using CRTP.
  provider_.add_on_event_callback(
      [this](const EVENT_RECORD& record,
             const krabs::trace_context& trace_context) {
        try {
          static_cast<T*>(this)->OnRawEvent(record, trace_context);
        } catch (const std::exception& e) {
          LOG_ERROR("Exception in kernel event callback: {}", e.what());
        } catch (...) {
          LOG_ERROR("Unknown exception in kernel event callback");
        }
      });

  // Enable the provider in the trace session.
  if (etw_session_) {
    etw_session_->Enable(provider_);
  }
}

template <typename T, typename Provider, typename... Events>
KernelSource<T, Provider, Events...>::~KernelSource() {
  Stop();
}

template <typename T, typename Provider, typename... Events>
bool KernelSource<T, Provider, Events...>::Start() {
  if (is_started_) {
    return true;
  }

  if (!etw_session_) {
    return false;
  }

  bool success = etw_session_->Start();
  if (success) {
    is_started_ = true;
  }

  return success;
}

template <typename T, typename Provider, typename... Events>
bool KernelSource<T, Provider, Events...>::Stop() {
  if (!is_started_) {
    return true;
  }

  if (!etw_session_) {
    return false;
  }

  bool success = etw_session_->Stop();
  if (success) {
    is_started_ = false;
  }

  return success;
}

}  // namespace etw
}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETW_KERNEL_SOURCE_H_
