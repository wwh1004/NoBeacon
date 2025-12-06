// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETW_ETW_SOURCE_H_
#define NOBEACON_TELEMETRY_ETW_ETW_SOURCE_H_

#include <memory>
#include <tuple>

#include "krabs/krabs.hpp"
#include "src/telemetry/etw/etw_session.h"
#include "src/telemetry/telemetry_source.h"
#include "src/util/logger.h"

namespace nobeacon {
namespace telemetry {
namespace etw {

//==============================================================================
// EtwSource
//==============================================================================

// EtwSource is a base class for ETW event collection.
// Uses CRTP pattern - T is the derived class.
// Template parameters:
//   T: Derived class type (CRTP)
//   SessionType: ETW session type (KernelEtwSession or UserEtwSession)
//   ProviderType: Provider type
//   Events: Event template types
// Derived classes must implement:
//   void OnRawEvent(const EVENT_RECORD& record,
//                   const krabs::trace_context& trace_context)
template <typename T, typename SessionType, typename ProviderType,
          typename... Events>
class EtwSource : public TelemetrySource {
 public:
  // Starts event collection.
  bool Start() override {
    if (is_started_) {
      return true;
    }

    bool success = etw_session_->Start();
    if (success) {
      is_started_ = true;
    }

    return success;
  }

  // Stops event collection.
  bool Stop() override {
    if (!is_started_) {
      return true;
    }

    bool success = etw_session_->Stop();
    if (success) {
      is_started_ = false;
    }

    return success;
  }

 protected:
  explicit EtwSource(std::shared_ptr<SessionType> etw_session,
                     ProviderType&& provider = {})
      : etw_session_(etw_session), provider_(std::move(provider)) {}

  // Registers the event callback and enables the provider.
  void EnableProvider() {
    // Register callback with the provider using CRTP.
    provider_.add_on_event_callback(
        [this](const EVENT_RECORD& record,
               const krabs::trace_context& trace_context) {
          ++this->raw_events_processed_;
          try {
            static_cast<T*>(this)->OnRawEvent(record, trace_context);
          } catch (const std::exception& e) {
            LOG_ERROR("Exception in {} callback: {}",
                      static_cast<T*>(this)->name(), e.what());
          } catch (...) {
            LOG_ERROR("Unknown exception in {} callback",
                      static_cast<T*>(this)->name());
          }
        });

    // Enable the provider in the trace session.
    etw_session_->Enable(provider_);
  }

  std::shared_ptr<SessionType> etw_session_;
  ProviderType provider_;
  std::tuple<Events...> event_templates_;

 private:
  bool is_started_ = false;
};

//==============================================================================
// KernelSource
//==============================================================================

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
class KernelSource
    : public EtwSource<T, KernelEtwSession, Provider, Events...> {
 protected:
  // Creates a kernel source with the given ETW session.
  explicit KernelSource(std::shared_ptr<KernelEtwSession> etw_session)
      : EtwSource<T, KernelEtwSession, Provider, Events...>(etw_session) {
    this->EnableProvider();
  }
};

//==============================================================================
// UserSource
//==============================================================================

// UserSource manages user-mode ETW event collection.
// Uses CRTP pattern - T is the derived class.
// Template parameters:
//   T: Derived class type (CRTP)
//   Events: Event template types
// Derived classes must implement:
//   void OnRawEvent(const EVENT_RECORD& record,
//                   const krabs::trace_context& trace_context)
template <typename T, typename... Events>
class UserSource
    : public EtwSource<T, UserEtwSession, krabs::provider<>, Events...> {
 protected:
  // Creates a user source with the given ETW session and provider GUID.
  UserSource(std::shared_ptr<UserEtwSession> etw_session, const GUID& guid)
      : EtwSource<T, UserEtwSession, krabs::provider<>, Events...>(
            etw_session, krabs::provider<>(guid)) {
    this->EnableProvider();
  }
};

}  // namespace etw
}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETW_ETW_SOURCE_H_
