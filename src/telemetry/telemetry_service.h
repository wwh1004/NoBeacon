// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_TELEMETRY_SERVICE_H_
#define NOBEACON_TELEMETRY_TELEMETRY_SERVICE_H_

#include <memory>
#include <mutex>
#include <vector>

#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"
#include "src/util/callback_list.h"

namespace nobeacon {
namespace telemetry {

// TelemetryService manages telemetry sources and event callbacks.
class TelemetryService : public std::enable_shared_from_this<TelemetryService> {
 public:
  using CallbackHandle = util::CallbackList<TelemetryCallback>::Handle;

  TelemetryService() = default;

  // Disable copy and move operations.
  TelemetryService(const TelemetryService&) = delete;
  TelemetryService& operator=(const TelemetryService&) = delete;
  TelemetryService(TelemetryService&&) = delete;
  TelemetryService& operator=(TelemetryService&&) = delete;

  // Adds a callback to be invoked when events are received.
  // Returns a handle that can be used to remove the callback.
  CallbackHandle AddCallback(TelemetryCallback callback);

  // Removes a callback by handle.
  // Returns true if successful, false if handle not found.
  bool RemoveCallback(CallbackHandle handle);

  // Registers a telemetry source with the service.
  // Takes ownership of the source.
  void Register(std::unique_ptr<TelemetrySource> source);

  // Starts all registered telemetry sources.
  // Returns true if all sources started successfully.
  bool Start();

  // Stops all registered telemetry sources.
  // Returns true if all sources stopped successfully.
  bool Stop();

  // Returns a const reference to all registered telemetry sources.
  const std::vector<std::unique_ptr<TelemetrySource>>& sources() const {
    return sources_;
  }

  // Internal method to dispatch events to callbacks.
  void DispatchEvent(TelemetryEvent* event);

 private:
  friend class TelemetrySource;

  util::CallbackList<TelemetryCallback> callbacks_;
  std::vector<std::unique_ptr<TelemetrySource>> sources_;
  std::mutex dispatch_mutex_;  // Only used in DispatchEvent
  bool is_running_ = false;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_TELEMETRY_SERVICE_H_
