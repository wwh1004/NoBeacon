// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_TELEMETRY_SOURCE_H_
#define NOBEACON_TELEMETRY_TELEMETRY_SOURCE_H_

#include <memory>

#include "src/telemetry/telemetry_event.h"

namespace nobeacon {
namespace telemetry {

// Forward declarations
class TelemetryService;

// Base class for telemetry event sources.
class TelemetrySource {
 public:
  virtual ~TelemetrySource() = default;

  // Disable copy and move operations.
  TelemetrySource(const TelemetrySource&) = delete;
  TelemetrySource& operator=(const TelemetrySource&) = delete;
  TelemetrySource(TelemetrySource&&) = delete;
  TelemetrySource& operator=(TelemetrySource&&) = delete;

 protected:
  TelemetrySource() = default;

  // Called when an event is received.
  // Filters out events from the current process and synchronizes access.
  void OnEvent(TelemetryEvent* event);

  // Called when the source is registered with a service.
  // Returns true if registration is successful.
  virtual bool OnRegister(std::weak_ptr<TelemetryService> telemetry_service);

  // Starts the telemetry source.
  // Returns true if successful, false otherwise.
  virtual bool Start() = 0;

  // Stops the telemetry source.
  // Returns true if successful, false otherwise.
  virtual bool Stop() = 0;

 private:
  friend class TelemetryService;

  std::weak_ptr<TelemetryService> telemetry_service_;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_TELEMETRY_SOURCE_H_
