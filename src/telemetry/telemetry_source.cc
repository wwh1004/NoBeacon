// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/telemetry_source.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "src/telemetry/telemetry_service.h"

namespace nobeacon {
namespace telemetry {

void TelemetrySource::OnEvent(TelemetryEvent* event) {
  if (!event) {
    return;
  }

  // Filter out events from the current process.
  uint32_t current_process_id = static_cast<uint32_t>(GetCurrentProcessId());
  if (event->source_process_id == current_process_id) {
    return;
  }

  // Increment produced counter.
  ++telemetry_events_produced_;

  // Forward to service if available.
  auto telemetry_service = telemetry_service_.lock();
  if (telemetry_service) {
    telemetry_service->DispatchEvent(event);
  }
}

bool TelemetrySource::OnRegister(
    std::weak_ptr<TelemetryService> telemetry_service) {
  telemetry_service_ = telemetry_service;
  return true;
}

}  // namespace telemetry
}  // namespace nobeacon
