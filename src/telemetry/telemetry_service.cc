// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/telemetry_service.h"

#include <memory>

namespace nobeacon {
namespace telemetry {

TelemetryService::CallbackHandle TelemetryService::AddCallback(
    TelemetryCallback callback) {
  std::lock_guard<std::mutex> lock(mutex_);
  return callbacks_.Add(std::move(callback));
}

bool TelemetryService::RemoveCallback(CallbackHandle handle) {
  std::lock_guard<std::mutex> lock(mutex_);
  return callbacks_.Remove(handle);
}

void TelemetryService::Register(std::unique_ptr<TelemetrySource> source) {
  if (!source) {
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  
  // Register the service with the source before transferring ownership.
  source->OnRegister(weak_from_this());
  
  // Transfer ownership to the service.
  sources_.push_back(std::move(source));
}

bool TelemetryService::Start() {
  std::lock_guard<std::mutex> lock(mutex_);

  if (is_running_) {
    return true;
  }

  bool all_started = true;
  for (const auto& source : sources_) {
    if (source && !source->Start()) {
      all_started = false;
    }
  }

  if (all_started) {
    is_running_ = true;
  }

  return all_started;
}

bool TelemetryService::Stop() {
  std::lock_guard<std::mutex> lock(mutex_);

  if (!is_running_) {
    return true;
  }

  bool all_stopped = true;
  for (const auto& source : sources_) {
    if (source && !source->Stop()) {
      all_stopped = false;
    }
  }

  if (all_stopped) {
    is_running_ = false;
  }

  return all_stopped;
}

void TelemetryService::DispatchEvent(TelemetryEvent* event) {
  std::lock_guard<std::mutex> lock(mutex_);
  
  if (!is_running_ || !event) {
    return;
  }

  callbacks_.Invoke(event);
}

}  // namespace telemetry
}  // namespace nobeacon
