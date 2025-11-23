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
    trace_.stop();
  }
}

template <typename T>
void EtwSession<T>::Enable(const ProviderType& provider) {
  trace_.enable(provider);
}

template <typename T>
bool EtwSession<T>::Start() {
  ++ref_count_;

  if (is_running_) {
    return true;
  }

  try {
    trace_.start();
    is_running_ = true;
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
    trace_.stop();
    is_running_ = false;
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
