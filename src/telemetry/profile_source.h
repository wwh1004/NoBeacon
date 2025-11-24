// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_PROFILE_SOURCE_H_
#define NOBEACON_TELEMETRY_PROFILE_SOURCE_H_

#include "src/telemetry/etw/kernel_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// ProfileSource monitors CPU sampling events.
class ProfileSource
    : public etw::KernelSource<ProfileSource, krabs::kernel::profile_provider,
                                CpuSamplingEvent> {
 public:
  explicit ProfileSource(std::shared_ptr<etw::KernelEtwSession> etw_session);
  ~ProfileSource() override = default;

  // Disable copy and move operations.
  ProfileSource(const ProfileSource&) = delete;
  ProfileSource& operator=(const ProfileSource&) = delete;
  ProfileSource(ProfileSource&&) = delete;
  ProfileSource& operator=(ProfileSource&&) = delete;

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::KernelSource<ProfileSource,
                                  krabs::kernel::profile_provider,
                                  CpuSamplingEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_PROFILE_SOURCE_H_
