// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/profile_source.h"

namespace nobeacon {
namespace telemetry {

ProfileSource::ProfileSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ProfileSource, krabs::kernel::profile_provider,
                        CpuSamplingEvent>(etw_session) {}

void ProfileSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement CPU sampling event handling
}

}  // namespace telemetry
}  // namespace nobeacon
