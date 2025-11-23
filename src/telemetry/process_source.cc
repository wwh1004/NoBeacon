// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/process_source.h"

namespace nobeacon {
namespace telemetry {

ProcessSource::ProcessSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ProcessSource, krabs::kernel::process_provider,
                        CreateProcessEvent>(etw_session) {}

void ProcessSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement process event handling
}

}  // namespace telemetry
}  // namespace nobeacon
