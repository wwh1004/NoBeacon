// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/thread_source.h"

namespace nobeacon {
namespace telemetry {

ThreadSource::ThreadSource(std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ThreadSource, krabs::kernel::thread_provider,
                        CreateThreadEvent>(etw_session) {}

void ThreadSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement thread event handling
}

}  // namespace telemetry
}  // namespace nobeacon
