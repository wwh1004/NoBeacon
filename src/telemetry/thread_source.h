// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_THREAD_SOURCE_H_
#define NOBEACON_TELEMETRY_THREAD_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// ThreadSource monitors thread creation events.
class ThreadSource
    : public etw::KernelSource<ThreadSource, krabs::kernel::thread_provider,
                               CreateThreadEvent> {
 public:
  explicit ThreadSource(std::shared_ptr<etw::KernelEtwSession> etw_session);

  const char* name() const override { return "ThreadSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<ThreadSource, etw::KernelEtwSession,
                              krabs::kernel::thread_provider,
                              CreateThreadEvent>;
};
}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_THREAD_SOURCE_H_
