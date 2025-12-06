// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_PROCESS_SOURCE_H_
#define NOBEACON_TELEMETRY_PROCESS_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// ProcessSource monitors process creation events.
class ProcessSource
    : public etw::KernelSource<ProcessSource, krabs::kernel::process_provider,
                               CreateProcessEvent> {
 public:
  explicit ProcessSource(std::shared_ptr<etw::KernelEtwSession> etw_session);

  const char* name() const override { return "ProcessSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<ProcessSource, etw::KernelEtwSession,
                              krabs::kernel::process_provider,
                              CreateProcessEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_PROCESS_SOURCE_H_
