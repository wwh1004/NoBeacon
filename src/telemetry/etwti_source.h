// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETWTI_SOURCE_H_
#define NOBEACON_TELEMETRY_ETWTI_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// EtwTiSource monitors ETW Threat Intelligence events.
// Uses Microsoft-Windows-Threat-Intelligence provider.
// GUID: {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}
class EtwTiSource
    : public etw::UserSource<EtwTiSource, AllocExecVmEvent, ProtectExecVmEvent,
                             MapExecViewEvent> {
 public:
  explicit EtwTiSource(std::shared_ptr<etw::UserEtwSession> etw_session);

  const char* name() const override { return "EtwTiSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<EtwTiSource, etw::UserEtwSession,
                              krabs::provider<>, AllocExecVmEvent,
                              ProtectExecVmEvent, MapExecViewEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETWTI_SOURCE_H_
