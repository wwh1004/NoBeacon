// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_ETWTI_SOURCE_H_
#define NOBEACON_TELEMETRY_ETWTI_SOURCE_H_

#include "src/telemetry/etw/user_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// EtwTiSource monitors ETW Threat Intelligence events.
// Uses Microsoft-Windows-Threat-Intelligence provider.
// GUID: {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}
class EtwTiSource : public etw::UserSource<EtwTiSource, AllocExecVmEvent,
                                            ProtectExecVmEvent, MapExecViewEvent> {
 public:
  explicit EtwTiSource(std::shared_ptr<etw::UserEtwSession> etw_session);
  ~EtwTiSource() override = default;

  // Disable copy and move operations.
  EtwTiSource(const EtwTiSource&) = delete;
  EtwTiSource& operator=(const EtwTiSource&) = delete;
  EtwTiSource(EtwTiSource&&) = delete;
  EtwTiSource& operator=(EtwTiSource&&) = delete;

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::UserSource<EtwTiSource, AllocExecVmEvent,
                                ProtectExecVmEvent, MapExecViewEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_ETWTI_SOURCE_H_
