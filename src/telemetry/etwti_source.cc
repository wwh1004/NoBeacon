// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/etwti_source.h"

namespace nobeacon {
namespace telemetry {

// Microsoft-Windows-Threat-Intelligence provider GUID
static const GUID kThreatIntelligenceGuid = {
    0xF4E1897C,
    0xBB5D,
    0x5668,
    {0xF1, 0xD8, 0x04, 0x0F, 0x4D, 0x8D, 0xD3, 0x44}};

EtwTiSource::EtwTiSource(std::shared_ptr<etw::UserEtwSession> etw_session)
    : etw::UserSource<EtwTiSource, AllocExecVmEvent, ProtectExecVmEvent,
                      MapExecViewEvent>(etw_session,
                                        kThreatIntelligenceGuid) {}

void EtwTiSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement ETW Threat Intelligence event handling
}

}  // namespace telemetry
}  // namespace nobeacon
