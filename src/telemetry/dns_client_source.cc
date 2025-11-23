// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/dns_client_source.h"

namespace nobeacon {
namespace telemetry {

// Microsoft-Windows-DNS-Client provider GUID
static const GUID kDnsClientGuid = {0x1C95126E,
                                     0x7EEA,
                                     0x49A9,
                                     {0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB,
                                      0x4D}};

DnsClientSource::DnsClientSource(
    std::shared_ptr<etw::UserEtwSession> etw_session)
    : etw::UserSource<DnsClientSource, QueryDnsEvent>(etw_session,
                                                       kDnsClientGuid) {}

void DnsClientSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement DNS query event handling
}

}  // namespace telemetry
}  // namespace nobeacon
