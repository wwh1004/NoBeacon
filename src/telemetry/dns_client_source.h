// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_
#define NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// DnsClientSource monitors DNS query events.
// Uses Microsoft-Windows-DNS-Client provider.
// GUID: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
class DnsClientSource : public etw::UserSource<DnsClientSource, QueryDnsEvent> {
 public:
  explicit DnsClientSource(std::shared_ptr<etw::UserEtwSession> etw_session);

  const char* name() const override { return "DnsClientSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<DnsClientSource, etw::UserEtwSession,
                              krabs::provider<>, QueryDnsEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_
