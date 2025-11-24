// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_
#define NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_

#include "src/telemetry/etw/user_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// DnsClientSource monitors DNS query events.
// Uses Microsoft-Windows-DNS-Client provider.
// GUID: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
class DnsClientSource
    : public etw::UserSource<DnsClientSource, QueryDnsEvent> {
 public:
  explicit DnsClientSource(std::shared_ptr<etw::UserEtwSession> etw_session);
  ~DnsClientSource() override = default;

  // Disable copy and move operations.
  DnsClientSource(const DnsClientSource&) = delete;
  DnsClientSource& operator=(const DnsClientSource&) = delete;
  DnsClientSource(DnsClientSource&&) = delete;
  DnsClientSource& operator=(DnsClientSource&&) = delete;

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::UserSource<DnsClientSource, QueryDnsEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_DNS_CLIENT_SOURCE_H_
