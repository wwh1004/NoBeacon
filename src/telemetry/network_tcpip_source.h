// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_NETWORK_TCPIP_SOURCE_H_
#define NOBEACON_TELEMETRY_NETWORK_TCPIP_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// NetworkTcpIpSource monitors TCP/IP connection events.
class NetworkTcpIpSource
    : public etw::KernelSource<NetworkTcpIpSource,
                               krabs::kernel::network_tcpip_provider,
                               ConnectTcp4Event> {
 public:
  explicit NetworkTcpIpSource(
      std::shared_ptr<etw::KernelEtwSession> etw_session);

  const char* name() const override { return "NetworkTcpIpSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<NetworkTcpIpSource, etw::KernelEtwSession,
                              krabs::kernel::network_tcpip_provider,
                              ConnectTcp4Event>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_NETWORK_TCPIP_SOURCE_H_
