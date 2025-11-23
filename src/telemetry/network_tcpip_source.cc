// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/network_tcpip_source.h"

namespace nobeacon {
namespace telemetry {

NetworkTcpIpSource::NetworkTcpIpSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<NetworkTcpIpSource, krabs::kernel::network_tcpip_provider,
                        ConnectTcp4Event>(etw_session) {}

void NetworkTcpIpSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement TCP/IP connection event handling
}

}  // namespace telemetry
}  // namespace nobeacon
