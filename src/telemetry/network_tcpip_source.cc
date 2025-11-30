// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/network_tcpip_source.h"

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

NetworkTcpIpSource::NetworkTcpIpSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<NetworkTcpIpSource,
                        krabs::kernel::network_tcpip_provider,
                        ConnectTcp4Event>(etw_session) {}

void NetworkTcpIpSource::OnRawEvent(const EVENT_RECORD& record,
                                    const krabs::trace_context& trace_context) {
  // TcpIp events: EVENT_TRACE_TYPE_CONNECT (0x0C)
  // Reference: Windows_Kernel_Trace.tsv - TcpIp_* events
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != EVENT_TRACE_TYPE_CONNECT) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Get event template and populate fields
  auto& event = std::get<ConnectTcp4Event>(event_templates_);
  event = ConnectTcp4Event{};
  event.type = TelemetryType::kConnectTcp4;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();

  // Parse TCP/IP connection event fields
  // TSV shows: saddr, sport, daddr, dport (all Object/UInt32 type)
  event.source_ip = parser.parse<uint32_t>(L"saddr");
  event.source_port = parser.parse<uint16_t>(L"sport");
  event.destination_ip = parser.parse<uint32_t>(L"daddr");
  event.destination_port = parser.parse<uint16_t>(L"dport");

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
