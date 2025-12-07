// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/dns_client_source.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <ws2tcpip.h>

#include <cstring>

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

// Microsoft-Windows-DNS-Client provider GUID
static const GUID kDnsClientGuid = {
    0x1C95126E,
    0x7EEA,
    0x49A9,
    {0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}};

DnsClientSource::DnsClientSource(
    std::shared_ptr<etw::UserEtwSession> etw_session)
    : etw::UserSource<DnsClientSource, QueryDnsEvent>(etw_session,
                                                      kDnsClientGuid) {}

void DnsClientSource::OnRawEvent(const EVENT_RECORD& record,
                                 const krabs::trace_context& trace_context) {
  // DNS Client events: event_id 3008
  // Reference: Microsoft-Windows-DNS-Client.tsv - task_03008
  uint16_t event_id = record.EventHeader.EventDescriptor.Id;
  if (event_id != 3008) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  auto& event = std::get<QueryDnsEvent>(event_templates_);
  event = QueryDnsEvent{};
  event.type = TelemetryType::kQueryDns;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();

  // Parse query name
  // TSV shows: QueryName, QueryType, QueryOptions, QueryStatus, QueryResults
  event.domain_name = parser.parse<std::wstring>(L"QueryName");

  // Parse IPv4 results from QueryResults field (semicolon-separated)
  // Example: "110.242.68.66;39.156.66.10;240e:bf:b801:1002:0:ff:b024:26de;..."
  auto query_results = parser.parse<std::wstring>(L"QueryResults");
  std::memset(event.ipv4_results, 0, sizeof(event.ipv4_results));

  size_t ipv4_count = 0;
  size_t start = 0;
  for (size_t i = 0; i <= query_results.length() && ipv4_count < 8; ++i) {
    if (i == query_results.length() || query_results[i] == L';') {
      if (i > start) {
        std::wstring ip_str = query_results.substr(start, i - start);
        // Filter out IPv6 (contains ':')
        if (ip_str.find(L':') == std::wstring::npos) {
          // Convert IPv4 string to binary format using InetPtonW
          uint32_t ip_addr;
          if (::InetPtonW(AF_INET, ip_str.c_str(), &ip_addr) == 1) {
            event.ipv4_results[ipv4_count++] = ip_addr;
          }
        }
      }
      start = i + 1;
    }
  }

  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
