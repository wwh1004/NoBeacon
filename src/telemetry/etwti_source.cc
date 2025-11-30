// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/etwti_source.h"

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

// Microsoft-Windows-Threat-Intelligence provider GUID
static const GUID kThreatIntelligenceGuid = {
    0xF4E1897C,
    0xBB5D,
    0x5668,
    {0xF1, 0xD8, 0x04, 0x0F, 0x4D, 0x8D, 0xD3, 0x44}};

constexpr uint64_t KERNEL_THREATINT_KEYWORD_ALLOCVM_LOCAL = 0x1;
constexpr uint64_t KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE = 0x4;
constexpr uint64_t KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL = 0x10;
constexpr uint64_t KERNEL_THREATINT_KEYWORD_PROTECTVM_REMOTE = 0x40;
constexpr uint64_t KERNEL_THREATINT_KEYWORD_MAPVIEW_LOCAL = 0x100;
constexpr uint64_t KERNEL_THREATINT_KEYWORD_MAPVIEW_REMOTE = 0x400;

constexpr uint64_t KERNEL_THREATINT_KEYWORD_ALL =
    KERNEL_THREATINT_KEYWORD_ALLOCVM_LOCAL |
    KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE |
    KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL |
    KERNEL_THREATINT_KEYWORD_PROTECTVM_REMOTE |
    KERNEL_THREATINT_KEYWORD_MAPVIEW_LOCAL |
    KERNEL_THREATINT_KEYWORD_MAPVIEW_REMOTE;

EtwTiSource::EtwTiSource(std::shared_ptr<etw::UserEtwSession> etw_session)
    : etw::UserSource<EtwTiSource, AllocExecVmEvent, ProtectExecVmEvent,
                      MapExecViewEvent>(etw_session, kThreatIntelligenceGuid) {
  provider_.any(KERNEL_THREATINT_KEYWORD_ALL);
}

void EtwTiSource::OnRawEvent(const EVENT_RECORD& record,
                             const krabs::trace_context& trace_context) {
  // Threat Intelligence events: filter by Keyword (0x4, 0x40, 0x400)
  // Reference: Microsoft-Windows-Threat-Intelligence.tsv
  uint64_t keyword = record.EventHeader.EventDescriptor.Keyword;

  // Check if keyword matches any of the target keywords
  if (!(keyword & KERNEL_THREATINT_KEYWORD_ALL)) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  if (keyword & KERNEL_THREATINT_KEYWORD_ALLOCVM_LOCAL) {
    // ALLOCVM_LOCAL events
    auto& event = std::get<AllocExecVmEvent>(event_templates_);
    event = AllocExecVmEvent{};
    event.type = TelemetryType::kAllocExecVm;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = event.source_process_id;
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"RegionSize").address;
    OnEvent(&event);
  } else if (keyword & KERNEL_THREATINT_KEYWORD_ALLOCVM_REMOTE) {
    // ALLOCVM_REMOTE events
    auto& event = std::get<AllocExecVmEvent>(event_templates_);
    event = AllocExecVmEvent{};
    event.type = TelemetryType::kAllocExecVm;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = parser.parse<uint32_t>(L"TargetProcessId");
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"RegionSize").address;
    OnEvent(&event);
  } else if (keyword & KERNEL_THREATINT_KEYWORD_PROTECTVM_LOCAL) {
    // PROTECTVM_LOCAL events
    auto& event = std::get<ProtectExecVmEvent>(event_templates_);
    event = ProtectExecVmEvent{};
    event.type = TelemetryType::kProtectExecVm;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = event.source_process_id;
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"RegionSize").address;
    OnEvent(&event);
  } else if (keyword & KERNEL_THREATINT_KEYWORD_PROTECTVM_REMOTE) {
    // PROTECTVM_REMOTE events
    auto& event = std::get<ProtectExecVmEvent>(event_templates_);
    event = ProtectExecVmEvent{};
    event.type = TelemetryType::kProtectExecVm;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = parser.parse<uint32_t>(L"TargetProcessId");
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"RegionSize").address;
    OnEvent(&event);
  } else if (keyword & KERNEL_THREATINT_KEYWORD_MAPVIEW_LOCAL) {
    // MAPVIEW_LOCAL events
    auto& event = std::get<MapExecViewEvent>(event_templates_);
    event = MapExecViewEvent{};
    event.type = TelemetryType::kMapExecView;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = event.source_process_id;
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"ViewSize").address;
    OnEvent(&event);
  } else if (keyword & KERNEL_THREATINT_KEYWORD_MAPVIEW_REMOTE) {
    // MAPVIEW_REMOTE events
    auto& event = std::get<MapExecViewEvent>(event_templates_);
    event = MapExecViewEvent{};
    event.type = TelemetryType::kMapExecView;
    event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
        record.EventHeader.TimeStamp.QuadPart);
    event.source_process_id = parser.parse<uint32_t>(L"CallingProcessId");
    event.source_thread_id = parser.parse<uint32_t>(L"CallingThreadId");
    event.target_process_id = parser.parse<uint32_t>(L"TargetProcessId");
    event.address = parser.parse<krabs::pointer>(L"BaseAddress").address;
    event.size = parser.parse<krabs::pointer>(L"ViewSize").address;
    OnEvent(&event);
  }
}

}  // namespace telemetry
}  // namespace nobeacon
