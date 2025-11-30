// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/thread_source.h"

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

ThreadSource::ThreadSource(std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ThreadSource, krabs::kernel::thread_provider,
                        CreateThreadEvent>(etw_session) {}

void ThreadSource::OnRawEvent(const EVENT_RECORD& record,
                              const krabs::trace_context& trace_context) {
  // Thread events: EVENT_TRACE_TYPE_START (0x01) and EVENT_TRACE_TYPE_DC_START
  // (0x03)
  // Reference: Windows_Kernel_Trace.tsv - Thread_V*_TypeGroup1
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != EVENT_TRACE_TYPE_START && opcode != EVENT_TRACE_TYPE_DC_START) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Get event template and populate fields
  auto& event = std::get<CreateThreadEvent>(event_templates_);
  event = CreateThreadEvent{};
  event.type = TelemetryType::kCreateThread;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();
  event.is_dc_start = (opcode == EVENT_TRACE_TYPE_DC_START);

  // Parse thread event fields
  // TSV shows: ProcessId, TThreadId (not ThreadId!), Win32StartAddr (not
  // StartAddr!)
  event.target_process_id = parser.parse<uint32_t>(L"ProcessId");
  event.target_thread_id = parser.parse<uint32_t>(L"TThreadId");
  event.start_address = parser.parse<krabs::pointer>(L"Win32StartAddr").address;

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
