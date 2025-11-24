// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/process_source.h"

#include "krabs/krabs.hpp"

namespace nobeacon {
namespace telemetry {

ProcessSource::ProcessSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ProcessSource, krabs::kernel::process_provider,
                        CreateProcessEvent>(etw_session) {}

void ProcessSource::OnRawEvent(const EVENT_RECORD& record,
                               const krabs::trace_context& trace_context) {
  // Process events: EVENT_TRACE_TYPE_START (0x01) and EVENT_TRACE_TYPE_DC_START (0x03)
  // Reference: Windows_Kernel_Trace.tsv - Process_V*_TypeGroup1
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != EVENT_TRACE_TYPE_START && opcode != EVENT_TRACE_TYPE_DC_START) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Get event template and populate fields
  auto& event = std::get<CreateProcessEvent>(event_templates_);
  event = CreateProcessEvent{};
  event.type = Type::kCreateProcess;
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();
  
  // Parse process event fields
  // TSV shows field is "ProcessId" for all versions
  event.target_process_id = parser.parse<uint32_t>(L"ProcessId");
  
  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
