// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/process_source.h"

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

ProcessSource::ProcessSource(std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ProcessSource, krabs::kernel::process_provider,
                        CreateProcessEvent>(etw_session) {}

void ProcessSource::OnRawEvent(const EVENT_RECORD& record,
                               const krabs::trace_context& trace_context) {
  // Process events: EVENT_TRACE_TYPE_START (0x01) and EVENT_TRACE_TYPE_DC_START
  // (0x03)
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
  event.type = TelemetryType::kCreateProcess;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();
  event.is_dc_start = (opcode == EVENT_TRACE_TYPE_DC_START);

  // Parse process event fields
  // TSV shows: ProcessId, ParentId, ImageFileName, CommandLine
  event.target_process_id = parser.parse<uint32_t>(L"ProcessId");

  // schema.process_id() is -1 for DC_START, use ParentId field instead
  if (event.is_dc_start) {
    event.source_process_id = parser.parse<uint32_t>(L"ParentId");
  }

  // ImageFileName is ANSI string, convert to wstring
  auto image_file_name_ansi = parser.parse<std::string>(L"ImageFileName");
  event.file_path.assign(image_file_name_ansi.begin(),
                         image_file_name_ansi.end());

  // Extract process name from file path (get filename from path)
  size_t last_slash = event.file_path.find_last_of(L"\\/");
  if (last_slash != std::wstring::npos) {
    event.process_name = event.file_path.substr(last_slash + 1);
  } else {
    event.process_name = event.file_path;
  }

  // CommandLine is already wstring
  event.command_line = parser.parse<std::wstring>(L"CommandLine");

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
