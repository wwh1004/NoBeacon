// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/image_load_source.h"

#include "krabs/krabs.hpp"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

ImageLoadSource::ImageLoadSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ImageLoadSource, krabs::kernel::image_load_provider,
                        LoadImageEvent>(etw_session) {}

void ImageLoadSource::OnRawEvent(const EVENT_RECORD& record,
                                 const krabs::trace_context& trace_context) {
  // Image load events: EVENT_TRACE_TYPE_LOAD (0x0A) and
  // EVENT_TRACE_TYPE_DC_START (0x03)
  // Reference: Windows_Kernel_Trace.tsv - Image_Load events
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != EVENT_TRACE_TYPE_LOAD && opcode != EVENT_TRACE_TYPE_DC_START) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Get event template and populate fields
  auto& event = std::get<LoadImageEvent>(event_templates_);
  event = LoadImageEvent{};
  event.type = TelemetryType::kLoadImage;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();
  event.is_dc_start = (opcode == EVENT_TRACE_TYPE_DC_START);

  // Parse image load event fields
  // TSV shows: ImageBase, ImageSize, ProcessId, FileName
  event.image_base = parser.parse<krabs::pointer>(L"ImageBase").address;
  event.image_size = parser.parse<krabs::pointer>(L"ImageSize").address;
  event.file_path = parser.parse<std::wstring>(L"FileName");

  // schema.process_id() is -1 for DC_START, use ProcessId field instead
  if (event.is_dc_start) {
    event.source_process_id = parser.parse<uint32_t>(L"ProcessId");
  }

  // Extract image name from file path (get filename from path)
  size_t last_slash = event.file_path.find_last_of(L"\\/");
  if (last_slash != std::wstring::npos) {
    event.image_name = event.file_path.substr(last_slash + 1);
  } else {
    event.image_name = event.file_path;
  }

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
