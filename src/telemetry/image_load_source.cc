// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/image_load_source.h"

#include "krabs/krabs.hpp"

namespace nobeacon {
namespace telemetry {

ImageLoadSource::ImageLoadSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ImageLoadSource, krabs::kernel::image_load_provider,
                        LoadImageEvent>(etw_session) {}

void ImageLoadSource::OnRawEvent(const EVENT_RECORD& record,
                                 const krabs::trace_context& trace_context) {
  // Image load events: EVENT_TRACE_TYPE_LOAD (0x0A) and EVENT_TRACE_TYPE_DC_START (0x03)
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
  event.type = Type::kLoadImage;
  event.source_process_id = schema.process_id();
  event.source_thread_id = schema.thread_id();
  
  // Parse image load event fields
  // TSV shows: ImageBase, ImageSize, ProcessId (in header), FileName
  event.image_base = parser.parse<krabs::pointer>(L"ImageBase").address;
  event.image_size = parser.parse<krabs::pointer>(L"ImageSize").address;
  
  auto file_name = parser.parse<std::wstring>(L"FileName");
  event.file_name.assign(file_name.begin(), file_name.end());
  
  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
