// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/pagefault_source.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include "krabs/krabs.hpp"
#include "src/util/logger.h"
#include "src/util/process_utils.h"
#include "src/util/time_utils.h"

namespace nobeacon {
namespace telemetry {

constexpr uint8_t PERFINFO_LOG_TYPE_VIRTUAL_ALLOC = 98;

PageFaultSource::PageFaultSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<PageFaultSource, page_fault_virtual_alloc_provider,
                        AllocVmEvent>(etw_session) {}

void PageFaultSource::OnRawEvent(const EVENT_RECORD& record,
                                 const krabs::trace_context& trace_context) {
  // PageFault_VirtualAlloc event: event_id = 98
  // Reference: Windows_Kernel_Trace.tsv - PageFault_VirtualAlloc
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != PERFINFO_LOG_TYPE_VIRTUAL_ALLOC) {
    return;
  }

  // Filter: Skip system process (PID 4)
  uint32_t source_process_id = record.EventHeader.ProcessId;
  if (source_process_id == 4) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Parse PageFault_VirtualAlloc fields
  // TSV shows: BaseAddress (UInt32), RegionSize (Object), ProcessId (UInt32),
  // Flags (UInt32)

  // Filter: Only process MEM_COMMIT allocations
  uint32_t flags = parser.parse<uint32_t>(L"Flags");
  if (!(flags & MEM_COMMIT)) {
    return;
  }

  // Filter: Skip intra-process allocations (source == target)
  uint32_t target_process_id = parser.parse<uint32_t>(L"ProcessId");
  if (source_process_id == target_process_id) {
    return;
  }

  // Check if allocated memory is executable
  // Filter: Skip if check fails
  uint64_t address = parser.parse<krabs::pointer>(L"BaseAddress").address;
  auto is_exec =
      util::ProcessUtils::IsExecutableMemory(target_process_id, address);
  if (!is_exec.has_value()) {
    return;
  }

  uint64_t size = parser.parse<krabs::pointer>(L"RegionSize").address;

  // Get event template and populate fields
  auto& event = std::get<AllocVmEvent>(event_templates_);
  event = AllocVmEvent{};
  event.type = TelemetryType::kAllocVm;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = source_process_id;
  event.source_thread_id = schema.thread_id();
  event.target_process_id = target_process_id;
  event.address = address;
  event.size = size;
  event.is_exec = is_exec.value();

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
