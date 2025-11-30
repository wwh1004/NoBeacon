// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/pagefault_source.h"

#include "krabs/krabs.hpp"
#include "src/util/logger.h"
#include "src/util/process_utils.h"
#include "src/util/time_utils.h"
#include "src/util/windows.h"

namespace nobeacon {
namespace telemetry {

constexpr uint8_t PERFINFO_LOG_TYPE_VIRTUAL_ALLOC = 98;

PageFaultSource::PageFaultSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<PageFaultSource, page_fault_virtual_alloc_provider,
                        AllocExecVmEvent>(etw_session) {}

void PageFaultSource::OnRawEvent(const EVENT_RECORD& record,
                                 const krabs::trace_context& trace_context) {
  // PageFault_VirtualAlloc event: event_id = 98
  // Reference: Windows_Kernel_Trace.tsv - PageFault_VirtualAlloc
  uint8_t opcode = record.EventHeader.EventDescriptor.Opcode;
  if (opcode != PERFINFO_LOG_TYPE_VIRTUAL_ALLOC) {
    return;
  }

  krabs::schema schema(record, trace_context.schema_locator);
  krabs::parser parser(schema);

  // Parse PageFault_VirtualAlloc fields
  // TSV shows: BaseAddress (UInt32), RegionSize (Object), ProcessId (UInt32),
  // Flags (UInt32)
  uint32_t flags = parser.parse<uint32_t>(L"Flags");

  // Filter: Only process MEM_COMMIT allocations
  if (!(flags & MEM_COMMIT)) {
    return;
  }

  uint32_t source_process_id = schema.process_id();
  uint32_t target_process_id = parser.parse<uint32_t>(L"ProcessId");

  // Filter: Skip intra-process allocations (source == target)
  // NOTE: Currently AllocExecVmEvent is only used for injection detection,
  // so we skip same-process allocations here.
  if (source_process_id == target_process_id) {
    return;
  }

  uint64_t address = parser.parse<krabs::pointer>(L"BaseAddress").address;
  uint64_t size = parser.parse<krabs::pointer>(L"RegionSize").address;

  // Check if allocated memory is executable
  auto is_exec =
      util::ProcessUtils::IsExecutableMemory(target_process_id, address);
  if (!is_exec.has_value() || !is_exec.value()) {
    return;
  }

  // Get event template and populate fields
  auto& event = std::get<AllocExecVmEvent>(event_templates_);
  event = AllocExecVmEvent{};
  event.type = TelemetryType::kAllocExecVm;
  event.timestamp = util::TimeUtils::FileTimeToMilliseconds(
      record.EventHeader.TimeStamp.QuadPart);
  event.source_process_id = source_process_id;
  event.source_thread_id = schema.thread_id();
  event.target_process_id = target_process_id;
  event.address = address;
  event.size = size;

  // Dispatch event
  OnEvent(&event);
}

}  // namespace telemetry
}  // namespace nobeacon
