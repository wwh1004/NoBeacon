// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/pagefault_source.h"

#include "krabs/krabs.hpp"
#include "src/util/logger.h"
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
  if (!IsExecutableMemory(target_process_id, address, size)) {
    return;
  }

  // Get event template and populate fields
  auto& event = std::get<AllocExecVmEvent>(event_templates_);
  event = AllocExecVmEvent{};
  event.type = TelemetryType::kAllocExecVm;
  event.source_process_id = source_process_id;
  event.source_thread_id = schema.thread_id();
  event.target_process_id = target_process_id;
  event.address = address;
  event.size = size;

  // Dispatch event
  OnEvent(&event);
}

bool PageFaultSource::IsExecutableMemory(uint32_t process_id, uint64_t address,
                                         uint64_t size) {
  // Open target process with query permissions
  HANDLE process_handle = ::OpenProcess(
      PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
  if (!process_handle) {
    return false;
  }

  bool is_executable = false;
  MEMORY_BASIC_INFORMATION mbi = {};

  // Query memory region protection
  if (::VirtualQueryEx(process_handle, reinterpret_cast<LPCVOID>(address), &mbi,
                       sizeof(mbi)) == sizeof(mbi)) {
    // Check if memory has executable protection flags
    // PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    // PAGE_EXECUTE_WRITECOPY
    is_executable = (mbi.Protect & PAGE_EXECUTE) ||
                    (mbi.Protect & PAGE_EXECUTE_READ) ||
                    (mbi.Protect & PAGE_EXECUTE_READWRITE) ||
                    (mbi.Protect & PAGE_EXECUTE_WRITECOPY);
  }

  ::CloseHandle(process_handle);
  return is_executable;
}

}  // namespace telemetry
}  // namespace nobeacon
