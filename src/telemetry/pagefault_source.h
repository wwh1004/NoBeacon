// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_
#define NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_

#include "src/telemetry/etw/kernel_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

#define CREATE_CONVENIENCE_KERNEL_PROVIDER(__name__, __value__, __guid__) \
  struct __name__ : public krabs::kernel_provider {                       \
    __name__() : krabs::kernel_provider(__value__, __guid__) {}           \
  };

CREATE_CONVENIENCE_KERNEL_PROVIDER(page_fault_virtual_alloc_provider,
                                   EVENT_TRACE_FLAG_VIRTUAL_ALLOC,
                                   krabs::guids::page_fault);

#undef CREATE_CONVENIENCE_KERNEL_PROVIDER

// PageFaultSource monitors virtual memory allocation events from PageFault
// provider.
class PageFaultSource
    : public etw::KernelSource<PageFaultSource,
                               page_fault_virtual_alloc_provider,
                               AllocExecVmEvent> {
 public:
  explicit PageFaultSource(std::shared_ptr<etw::KernelEtwSession> etw_session);
  ~PageFaultSource() override = default;

  // Disable copy and move operations.
  PageFaultSource(const PageFaultSource&) = delete;
  PageFaultSource& operator=(const PageFaultSource&) = delete;
  PageFaultSource(PageFaultSource&&) = delete;
  PageFaultSource& operator=(PageFaultSource&&) = delete;

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  // Check if memory region is executable
  bool IsExecutableMemory(uint32_t process_id, uint64_t address, uint64_t size);

  friend class etw::KernelSource<
      PageFaultSource, page_fault_virtual_alloc_provider, AllocExecVmEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_
