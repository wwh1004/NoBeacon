// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_
#define NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

#define CREATE_CONVENIENCE_KERNEL_PROVIDER(__name__, __guid__, __value__) \
  struct __name__ : public krabs::kernel_provider {                       \
    __name__() : krabs::kernel_provider(__guid__, __value__) {}           \
  };

CREATE_CONVENIENCE_KERNEL_PROVIDER(page_fault_virtual_alloc_provider,
                                   krabs::guids::page_fault,
                                   PERF_VIRTUAL_ALLOC);

#undef CREATE_CONVENIENCE_KERNEL_PROVIDER

// PageFaultSource monitors virtual memory allocation events from PageFault
// provider.
class PageFaultSource
    : public etw::KernelSource<PageFaultSource,
                               page_fault_virtual_alloc_provider,
                               AllocExecVmEvent> {
 public:
  explicit PageFaultSource(std::shared_ptr<etw::KernelEtwSession> etw_session);

  const char* name() const override { return "PageFaultSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<PageFaultSource, etw::KernelEtwSession,
                              page_fault_virtual_alloc_provider,
                              AllocExecVmEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_PAGEFAULT_SOURCE_H_
