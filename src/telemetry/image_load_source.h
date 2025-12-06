// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_TELEMETRY_IMAGE_LOAD_SOURCE_H_
#define NOBEACON_TELEMETRY_IMAGE_LOAD_SOURCE_H_

#include "src/telemetry/etw/etw_source.h"
#include "src/telemetry/telemetry_event.h"
#include "src/telemetry/telemetry_source.h"

namespace nobeacon {
namespace telemetry {

// ImageLoadSource monitors image load events.
class ImageLoadSource
    : public etw::KernelSource<
          ImageLoadSource, krabs::kernel::image_load_provider, LoadImageEvent> {
 public:
  explicit ImageLoadSource(std::shared_ptr<etw::KernelEtwSession> etw_session);

  const char* name() const override { return "ImageLoadSource"; }

 private:
  void OnRawEvent(const EVENT_RECORD& record,
                  const krabs::trace_context& trace_context);

  friend class etw::EtwSource<ImageLoadSource, etw::KernelEtwSession,
                              krabs::kernel::image_load_provider,
                              LoadImageEvent>;
};

}  // namespace telemetry
}  // namespace nobeacon

#endif  // NOBEACON_TELEMETRY_IMAGE_LOAD_SOURCE_H_
