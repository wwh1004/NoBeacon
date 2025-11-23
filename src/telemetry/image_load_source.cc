// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/telemetry/image_load_source.h"

namespace nobeacon {
namespace telemetry {

ImageLoadSource::ImageLoadSource(
    std::shared_ptr<etw::KernelEtwSession> etw_session)
    : etw::KernelSource<ImageLoadSource, krabs::kernel::image_load_provider,
                        LoadImageEvent>(etw_session) {}

void ImageLoadSource::OnRawEvent(const EVENT_RECORD* record) {
  // TODO: Implement image load event handling
}

}  // namespace telemetry
}  // namespace nobeacon
