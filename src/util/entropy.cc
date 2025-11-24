// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#include "src/util/entropy.h"

#include <cmath>
#include <cstring>

namespace nobeacon {
namespace util {

std::array<uint64_t, 256> Entropy::BuildHistogram(const void* data,
                                                  std::size_t size) noexcept {
  std::array<uint64_t, 256> histogram{};

  if (data == nullptr || size == 0) {
    return histogram;
  }

  const unsigned char* bytes = static_cast<const unsigned char*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    ++histogram[bytes[i]];
  }

  return histogram;
}

double Entropy::CalculateEntropy(const void* data, std::size_t size) noexcept {
  if (size == 0 || data == nullptr) {
    return 0.0;
  }

  auto histogram = BuildHistogram(data, size);

  // Shannon entropy: H = -sum(p_i * log2(p_i)) (bits per symbol)
  double entropy = 0.0;
  const double inv_size = 1.0 / static_cast<double>(size);

  for (std::size_t i = 0; i < histogram.size(); ++i) {
    const uint64_t count = histogram[i];
    if (count == 0) {
      continue;
    }

    double probability = static_cast<double>(count) * inv_size;
    entropy -= probability * std::log2(probability);
  }

  return entropy;
}

}  // namespace util
}  // namespace nobeacon
