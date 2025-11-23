// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_ENTROPY_H_
#define NOBEACON_UTIL_ENTROPY_H_

#include <array>
#include <cstddef>
#include <cstdint>

namespace nobeacon {
namespace util {

// Lightweight entropy calculation utilities.
// Calculates Shannon entropy (bits per byte) for a given buffer.
class Entropy {
 public:
  // Calculates Shannon entropy in bits per byte for a buffer.
  // Returns 0.0 for size == 0.
  // `data` may be nullptr only if size == 0.
  static double CalculateEntropy(const void* data, std::size_t size) noexcept;

  // Fills a 256-entry byte frequency histogram from the buffer.
  // Useful for debugging or custom threshold calculations.
  static std::array<uint64_t, 256> BuildHistogram(const void* data,
                                                   std::size_t size) noexcept;

 private:
  // Static utility class - no instantiation needed.
  Entropy() = delete;
  ~Entropy() = delete;
  Entropy(const Entropy&) = delete;
  Entropy& operator=(const Entropy&) = delete;
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_ENTROPY_H_
