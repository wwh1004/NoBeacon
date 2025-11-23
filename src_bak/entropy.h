#pragma once

#include <cstddef>
#include <cstdint>
#include <array>

// Lightweight entropy calculation utilities.
// Calculates Shannon entropy (bits per byte) for a given buffer.

// Static utility class version (no namespace)
class Entropy {
public:
  // Calculate Shannon entropy in bits per byte for a buffer.
  // Returns 0.0 for size == 0.
  // `data` may be nullptr only if size == 0.
  static double CalculateEntropy(const void* data, std::size_t size) noexcept;

  // Fill a 256-entry byte frequency histogram from the buffer. Useful for
  // debugging or thresholds.
  static std::array<std::uint64_t, 256> BuildHistogram(const void* data, std::size_t size) noexcept;
};
