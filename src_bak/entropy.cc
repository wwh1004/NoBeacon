#include "entropy.h"

#include <cmath>
#include <cstring>

// Static class implementation

std::array<std::uint64_t, 256> Entropy::BuildHistogram(const void* data, std::size_t size) noexcept {
  std::array<std::uint64_t, 256> hist{};
  if (data == nullptr || size == 0) return hist;
  const unsigned char* p = static_cast<const unsigned char*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    ++hist[p[i]];
  }
  return hist;
}

double Entropy::CalculateEntropy(const void* data, std::size_t size) noexcept {
  if (size == 0 || data == nullptr) return 0.0;
  auto hist = Entropy::BuildHistogram(data, size);

  // Shannon entropy H = -sum(p_i * log2(p_i)) (bits per symbol)
  double H = 0.0;
  const double invSize = 1.0 / static_cast<double>(size);
  for (size_t i = 0; i < hist.size(); ++i) {
    const std::uint64_t c = hist[i];
    if (c == 0) continue;
    double p = static_cast<double>(c) * invSize;
    H -= p * std::log2(p);
  }
  return H;
}
