#pragma once

#include <Windows.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <shared_mutex>
#include <unordered_map>

class MemoryBackingCache {
 public:
  // Returns std::nullopt on error, otherwise true if unbacked/private.
  static std::optional<bool> IsUnbackedMemory(uint32_t pid, uint64_t address);

 private:
  struct Region {
    uint64_t start;
    uint64_t end;
    bool is_unbacked;
  };

  struct ProcessCache {
    HANDLE handle = nullptr;
    std::map<uint64_t, Region> regions;  // key: region start
  };

  std::unordered_map<uint32_t, ProcessCache> pid_map_;
  mutable std::shared_mutex mu_;  // read/write protection

  MemoryBackingCache() = default;
  ~MemoryBackingCache() = default;

  MemoryBackingCache(const MemoryBackingCache&) = delete;
  MemoryBackingCache& operator=(const MemoryBackingCache&) = delete;

  static MemoryBackingCache& Instance();

  std::optional<bool> Query(uint32_t pid, uint64_t address);
  static bool ClassifyRegion(const MEMORY_BASIC_INFORMATION& mbi);
  ProcessCache* GetOrCreateProcess(uint32_t pid);
  static Region* FindRegion(ProcessCache& process_cache, uint64_t address);
};
