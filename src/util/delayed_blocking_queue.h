// Copyright (c) NoBeacon. All rights reserved.
// Licensed under the MIT license.

#ifndef NOBEACON_UTIL_DELAYED_BLOCKING_QUEUE_H_
#define NOBEACON_UTIL_DELAYED_BLOCKING_QUEUE_H_

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <queue>
#include <vector>

namespace nobeacon {
namespace util {

// A thread-safe delayed blocking queue. Items pushed with a delay_seconds
// become available for pop only after their scheduled time.
template <typename T>
class DelayedBlockingQueue {
 public:
  struct Item {
    T value;
    std::chrono::steady_clock::time_point time;
    bool operator>(const Item& other) const { return time > other.time; }
  };

  DelayedBlockingQueue() : stop_(false) {}

  // Push item with delay in seconds
  void push(const T& value, int delay_seconds) {
    auto tp =
        std::chrono::steady_clock::now() + std::chrono::seconds(delay_seconds);
    {
      std::unique_lock<std::mutex> lock(mu_);
      queue_.push(Item{value, tp});
    }
    cv_.notify_one();
  }

  // Pop item when ready (blocks until item is available and due)
  bool pop(T& out) {
    std::unique_lock<std::mutex> lock(mu_);

    while (true) {
      if (stop_) return false;

      if (!queue_.empty()) {
        auto& item = queue_.top();
        auto now = std::chrono::steady_clock::now();

        if (item.time <= now) {
          out = item.value;
          queue_.pop();
          return true;
        }

        // Not ready yet: wait until the earliest item is due
        cv_.wait_until(lock, item.time);
      } else {
        // Queue is empty, wait for push
        cv_.wait(lock);
      }
    }
  }

  void stop() {
    {
      std::unique_lock<std::mutex> lock(mu_);
      stop_ = true;
    }
    cv_.notify_all();
  }

 private:
  std::priority_queue<Item, std::vector<Item>, std::greater<Item>> queue_;
  std::mutex mu_;
  std::condition_variable cv_;
  bool stop_;
};

}  // namespace util
}  // namespace nobeacon

#endif  // NOBEACON_UTIL_DELAYED_BLOCKING_QUEUE_H_
