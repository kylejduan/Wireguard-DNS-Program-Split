// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <array>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>

namespace wgps {
// A single receive loop hands work to an idle thread, never behind another
// query. Busy slots leave the caller's task intact for the normal burst path.
// Both paths use the same global admission count and upstream reservations.
class UdpWorkers {
public:
    using Task = std::function<void()>;
    static constexpr unsigned kSlots = 2;

    UdpWorkers() = default;
    UdpWorkers(const UdpWorkers&) = delete;
    UdpWorkers& operator=(const UdpWorkers&) = delete;

    ~UdpWorkers() {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
        }
        for (auto& slot : slots_) {
            slot.ready.notify_one();
            if (slot.worker.joinable()) slot.worker.join();
        }
    }

    bool handOff(Task& task) {
        std::unique_lock lock(mutex_, std::try_to_lock);
        if (!lock || stopping_ || !task) return false;
        for (auto& slot : slots_) {
            if (slot.busy) continue;
            if (!slot.worker.joinable()) slot.worker = std::thread([this, &slot] { run(slot); });
            slot.task = std::move(task);
            slot.busy = true;
            slot.ready.notify_one();
            return true;
        }
        return false;
    }

private:
    struct Slot {
        std::condition_variable ready;
        std::thread worker;
        Task task;
        bool busy{};
    };

    void run(Slot& slot) {
        std::unique_lock lock(mutex_);
        for (;;) {
            slot.ready.wait(lock, [&] { return stopping_ || slot.busy; });
            if (!slot.busy) return;
            lock.unlock();
            // The producer cannot reuse this slot until the request and all
            // captures have been destroyed, including after a failed exchange.
            try { slot.task(); } catch (...) {}
            slot.task = nullptr;
            lock.lock();
            slot.busy = false;
        }
    }

    std::mutex mutex_;
    std::array<Slot, kSlots> slots_;
    bool stopping_{};
};
} // namespace wgps
