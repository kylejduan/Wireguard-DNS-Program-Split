// SPDX-License-Identifier: GPL-3.0-or-later
// Private implementation fragment of dns-dispatcher.cpp. Only idle ingress
// waits here. Accepted clients and upstream sockets keep their own deadlines.
bool waitForReload(HANDLE requested, HANDLE stop) {
    if (stop) {
        const HANDLE waits[]{stop, requested};
        const auto result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (result != WAIT_FAILED) return result == WAIT_OBJECT_0 + 1;
    }
    return WaitForSingleObject(requested, 500) == WAIT_OBJECT_0;
}

class ListenerWait {
public:
    ListenerWait(SOCKET listener, long mask, HANDLE stop) : listener_(listener), mask_(mask), stop_(stop) {
        if (!stop_) return;
        ready_ = WSACreateEvent();
        if (ready_ && WSAEventSelect(listener_, ready_, mask_) == SOCKET_ERROR) {
            WSACloseEvent(ready_);
            ready_ = nullptr;
        }
    }
    ListenerWait(const ListenerWait&) = delete;
    ListenerWait& operator=(const ListenerWait&) = delete;
    ~ListenerWait() { detach(); }

    bool active() const { return ready_ != nullptr; }
    void detach() {
        if (!ready_) return;
        WSAEventSelect(listener_, nullptr, 0);
        WSACloseEvent(ready_);
        ready_ = nullptr;
    }

    bool wait(DWORD timeout = INFINITE) {
        if (ready_) {
            const HANDLE waits[]{stop_, ready_};
            const DWORD result = WaitForMultipleObjects(2, waits, FALSE, timeout);
            if (result == WAIT_OBJECT_0 || result == WAIT_TIMEOUT) return false;
            WSANETWORKEVENTS events{};
            // Copy and reset together. A subsequent recvfrom or accept rearms
            // level-triggered notification even with more traffic queued.
            if (result == WAIT_OBJECT_0 + 1 && !WSAEnumNetworkEvents(listener_, ready_, &events))
                return (events.lNetworkEvents & mask_) != 0;
            detach();
        }
        // Providers without event selection keep the original bounded poll.
        return socketReady(listener_, false, afterMilliseconds(std::min<DWORD>(timeout, 1000)));
    }

private:
    SOCKET listener_;
    long mask_;
    HANDLE stop_;
    WSAEVENT ready_{};
};
