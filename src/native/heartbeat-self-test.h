// SPDX-License-Identifier: GPL-3.0-or-later
// Private fragment of controller-service.cpp. Only ephemeral loopback ports.
class HeartbeatResponder {
public:
    explicit HeartbeatResponder(unsigned short requested = 0) {
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_port = htons(requested);
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int size = sizeof(local);
        if (socket_ == INVALID_SOCKET || bind(socket_, reinterpret_cast<sockaddr*>(&local), size) ||
            getsockname(socket_, reinterpret_cast<sockaddr*>(&local), &size)) return;
        port = ntohs(local.sin_port);
    }
    ~HeartbeatResponder() { if (socket_ != INVALID_SOCKET) closesocket(socket_); }
    HeartbeatResponder(const HeartbeatResponder&) = delete;
    HeartbeatResponder& operator=(const HeartbeatResponder&) = delete;

    bool reply(bool decoysOnly = false, const std::atomic_bool* finished = nullptr) {
        fd_set available;
        FD_ZERO(&available);
        FD_SET(socket_, &available);
        const timeval wait{2, 0};
        if (select(0, &available, nullptr, nullptr, &wait) != 1) return false;
        sockaddr_in sender{};
        int size = sizeof(sender);
        char bytes[512];
        const int length = recvfrom(socket_, bytes, sizeof(bytes), 0, reinterpret_cast<sockaddr*>(&sender), &size);
        if (length < 12 || bytes[2] != 1 || sender.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) return false;
        bytes[2] = static_cast<char>(0x81);
        const auto sendReply = [&] {
            return sendto(socket_, bytes, length, 0, reinterpret_cast<sockaddr*>(&sender), size) == length;
        };
        if (finished) {
            bytes[1] ^= 1;
            const auto deadline = GetTickCount64() + 2000;
            while (!finished->load() && GetTickCount64() < deadline) {
                if (!sendReply()) return false;
                Sleep(4);
            }
            return finished->load();
        }
        if (decoysOnly) {
            bytes[1] ^= 1; // An earlier answer on the same socket.
            if (!sendReply()) return false;
            bytes[1] ^= 1;
            bytes[3] = 2;  // Matching ID, but not a successful liveness response.
        }
        return sendReply();
    }

    unsigned short port{};
private:
    SOCKET socket_{socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)};
};

bool heartbeatSelfTest() {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    unsigned short port{};
    {
        HeartbeatResponder temporary;
        port = temporary.port;
    }
    if (!port) return false;
    DispatcherHeartbeat heartbeat(port);
    // The closed port can return an ICMP error or stay silent. A listener
    // subsequently starting on this port must be found on the next probe.
    const auto start = GetTickCount64();
    if (heartbeat.answers() || heartbeat.probe_ != INVALID_SOCKET || GetTickCount64() - start > 1500) return false;
    HeartbeatResponder responder(port);
    if (responder.port != port) return false;
    heartbeat.id_ = 100;
    bool served = true;
    std::atomic_bool finished{};
    std::thread server([&] {
        for (unsigned i = 0; i < 6; ++i) {
            if (!responder.reply(i == 2)) { served = false; return; }
        }
        served = responder.reply(false, &finished);
    });
    const auto exercise = [&] {
        if (!heartbeat.answers()) return false;
        const SOCKET first = heartbeat.probe_;
        DWORD flags{};
        if (!GetHandleInformation(reinterpret_cast<HANDLE>(first), &flags) || (flags & HANDLE_FLAG_INHERIT)) return false;
        if (!heartbeat.answers() || heartbeat.probe_ != first || heartbeat.id_ != 102) return false;
        if (heartbeat.answers() || !heartbeat.invalidReply() || heartbeat.probe_ != INVALID_SOCKET) return false;
        if (!heartbeat.answers() || heartbeat.invalidReply()) return false;
        heartbeat.reset(); // Disable or child replacement.
        if (heartbeat.probe_ != INVALID_SOCKET || !heartbeat.answers()) return false;
        heartbeat.id_ = 65535;
        if (!heartbeat.answers() || heartbeat.id_ != 0) return false;
        const auto waiting = GetTickCount64();
        if (heartbeat.answers() || heartbeat.invalidReply() || heartbeat.probe_ != INVALID_SOCKET) return false;
        const auto elapsed = GetTickCount64() - waiting;
        return elapsed >= kLivenessTimeoutMilliseconds - 30 && elapsed <= 1500;
    };
    const bool ok = exercise();
    finished = true;
    server.join();
    return served && ok;
}
