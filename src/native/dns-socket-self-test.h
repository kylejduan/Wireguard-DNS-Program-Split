// SPDX-License-Identifier: GPL-3.0-or-later
// Private implementation fragment of dns-dispatcher.cpp.
struct TestEvent {
    HANDLE value{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    ~TestEvent() { if (value) CloseHandle(value); }
    TestEvent() = default;
    TestEvent(const TestEvent&) = delete;
    TestEvent& operator=(const TestEvent&) = delete;
};

bool listenerWaitTest() {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    const HANDLE stop = gDispatcher.stopEvent();
    TestEvent reload;
    if (!stop || !reload.value) return false;
    SocketOwner udp(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner sender(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner tcp(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    auto udpAddress = address(L"127.0.0.1", 0), tcpAddress = udpAddress;
    const auto bindLocal = [](SOCKET socket, sockaddr_in& endpoint) {
        int size = sizeof(endpoint);
        return nonblocking(socket) && !bind(socket, reinterpret_cast<sockaddr*>(&endpoint), size) &&
               !getsockname(socket, reinterpret_cast<sockaddr*>(&endpoint), &size);
    };
    if (!bindLocal(udp.value, udpAddress) || !bindLocal(tcp.value, tcpAddress) || listen(tcp.value, 8)) return false;
    const auto sendByte = [&](char ch) {
        return sendto(sender.value, &ch, 1, 0, reinterpret_cast<sockaddr*>(&udpAddress), sizeof(udpAddress)) == 1;
    };
    // A packet already waiting at registration, then multiple packets per signal.
    if (!sendByte('a')) return false;
    ListenerWait reads(udp.value, FD_READ, stop), accepts(tcp.value, FD_ACCEPT, stop);
    if (!reads.active() || !accepts.active()) return false;
    for (char ch = 'b'; ch <= 'z'; ++ch) if (!sendByte(ch)) return false;
    char byte{};
    for (char ch = 'a'; ch <= 'z'; ++ch) {
        if (!reads.wait(2000) || recv(udp.value, &byte, 1, 0) != 1 || byte != ch) return false;
    }
    for (int i = 0; i < 3; ++i) {
        SocketOwner client(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (!nonblocking(client.value) || !connectBefore(client.value, tcpAddress, afterMilliseconds(2000)) ||
            !accepts.wait(2000)) return false;
        SocketOwner peer(accept(tcp.value, nullptr, nullptr));
        if (peer.value == INVALID_SOCKET || WSAEventSelect(peer.value, nullptr, 0) ||
            send(client.value, "x", 1, 0) != 1 || !receiveAll(peer.value, &byte, 1, afterMilliseconds(2000)) ||
            byte != 'x') return false;
    }
    if (reads.wait(20) || accepts.wait(20)) return false;
    SetEvent(reload.value);
    if (!waitForReload(reload.value, stop)) return false;
    ResetEvent(reload.value);
    std::atomic_int waiting{}, stopped{};
    std::thread reader([&] { ++waiting; if (!reads.wait(3000)) ++stopped; });
    std::thread acceptor([&] { ++waiting; if (!accepts.wait(3000)) ++stopped; });
    std::thread reloader([&] { ++waiting; if (!waitForReload(reload.value, stop)) ++stopped; });
    const auto by = afterMilliseconds(2000);
    while (waiting != 3 && std::chrono::steady_clock::now() < by) Sleep(1);
    Sleep(30);
    const bool idle = waiting == 3 && !stopped;
    const auto wakeBy = afterMilliseconds(1000);
    consoleControl(CTRL_C_EVENT);
    while (stopped != 3 && std::chrono::steady_clock::now() < wakeBy) Sleep(1);
    const bool timely = stopped == 3;
    SetEvent(reload.value); // Release the reload waiter even on a broken stop path.
    reader.join();
    acceptor.join();
    reloader.join();
    if (!idle || !timely || gDispatcher.running() || waitForReload(reload.value, stop)) return false;
    gDispatcher.resetForTest();
    reads.detach();
    ListenerWait fallback(udp.value, FD_READ, nullptr);
    return !fallback.active() && sendByte('x') && fallback.wait(1000) && recv(udp.value, &byte, 1, 0) == 1 && byte == 'x';
}

bool socketDeadlineTest() {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    SocketOwner listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    auto endpoint = address(L"127.0.0.1", 0);
    if (bind(listener.value, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)) || listen(listener.value, 1)) return false;
    int size = sizeof(endpoint);
    if (getsockname(listener.value, reinterpret_cast<sockaddr*>(&endpoint), &size)) return false;
    SocketOwner sender(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!nonblocking(sender.value) || !connectBefore(sender.value, endpoint, afterMilliseconds(1000))) return false;
    SocketOwner receiver(accept(listener.value, nullptr, nullptr));
    if (receiver.value == INVALID_SOCKET || !nonblocking(receiver.value)) return false;
    // A peer making steady partial progress cannot extend the total transfer deadline.
    std::atomic_bool done{};
    std::thread trickle([&] {
        while (!done) {
            if (send(sender.value, "x", 1, 0) != 1) break;
            Sleep(20);
        }
    });
    char data[100]{};
    const auto start = std::chrono::steady_clock::now();
    const bool completed = receiveAll(receiver.value, data, sizeof(data), afterMilliseconds(120));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    done = true;
    trickle.join();
    if (completed || elapsed > std::chrono::seconds(1)) return false;
    // Shutdown interrupts an otherwise long I/O deadline.
    gDispatcher.requestStop();
    const bool stopped = !receiveAll(receiver.value, data, sizeof(data), afterMilliseconds(5000));
    gDispatcher.resetForTest();
    return stopped;
}

bool exchangeTest(const std::vector<char>& query, bool tcp, bool decoy = false) {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    SocketOwner listener(socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP));
    auto endpoint = address(L"127.0.0.1", 0);
    if (!nonblocking(listener.value) || bind(listener.value, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint))) return false;
    int length = sizeof(endpoint);
    if (getsockname(listener.value, reinterpret_cast<sockaddr*>(&endpoint), &length) || (tcp && listen(listener.value, 1))) return false;
    auto reply = query;
    reply[2] = static_cast<char>(0x80);
    std::thread server([&] {
        const auto deadline = afterMilliseconds(1500);
        if (!socketReady(listener.value, false, deadline)) return;
        if (tcp) {
            SocketOwner client(accept(listener.value, nullptr, nullptr));
            if (!nonblocking(client.value)) return;
            uint16_t size{};
            if (!receiveAll(client.value, reinterpret_cast<char*>(&size), sizeof(size), deadline)) return;
            std::vector<char> request(ntohs(size));
            if (!receiveAll(client.value, request.data(), static_cast<int>(request.size()), deadline) || request != query) return;
            sendDnsFrame(client.value, reply, deadline);
        } else {
            sockaddr_in peer{};
            int peerSize = sizeof(peer);
            std::vector<char> request(65535);
            const int received = recvfrom(listener.value, request.data(), static_cast<int>(request.size()), 0,
                                          reinterpret_cast<sockaddr*>(&peer), &peerSize);
            if (received != static_cast<int>(query.size())) return;
            if (decoy) {
                // A datagram with another transaction ID must not end the exchange.
                auto other = reply;
                other.resize(12); // A small decoy before a larger reply must not cap the next receive.
                other[1] ^= 1;
                sendto(listener.value, other.data(), static_cast<int>(other.size()), 0,
                       reinterpret_cast<sockaddr*>(&peer), peerSize);
            }
            sendto(listener.value, reply.data(), static_cast<int>(reply.size()), 0,
                   reinterpret_cast<sockaddr*>(&peer), peerSize);
        }
    });
    const auto answer = tcp ? tcpExchange(query, address(L"127.0.0.1", 0), endpoint)
                            : udpExchange(query, address(L"127.0.0.1", 0), endpoint);
    server.join();
    return answer && *answer == reply;
}

// Matching transaction ID and DNS flags are insufficient. Exercise a different
// source port, then a different loopback address on the resolver's own port.
bool udpPeerTest(const std::vector<char>& query, bool withAnswer) {
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return false;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    SocketOwner resolver(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner otherPort(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner otherAddress(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    auto endpoint = address(L"127.0.0.1", 0), second = endpoint;
    int length = sizeof(endpoint);
    if (!nonblocking(resolver.value) || bind(resolver.value, reinterpret_cast<sockaddr*>(&endpoint), length) ||
        getsockname(resolver.value, reinterpret_cast<sockaddr*>(&endpoint), &length) ||
        bind(otherPort.value, reinterpret_cast<sockaddr*>(&second), length)) return false;
    auto alternate = address(L"127.0.0.2", ntohs(endpoint.sin_port));
    if (bind(otherAddress.value, reinterpret_cast<sockaddr*>(&alternate), length)) return false;

    auto reply = query;
    reply[2] = static_cast<char>(0x80);
    std::atomic_bool sent{}, done{};
    std::thread server([&] {
        sockaddr_in peer{};
        int size = sizeof(peer);
        std::vector<char> packet(query.size());
        if (!socketReady(resolver.value, false, afterMilliseconds(1500)) ||
            recvfrom(resolver.value, packet.data(), static_cast<int>(packet.size()), 0,
                     reinterpret_cast<sockaddr*>(&peer), &size) != static_cast<int>(query.size()) ||
            peer.sin_addr.s_addr != alternate.sin_addr.s_addr || packet != query) return;
        const auto deliver = [&](SOCKET from, const std::vector<char>& data) {
            const int bytes = static_cast<int>(data.size());
            return sendto(from, data.data(), bytes, 0, reinterpret_cast<sockaddr*>(&peer), size) == bytes;
        };
        auto other = reply;
        other[3] = 3;
        if (sendto(otherPort.value, "", 0, 0, reinterpret_cast<sockaddr*>(&peer), size) != 0 ||
            !deliver(otherPort.value, other) || !deliver(otherAddress.value, other)) return;
        if (withAnswer) {
            Sleep(15);
            sent = deliver(resolver.value, reply);
        } else {
            sent = true;
            const auto until = afterMilliseconds(1500);
            while (!done && std::chrono::steady_clock::now() < until) {
                Sleep(15);
                if (!deliver(otherPort.value, other)) break;
            }
        }
    });
    const auto start = std::chrono::steady_clock::now();
    const auto answer = udpExchange(query, address(L"127.0.0.2", 0), endpoint, withAnswer ? 1500 : 200);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    done = true;
    server.join();
    if (!sent) return false;
    if (withAnswer) return answer && *answer == reply;
    return !answer && elapsed >= std::chrono::milliseconds(150) && elapsed < std::chrono::seconds(1);
}

// A closed port may produce an immediate ICMP error or no indication at
// all. The second resolver must answer within the normal failover budget.
bool closedPortTest(const std::vector<char>& query, const DirectRoute& secondary) {
    auto closed = address(L"127.0.0.1", 0);
    {
        SocketOwner temporary(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        int size = sizeof(closed);
        if (bind(temporary.value, reinterpret_cast<sockaddr*>(&closed), size) ||
            getsockname(temporary.value, reinterpret_cast<sockaddr*>(&closed), &size)) return false;
    }
    const std::vector<DirectRoute> routes{{address(L"127.0.0.1", 0), closed}, secondary};
    DirectResolvers state;
    size_t index = 0;
    const auto start = std::chrono::steady_clock::now();
    const auto answer = directExchange(query, routes, state,
                                       [](auto&&... args) { return udpExchange(args...); }, upstreamDeadline(), &index);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    return index == 1 && answer && elapsed <= std::chrono::milliseconds(kPerResolverMilliseconds + 500);
}
