// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated idle listener and reloader comparison. No ETW or installed services.
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <atomic>

static std::atomic_uint pollTimeouts{};
static int countSelect(int count, fd_set* reads, fd_set* writes, fd_set* errors, const timeval* timeout) {
    const auto rc = select(count, reads, writes, errors, timeout);
    if (!rc) ++pollTimeouts;
    return rc;
}
#define select countSelect
#define wmain productionEntryForIdleBenchmark
#include "../../src/native/dns-dispatcher.cpp"
#undef wmain
#undef select

static int sample(SOCKET udp, SOCKET tcp, bool events) {
    gDispatcher.resetForTest();
    pollTimeouts = 0;
    const HANDLE stop = gDispatcher.stopEvent();
    TestEvent request;
    if (!stop || !request.value) return 2;
    ListenerWait reads(udp, FD_READ, events ? stop : nullptr);
    ListenerWait accepts(tcp, FD_ACCEPT, events ? stop : nullptr);
    if (reads.active() != events || accepts.active() != events) return 3;
    std::atomic_uint entered{}, unexpected{}, reloadTimeouts{};
    const auto listenIdle = [&](ListenerWait& listener) {
        ++entered;
        while (gDispatcher.running()) if (listener.wait()) ++unexpected;
    };
    std::thread reader(listenIdle, std::ref(reads));
    std::thread acceptor(listenIdle, std::ref(accepts));
    std::thread reloader([&] {
        ++entered;
        while (gDispatcher.running()) {
            if (waitForReload(request.value, events ? stop : nullptr)) ++unexpected;
            else if (gDispatcher.running()) ++reloadTimeouts;
        }
    });
    while (entered != 3) Sleep(1);
    Sleep(50);
    const auto prior = pollTimeouts.load() + reloadTimeouts.load();
    ULONGLONG before{}, after{};
    const bool startOk = QueryProcessCycleTime(GetCurrentProcess(), &before);
    Sleep(4000);
    const bool endOk = QueryProcessCycleTime(GetCurrentProcess(), &after);
    const auto wakeups = pollTimeouts.load() + reloadTimeouts.load() - prior;
    const auto stopping = std::chrono::steady_clock::now();
    consoleControl(CTRL_C_EVENT);
    reader.join();
    acceptor.join();
    reloader.join();
    const auto stopMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - stopping).count();
    if (unexpected || !startOk || !endOk) return 4;
    std::cout << (events ? "events" : "poll") << " " << wakeups << " " << after - before << " " << stopMs << std::endl;
    return 0;
}

int wmain() {
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return 1;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    SocketOwner udp(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner tcp(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    auto endpoint = address(L"127.0.0.1", 0);
    for (SOCKET listener : {udp.value, tcp.value}) {
        if (!nonblocking(listener) || bind(listener, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint))) return 5;
    }
    if (listen(tcp.value, 8)) return 6;
    for (int i = 0; i < 4; ++i) {
        if (const int code = sample(udp.value, tcp.value, i % 2 != 0)) return code;
        if (const int code = sample(udp.value, tcp.value, i % 2 == 0)) return code;
    }
    return 0;
}
