// SPDX-License-Identifier: GPL-3.0-or-later
// Serial loopback benchmark. All UDP ports are ephemeral, attribution uses
// synthetic evidence and immediate barriers. No ETW session or live resolver.
#ifndef BENCH_SOURCE
#define BENCH_SOURCE "../../src/native/dns-dispatcher.cpp"
#endif
#define wmain productionEntryForUdpBenchmark
#include BENCH_SOURCE
#undef wmain
#include <psapi.h>

static double cpuMilliseconds() {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) throw std::runtime_error("GetProcessTimes");
    const auto ticks = [](FILETIME t) { return (static_cast<unsigned long long>(t.dwHighDateTime) << 32) | t.dwLowDateTime; };
    return static_cast<double>(ticks(kernel) + ticks(user)) / 10000.0;
}

static size_t privateBytes() {
    PROCESS_MEMORY_COUNTERS_EX usage{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&usage), sizeof(usage)))
        throw std::runtime_error("GetProcessMemoryInfo");
    return usage.PrivateUsage;
}

// Sample before and during the wait for a silent loopback resolver. Confirm
// that every exchange sent a packet and none finished before the sample.
static int waitingQueries() {
    SocketOwner sink(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    auto endpoint = address(L"127.0.0.1", 0);
    int size = sizeof(endpoint);
    if (!nonblocking(sink.value) || bind(sink.value, reinterpret_cast<sockaddr*>(&endpoint), size) ||
        getsockname(sink.value, reinterpret_cast<sockaddr*>(&endpoint), &size)) return 7;
    constexpr int count = 32;
    const std::vector<char> packet(24);
    std::atomic_int done{};
    std::vector<std::thread> threads;
    struct Drain {
        std::vector<std::thread>& threads;
        ~Drain() {
            consoleControl(CTRL_C_EVENT);
            for (auto& thread : threads) thread.join();
        }
    } drain{threads};
    const auto start = privateBytes();
    for (int i = 0; i < count; ++i) threads.emplace_back([&] {
        udpExchange(packet, address(L"127.0.0.1", 0), endpoint);
        ++done;
    });
    const auto deadline = afterMilliseconds(2000);
    std::array<char, 32> buffer;
    int received = 0;
    while (received < count && socketReady(sink.value, false, deadline)) {
        if (recv(sink.value, buffer.data(), static_cast<int>(buffer.size()), 0) == static_cast<int>(packet.size()))
            ++received;
    }
    const auto waiting = privateBytes();
    if (received != count || done || waiting < start) return 8;
    std::cout << count << " " << start << " " << waiting << " " << (waiting - start) / 1024 << "\n";
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    const bool waiting = argc > 1 && std::wstring_view(argv[1]) == L"--waiting";
    const int count = argc > 1 && !waiting ? _wtoi(argv[1]) : 250;
    if (count < 1 || count > 10000) return 1;
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    WSADATA winsock{};
    if (WSAStartup(MAKEWORD(2, 2), &winsock)) return 2;
    struct Cleanup { ~Cleanup() { gLog.reset(); WSACleanup(); } } cleanup;
    if (waiting) return waitingQueries();
    gLog = std::make_unique<wgps::AsyncLog>([](std::string_view) {});
    SocketOwner listener(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    SocketOwner client(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    gUdpListener = listener.value;
    auto endpoint = address(L"127.0.0.1", 0);
    int size = sizeof(endpoint);
    if (!nonblocking(listener.value) || !nonblocking(client.value) ||
        bind(listener.value, reinterpret_cast<sockaddr*>(&endpoint), size) ||
        bind(client.value, reinterpret_cast<sockaddr*>(&endpoint), size) ||
        getsockname(client.value, reinterpret_cast<sockaddr*>(&endpoint), &size)) return 3;
    TestResolver direct(true);
    if (!direct.endpoint.sin_port) return 4;
    const auto source = address(L"127.0.0.1", 0);
    setRoutes({{{source, direct.endpoint}}, source, direct.endpoint});
    Hints hints({});
    immediateBarrier(hints);
#ifndef WGPS_BASELINE_064
    wgps::UdpWorkers workers;
#endif
    std::vector<char> query(12, 0);
    query[5] = 1;
    query.insert(query.end(), {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1});
    auto expected = query;
    expected[2] = static_cast<char>(0x80);
    std::array<char, 512> reply{};
    std::vector<double> samples;
    samples.reserve(count);
    double cpu{};
    for (int i = -20; i < count; ++i) {
        if (!i) cpu = cpuMilliseconds();
        expected[0] = query[0] = static_cast<char>((i + 20) >> 8);
        expected[1] = query[1] = static_cast<char>(i + 20);
        hints.addResolved(L"www.example", 1, L"direct.exe");
        const auto started = std::chrono::steady_clock::now();
        const auto timestamp = qpcNow();
#ifdef WGPS_BASELINE_064
        // The v0.6.4 ingress loop between recvfrom and the worker.
        if (answerLiveness(query.data(), static_cast<int>(query.size()), endpoint, size) || !acquireWorker()) return 5;
        std::thread([&, packet = query, endpoint, size, timestamp]() mutable {
            WorkerLease lease;
            const auto routes = currentRoutes();
            handleUdpQuery(hints, std::move(packet), endpoint, size, *routes, timestamp);
        }).detach();
#else
        dispatchUdp(workers, hints, query, endpoint, size, timestamp);
#endif
        const int received = socketReady(client.value, false, afterMilliseconds(3000))
            ? recv(client.value, reply.data(), static_cast<int>(reply.size()), 0) : -1;
        const double us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - started).count();
        const auto drainBy = afterMilliseconds(10000);
        while (gActiveWorkers.load()) {
            if (std::chrono::steady_clock::now() >= drainBy) ExitProcess(9);
            std::this_thread::yield();
        }
        if (received != static_cast<int>(expected.size()) || !std::equal(expected.begin(), expected.end(), reply.begin())) return 6;
        if (i >= 0) samples.push_back(us);
    }
    const auto total = cpuMilliseconds() - cpu;
    std::sort(samples.begin(), samples.end());
    std::cout << count << " " << total << " " << samples[(count - 1) / 2] << " " << samples[(count - 1) * 99 / 100] << "\n";
    return 0;
}
