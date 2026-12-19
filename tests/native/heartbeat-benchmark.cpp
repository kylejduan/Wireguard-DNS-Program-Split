// SPDX-License-Identifier: GPL-3.0-or-later
// Same liveness request and echo checks in both cases. Reset before each
// probe to measure connection setup. Never contact an installed dispatcher.
#define wmain productionHeartbeatEntry
#include "../../src/native/controller-service.cpp"
#undef wmain
#include <chrono>

int wmain() {
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data)) return 1;
    struct Cleanup { ~Cleanup() { WSACleanup(); } } cleanup;
    HeartbeatResponder responder;
    if (!responder.port) return 2;
    constexpr int batch = 200;
    for (int round = 0; round < 8; ++round) {
        for (int step = 0; step < 2; ++step) {
            const bool reuse = (round + step) % 2;
            DispatcherHeartbeat heartbeat(responder.port);
            bool served = true;
            std::thread server([&] {
                for (int i = 0; i <= batch; ++i) {
                    if (!responder.reply()) { served = false; break; }
                }
            });
            bool ok = heartbeat.answers();
            ULONGLONG begin{}, end{};
            ok = ok && QueryThreadCycleTime(GetCurrentThread(), &begin);
            const auto start = std::chrono::steady_clock::now();
            for (int i = 0; i < batch && ok; ++i) {
                if (!reuse) heartbeat.reset();
                ok = heartbeat.answers();
            }
            const auto elapsed = std::chrono::steady_clock::now() - start;
            ok = ok && QueryThreadCycleTime(GetCurrentThread(), &end);
            server.join();
            if (!served || !ok) return 3;
            std::cout << round + 1 << (reuse ? " reuse " : " fresh ") << batch << " "
                      << (end - begin) / double(batch) << " "
                      << std::chrono::duration<double, std::micro>(elapsed).count() / batch << std::endl;
        }
    }
    return 0;
}
