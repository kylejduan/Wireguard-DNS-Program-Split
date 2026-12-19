// SPDX-License-Identifier: GPL-3.0-or-later
// Real local TDH decoding, process pinning, hint insertion and log delivery.
// The event and image path are fixtures. No ETW session, network or disk log.
#ifndef BENCH_SOURCE
#define BENCH_SOURCE "../../src/native/dns-dispatcher.cpp"
#endif
#define wmain productionEntryForEventBenchmark
#include BENCH_SOURCE
#undef wmain

#ifdef WGPS_BEFORE_EVENT_OPT
static bool decodeQueryEvent(EVENT_RECORD* event, std::wstring& name, uint16_t& type) {
    const auto nameData = eventProperty(event, L"QueryName");
    const auto typeData = eventProperty(event, L"QueryType");
    if (nameData.size() < sizeof(wchar_t) || typeData.empty() || nameData.size() % sizeof(wchar_t)) return false;
    name.resize(nameData.size() / sizeof(wchar_t));
    memcpy(name.data(), nameData.data(), nameData.size());
    const auto terminator = name.find(L'\0');
    if (terminator == std::wstring::npos || terminator > 253) return false;
    name.resize(terminator);
    memcpy(&type, typeData.data(), std::min(typeData.size(), sizeof(type)));
    return true;
}
#endif

int wmain() {
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    EVENT_RECORD event{};
    auto& header = event.EventHeader;
    header.Size = sizeof(header);
    header.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
    header.ProviderId = kDnsClientProvider;
    header.EventDescriptor = {kQueryEvent, 0, 16, 4, 0, 0, 0x8000000000000000ULL};
    header.ProcessId = GetCurrentProcessId();
    // The local provider owns the schema, including the four-byte QueryType.
    // Compare the same boundaries on the old and new implementations.
    for (const size_t length : {1u, 253u, 254u}) {
        const std::wstring value(length, L'\u00e9');
        const size_t bytes = (length + 1) * sizeof(wchar_t);
        std::vector<BYTE> payload(bytes + 4 + 8 + 2 + 16);
        memcpy(payload.data(), value.c_str(), bytes);
        const uint32_t queryType = 0x1234fedc;
        memcpy(payload.data() + bytes, &queryType, sizeof(queryType));
        event.UserDataLength = static_cast<USHORT>(payload.size());
        event.UserData = payload.data();
        std::wstring name;
        uint16_t type{};
        const bool ok = decodeQueryEvent(&event, name, type);
        if (ok != (length <= 253) || (ok && (name != value || type != 0xfedc))) return 5;
    }
    const std::wstring fixture = L"Example.invalid.";
    const size_t fieldBytes = (fixture.size() + 1) * sizeof(wchar_t);
    // QueryType, QueryOptions, empty ServerList, four UInt32 fields.
    std::vector<BYTE> data(fieldBytes + 4 + 8 + 2 + 16);
    memcpy(data.data(), fixture.c_str(), fieldBytes);
    data[fieldBytes] = 28;
    event.UserDataLength = static_cast<USHORT>(data.size());
    event.UserData = data.data();
    const std::wstring image = L"C:\\Program Files\\Example\\Apps\\Selected.EXE";
    wgps::ImageResolver images([&](HANDLE) { return image; });
    Hints hints({lower(image)}, std::chrono::milliseconds(3000), std::chrono::milliseconds(500), &images);
    if (images.identify(header.ProcessId).status != wgps::ImageResolver::Status::Known) return 1;
    struct Results { std::atomic_uint seen{}, invalid{}; };
    auto results = std::make_shared<Results>();
    gLog = std::make_unique<wgps::AsyncLog>([results](std::string_view line) {
        if (!line.starts_with("HINT example.invalid type=28 pid=") ||
            line.find(" selected=1 delivery=3ms event=3006 event-qpc=456 identity=known resolve=") == line.npos ||
            !line.ends_with("us path=c:\\program files\\example\\apps\\selected.exe\r\n")) ++results->invalid;
        ++results->seen;
    });
    struct Cleanup { ~Cleanup() { gLog.reset(); } } cleanup;
    constexpr unsigned batch = 64, rounds = 256;
    double elapsed{};
    unsigned total{};
    for (unsigned round = 0; round <= rounds; ++round) {
        const auto start = std::chrono::steady_clock::now();
        for (unsigned i = 0; i < batch; ++i) {
            std::wstring name;
            uint16_t type{};
            if (!decodeQueryEvent(&event, name, type) || name != fixture || type != 28) return 2;
            hints.add(std::move(name), type, header.ProcessId, 456, 3, kQueryEvent);
        }
        if (round) elapsed += std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count();
        total += batch;
        const auto by = afterMilliseconds(3000);
        while (results->seen < total && std::chrono::steady_clock::now() < by) std::this_thread::yield();
        if (results->seen != total || results->invalid || gLog->dropped()) return 3;
        if (hints.take(fixture, 28) != std::optional<bool>(true)) return 4;
    }
    std::cout << batch * rounds << " " << elapsed / (batch * rounds) << "\n";
    return 0;
}
