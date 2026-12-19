// SPDX-License-Identifier: GPL-3.0-or-later
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <evntprov.h>
#include <tdh.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cwctype>
#include <functional>
#include <iostream>
#include <limits>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <memory>
#include "path-identity.h"
#include "bounded-log.h"
#include "dns-capacity.h"
#include "dns-workers.h"
#include "async-log.h"
#include "async-log-self-test.h"
#include "dns-image-resolver.h"
#include "dns-image-resolver-self-test.h"

namespace {

constexpr GUID kDnsClientProvider{0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr USHORT kQueryEvent = 3006;
// The dispatcher's own provider, enabled on the same session, carries the ordering-barrier sentinels.
constexpr GUID kSentinelProvider{0x677ab7ee, 0x429f, 0x4181, {0xa4, 0x7b, 0xd4, 0x7b, 0xc7, 0x29, 0x26, 0xb0}};
constexpr EVENT_DESCRIPTOR kSentinelEvent{1, 0, 0, TRACE_LEVEL_INFORMATION, 0, 0, 0};
// EVENT_FILTER_TYPE_EVENT_ID and EVENT_FILTER_EVENT_ID (Windows 8.1+) are absent from MinGW headers.
constexpr ULONG kEventFilterTypeEventId = 0x80000200;
struct EventIdFilter {
    BOOLEAN filterIn;
    UCHAR reserved;
    USHORT count;
    USHORT events[1];
};
constexpr unsigned kMaxWorkers = 256;
constexpr unsigned kMaxTunnelExchanges = kMaxWorkers / 2;
ExchangeLimit gTunnelExchanges(kMaxTunnelExchanges);
constexpr ULONG kProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD |
                                    PROCESS_TRACE_MODE_RAW_TIMESTAMP;
static_assert(kProcessTraceMode & PROCESS_TRACE_MODE_RAW_TIMESTAMP);
// Every shutdown path must both cancel active exchanges and release idle
// waits. The console handler can run during static teardown, so Windows
// reclaims this one process-lifetime event at exit.
class DispatcherControl {
public:
    bool running() const noexcept { return running_; }
    HANDLE stopEvent() const noexcept { return stop_; }
    void requestStop() noexcept {
        running_ = false;
        if (stop_) SetEvent(stop_);
    }
    void resetForTest() {
        if (stop_) ResetEvent(stop_);
        running_ = true;
    }
private:
    std::atomic_bool running_{true};
    const HANDLE stop_{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
};
DispatcherControl gDispatcher;

std::atomic<HANDLE> gTraceFlushRequested{nullptr};
std::atomic_uint gActiveWorkers{};
std::atomic_uint gHintWaiters{};
std::atomic_ullong gAdmissionRefusals{}, gTunnelRefusals{}, gNextTunnelDetail{};
SOCKET gUdpListener{INVALID_SOCKET};
SOCKET gTcpListener{INVALID_SOCKET};
std::mutex gLogMutex;
std::unique_ptr<wgps::AsyncLog> gLog;
bool gLogToFile{};

bool acquireWorker() {
    if (gActiveWorkers.fetch_add(1) < kMaxWorkers) return true;
    gActiveWorkers.fetch_sub(1);
    ++gAdmissionRefusals;
    return false;
}

struct WorkerLease {
    ~WorkerLease() { gActiveWorkers.fetch_sub(1); }
};

void check(DWORD status, const char* operation) {
    if (status != ERROR_SUCCESS) throw std::runtime_error(std::string(operation) + " failed: " + std::to_string(status));
}

using wgps::lower;

std::wstring trim(std::wstring value) {
    const auto first = value.find_first_not_of(L" \t\r");
    if (first == std::wstring::npos) return {};
    const auto last = value.find_last_not_of(L" \t\r");
    value.resize(last + 1);
    if (first) value.erase(0, first);
    return value;
}

std::wstring normalizeName(std::wstring value) {
    value = lower(trim(std::move(value)));
    while (!value.empty() && value.back() == L'.') value.pop_back();
    return value;
}

// The final path, as wfp-probe.exe resolves it: through junctions, symbolic links and substituted drives,
// and for an absent executable through its nearest existing ancestor, so a listed alias matches the
// running image. A path that does not resolve at all is kept as listed.
std::wstring canonicalPath(const std::wstring& path) {
    std::wstring resolved = wgps::resolvePath(path, VOLUME_NAME_DOS);
    return resolved.empty() ? path : resolved;
}

// Called only by the bounded resolver pool, never by the ETW consumer.
std::wstring resolveImagePath(HANDLE process) {
    std::vector<wchar_t> buffer(32768);
    DWORD size = static_cast<DWORD>(buffer.size());
    bool ok = QueryFullProcessImageNameW(process, 0, buffer.data(), &size);
    if (!ok) return {};
    // A running image that cannot be opened is unknown. Guessing from a raw or
    // partially resolved alias could misclassify a selected executable as direct.
#ifdef WGPS_DNS_TEST_STALL_IMAGES
    // Fault-injected CI build only; no runtime setting can enable this in the
    // shipped dispatcher. The normal executable is built without this define.
    const std::wstring image(buffer.data(), size);
    const auto separator = image.find_last_of(L"\\/");
    if (lower(image.substr(separator == std::wstring::npos ? 0 : separator + 1)).rfind(L"stall-", 0) == 0) Sleep(5000);
#endif
    return wgps::finalPath(std::wstring(buffer.data(), size), VOLUME_NAME_DOS);
}

std::unordered_set<std::wstring> parseIncludedText(const std::wstring& text) {
    std::unordered_set<std::wstring> result;
    // wfp-probe.exe's identity record: each line's second field is the final path its filters identify. The
    // dispatcher attributes by that path and does not resolve the list again, so it cannot disagree with
    // the filters, including for an entry whose path does not resolve at the moment.
    // Every row is validated, and one malformed or truncated row rejects the whole record, so a damaged
    // record cannot silently deselect an application. A record with no rows is valid and selects nothing.
    constexpr wchar_t kIdentityHeader[] = L"# wgps-identities 1\n";
    if (text.rfind(kIdentityHeader, 0) == 0) {
        if (text.back() != L'\n') throw std::runtime_error("The identity record is truncated");
        size_t line = std::size(kIdentityHeader) - 1;
        while (line < text.size()) {
            const size_t end = text.find(L'\n', line);
            const std::wstring row = text.substr(line, end - line);
            line = end + 1;
            const size_t first = row.find(L'\t');
            const size_t second = first == std::wstring::npos ? first : row.find(L'\t', first + 1);
            if (first == 0 || second == std::wstring::npos || second == first + 1 ||
                row.find(L'\t', second + 1) != std::wstring::npos ||
                std::any_of(row.begin(), row.end(), [](wchar_t c) { return c < L' ' && c != L'\t'; })) {
                throw std::runtime_error("The identity record has a malformed row");
            }
            const std::wstring ids = row.substr(second + 1);
            size_t start = 0;
            do {
                const size_t comma = std::min(ids.find(L',', start), ids.size());
                const size_t length = comma - start;
                if (!length || length % 2 ||
                    !std::all_of(ids.begin() + start, ids.begin() + comma, [](wchar_t c) { return std::iswxdigit(c); })) {
                    throw std::runtime_error("The identity record has a malformed identifier");
                }
                start = comma + 1;
            } while (start <= ids.size());
            result.insert(lower(row.substr(first + 1, second - first - 1)));
        }
        return result;
    }
    size_t start{};
    while (start <= text.size()) {
        const size_t end = text.find(L'\n', start);
        std::wstring line = trim(text.substr(start, end == std::wstring::npos ? end : end - start));
        if (!line.empty() && line.front() != L'#') result.insert(lower(canonicalPath(line)));
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return result;
}

std::unordered_set<std::wstring> loadIncludedPaths(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot open included-app list");
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file, &length) || length.QuadPart > 1024 * 1024) {
        CloseHandle(file);
        throw std::runtime_error("Invalid included-app list size");
    }
    std::string bytes(static_cast<size_t>(length.QuadPart), '\0');
    DWORD read{};
    const bool ok = bytes.empty() || ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
    CloseHandle(file);
    if (!ok || read != bytes.size()) throw std::runtime_error("Cannot read included-app list");
    if (bytes.rfind("\xef\xbb\xbf", 0) == 0) bytes.erase(0, 3);
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
                                          static_cast<int>(bytes.size()), nullptr, 0);
    if (count <= 0 && !bytes.empty()) throw std::runtime_error("Included-app list must be UTF-8");
    std::wstring text(static_cast<size_t>(count), L'\0');
    if (count) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
                                   static_cast<int>(bytes.size()), text.data(), count);
    auto result = parseIncludedText(text);
    // An identity record may hold no entry that resolved yet; a plain list must name one.
    if (result.empty() && text.rfind(L"# wgps-identities", 0) != 0) throw std::runtime_error("Included-app list is empty");
    return result;
}

void setLogFile(const std::filesystem::path& path) {
    auto file = std::make_shared<wgps::BoundedLog>(path);
    gLog = std::make_unique<wgps::AsyncLog>([file](std::string_view bytes) { file->write(bytes); });
    gLogToFile = true;
}

void logLine(std::wstring line, bool flush = false) {
    if (gLog) {
        gLog->write(wgps::utf8(line.append(L"\r\n")));
        line.resize(line.size() - 2);
        // stdout is only a readiness channel when a bounded log owns diagnostics.
        if (gLogToFile && line.rfind(L"READY:", 0) == 0) std::wcout << line << std::endl;
    } else {
        // Interactive diagnostic usage retains the original stdout contract.
        std::lock_guard lock(gLogMutex);
        std::wcout << line << L'\n';
        if (flush) std::wcout.flush();
    }
}

bool logTunnelRefusalDetail() {
    ++gTunnelRefusals;
    const auto now = GetTickCount64();
    auto next = gNextTunnelDetail.load(std::memory_order_relaxed);
    return now >= next && gNextTunnelDetail.compare_exchange_strong(next, now + 1000, std::memory_order_relaxed);
}

long long qpcNow() {
    LARGE_INTEGER value{};
    return QueryPerformanceCounter(&value) ? value.QuadPart : 0;
}

long long qpcElapsedMilliseconds(long long now, long long then, long long frequency) {
    if (frequency <= 0 || now <= 0 || then <= 0 || now < then) return -1;
    const long double milliseconds =
        (static_cast<long double>(now) - static_cast<long double>(then)) * 1000 / frequency;
    if (milliseconds > std::numeric_limits<long long>::max()) {
        return std::numeric_limits<long long>::max();
    }
    return static_cast<long long>(milliseconds);
}

// Keep TDH as the authority for each event's actual field types and lengths.
// One aligned buffer covers both bounded reads, including provider revisions.
bool decodeQueryEvent(EVENT_RECORD* event, std::wstring& name, uint16_t& type) {
    std::array<wchar_t, 4096 / sizeof(wchar_t)> buffer;
    const auto read = [&](const wchar_t* field) -> ULONG {
        PROPERTY_DATA_DESCRIPTOR descriptor{};
        descriptor.PropertyName = reinterpret_cast<ULONGLONG>(field);
        descriptor.ArrayIndex = ULONG_MAX;
        ULONG size{};
        if (TdhGetPropertySize(event, 0, nullptr, 1, &descriptor, &size) != ERROR_SUCCESS ||
            !size || size > sizeof(buffer)) return 0;
        if (TdhGetProperty(event, 0, nullptr, 1, &descriptor, size,
                           reinterpret_cast<BYTE*>(buffer.data())) != ERROR_SUCCESS) return 0;
        return size;
    };
    const ULONG nameBytes = read(L"QueryName");
    if (!nameBytes || nameBytes % sizeof(wchar_t)) return false;
    const auto end = buffer.begin() + nameBytes / sizeof(wchar_t);
    const auto terminator = std::find(buffer.begin(), end, L'\0');
    if (terminator == end || terminator - buffer.begin() > 253) return false;
    name.assign(buffer.begin(), terminator);
    const ULONG typeBytes = read(L"QueryType");
    if (!typeBytes) return false;
    type = 0;
    memcpy(&type, buffer.data(), std::min<size_t>(typeBytes, sizeof(type)));
    return true;
}

#include "dns-attribution.h"
#include "dns-sockets.h"
#include "dns-ingress.h"

class DnsTrace {
public:
    DnsTrace(Hints& hints, std::wstring traceName)
        : hints_(hints), traceName_(std::move(traceName)) {
        if (traceName_.empty()) throw std::runtime_error("ETW trace name is empty");
        if (!QueryPerformanceFrequency(&frequency_) || frequency_.QuadPart <= 0) {
            throw std::runtime_error("QueryPerformanceFrequency failed");
        }
        const size_t traceNameBytes = (traceName_.size() + 1) * sizeof(wchar_t);
        const size_t bytes = sizeof(EVENT_TRACE_PROPERTIES) + traceNameBytes;
        properties_.resize(bytes);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_.data());
        properties->Wnode.BufferSize = static_cast<ULONG>(bytes);
        properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        properties->Wnode.ClientContext = 1;
        properties->BufferSize = 4;
        properties->MinimumBuffers = 2;
        // Buffers are allocated on demand; the ceiling only absorbs lookup bursts.
        properties->MaximumBuffers = 64;
        properties->FlushTimer = 1;
        properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        memcpy(properties_.data() + properties->LoggerNameOffset, traceName_.c_str(), traceNameBytes);

        try {
            check(StartTraceW(&session_, traceName_.c_str(), properties), "StartTraceW");
            // The provider emits roughly ten events per lookup; only the query event carries
            // attribution. Filtering at the provider keeps the others out of the buffers.
            EventIdFilter ids{TRUE, 0, 1, {kQueryEvent}};
            EVENT_FILTER_DESCRIPTOR filter{reinterpret_cast<ULONGLONG>(&ids), sizeof(ids),
                                           kEventFilterTypeEventId};
            ENABLE_TRACE_PARAMETERS parameters{};
            parameters.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
            parameters.EnableFilterDesc = &filter;
            parameters.FilterDescCount = 1;
            if (EnableTraceEx2(session_, &kDnsClientProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                               TRACE_LEVEL_INFORMATION, 0, 0, 0, &parameters) != ERROR_SUCCESS) {
                eventFilter_ = false;
                check(EnableTraceEx2(session_, &kDnsClientProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                     TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr), "EnableTraceEx2");
            }
            // Filters are per provider: the sentinels are not subject to the query-event filter.
            check(EventRegister(&kSentinelProvider, nullptr, nullptr, &sentinelProvider_), "EventRegister");
            check(EnableTraceEx2(session_, &kSentinelProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                 TRACE_LEVEL_INFORMATION, 0, 0, 0, nullptr), "EnableTraceEx2 (sentinel)");
            hints_.setSentinelWriter([this](unsigned long long sequence) {
                EVENT_DATA_DESCRIPTOR data{};
                EventDataDescCreate(&data, &sequence, sizeof(sequence));
                return EventWrite(sentinelProvider_, &kSentinelEvent, 1, &data) == ERROR_SUCCESS;
            });

            log_.LoggerName = traceName_.data();
            // ClientContext=1 selects QPC; RAW_TIMESTAMP prevents ProcessTrace from converting it to FILETIME.
            log_.ProcessTraceMode = kProcessTraceMode;
            log_.EventRecordCallback = onEvent;
            log_.Context = this;
            trace_ = OpenTraceW(&log_);
            if (trace_ == INVALID_PROCESSTRACE_HANDLE) throw std::runtime_error("OpenTraceW failed");
            flushRequested_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            if (!flushRequested_) throw std::runtime_error("CreateEventW failed");
            gTraceFlushRequested.store(flushRequested_);
            consumer_ = std::thread([this] {
                ProcessTrace(&trace_, 1, nullptr, nullptr);
                if (!stopping_) gDispatcher.requestStop();
            });
            // An exception must not escape a thread; a failed flusher ends the dispatcher, which is restarted.
            flusher_ = std::thread([this] { try {
                // Room for the logger and log file names the call returns; with less, it fails with
                // ERROR_MORE_DATA and the loss counters cannot be trusted.
                constexpr size_t kNameBytes = 1024 * sizeof(wchar_t);
                std::vector<BYTE> query(sizeof(EVENT_TRACE_PROPERTIES) + 2 * kNameBytes);
                auto* current = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(query.data());
                ULONG lostEvents{}, lostBuffers{}, flushFailure{};
                ULONGLONG nextCounters = GetTickCount64() + 1000;
                while (!stopping_) {
                    // Queries request an immediate flush. Keep the low-latency retry cadence
                    // only while attribution is pending; idle DNS does not need 100 flushes/s.
                    WaitForSingleObject(flushRequested_, gHintWaiters.load() ? 10 : 1000);
                    if (stopping_) break;
                    const auto now = GetTickCount64();
                    if (now >= nextCounters) {
                        if (const auto refused = gAdmissionRefusals.exchange(0)) {
                            logLine(L"WORKERS EXHAUSTED count=" + std::to_wstring(refused), true);
                        }
                        if (const auto refused = gTunnelRefusals.exchange(0)) {
                            logLine(L"TUNNEL LANE REFUSED count=" + std::to_wstring(refused), true);
                        }
                        nextCounters = now + 1000;
                    }
                    // Every barrier sequence assigned before this flush began is covered by its loss check.
                    const unsigned long long covered = hints_.lastSequence();
                    std::fill(query.begin(), query.end(), BYTE{});
                    current->Wnode.BufferSize = static_cast<ULONG>(query.size());
                    current->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
                    current->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + kNameBytes;
                    const ULONG flushed = FlushTraceW(session_, traceName_.c_str(), current);
                    if (flushed != ERROR_SUCCESS) {
                        if (flushed != flushFailure) logLine(L"ETW FLUSH FAILED " + std::to_wstring(flushed), true);
                        flushFailure = flushed;
                        continue;
                    }
                    const bool lost = current->EventsLost != lostEvents || current->RealTimeBuffersLost != lostBuffers;
                    if (lost) {
                        lostEvents = current->EventsLost;
                        lostBuffers = current->RealTimeBuffersLost;
                        hints_.lostEvents();
                    }
                    hints_.flushChecked(covered);
                    if (lost) logLine(L"ETW LOST events=" + std::to_wstring(lostEvents) + L" buffers=" +
                                      std::to_wstring(lostBuffers) + L"; refusing direct routes for 10s", true);
                }
            } catch (...) { gDispatcher.requestStop(); } });
        } catch (...) {
            stop();
            throw;
        }
    }

    long long frequency() const { return frequency_.QuadPart; }
    bool eventFilter() const { return eventFilter_; }

    ~DnsTrace() { stop(); }

private:
    void stop() noexcept {
        stopping_ = true;
        hints_.stopImageResolution();
        hints_.setSentinelWriter(nullptr);
        gTraceFlushRequested.store(nullptr);
        if (flushRequested_) SetEvent(flushRequested_);
        if (flusher_.joinable()) flusher_.join();
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(properties_.data());
        if (session_) {
            EnableTraceEx2(session_, &kDnsClientProvider, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, nullptr);
            EnableTraceEx2(session_, &kSentinelProvider, EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, nullptr);
            ControlTraceW(session_, traceName_.c_str(), properties, EVENT_TRACE_CONTROL_STOP);
        }
        if (trace_ != INVALID_PROCESSTRACE_HANDLE) CloseTrace(trace_);
        if (consumer_.joinable()) consumer_.join();
        if (sentinelProvider_) EventUnregister(sentinelProvider_);
        if (flushRequested_) CloseHandle(flushRequested_);
    }

private:
    static void WINAPI onEvent(EVENT_RECORD* event) noexcept {
        try { processEvent(event); }
        catch (...) { gDispatcher.requestStop(); } // Fail the component; never unwind through the ETW C callback.
    }

    static void processEvent(EVENT_RECORD* event) {
        auto* self = static_cast<DnsTrace*>(event->UserContext);
        if (IsEqualGUID(event->EventHeader.ProviderId, kSentinelProvider)) {
            unsigned long long sequence{};
            if (event->UserDataLength != sizeof(sequence)) return;
            memcpy(&sequence, event->UserData, sizeof(sequence));
            self->hints_.sentinelProcessed(sequence);
            return;
        }
        if (!IsEqualGUID(event->EventHeader.ProviderId, kDnsClientProvider) ||
            event->EventHeader.EventDescriptor.Id != kQueryEvent) return;
        std::wstring name;
        uint16_t type{};
        if (!decodeQueryEvent(event, name, type)) return;
        const long long eventQpc = event->EventHeader.TimeStamp.QuadPart;
        const long long deliveryMilliseconds =
            qpcElapsedMilliseconds(qpcNow(), eventQpc, self->frequency_.QuadPart);
        self->hints_.add(std::move(name), type, event->EventHeader.ProcessId, eventQpc,
                         deliveryMilliseconds, event->EventHeader.EventDescriptor.Id);
    }

    Hints& hints_;
    std::wstring traceName_;
    std::vector<BYTE> properties_;
    TRACEHANDLE session_{};
    TRACEHANDLE trace_{INVALID_PROCESSTRACE_HANDLE};
    EVENT_TRACE_LOGFILEW log_{};
    std::atomic_bool stopping_{};
    HANDLE flushRequested_{};
    REGHANDLE sentinelProvider_{};
    std::thread consumer_;
    std::thread flusher_;
    LARGE_INTEGER frequency_{};
    bool eventFilter_{true};
};

#include "dns-wire.h"

constexpr size_t kMaxDirectResolvers = 3;

// One to three IPv4 addresses. Resolving multiple destinations can require the same source.
std::vector<sockaddr_in> ipv4List(const std::wstring& text, uint16_t port) {
    std::vector<sockaddr_in> result;
    size_t start = 0;
    while (true) {
        const size_t comma = std::min(text.find(L',', start), text.size());
        const std::wstring item = text.substr(start, comma - start);
        if (item.empty() || item.size() > 15 || result.size() == kMaxDirectResolvers) {
            throw std::runtime_error("The physical resolver list is malformed");
        }
        const auto resolver = address(item.c_str(), port);
        for (const auto& existing : result) {
            if (port && existing.sin_addr.s_addr == resolver.sin_addr.s_addr) throw std::runtime_error("The physical resolver list repeats an address");
        }
        result.push_back(resolver);
        if (comma == text.size()) return result;
        start = comma + 1;
    }
}

struct DirectRoute {
    sockaddr_in source;
    sockaddr_in resolver;
};

std::vector<DirectRoute> directRoutes(const std::wstring& sourceText, const std::wstring& resolverText) {
    const auto sources = ipv4List(sourceText, 0);
    const auto resolvers = ipv4List(resolverText, 53);
    if (sources.size() != 1 && sources.size() != resolvers.size())
        throw std::runtime_error("Physical source and resolver counts differ");
    std::vector<DirectRoute> routes;
    for (size_t i = 0; i < resolvers.size(); ++i)
        routes.push_back({sources.size() == 1 ? sources.front() : sources[i], resolvers[i]});
    return routes;
}

// Which physical resolver is asked first. One that stops answering is passed over after a short wait, and
// the one that answered instead is asked first until the primary's re-probe time, which only a failed
// probe of the primary sets: answers from the stand-in never extend it, so under steady traffic the
// first-listed resolver is still tried again within a window and a recovered one is used again.
class DirectResolvers {
public:
    explicit DirectResolvers(std::chrono::milliseconds preferFor = std::chrono::seconds(60)) : preferFor_(preferFor) {}

    std::array<size_t, kMaxDirectResolvers> order(size_t count) {
        if (count > kMaxDirectResolvers) throw std::invalid_argument("Too many physical DNS resolvers");
        std::lock_guard lock(mutex_);
        const size_t first = std::chrono::steady_clock::now() < probePrimaryAt_ && preferred_ < count ? preferred_ : 0;
        std::array<size_t, kMaxDirectResolvers> result{first};
        size_t next = 1;
        for (size_t index = 0; index < count; ++index) {
            if (index != first) result[next++] = index;
        }
        return result;
    }

    // index answered; primaryFailed when the first-listed resolver was asked in the same query and did not.
    void answered(size_t index, bool primaryFailed) {
        std::lock_guard lock(mutex_);
        preferred_ = index;
        if (!index) probePrimaryAt_ = {};
        else if (primaryFailed) probePrimaryAt_ = std::chrono::steady_clock::now() + preferFor_;
    }

    void reset() {
        std::lock_guard lock(mutex_);
        preferred_ = 0;
        probePrimaryAt_ = {};
    }

private:
    std::mutex mutex_;
    std::chrono::milliseconds preferFor_;
    size_t preferred_{};
    std::chrono::steady_clock::time_point probePrimaryAt_{};
};

DirectResolvers gDirectResolvers;

// Every upstream attempt for one query, over every resolver and transport, shares one absolute deadline:
// the usual four seconds. Every resolver but the last gets at most kPerResolverMilliseconds, so a silent
// one is passed over. Any answer, whatever its code, ends the search. answeredBy reports who answered.
constexpr unsigned kDirectBudgetMilliseconds = 4000;
constexpr unsigned kPerResolverMilliseconds = 1200;
using UpstreamDeadline = std::chrono::steady_clock::time_point;

UpstreamDeadline upstreamDeadline() { return std::chrono::steady_clock::now() + std::chrono::milliseconds(kDirectBudgetMilliseconds); }

unsigned remainingMilliseconds(UpstreamDeadline deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
    return left > 0 ? static_cast<unsigned>(left) : 0;
}

// With shareRemaining, every resolver still to be asked gets an equal share of the time left instead, so a
// short reserve, such as the UDP fallback after TCP, is not spent on a dead first resolver alone.
template <typename Exchange>
std::optional<std::vector<char>> directExchange(const std::vector<char>& packet, const std::vector<DirectRoute>& routes,
                                                DirectResolvers& state,
                                                Exchange exchange, UpstreamDeadline deadline, size_t* answeredBy = nullptr,
                                                bool shareRemaining = false) {
    const auto order = state.order(routes.size());
    bool primaryFailed = false;
    for (size_t position = 0; position < routes.size(); ++position) {
        const unsigned remaining = remainingMilliseconds(deadline);
        if (!remaining) break;
        const size_t left = routes.size() - position;
        const unsigned timeout = left == 1        ? remaining
                                 : shareRemaining ? std::max(1u, remaining / static_cast<unsigned>(left))
                                                  : std::min(remaining, kPerResolverMilliseconds);
        const auto& route = routes[order[position]];
        auto response = exchange(packet, route.source, route.resolver, timeout);
        if (response) {
            state.answered(order[position], primaryFailed);
            if (answeredBy) *answeredBy = order[position];
            return response;
        }
        if (order[position] == 0) primaryFailed = true;
    }
    return std::nullopt;
}

#include "dns-dispatcher-state.h"

// The supervisor's liveness probe, answered by the receive loop itself without attribution or an upstream,
// so an answer shows the listener serving queries rather than only that the process exists. It reveals
// nothing: the reply is NOERROR with no records.
constexpr wchar_t kLivenessName[] = L"liveness.wireguard-program-split.invalid";

void sendLocalReply(std::span<const char> packet, const sockaddr_in& client, int clientSize, bool liveness) {
    auto reply = makeServfail(packet);
    if (reply.empty()) return;
    if (liveness) reply[3] = static_cast<char>(static_cast<unsigned char>(reply[3]) & 0xf0);
    sendto(gUdpListener, reply.data(), static_cast<int>(reply.size()), 0,
           reinterpret_cast<const sockaddr*>(&client), clientSize);
}

// The UDP payload size the client advertised in an EDNS OPT record, or 512 without one.
size_t advertisedUdpSize(const std::vector<char>& query) {
    if (query.size() < 12) return 512;
    size_t offset = 12;
    for (unsigned i = 0, count = read16(query, 4); i < count; ++i) {
        if (!skipDnsName(query, offset) || offset + 4 > query.size()) return 512;
        offset += 4;
    }
    for (unsigned i = 0, count = read16(query, 6) + read16(query, 8) + read16(query, 10); i < count; ++i) {
        if (!skipDnsName(query, offset) || offset + 10 > query.size()) return 512;
        if (read16(query, offset) == 41) return std::max<size_t>(512, read16(query, offset + 2));
        offset += 10 + read16(query, offset + 8);
    }
    return 512;
}

// The upstream exchange of a UDP query on its chosen route. A truncated answer is completed over TCP from the
// same resolver within the remaining time and returned over UDP when it fits the client's size.
std::optional<std::vector<char>> exchangeUdpRoute(const std::vector<char>& packet, bool tunnel, const Routes& routes,
                                                  DirectResolvers& state, bool& completed, size_t& resolverIndex,
                                                  bool* capacityLimited = nullptr) {
    ExchangeLimit::Lease lease(tunnel ? &gTunnelExchanges : nullptr);
    if (capacityLimited) *capacityLimited = !lease;
    if (!lease) return std::nullopt;
    const auto deadline = upstreamDeadline();
    DirectRoute upstream{routes.tunnelSource, routes.tunnelDns};
    std::optional<std::vector<char>> response;
    if (tunnel) {
        response = udpExchange(packet, upstream.source, upstream.resolver, remainingMilliseconds(deadline));
    } else {
        size_t answeredBy = 0;
        response = directExchange(packet, routes.direct, state,
                                  [](auto&&... arguments) { return udpExchange(arguments...); }, deadline, &answeredBy);
        upstream = routes.direct[answeredBy];
        resolverIndex = answeredBy;
    }
    if (response && response->size() >= 12 && (static_cast<unsigned char>((*response)[2]) & 0x02)) {
        if (const unsigned remaining = remainingMilliseconds(deadline)) {
            auto whole = tcpExchange(packet, upstream.source, upstream.resolver, remaining);
            if (whole && whole->size() <= advertisedUdpSize(packet)) {
                response = std::move(whole);
                completed = true;
            }
        }
    }
    return response;
}

// The upstream exchange of a TCP query: over TCP, and for the direct route over UDP if the resolvers refuse
// TCP, all within one deadline that keeps the last kPerResolverMilliseconds for that UDP fallback.
std::optional<std::vector<char>> exchangeTcpRoute(const std::vector<char>& packet, bool tunnel, const Routes& routes,
                                                  DirectResolvers& state, bool* capacityLimited = nullptr) {
    ExchangeLimit::Lease lease(tunnel ? &gTunnelExchanges : nullptr);
    if (capacityLimited) *capacityLimited = !lease;
    if (!lease) return std::nullopt;
    const auto deadline = upstreamDeadline();
    if (tunnel) return tcpExchange(packet, routes.tunnelSource, routes.tunnelDns, remainingMilliseconds(deadline));
    auto response = directExchange(packet, routes.direct, state,
                                   [](auto&&... arguments) { return tcpExchange(arguments...); },
                                   deadline - std::chrono::milliseconds(kPerResolverMilliseconds));
    // Some consumer routers refuse upstream TCP/53. Preserve the client's TCP contract while using the same
    // configured router resolvers over UDP when that happens.
    if (!response || (response->size() >= 4 && (static_cast<unsigned char>((*response)[3]) & 0x0f) == 5)) {
        response = directExchange(packet, routes.direct, state,
                                  [](auto&&... arguments) { return udpExchange(arguments...); }, deadline, nullptr, true);
    }
    return response;
}

std::optional<bool> selectRoute(Hints& hints, const Question& question, const wchar_t* transport,
                                long long queryQpc, long long& waitMicroseconds, bool& reused,
                                unsigned long long& generation) {
    const auto started = std::chrono::steady_clock::now();
    const auto route = hints.take(question.name, question.type, &reused, &generation);
    waitMicroseconds = std::chrono::duration_cast<std::chrono::microseconds>(
                           std::chrono::steady_clock::now() - started)
                           .count();
    if (!route) {
        logLine(L"DNS " + question.name + L" type=" + std::to_wstring(question.type) +
                L" -> BLOCKED (no process hint, " + transport + L", wait=" +
                std::to_wstring(waitMicroseconds) + L"us, query-qpc=" +
                std::to_wstring(queryQpc) + L")", true);
    }
    return route;
}

void handleUdpQuery(Hints& hints, const Question& question, const std::vector<char>& packet, sockaddr_in client,
                    int clientSize, const Routes& routes, long long queryQpc) {
    long long classifyMicroseconds{};
    bool reused = false;
    unsigned long long generation{};
    const auto tunnel = selectRoute(hints, question, L"UDP", queryQpc, classifyMicroseconds, reused, generation);
    std::optional<std::vector<char>> response;
    bool completed = false;
    bool capacityLimited = false;
    size_t resolverIndex = 0;
    // A truncated answer sends the client to TCP, where the Windows DNS Client can hand it another process's
    // answer for the same name, so exchangeUdpRoute completes it on the same route, with no new classification.
    if (tunnel) response = exchangeUdpRoute(packet, *tunnel, routes, gDirectResolvers, completed, resolverIndex, &capacityLimited);
    const bool withheld = response && tunnel && !*tunnel && hints.directAnswerUnsafe(question.name, question.type);
    if (withheld) response.reset();
    const bool answered = response.has_value();
    if (!response) response = makeServfail(packet);
    if (!response->empty()) sendto(gUdpListener, response->data(), static_cast<int>(response->size()), 0,
                                   reinterpret_cast<sockaddr*>(&client), clientSize);
    if (tunnel) {
        // A withheld answer is not reused; the entry's tunnel evidence decides the retries.
        if (!withheld) hints.complete(question.name, question.type, generation);
        if (!capacityLimited || logTunnelRefusalDetail()) logLine(L"DNS " + question.name + L" type=" + std::to_wstring(question.type) + L" -> " +
                (*tunnel ? L"TUNNEL" : L"DIRECT") + (reused ? L" (reused)" : L"") + (completed ? L" (completed over TCP)" : L"") +
                (resolverIndex ? L" (resolver " + std::to_wstring(resolverIndex + 1) + L")" : L"") +
                (capacityLimited ? L" (tunnel lane full)" : L"") +
                (withheld ? L" WITHHELD (selected lookup of the same name)" : answered ? L"" : L" FAILED") + L" classify=" + std::to_wstring(classifyMicroseconds) + L"us query-qpc=" +
                std::to_wstring(queryQpc), !answered);
    }
}

void dispatchUdp(wgps::UdpWorkers& workers, Hints& hints, std::span<const char> packet,
                 sockaddr_in client, int clientSize, long long queryQpc) {
    // Parse once on the receive buffer. Only an admitted query copies
    // its wire bytes. A heartbeat never competes for a worker.
    auto question = parseQuestion(packet);
    const bool liveness = question && question->name.starts_with(kLivenessName) &&
                          normalizeName(question->name) == kLivenessName;
    if (!question || liveness || !acquireWorker()) {
        sendLocalReply(packet, client, clientSize, liveness);
        return;
    }
    try {
        wgps::UdpWorkers::Task task = [&hints, question = std::move(*question),
                bytes = std::vector<char>(packet.begin(), packet.end()), client, clientSize, queryQpc] {
            WorkerLease lease;
            try {
                const auto routes = currentRoutes();
                handleUdpQuery(hints, question, bytes, client, clientSize, *routes, queryQpc);
            } catch (...) {}
        };
        if (!workers.handOff(task)) std::thread(std::move(task)).detach();
    } catch (...) {
        gActiveWorkers.fetch_sub(1);
        sendLocalReply(packet, client, clientSize, false);
    }
}

void handleTcpClient(SOCKET client, Hints& hints) {
    SocketOwner owned(client);
    if (!nonblocking(client)) return;
    for (unsigned requests = 0; gDispatcher.running() && requests < 64; ++requests) {
        const auto requestDeadline = afterMilliseconds(5000);
        uint16_t wireLength{};
        if (!receiveAll(client, reinterpret_cast<char*>(&wireLength), sizeof(wireLength), requestDeadline)) break;
        const int size = ntohs(wireLength);
        if (size < 12) break;
        std::vector<char> packet(size);
        if (!receiveAll(client, packet.data(), size, requestDeadline)) break;
        const long long queryQpc = qpcNow();
        const auto question = parseQuestion(packet);
        std::optional<bool> tunnel;
        long long classifyMicroseconds{};
        bool reused = false;
        unsigned long long generation{};
        if (question) tunnel = selectRoute(hints, *question, L"TCP", queryQpc, classifyMicroseconds, reused, generation);
        std::optional<std::vector<char>> response;
        bool capacityLimited = false;
        if (question && tunnel) {
            // Each request uses the routes current when it arrives, so a reload takes effect between requests.
            const auto routes = currentRoutes();
            response = exchangeTcpRoute(packet, *tunnel, *routes, gDirectResolvers, &capacityLimited);
        }
        const bool withheld = response && question && tunnel && !*tunnel && hints.directAnswerUnsafe(question->name, question->type);
        if (withheld) response.reset();
        const bool answered = response.has_value();
        if (!response) response = makeServfail(packet);
        const auto responseDeadline = afterMilliseconds(5000);
        if (!sendDnsFrame(client, *response, responseDeadline)) break;
        if (question && tunnel) {
            if (!withheld) hints.complete(question->name, question->type, generation);
            if (!capacityLimited || logTunnelRefusalDetail()) logLine(L"DNS " + question->name + L" type=" + std::to_wstring(question->type) + L" -> " +
                    (*tunnel ? L"TUNNEL" : L"DIRECT") + L" (TCP)" + (reused ? L" (reused)" : L"") +
                    (capacityLimited ? L" (tunnel lane full)" : L"") +
                    (withheld ? L" WITHHELD (selected lookup of the same name)" : answered ? L"" : L" FAILED") +
                    L" classify=" + std::to_wstring(classifyMicroseconds) + L"us query-qpc=" +
                    std::to_wstring(queryQpc), !answered);
        }
    }
}

BOOL WINAPI consoleControl(DWORD) {
    gDispatcher.requestStop();
    return TRUE;
}

#include "dns-dispatcher-self-test.h"

}  // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && std::wstring(argv[1]) == L"--self-test") return selfTest();
        // --state <installation root>: inputs come from the state directory and reload in place.
        const bool stateMode = argc == 3 && std::wstring(argv[1]) == L"--state";
        if (!stateMode && argc != 7 && argc != 8) {
            std::wcerr << L"Usage: dns-dispatcher.exe --state <root> | <included-apps.txt> <direct-source> <direct-dns> <tunnel-source> <tunnel-dns> <etw-session> [log-file]\n";
            return 2;
        }
        const std::wstring root = stateMode ? argv[2] : L"";
        if (stateMode) setLogFile(root + L"\\logs\\dns-dispatcher.log");
        else if (argc == 8) setLogFile(argv[7]);
        else {
            const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
            gLog = std::make_unique<wgps::AsyncLog>([output](std::string_view bytes) {
                DWORD written{};
                WriteFile(output, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
            });
        }
        WSADATA winsock{};
        if (WSAStartup(MAKEWORD(2, 2), &winsock)) throw std::runtime_error("WSAStartup failed");
        SetConsoleCtrlHandler(consoleControl, TRUE);

        std::optional<StateInputs> stateInputs;
        std::unordered_set<std::wstring> included;
        std::wstring traceName;
        if (stateMode) {
            stateInputs = readStateInputs(root);
            included = stateInputs->included;
            setRoutes(stateInputs->routes);
            traceName = replaceTraceSession(root);
        } else {
            included = loadIncludedPaths(argv[1]);
            setRoutes({directRoutes(argv[2], argv[3]), address(argv[4], 0), address(argv[5], 53)});
            traceName = argv[6];
        }
        const size_t includedCount = included.size();
        wgps::ImageResolver images(resolveImagePath);
        Hints hints(std::move(included), std::chrono::milliseconds(3000), std::chrono::milliseconds(500), &images);
        DnsTrace trace(hints, traceName);

        gUdpListener = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        gTcpListener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (gUdpListener == INVALID_SOCKET || gTcpListener == INVALID_SOCKET ||
            !nonblocking(gUdpListener) || !nonblocking(gTcpListener)) {
            throw std::runtime_error("Cannot create local DNS sockets");
        }
        BOOL exclusive = TRUE;
        setsockopt(gUdpListener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        setsockopt(gTcpListener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        auto listenAddress = address(L"127.0.0.1", 53);
        if (bind(gUdpListener, reinterpret_cast<sockaddr*>(&listenAddress), sizeof(listenAddress)) == SOCKET_ERROR ||
            bind(gTcpListener, reinterpret_cast<sockaddr*>(&listenAddress), sizeof(listenAddress)) == SOCKET_ERROR ||
            listen(gTcpListener, SOMAXCONN) == SOCKET_ERROR) {
            throw std::runtime_error("Cannot bind local DNS port 53");
        }
        unsigned generation = 1;
        if (stateMode) {
            writeAtomically(root + L"\\state\\dns-dispatcher.pid", std::to_string(GetCurrentProcessId()));
            publishLoaded(root, *stateInputs, generation);
        }
        // A reload validates the new inputs before swapping them in, and keeps the loaded ones otherwise.
        HANDLE reloadRequested = stateMode ? CreateEventW(nullptr, FALSE, FALSE, L"Global\\WireGuardProgramSplitDispatcherReload") : nullptr;
        if (stateMode && !reloadRequested) throw std::runtime_error("Cannot create the reload event");
        std::thread reloader;
        if (reloadRequested) {
            reloader = std::thread([&] {
                while (gDispatcher.running()) try {
                    if (!waitForReload(reloadRequested, gDispatcher.stopEvent())) continue;
                    StateInputs next;
                    try {
                        next = readStateInputs(root);
                    } catch (const std::exception& error) {
                        const std::string what = error.what();
                        logLine(L"RELOAD REJECTED; keeping the loaded inputs: " + std::wstring(what.begin(), what.end()), true);
                        continue;
                    }
                    const size_t count = next.included.size();
                    setRoutes(next.routes);
                    gDirectResolvers.reset();
                    hints.setIncluded(next.included);
                    ++generation;
                    // Unpublished, the reload is requested again by Invoke-DnsDispatcher.ps1, which waits for it.
                    try {
                        publishLoaded(root, next, generation);
                        logLine(L"RELOADED generation=" + std::to_wstring(generation) + L" apps=" + std::to_wstring(count), true);
                    } catch (const std::exception&) {
                        logLine(L"RELOADED generation=" + std::to_wstring(generation) + L" but could not publish it", true);
                    }
                } catch (...) {
                    // A reload that fails unexpectedly keeps whatever was loaded; Start requests it again.
                }
            });
        }
        logLine(L"READY: ETW split-DNS dispatcher on 127.0.0.1:53 (UDP/TCP), apps=" +
                    std::to_wstring(includedCount) + L", qpc-frequency=" +
                    std::to_wstring(trace.frequency()) + L", etw-filter=" +
                    (trace.eventFilter() ? L"query-event" : L"none"), true);

        std::thread tcpAcceptor([&] { try {
            ListenerWait incoming(gTcpListener, FD_ACCEPT, gDispatcher.stopEvent());
            while (gDispatcher.running()) {
                if (!incoming.wait()) continue;
                SOCKET client = accept(gTcpListener, nullptr, nullptr);
                if (client == INVALID_SOCKET) {
                    if (!gDispatcher.running()) break;
                    continue;
                }
                // Accepted sockets inherit the listening socket's event association.
                if ((incoming.active() && WSAEventSelect(client, nullptr, 0) == SOCKET_ERROR) || !acquireWorker()) {
                    closesocket(client);
                    continue;
                }
                try {
                    std::thread([&, client] {
                        WorkerLease lease;
                        try {
                            handleTcpClient(client, hints);
                        } catch (...) {
                            // handleTcpClient owns the socket even on an exception.
                        }
                    }).detach();
                } catch (...) {
                    gActiveWorkers.fetch_sub(1);
                    closesocket(client);
                }
            }
        } catch (...) { gDispatcher.requestStop(); } });

        wgps::UdpWorkers workers;
        ListenerWait incoming(gUdpListener, FD_READ, gDispatcher.stopEvent());
        std::array<char, 65535> receiveBuffer;
        while (gDispatcher.running()) {
            sockaddr_in client{};
            int clientSize = sizeof(client);
            if (!incoming.wait()) continue;
            const int received = recvfrom(gUdpListener, receiveBuffer.data(), static_cast<int>(receiveBuffer.size()), 0,
                                          reinterpret_cast<sockaddr*>(&client), &clientSize);
            if (received <= 0) continue;
            const long long queryQpc = qpcNow();
            dispatchUdp(workers, hints, {receiveBuffer.data(), static_cast<size_t>(received)}, client, clientSize, queryQpc);
        }
        incoming.detach();
        if (tcpAcceptor.joinable()) tcpAcceptor.join();
        if (reloader.joinable()) reloader.join();
        if (reloadRequested) CloseHandle(reloadRequested);
        // Detached workers borrow hints and network inputs. Drain them before stack destruction.
        // Active exchanges still check gDispatcher.running() at least every 200 ms.
        while (gActiveWorkers.load()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        closesocket(gUdpListener);
        closesocket(gTcpListener);
        WSACleanup();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "ERROR: " << error.what() << "\n";
        return 1;
    }
}
