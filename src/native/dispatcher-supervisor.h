// SPDX-License-Identifier: GPL-3.0-or-later
// Private implementation fragment of controller-service.cpp: supervision of dns-dispatcher.exe.
//
// The PowerShell controller blocks on network work (tunnel readiness, health probes), so it cannot react
// in time when the dispatcher ends. This loop never blocks on the network: while the stack is enabled
// (state\dns-dispatcher.supervised exists) it starts the dispatcher, or adopts the running one, and
// restarts it about a second after it exits. If no ready dispatcher answers for 15 seconds it suspends
// the owned NRPT rule, so the rest of the host keeps working DNS, and restores it once one is ready
// again; the rule's actual state is compared with readiness on every pass. Invariant: while the stack
// is enabled the owned rule names a ready owned dispatcher except for at most about 15 seconds, and
// nothing but disable, service stop or uninstall removes it otherwise.

constexpr ULONGLONG kSuspendAfterMilliseconds = 15000;
constexpr ULONGLONG kRestartSpacingMilliseconds = 1000;
constexpr ULONGLONG kHelperRetryMilliseconds = 2000;
constexpr ULONGLONG kHelperTimeoutMilliseconds = 60000;
constexpr ULONGLONG kLivenessIntervalMilliseconds = 1000;
constexpr DWORD kLivenessTimeoutMilliseconds = 300;
constexpr unsigned kLivenessFailures = 3;
constexpr ULONGLONG kLivenessFailureGraceMilliseconds = 10000;
// Missing metadata alone must not terminate a dispatcher that still answers.
constexpr ULONGLONG kStartupDeadlineMilliseconds = 10000;

bool dispatcherFailurePersistent(unsigned failures, ULONGLONG firstFailure, ULONGLONG now) {
    return failures >= kLivenessFailures && now >= firstFailure &&
           now - firstFailure >= kLivenessFailureGraceMilliseconds;
}

bool pathExists(const std::filesystem::path& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::string readSmallFile(const std::filesystem::path& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    char buffer[256]{};
    DWORD read{};
    const bool ok = ReadFile(file, buffer, sizeof(buffer) - 1, &read, nullptr);
    CloseHandle(file);
    return ok ? std::string(buffer, read) : std::string();
}

// The process ID a dispatcher published with its loaded inputs, or 0 for anything but a valid record:
// "pid=" and digits within the DWORD range, ending the text or the line.
DWORD statusProcessId(const std::string& status) {
    if (status.rfind("pid=", 0) != 0) return 0;
    const size_t end = std::min(status.find_first_of("\r\n"), status.size());
    const auto value = wgps::parseDecimal(std::string_view(status).substr(4, end - 4), 0xffffffffULL);
    return value ? static_cast<DWORD>(*value) : 0;
}

bool imageMatches(HANDLE process, const std::filesystem::path& expected) {
    std::vector<wchar_t> buffer(32768);
    DWORD size = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process, 0, buffer.data(), &size)) return false;
    return CompareStringOrdinal(buffer.data(), static_cast<int>(size), expected.c_str(), -1, TRUE) == CSTR_EQUAL;
}

// The dispatcher named by its pid file, if it still runs with its exact image.
HANDLE adoptDispatcher(const std::filesystem::path& root, DWORD& processId) {
    const DWORD candidate = statusProcessId("pid=" + readSmallFile(root / L"state" / L"dns-dispatcher.pid"));
    if (!candidate) return nullptr;
    // PROCESS_TERMINATE: an adopted dispatcher that hangs is replaced like a started one.
    HANDLE process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, candidate);
    if (!process) return nullptr;
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT || !imageMatches(process, root / L"bin" / L"dns-dispatcher.exe")) {
        CloseHandle(process);
        return nullptr;
    }
    processId = candidate;
    return process;
}

HANDLE startDispatcher(const std::filesystem::path& root, DWORD& processId) {
    const std::filesystem::path exe = root / L"bin" / L"dns-dispatcher.exe";
    std::wstring commandLine = quoteArgument(exe.wstring()) + L" --state " + quoteArgument(root.wstring());
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE output = CreateFileW((root / L"logs" / L"dns-dispatcher-ready.log").c_str(), GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_DELETE, &inherit, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    // Diagnostic-file contention must not prevent DNS recovery.
    if (output == INVALID_HANDLE_VALUE) {
        output = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &inherit, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE || input == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
        if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
        SetLastError(error);
        return nullptr;
    }
    PROCESS_INFORMATION process{};
    // Not in this host's job: a dispatcher outlives a host restart and is adopted, so DNS keeps working.
    const BOOL created = wgps::createWithInheritedHandles(exe.c_str(), commandLine.data(), root.c_str(),
                                        CREATE_NO_WINDOW, {input, output}, input, output, output, process);
    const DWORD error = GetLastError();
    CloseHandle(output);
    CloseHandle(input);
    SetLastError(error);
    if (!created) return nullptr;
    CloseHandle(process.hThread);
    processId = process.dwProcessId;
    return process.hProcess;
}

// The owned NRPT rule as Get-ProgramSplitLocalNrptRules and Test-ProgramSplitNrptRuleOwnership see it,
// read from the policy keys, so every pass can compare the actual rule with the dispatcher's readiness.
bool ownedRulePresent() {
    HKEY policies{};
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig", 0,
                      KEY_READ, &policies) != ERROR_SUCCESS) return false;
    const auto text = [](HKEY rule, const wchar_t* name, DWORD flags) {
        std::vector<wchar_t> buffer(1024);
        DWORD size = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));
        if (RegGetValueW(rule, nullptr, name, flags, nullptr, buffer.data(), &size) != ERROR_SUCCESS) return std::wstring();
        return std::wstring(buffer.data(), size / sizeof(wchar_t));
    };
    bool found = false;
    wchar_t name[256];
    for (DWORD index = 0; !found; ++index) {
        DWORD length = static_cast<DWORD>(std::size(name));
        if (RegEnumKeyExW(policies, index, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY rule{};
        if (RegOpenKeyExW(policies, name, 0, KEY_READ, &rule) != ERROR_SUCCESS) continue;
        // REG_MULTI_SZ "." is ".", NUL, NUL; REG_SZ values end in one NUL.
        found = text(rule, L"DisplayName", RRF_RT_REG_SZ) == std::wstring(L"WireGuard Program Split local dispatcher") + L'\0' &&
                text(rule, L"Comment", RRF_RT_REG_SZ) ==
                    std::wstring(L"Owned by WireGuardProgramSplit; safe to remove on recovery.") + L'\0' &&
                text(rule, L"Name", RRF_RT_REG_MULTI_SZ) == std::wstring(L".\0\0", 3) &&
                text(rule, L"GenericDNSServers", RRF_RT_REG_SZ) == std::wstring(L"127.0.0.1") + L'\0';
        RegCloseKey(rule);
    }
    RegCloseKey(policies);
    return found;
}

// Suspend or Resume through Invoke-LocalNrpt.ps1, which holds the NRPT lock and checks readiness itself.
// It runs beside the loop, so exit detection and restarts continue while PowerShell starts.
HANDLE startNrptHelper(const std::filesystem::path& root, const wchar_t* action) {
    const std::wstring powerShell = powerShellPath();
    if (powerShell.empty()) return nullptr;
    std::wstring commandLine = quoteArgument(powerShell) + L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " +
                               quoteArgument((root / L"src" / L"Invoke-LocalNrpt.ps1").wstring()) + L" -Action " + action;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(powerShell.c_str(), commandLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                        nullptr, &startup, &process)) return nullptr;
    CloseHandle(process.hThread);
    return process.hProcess;
}

// The supervisor holds the verified process; a lost pid record would hide it from readiness checks.
void republishProcessId(const std::filesystem::path& path, const std::filesystem::path& temporary, DWORD processId) {
    const std::string text = std::to_string(processId);
    if (readSmallFile(path) == text) return;
    HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written{};
    const bool ok = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &written, nullptr) && written == text.size();
    CloseHandle(file);
    if (ok && MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        appendHostLog(L"Republished the process ID of DNS dispatcher " + std::to_wstring(processId) + L".");
    } else {
        DeleteFileW(temporary.c_str());
    }
}

// Local liveness only. One supervisor thread owns the connected loopback
// socket. It never carries forwarded DNS and never survives a failed check,
// a change of dispatcher, or transaction ID wrap.
class DispatcherHeartbeat {
    friend bool heartbeatSelfTest();
public:
    explicit DispatcherHeartbeat(unsigned short port = 53) : port_(port) {
        for (const std::string label : {"liveness", "wireguard-program-split", "invalid"}) {
            query_.push_back(static_cast<char>(label.size()));
            query_.insert(query_.end(), label.begin(), label.end());
        }
        query_.insert(query_.end(), {0, 0, 1, 0, 1});
    }
    DispatcherHeartbeat(const DispatcherHeartbeat&) = delete;
    DispatcherHeartbeat& operator=(const DispatcherHeartbeat&) = delete;
    ~DispatcherHeartbeat() { reset(); }

    void reset() {
        if (probe_ != INVALID_SOCKET) closesocket(probe_);
        probe_ = INVALID_SOCKET;
    }

    bool invalidReply() const { return invalidReply_; }

    bool answers() {
        invalidReply_ = false;
        if (!++id_) reset();
        if (probe_ == INVALID_SOCKET && !openProbe()) {
            reset();
            return false;
        }
        query_[0] = static_cast<char>(id_ >> 8);
        query_[1] = static_cast<char>(id_ & 0xff);
        const int length = static_cast<int>(query_.size());
        if (send(probe_, query_.data(), length, 0) == length && receiveReply(length)) return true;
        reset();
        return false;
    }

private:
    bool openProbe() {
        probe_ = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if (probe_ == INVALID_SOCKET) return false;
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_port = htons(port_);
        target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        u_long enabled = 1;
        return connect(probe_, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0 &&
               ioctlsocket(probe_, FIONBIO, &enabled) == 0;
    }

    bool receiveReply(int length) {
        const ULONGLONG deadline = GetTickCount64() + kLivenessTimeoutMilliseconds;
        for (ULONGLONG now = GetTickCount64(); now < deadline; now = GetTickCount64()) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(probe_, &readable);
            const timeval wait{0, static_cast<long>((deadline - now) * 1000)};
            if (select(0, &readable, nullptr, nullptr, &wait) <= 0) break;
            char response[512];
            const int received = recv(probe_, response, sizeof(response), 0);
            if (received == SOCKET_ERROR) {
                if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
                break;
            }
            // A stale datagram does not renew the deadline. The dispatcher
            // echoes the exact question with QR set for the current ID.
            if (received < 2 || response[0] != query_[0] || response[1] != query_[1]) continue;
            invalidReply_ = received != length || static_cast<unsigned char>(response[2]) != 0x81 ||
                            std::memcmp(response + 3, query_.data() + 3, query_.size() - 3) != 0;
            return !invalidReply_;
        }
        return false;
    }

    const unsigned short port_;
    unsigned short id_{static_cast<unsigned short>(GetTickCount64() ^ GetCurrentThreadId())};
    SOCKET probe_{INVALID_SOCKET};
    bool invalidReply_{};
    std::vector<char> query_{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
};

void superviseLoop(const std::filesystem::path& root, HANDLE stop);

// Never ends the service host: an unexpected failure is logged and supervision continues.
void superviseDispatcher(const std::filesystem::path& root, HANDLE stop) {
    WSADATA winsock{};
    const bool network = !WSAStartup(MAKEWORD(2, 2), &winsock);
    while (WaitForSingleObject(stop, 0) == WAIT_TIMEOUT) {
        try {
            superviseLoop(root, stop);
        } catch (...) {
            try { appendHostLog(L"Dispatcher supervision failed unexpectedly; continuing."); } catch (...) {}
            WaitForSingleObject(stop, 1000);
        }
    }
    if (network) WSACleanup();
}

void superviseLoop(const std::filesystem::path& root, HANDLE stop) {
    const auto state = root / L"state";
    const auto supervisedFile = state / L"dns-dispatcher.supervised";
    const auto statusFile = state / L"dns-dispatcher-status.txt";
    const auto suspendedFile = state / L"nrpt-suspended";
    const auto pidFile = state / L"dns-dispatcher.pid";
    const auto pidTemporary = state / L"dns-dispatcher.pid.supervisor.tmp";
    HANDLE child{};
    DWORD childId{};
    ULONGLONG lastStart{};
    ULONGLONG unreadySince{};
    HANDLE helper{};
    std::wstring helperAction;
    ULONGLONG helperStarted{};
    ULONGLONG helperEnded{};
    ULONGLONG lastProbe{};
    ULONGLONG childSince{};
    unsigned failures{};
    ULONGLONG firstFailure{};
    bool answered = false;
    DispatcherHeartbeat heartbeat;
    const auto resetLiveness = [&] {
        heartbeat.reset();
        failures = 0;
        firstFailure = 0;
        answered = false;
        lastProbe = 0;
    };
    struct Handles {
        HANDLE& child;
        HANDLE& helper;
        ~Handles() {
            if (child) CloseHandle(child);
            if (helper) CloseHandle(helper);
        }
    } handles{child, helper};
    while (WaitForSingleObject(stop, 250) == WAIT_TIMEOUT) {
        const ULONGLONG now = GetTickCount64();
        if (helper && WaitForSingleObject(helper, 0) == WAIT_TIMEOUT && now - helperStarted >= kHelperTimeoutMilliseconds) {
            TerminateProcess(helper, 1);
        }
        if (helper && WaitForSingleObject(helper, 0) != WAIT_TIMEOUT) {
            DWORD exitCode{};
            GetExitCodeProcess(helper, &exitCode);
            if (exitCode) appendHostLog(L"NRPT " + helperAction + L" failed with exit code " + std::to_wstring(exitCode) + L"; retrying.");
            CloseHandle(helper);
            helper = nullptr;
            helperEnded = now;
        }
        if (!pathExists(supervisedFile)) {
            if (child) CloseHandle(child);
            child = nullptr;
            unreadySince = 0;
            resetLiveness();
            continue;
        }
        // A held live process needs no adoption/start work. Keep observing it below,
        // without opening the named mutation lock on every healthy 250 ms pass.
        // Invoke-DnsDispatcher.ps1 stops it under that lock after clearing the flag.
        if (!child || WaitForSingleObject(child, 0) != WAIT_TIMEOUT) {
            HANDLE lock = CreateMutexW(nullptr, FALSE, L"Global\\WireGuardProgramSplitDnsDispatcherComponent");
            if (lock) {
                const DWORD acquired = WaitForSingleObject(lock, 0);
                if (acquired == WAIT_OBJECT_0 || acquired == WAIT_ABANDONED) {
                    if (pathExists(supervisedFile)) {
                        if (child && WaitForSingleObject(child, 0) != WAIT_TIMEOUT) {
                            appendHostLog(L"DNS dispatcher " + std::to_wstring(childId) + L" ended.");
                            CloseHandle(child);
                            child = nullptr;
                            resetLiveness();
                        }
                        if (!child && (child = adoptDispatcher(root, childId))) {
                            childSince = now;
                            resetLiveness();
                            appendHostLog(L"Supervising running DNS dispatcher " + std::to_wstring(childId) + L".");
                        }
                        if (!child && now - lastStart >= kRestartSpacingMilliseconds) {
                            lastStart = now;
                            childSince = now;
                            child = startDispatcher(root, childId);
                            resetLiveness();
                            appendHostLog(child ? L"Started DNS dispatcher " + std::to_wstring(childId) + L"."
                                                : L"DNS dispatcher start failed: " + std::to_wstring(GetLastError()) + L".");
                        }
                    }
                    ReleaseMutex(lock);
                }
                CloseHandle(lock);
            }
        }
        const bool alive = child && WaitForSingleObject(child, 0) == WAIT_TIMEOUT;
        const bool published = alive && statusProcessId(readSmallFile(statusFile)) == childId;
        // Allow a short scheduler stall to recover. An exited process still restarts immediately;
        // a live one needs continuous failed local heartbeats before replacement.
        const auto replace = [&](const wchar_t* reason) {
            if (TerminateProcess(child, 1)) {
                appendHostLog(L"DNS dispatcher " + std::to_wstring(childId) + reason + L"; replacing it.");
            } else {
                appendHostLog(L"DNS dispatcher " + std::to_wstring(childId) + reason + L" but could not be ended: " +
                              std::to_wstring(GetLastError()) + L"; retrying.");
            }
            answered = false;
        };
        if (alive && (published || now - childSince >= kStartupDeadlineMilliseconds) &&
            now - lastProbe >= kLivenessIntervalMilliseconds) {
            lastProbe = now;
            if (heartbeat.answers()) {
                failures = 0;
                firstFailure = 0;
                answered = true;
            } else {
                if (!failures) firstFailure = now;
                ++failures;
                if (dispatcherFailurePersistent(failures, firstFailure, now)) {
                    replace(heartbeat.invalidReply() ? L" returned an invalid heartbeat reply" : L" does not answer");
                }
            }
        }
        const bool ready = published && answered && failures == 0;
        if (ready) republishProcessId(pidFile, pidTemporary, childId);
        if (ready) unreadySince = 0;
        else if (!unreadySince) unreadySince = now;
        // Reconciled on every pass, not latched: the rule must name a ready dispatcher, except for at most
        // about 15 seconds; a suspended rule returns once one is ready. A helper that failed is retried.
        const wchar_t* action = nullptr;
        if (ready && pathExists(suspendedFile)) action = L"Resume";
        else if (!ready && now - unreadySince >= kSuspendAfterMilliseconds && ownedRulePresent()) action = L"Suspend";
        if (action && !helper && now - helperEnded >= kHelperRetryMilliseconds) {
            appendHostLog(ready ? L"DNS dispatcher ready; restoring the suspended NRPT rule."
                                : L"No ready DNS dispatcher for 15 seconds; suspending the NRPT rule.");
            helperAction = action;
            helperStarted = now;
            helper = startNrptHelper(root, action);
            if (!helper) {
                appendHostLog(L"NRPT " + helperAction + L" could not start; retrying.");
                helperEnded = now;
            }
        }
    }
}
