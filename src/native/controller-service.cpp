// SPDX-License-Identifier: GPL-3.0-or-later
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>
#include <memory>
#include <thread>
#include "log-pipe.h"
#include "parse-number.h"
#include "log-self-test.h"
#include "inherited-process.h"
#include "inherited-process-self-test.h"
#include <algorithm>

namespace {

constexpr wchar_t kServiceName[] = L"WireGuardProgramSplitController";
constexpr DWORD kStopTimeoutMilliseconds = 240000;

constexpr DWORD kShutdownGraceMilliseconds = 2000;

SERVICE_STATUS_HANDLE gStatusHandle{};
SERVICE_STATUS gStatus{};
HANDLE gStopEvent{};
HANDLE gShutdownEvent{};
HANDLE gServiceMainDone{};
std::wstring gControllerScript;
std::unique_ptr<wgps::BoundedLog> gHostLog;

// Pre-shutdown is delivered before Windows starts ending processes, so the host learns of a shutdown
// before the controller is killed by it. Plain shutdown stays accepted as a second signal.
DWORD acceptedControls(DWORD state) {
    return state == SERVICE_RUNNING
               ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN
               : 0;
}

bool isShutdownControl(DWORD control) {
    return control == SERVICE_CONTROL_SHUTDOWN || control == SERVICE_CONTROL_PRESHUTDOWN;
}

enum class StopPath { ShutdownControl, ChildEndedByShutdown, ChildExited, ServiceStop, ServiceStopFailed, ServiceStopForced };

// The host has no other record of why it stopped; one line per stop makes a failure report explicable.
std::wstring describeStop(StopPath path, DWORD code) {
    switch (path) {
    case StopPath::ShutdownControl:
        return L"stopped cleanly for system shutdown (shutdown control received); stack left for boot-time adoption";
    case StopPath::ChildEndedByShutdown:
        return L"stopped cleanly for system shutdown (controller ended first with code " + std::to_wstring(code) + L")";
    case StopPath::ChildExited:
        return L"controller exited unexpectedly with code " + std::to_wstring(code) + L"; reporting failure so SCM restarts it";
    case StopPath::ServiceStop:
        return L"service stop completed with clean stack cleanup";
    case StopPath::ServiceStopFailed:
        return L"service stop failed with code " + std::to_wstring(code);
    case StopPath::ServiceStopForced:
        return L"service stop forced after the cleanup window expired";
    }
    return L"stopped";
}

std::filesystem::path hostLogPath() {
    return std::filesystem::path(gControllerScript).parent_path().parent_path() / L"logs" /
           L"controller-service.log";
}

// Messages are ASCII by construction (describeStop), so narrowing each character is lossless here.
void appendHostLog(const std::wstring& message) {
    if (!gHostLog) return;
    SYSTEMTIME now{};
    GetLocalTime(&now);
    TIME_ZONE_INFORMATION zone{};
    const DWORD mode = GetTimeZoneInformation(&zone);
    const LONG bias = zone.Bias + (mode == TIME_ZONE_ID_DAYLIGHT   ? zone.DaylightBias
                                   : mode == TIME_ZONE_ID_STANDARD ? zone.StandardBias
                                                                   : 0);
    const LONG east = -bias;
    wchar_t stamp[48]{};
    swprintf(stamp, 48, L"%04u-%02u-%02uT%02u:%02u:%02u%ls%02ld:%02ld", now.wYear, now.wMonth, now.wDay,
             now.wHour, now.wMinute, now.wSecond, east < 0 ? L"-" : L"+", std::labs(east) / 60,
             std::labs(east) % 60);
    const std::wstring line = std::wstring(stamp) + L" controller-service: " + message + L"\r\n";
    std::string narrow(line.begin(), line.end());
    gHostLog->write(narrow);
}

void reportStatus(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD serviceExitCode = 0,
                  DWORD waitHint = 0) {
    gStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gStatus.dwCurrentState = state;
    gStatus.dwControlsAccepted = acceptedControls(state);
    gStatus.dwWin32ExitCode = win32ExitCode;
    gStatus.dwServiceSpecificExitCode = serviceExitCode;
    gStatus.dwWaitHint = waitHint;
    gStatus.dwCheckPoint = (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
                            ? gStatus.dwCheckPoint + 1 : 0;
    SetServiceStatus(gStatusHandle, &gStatus);
}

std::wstring quoteArgument(const std::wstring& value) {
    std::wstring result = L"\"";
    size_t backslashes{};
    for (wchar_t character : value) {
        if (character == L'\\') {
            ++backslashes;
        } else if (character == L'\"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(character);
            backslashes = 0;
        } else {
            result.append(backslashes, L'\\');
            result.push_back(character);
            backslashes = 0;
        }
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'\"');
    return result;
}

std::wstring powerShellPath() {
    std::vector<wchar_t> directory(32768);
    const UINT length = GetSystemDirectoryW(directory.data(), static_cast<UINT>(directory.size()));
    if (!length || length >= directory.size()) return {};
    return (std::filesystem::path(directory.data()) / L"WindowsPowerShell" / L"v1.0" /
            L"powershell.exe").wstring();
}

#include "dispatcher-supervisor.h"
#include "heartbeat-self-test.h"
#include "bounded-run.h"

bool launchController(HANDLE job, HANDLE& child, HANDLE log) {
    const std::filesystem::path script(gControllerScript);
    const std::filesystem::path logDirectory = script.parent_path().parent_path() / L"logs";
    std::error_code error;
    std::filesystem::create_directories(logDirectory, error);
    if (error) return false;

    if (!log) return false;
    HANDLE nullInput = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (nullInput == INVALID_HANDLE_VALUE ||
        !SetHandleInformation(nullInput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        if (nullInput != INVALID_HANDLE_VALUE) CloseHandle(nullInput);
        return false;
    }

    const std::wstring powerShell = powerShellPath();
    if (powerShell.empty()) {
        CloseHandle(nullInput);
        return false;
    }
    std::wstring commandLine = quoteArgument(powerShell) +
        L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File " +
        quoteArgument(gControllerScript) + L" -StopEventHandle " +
        std::to_wstring(reinterpret_cast<ULONG_PTR>(gStopEvent));
    PROCESS_INFORMATION process{};
    const BOOL created = wgps::createWithInheritedHandles(powerShell.c_str(), commandLine.data(), nullptr,
                                        CREATE_NO_WINDOW | CREATE_SUSPENDED, {nullInput, log, gStopEvent},
                                        nullInput, log, log, process);
    CloseHandle(nullInput);
    if (!created) return false;
    if (!AssignProcessToJobObject(job, process.hProcess) || ResumeThread(process.hThread) == DWORD(-1)) {
        TerminateProcess(process.hProcess, ERROR_PROCESS_ABORTED);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return false;
    }
    CloseHandle(process.hThread);
    child = process.hProcess;
    return true;
}

// A child that exits during system shutdown was ended by the shutdown, not by a controller
// failure; Windows does not send a stop control, so the exit code must not be reported to SCM.
struct ExitReport {
    DWORD win32ExitCode;
    DWORD serviceExitCode;
};

ExitReport unrequestedExitReport(bool duringShutdown, DWORD childExitCode) {
    if (duringShutdown) return {NO_ERROR, 0};
    return {ERROR_SERVICE_SPECIFIC_ERROR, childExitCode ? childExitCode : 1};
}

bool systemShuttingDown(DWORD graceMilliseconds) {
    if (GetSystemMetrics(SM_SHUTTINGDOWN)) return true;
    return gShutdownEvent && WaitForSingleObject(gShutdownEvent, graceMilliseconds) == WAIT_OBJECT_0;
}

DWORD WINAPI controlHandler(DWORD control, DWORD, void*, void*) {
    if (control == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    // Shutdown keeps the stack for boot-time adoption, exactly as before; it only stops the
    // supervisor from reporting the shutdown-terminated controller as a failure.
    if (isShutdownControl(control)) {
        if (gShutdownEvent) SetEvent(gShutdownEvent);
        return NO_ERROR;
    }
    if (control != SERVICE_CONTROL_STOP) return ERROR_CALL_NOT_IMPLEMENTED;
    if (gStopEvent) SetEvent(gStopEvent);
    return NO_ERROR;
}

void WINAPI serviceMain(DWORD, wchar_t**) {
    // Once stopped is reported the dispatcher returns and the process exits; wmain waits on this so the
    // shutdown path, which reports first to avoid delaying shutdown, can still finish its log line.
    struct Done {
        ~Done() { if (gServiceMainDone) SetEvent(gServiceMainDone); }
    } done;
    gStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, controlHandler, nullptr);
    if (!gStatusHandle) return;
    reportStatus(SERVICE_START_PENDING, NO_ERROR, 0, 30000);

    SECURITY_ATTRIBUTES eventAttributes{};
    eventAttributes.nLength = sizeof(eventAttributes);
    eventAttributes.bInheritHandle = TRUE;
    gStopEvent = CreateEventW(&eventAttributes, TRUE, FALSE, nullptr);
    if (!gStopEvent) {
        reportStatus(SERVICE_STOPPED, GetLastError());
        return;
    }
    ResetEvent(gStopEvent);
    gShutdownEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!gShutdownEvent) {
        const DWORD error = GetLastError();
        CloseHandle(gStopEvent);
        gStopEvent = nullptr;
        reportStatus(SERVICE_STOPPED, error);
        return;
    }

    SECURITY_ATTRIBUTES jobAttributes{};
    jobAttributes.nLength = sizeof(jobAttributes);
    jobAttributes.bInheritHandle = FALSE;
    HANDLE job = CreateJobObjectW(&jobAttributes, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
                                              JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    HANDLE child{};
    wgps::LogPipe output(*gHostLog);
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !launchController(job, child, output.writer())) {
        const DWORD error = GetLastError();
        if (child) CloseHandle(child);
        if (job) CloseHandle(job);
        CloseHandle(gStopEvent);
        gStopEvent = nullptr;
        CloseHandle(gShutdownEvent);
        gShutdownEvent = nullptr;
        reportStatus(SERVICE_STOPPED, error ? error : ERROR_SERVICE_SPECIFIC_ERROR, 1);
        return;
    }

    reportStatus(SERVICE_RUNNING);
    // Dispatcher supervision runs beside the controller and never waits on it.
    HANDLE supervisorStop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread supervisor;
    if (supervisorStop) {
        const auto root = std::filesystem::path(gControllerScript).parent_path().parent_path();
        supervisor = std::thread([root, supervisorStop] { superviseDispatcher(root, supervisorStop); });
    }
    struct SupervisorStop {
        HANDLE event;
        std::thread& thread;
        ~SupervisorStop() {
            if (event) SetEvent(event);
            if (thread.joinable()) thread.join();
            if (event) CloseHandle(event);
        }
    } supervisorStopper{supervisorStop, supervisor};
    HANDLE waits[] = {gStopEvent, child, gShutdownEvent};
    const DWORD result = WaitForMultipleObjects(3, waits, FALSE, INFINITE);
    if (result == WAIT_OBJECT_0 + 2) {
        // Report stopped at once so shutdown is not delayed; closing the job ends the controller.
        reportStatus(SERVICE_STOPPED);
        appendHostLog(describeStop(StopPath::ShutdownControl, 0));
    } else if (result == WAIT_OBJECT_0) {
        reportStatus(SERVICE_STOP_PENDING, NO_ERROR, 0, kStopTimeoutMilliseconds);
        const ULONGLONG deadline = GetTickCount64() + kStopTimeoutMilliseconds;
        while (WaitForSingleObject(child, 1000) == WAIT_TIMEOUT && GetTickCount64() < deadline) {
            const ULONGLONG now = GetTickCount64();
            const DWORD remaining = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
            reportStatus(SERVICE_STOP_PENDING, NO_ERROR, 0, remaining);
        }
        bool forced = false;
        DWORD stopFailure = NO_ERROR;
        if (WaitForSingleObject(child, 0) == WAIT_TIMEOUT) {
            forced = true;
            if (!TerminateJobObject(job, ERROR_PROCESS_ABORTED)) stopFailure = GetLastError();
        }
        if (WaitForSingleObject(child, 5000) != WAIT_OBJECT_0 && stopFailure == NO_ERROR) {
            stopFailure = ERROR_TIMEOUT;
        }
        DWORD childExitCode = STILL_ACTIVE;
        if (!GetExitCodeProcess(child, &childExitCode) && stopFailure == NO_ERROR) {
            stopFailure = GetLastError();
        } else if (!forced && childExitCode != NO_ERROR && stopFailure == NO_ERROR) {
            stopFailure = childExitCode;
        }
        if (forced && stopFailure == NO_ERROR) stopFailure = ERROR_PROCESS_ABORTED;
        // Record the outcome before reporting stopped: after that the process may end at any moment.
        appendHostLog(describeStop(forced ? StopPath::ServiceStopForced
                                   : stopFailure == NO_ERROR ? StopPath::ServiceStop
                                                             : StopPath::ServiceStopFailed, stopFailure));
        if (stopFailure == NO_ERROR) reportStatus(SERVICE_STOPPED);
        else reportStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, stopFailure);
    } else {
        DWORD childExitCode = 1;
        GetExitCodeProcess(child, &childExitCode);
        // The shutdown control can arrive just after the system has already ended the child.
        const bool duringShutdown = systemShuttingDown(kShutdownGraceMilliseconds);
        const ExitReport report = unrequestedExitReport(duringShutdown, childExitCode);
        appendHostLog(describeStop(duringShutdown ? StopPath::ChildEndedByShutdown : StopPath::ChildExited,
                                   childExitCode));
        reportStatus(SERVICE_STOPPED, report.win32ExitCode, report.serviceExitCode);
    }
    CloseHandle(child);
    CloseHandle(job);
    CloseHandle(gStopEvent);
    gStopEvent = nullptr;
    CloseHandle(gShutdownEvent);
    gShutdownEvent = nullptr;
}

int selfTest() {
    if (std::wstring(kServiceName) != L"WireGuardProgramSplitController") return 1;
    if (quoteArgument(L"C:\\Program Files\\WireGuard\\Controller.ps1") !=
        L"\"C:\\Program Files\\WireGuard\\Controller.ps1\"") return 2;
    if (quoteArgument(L"C:\\ends-with-slash\\") != L"\"C:\\ends-with-slash\\\\\"") return 3;
    const ExitReport shutdown = unrequestedExitReport(true, 1);
    if (shutdown.win32ExitCode != NO_ERROR || shutdown.serviceExitCode != 0) return 4;
    const ExitReport failure = unrequestedExitReport(false, 1);
    if (failure.win32ExitCode != ERROR_SERVICE_SPECIFIC_ERROR || failure.serviceExitCode != 1) return 5;
    const ExitReport zeroExit = unrequestedExitReport(false, 0);
    if (zeroExit.win32ExitCode != ERROR_SERVICE_SPECIFIC_ERROR || zeroExit.serviceExitCode != 1) return 6;
    // Pre-shutdown is delivered before Windows starts ending processes, so the host learns of the
    // shutdown before the controller is killed instead of racing it.
    const DWORD running = acceptedControls(SERVICE_RUNNING);
    if (!(running & SERVICE_ACCEPT_STOP) || !(running & SERVICE_ACCEPT_SHUTDOWN) ||
        !(running & SERVICE_ACCEPT_PRESHUTDOWN)) return 7;
    if (acceptedControls(SERVICE_STOP_PENDING) != 0 || acceptedControls(SERVICE_START_PENDING) != 0) return 8;
    if (!isShutdownControl(SERVICE_CONTROL_PRESHUTDOWN) || !isShutdownControl(SERVICE_CONTROL_SHUTDOWN) ||
        isShutdownControl(SERVICE_CONTROL_STOP) || isShutdownControl(SERVICE_CONTROL_INTERROGATE)) return 9;
    if (describeStop(StopPath::ShutdownControl, 0).find(L"system shutdown") == std::wstring::npos) return 10;
    if (describeStop(StopPath::ChildEndedByShutdown, 1).find(L"system shutdown") == std::wstring::npos) return 11;
    const std::wstring crashLine = describeStop(StopPath::ChildExited, 3);
    if (crashLine.find(L"unexpectedly") == std::wstring::npos || crashLine.find(L"code 3") == std::wstring::npos) return 12;
    if (describeStop(StopPath::ServiceStopFailed, 5).find(L"code 5") == std::wstring::npos) return 13;
    if (describeStop(StopPath::ServiceStopForced, 0).find(L"forced") == std::wstring::npos) return 14;
    if (describeStop(StopPath::ServiceStop, 0).find(L"clean") == std::wstring::npos) return 15;
    if (!wgps::logSelfTest()) return 16;
    if (statusProcessId("pid=1234\r\ngeneration=2\r\n") != 1234 || statusProcessId("generation=2") != 0 ||
        statusProcessId("pid=") != 0 || statusProcessId("pid=99999999999") != 0 ||
        statusProcessId("pid=4294967295\n") != 4294967295UL || statusProcessId("pid=4294967296") != 0 ||
        statusProcessId("pid=99999999999999999999999999") != 0 || statusProcessId("pid=12x") != 0 ||
        statusProcessId("pid=-1") != 0 || statusProcessId("pid= 12") != 0) return 17;
    // The runner's framing: base64 round-trips every byte and rejects malformed input.
    std::string allBytes;
    for (int value = 0; value < 256; ++value) allBytes += static_cast<char>(value);
    for (size_t length : {0u, 1u, 2u, 3u, 256u}) {
        const std::string encoded = base64Encode(allBytes.substr(0, length));
        if (length && base64Decode(std::wstring(encoded.begin(), encoded.end())) != allBytes.substr(0, length)) return 18;
    }
    if (base64Encode("ab") != "YWI=" || !base64Decode(L"YW=I").empty() || !base64Decode(L"YWI").empty() || !base64Decode(L"YW*=").empty()) return 19;
    if (!wgps::inheritedProcessSelfTest()) return 20;
    if (dispatcherFailurePersistent(3, 1000, 3999) || dispatcherFailurePersistent(50, 1000, 10999) ||
        dispatcherFailurePersistent(2, 1000, 11000) || dispatcherFailurePersistent(3, 1000, 999) ||
        !dispatcherFailurePersistent(3, 1000, 11000)) return 21;
    if (!heartbeatSelfTest()) return 22;
    std::wcout << L"PASS: bounded logs, dispatcher heartbeat, controller service command-line setup and exit reporting.\n";
    return 0;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wcscmp(argv[1], L"--self-test") == 0) return selfTest();
    if (argc == 4 && std::wcscmp(argv[1], L"--check-inherited-handles") == 0) {
        const auto handle = [](const wchar_t* text) {
            return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(_wcstoui64(text, nullptr, 10)));
        };
        if (!SetEvent(handle(argv[2]))) return 1;
        SetEvent(handle(argv[3])); // Must not signal the parent's excluded event.
        return 0;
    }
    if (argc == 4 && std::wcscmp(argv[1], L"--run") == 0) return boundedRun(argv[2], argv[3]);
    // The supervisor alone, for tests against an installation-shaped directory; ends when the process does.
    if (argc == 3 && std::wcscmp(argv[1], L"--supervise-dispatcher") == 0) {
        HANDLE never = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        gHostLog = std::make_unique<wgps::BoundedLog>(std::filesystem::path(argv[2]) / L"logs" / L"controller-service.log");
        superviseDispatcher(std::filesystem::path(argv[2]), never);
        return 0;
    }
    if (argc != 3 || std::wcscmp(argv[1], L"/service") != 0) {
        std::wcerr << L"Usage: controller-service.exe /service <Controller.ps1>\n";
        return 2;
    }
    gControllerScript = argv[2];
    gHostLog = std::make_unique<wgps::BoundedLog>(hostLogPath());
    SERVICE_TABLE_ENTRYW services[] = {{const_cast<wchar_t*>(kServiceName), serviceMain}, {nullptr, nullptr}};
    gServiceMainDone = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!StartServiceCtrlDispatcherW(services)) return 3;
    if (gServiceMainDone) WaitForSingleObject(gServiceMainDone, 2000);
    return 0;
}
