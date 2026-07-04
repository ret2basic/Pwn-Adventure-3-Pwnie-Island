// Minimal DLL injector for Pwn Adventure 3 helper DLLs.
//
// Build as a 32-bit console executable. The target game process is
// PwnAdventure3-Win32-Shipping.exe, so the injector should match that bitness.

#include <windows.h>
#include <tlhelp32.h>

#include <cstdio>
#include <cstring>

namespace {

constexpr const char *kDefaultProcess = "PwnAdventure3-Win32-Shipping.exe";

bool iequals(const char *a, const char *b) {
    return _stricmp(a, b) == 0;
}

DWORD find_process_id(const char *process_name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "[injector] CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return 0;
    }

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32First(snap, &pe)) {
        std::fprintf(stderr, "[injector] Process32First failed: %lu\n", GetLastError());
        CloseHandle(snap);
        return 0;
    }

    do {
        if (iequals(pe.szExeFile, process_name)) {
            DWORD pid = pe.th32ProcessID;
            CloseHandle(snap);
            return pid;
        }
    } while (Process32Next(snap, &pe));

    CloseHandle(snap);
    return 0;
}

bool full_path(const char *input, char *out, DWORD out_size) {
    DWORD written = GetFullPathNameA(input, out_size, out, nullptr);
    if (written == 0 || written >= out_size) {
        std::fprintf(stderr, "[injector] GetFullPathNameA failed for %s: %lu\n", input, GetLastError());
        return false;
    }
    DWORD attrs = GetFileAttributesA(out);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        std::fprintf(stderr, "[injector] DLL does not exist: %s\n", out);
        return false;
    }
    return true;
}

bool inject_dll(DWORD pid, const char *dll_path) {
    HANDLE proc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE,
        pid
    );
    if (!proc) {
        std::fprintf(stderr, "[injector] OpenProcess(%lu) failed: %lu\n", pid, GetLastError());
        return false;
    }

    const SIZE_T bytes = std::strlen(dll_path) + 1;
    void *remote_mem = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_mem) {
        std::fprintf(stderr, "[injector] VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(proc, remote_mem, dll_path, bytes, &written) || written != bytes) {
        std::fprintf(stderr, "[injector] WriteProcessMemory failed: %lu written=%zu/%zu\n", GetLastError(), written, bytes);
        VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (!kernel32) {
        std::fprintf(stderr, "[injector] GetModuleHandleA(kernel32.dll) failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    auto load_library = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(kernel32, "LoadLibraryA"));
    if (!load_library) {
        std::fprintf(stderr, "[injector] GetProcAddress(LoadLibraryA) failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    HANDLE thread = CreateRemoteThread(proc, nullptr, 0, load_library, remote_mem, 0, nullptr);
    if (!thread) {
        std::fprintf(stderr, "[injector] CreateRemoteThread failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    WaitForSingleObject(thread, INFINITE);
    DWORD remote_result = 0;
    GetExitCodeThread(thread, &remote_result);
    CloseHandle(thread);
    VirtualFreeEx(proc, remote_mem, 0, MEM_RELEASE);
    CloseHandle(proc);

    if (remote_result == 0) {
        std::fprintf(stderr, "[injector] LoadLibraryA returned NULL in remote process\n");
        return false;
    }
    std::printf("[injector] injected pid=%lu dll=%s module=0x%08lx\n", pid, dll_path, remote_result);
    return true;
}

void usage(const char *argv0) {
    std::fprintf(
        stderr,
        "usage: %s DLL_PATH [PROCESS_NAME]\n"
        "default process: %s\n",
        argv0,
        kDefaultProcess
    );
}

}  // namespace

int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) {
        usage(argv[0]);
        return 2;
    }

    const char *dll_arg = argv[1];
    const char *process_name = argc >= 3 ? argv[2] : kDefaultProcess;

    char dll_path[MAX_PATH]{};
    if (!full_path(dll_arg, dll_path, MAX_PATH)) {
        return 1;
    }

    DWORD pid = find_process_id(process_name);
    if (!pid) {
        std::fprintf(stderr, "[injector] process not found: %s\n", process_name);
        return 1;
    }

    std::printf("[injector] target=%s pid=%lu\n", process_name, pid);
    return inject_dll(pid, dll_path) ? 0 : 1;
}
