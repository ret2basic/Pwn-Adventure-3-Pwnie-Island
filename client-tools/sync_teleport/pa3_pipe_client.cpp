// Small Windows client for sync_teleport_hook.dll's named-pipe command channel.

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace {

constexpr const char *kDefaultPipeName = "\\\\.\\pipe\\pa3_sync_teleport";

void usage(const char *argv0) {
    std::fprintf(
        stderr,
        "usage: %s [--pipe PIPE_NAME] [--timeout-ms N] COMMAND [ARGS...]\n"
        "examples:\n"
        "  %s status\n"
        "  %s tp GoldenEgg3\n"
        "  %s tp 24512 69682 2659\n"
        "  %s fly on\n"
        "  %s fly speed 1200\n"
        "  %s farm on\n"
        "  %s farm move on\n",
        argv0,
        argv0,
        argv0,
        argv0,
        argv0,
        argv0,
        argv0,
        argv0
    );
}

std::string join_args(int argc, char **argv, int first) {
    std::string out;
    for (int i = first; i < argc; ++i) {
        if (!out.empty()) {
            out.push_back(' ');
        }
        out.append(argv[i]);
    }
    return out;
}

}  // namespace

int main(int argc, char **argv) {
    const char *pipeName = kDefaultPipeName;
    DWORD timeoutMs = 5000;
    int firstCommandArg = 1;

    while (firstCommandArg < argc) {
        if (std::strcmp(argv[firstCommandArg], "--pipe") == 0) {
            if (firstCommandArg + 1 >= argc) {
                usage(argv[0]);
                return 2;
            }
            pipeName = argv[firstCommandArg + 1];
            firstCommandArg += 2;
            continue;
        }
        if (std::strcmp(argv[firstCommandArg], "--timeout-ms") == 0) {
            if (firstCommandArg + 1 >= argc) {
                usage(argv[0]);
                return 2;
            }
            timeoutMs = static_cast<DWORD>(std::strtoul(argv[firstCommandArg + 1], nullptr, 10));
            firstCommandArg += 2;
            continue;
        }
        break;
    }

    if (firstCommandArg >= argc) {
        usage(argv[0]);
        return 2;
    }

    const std::string command = join_args(argc, argv, firstCommandArg);
    if (!WaitNamedPipeA(pipeName, timeoutMs)) {
        std::fprintf(stderr, "[pa3_pipe_client] pipe unavailable: %s GetLastError=%lu\n", pipeName, GetLastError());
        return 1;
    }

    HANDLE pipe = CreateFileA(
        pipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr
    );
    if (pipe == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "[pa3_pipe_client] CreateFile failed: %lu\n", GetLastError());
        return 1;
    }

    DWORD mode = PIPE_READMODE_MESSAGE;
    SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);

    DWORD written = 0;
    if (!WriteFile(pipe, command.c_str(), static_cast<DWORD>(command.size()), &written, nullptr)) {
        std::fprintf(stderr, "[pa3_pipe_client] WriteFile failed: %lu\n", GetLastError());
        CloseHandle(pipe);
        return 1;
    }

    char response[4096]{};
    DWORD read = 0;
    if (!ReadFile(pipe, response, sizeof(response) - 1, &read, nullptr)) {
        std::fprintf(stderr, "[pa3_pipe_client] ReadFile failed: %lu\n", GetLastError());
        CloseHandle(pipe);
        return 1;
    }

    response[read] = '\0';
    std::printf("%s", response);
    if (read == 0 || response[read - 1] != '\n') {
        std::printf("\n");
    }
    CloseHandle(pipe);

    return std::strncmp(response, "ok", 2) == 0 ? 0 : 1;
}
