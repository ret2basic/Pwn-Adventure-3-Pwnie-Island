// Client-side synchronized teleport hook for Pwn Adventure 3.
//
// Build as a 32-bit DLL and inject into PwnAdventure3-Win32-Shipping.exe.
// The hook keeps the in-game chat commands for demos and also exposes a small
// named-pipe command channel for the Agent runner.

#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>

#if !defined(_M_IX86) && !defined(__i386__)
#error Build this hook as a 32-bit DLL. PwnAdventure3-Win32-Shipping.exe is 32-bit.
#endif

namespace {

constexpr DWORD kActorSetPositionRva = 0x1c80;
constexpr DWORD kPlayerIsLocalPlayerRva = 0x4fef0;
constexpr DWORD kPlayerTickRva = 0x50730;
constexpr DWORD kPlayerChatRva = 0x551a0;
constexpr const char *kPipeName = "\\\\.\\pipe\\pa3_sync_teleport";

// Player::Chat is reached through the IPlayer-facing subobject. The game code
// itself passes (this - 0x70) when it needs the real Player/Actor object.
constexpr std::ptrdiff_t kChatThisToActorOffset = -0x70;

// Player::Chat and Player::Tick both start with:
//   push ebp             1 byte
//   mov ebp, esp         2 bytes
//   and esp, ...         3 bytes
// Patch on an instruction boundary, then NOP any byte past the 5-byte JMP.
constexpr int kPatchSize = 6;
constexpr int kMaxPendingCommands = 32;

struct Vector3 {
    float x;
    float y;
    float z;
};

struct NamedPosition {
    const char *name;
    Vector3 pos;
};

constexpr NamedPosition kNamedPositions[] = {
    {"GoldenEgg1", {-25045.0f, 18085.0f, 260.0f}},
    {"Egg1", {-25045.0f, 18085.0f, 260.0f}},
    {"GoldenEgg2", {-51570.0f, -61215.0f, 5020.0f}},
    {"Egg2", {-51570.0f, -61215.0f, 5020.0f}},
    {"GoldenEgg3", {24512.0f, 69682.0f, 2659.0f}},
    {"Egg3", {24512.0f, 69682.0f, 2659.0f}},
    {"GoldenEgg4", {60453.0f, -17409.0f, 2939.0f}},
    {"Egg4", {60453.0f, -17409.0f, 2939.0f}},
    {"GoldenEgg5", {1522.0f, 14966.0f, 7022.0f}},
    {"Egg5", {1522.0f, 14966.0f, 7022.0f}},
    {"GoldenEgg6", {11604.0f, -13131.0f, 411.0f}},
    {"Egg6", {11604.0f, -13131.0f, 411.0f}},
    {"GoldenEgg7", {-72667.0f, -53567.0f, 1645.0f}},
    {"Egg7", {-72667.0f, -53567.0f, 1645.0f}},
    {"GoldenEgg8", {48404.0f, 28117.0f, 704.0f}},
    {"Egg8", {48404.0f, 28117.0f, 704.0f}},
    {"GoldenEgg9", {65225.0f, -5740.0f, 4928.0f}},
    {"Egg9", {65225.0f, -5740.0f, 4928.0f}},
    {"BallmerPeakEgg", {-2778.0f, -11035.0f, 10504.0f}},
    {"Egg10", {-2778.0f, -11035.0f, 10504.0f}},
    {"BallmerPeakPoster", {-6101.0f, -10956.0f, 10636.0f}},
    // From Center_Blocky_Final.umap local asset extraction:
    // BlockyDoor5_81/Scene1, CircuitFinalStage_C_2/DefaultSceneRoot,
    // and the midpoint of the final-room InputSwitch sphere row.
    {"BlockyFinalDoor", {-1505.0f, 22390.0f, 2420.0f}},
    {"BlockyFinalChestDoor", {-1505.0f, 22390.0f, 2420.0f}},
    {"BlockyFinalCircuit", {-5111.0f, -2233.0f, 2181.0f}},
    {"BlockyFinalSwitches", {-5090.5f, -2270.188f, 2173.0f}},
    {"BlockyFinal", {-1505.0f, 22390.0f, 2420.0f}},
};

struct InlineHook {
    BYTE original[kPatchSize]{};
    BYTE *target = nullptr;
    BYTE *trampoline = nullptr;
    int patchSize = 0;
};

struct PendingTeleport {
    LONG id = 0;
    Vector3 pos{};
    char source[64]{};
};

using PlayerChatFn = void(__thiscall *)(void *player, const char *text);
using PlayerTickFn = void(__thiscall *)(void *player, float deltaTime);
using PlayerIsLocalPlayerFn = bool(__thiscall *)(void *player);
using ActorSetPositionFn = void(__thiscall *)(void *actor, const Vector3 *pos);

InlineHook g_chatHook{};
InlineHook g_tickHook{};
PlayerChatFn g_originalPlayerChat = nullptr;
PlayerTickFn g_originalPlayerTick = nullptr;
PlayerIsLocalPlayerFn g_playerIsLocalPlayer = nullptr;
ActorSetPositionFn g_actorSetPosition = nullptr;

CRITICAL_SECTION g_queueLock{};
bool g_queueReady = false;
PendingTeleport g_pending[kMaxPendingCommands]{};
int g_queueHead = 0;
int g_queueTail = 0;
int g_queueCount = 0;
LONG g_nextCommandId = 0;
LONG g_seenLocalTicks = 0;
LONG g_executedCommands = 0;
LONG g_pipeRunning = 1;
void *g_localPlayer = nullptr;

bool starts_with_command(const char *text, const char *command) {
    if (!text || !command) {
        return false;
    }
    const size_t n = std::strlen(command);
    if (_strnicmp(text, command, n) != 0) {
        return false;
    }
    const char next = text[n];
    return next == '\0' || next == ' ' || next == '\t';
}

bool command_word(const char *p, const char *word) {
    const size_t n = std::strlen(word);
    if (_strnicmp(p, word, n) != 0) {
        return false;
    }
    return p[n] == '\0' || p[n] == ' ' || p[n] == '\t';
}

const char *skip_space(const char *p) {
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    return p;
}

void trim_line(char *p) {
    size_t n = std::strlen(p);
    while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == '\n' || p[n - 1] == ' ' || p[n - 1] == '\t')) {
        p[--n] = '\0';
    }
    char *start = p;
    while (*start == ' ' || *start == '\t') {
        ++start;
    }
    if (start != p) {
        std::memmove(p, start, std::strlen(start) + 1);
    }
}

bool parse_named_position(const char *p, Vector3 *out) {
    p = skip_space(p);
    if (*p == '\0') {
        return false;
    }
    const char *end = p;
    while (*end != '\0' && *end != ' ' && *end != '\t') {
        ++end;
    }
    const size_t len = static_cast<size_t>(end - p);
    const char *tail = skip_space(end);
    if (*tail != '\0') {
        return false;
    }

    for (const auto &entry : kNamedPositions) {
        if (std::strlen(entry.name) == len && _strnicmp(p, entry.name, len) == 0) {
            *out = entry.pos;
            return true;
        }
    }
    return false;
}

bool parse_position_spec(const char *p, Vector3 *out) {
    if (parse_named_position(p, out)) {
        return true;
    }

    char *end = nullptr;
    const float x = static_cast<float>(std::strtod(p, &end));
    if (end == p) {
        return false;
    }
    p = skip_space(end);

    const float y = static_cast<float>(std::strtod(p, &end));
    if (end == p) {
        return false;
    }
    p = skip_space(end);

    const float z = static_cast<float>(std::strtod(p, &end));
    if (end == p) {
        return false;
    }
    if (*skip_space(end) != '\0') {
        return false;
    }

    out->x = x;
    out->y = y;
    out->z = z;
    return true;
}

bool parse_teleport_command_body(const char *p, Vector3 *out) {
    p = skip_space(p);
    if (command_word(p, "tp")) {
        return parse_position_spec(skip_space(p + 2), out);
    }
    if (command_word(p, "egg")) {
        return parse_position_spec(skip_space(p + 3), out);
    }
    return false;
}

bool parse_chat_tp_command(const char *text, Vector3 *out) {
    constexpr const char *kPrefix = "!pa3";
    if (!starts_with_command(text, kPrefix)) {
        return false;
    }
    return parse_teleport_command_body(text + std::strlen(kPrefix), out);
}

void *actor_from_chat_this(void *playerChatThis) {
    return reinterpret_cast<BYTE *>(playerChatThis) + kChatThisToActorOffset;
}

bool write_jmp(BYTE *src, void *dst, int patchSize) {
    DWORD oldProtect = 0;
    if (!VirtualProtect(src, patchSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }

    src[0] = 0xE9;
    const intptr_t rel = reinterpret_cast<BYTE *>(dst) - src - 5;
    *reinterpret_cast<std::int32_t *>(src + 1) = static_cast<std::int32_t>(rel);
    for (int i = 5; i < patchSize; ++i) {
        src[i] = 0x90;
    }

    DWORD ignored = 0;
    VirtualProtect(src, patchSize, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), src, patchSize);
    return true;
}

bool install_hook(InlineHook *hook, void *target, void *replacement, int patchSize, void **originalOut) {
    hook->target = reinterpret_cast<BYTE *>(target);
    hook->patchSize = patchSize;
    std::memcpy(hook->original, hook->target, patchSize);

    hook->trampoline = reinterpret_cast<BYTE *>(
        VirtualAlloc(nullptr, patchSize + 5, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    );
    if (!hook->trampoline) {
        return false;
    }

    std::memcpy(hook->trampoline, hook->original, patchSize);
    if (!write_jmp(hook->trampoline + patchSize, hook->target + patchSize, 5)) {
        return false;
    }

    *originalOut = hook->trampoline;
    return write_jmp(hook->target, replacement, patchSize);
}

void uninstall_hook(InlineHook *hook) {
    if (hook->target && hook->patchSize > 0) {
        DWORD oldProtect = 0;
        if (VirtualProtect(hook->target, hook->patchSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            std::memcpy(hook->target, hook->original, hook->patchSize);
            DWORD ignored = 0;
            VirtualProtect(hook->target, hook->patchSize, oldProtect, &ignored);
            FlushInstructionCache(GetCurrentProcess(), hook->target, hook->patchSize);
        }
    }
    if (hook->trampoline) {
        VirtualFree(hook->trampoline, 0, MEM_RELEASE);
        hook->trampoline = nullptr;
    }
    hook->target = nullptr;
    hook->patchSize = 0;
}

int pending_count() {
    if (!g_queueReady) {
        return 0;
    }
    EnterCriticalSection(&g_queueLock);
    const int count = g_queueCount;
    LeaveCriticalSection(&g_queueLock);
    return count;
}

bool queue_teleport(const Vector3 *pos, const char *source, LONG *idOut) {
    if (!g_queueReady) {
        return false;
    }

    PendingTeleport cmd{};
    cmd.id = InterlockedIncrement(&g_nextCommandId);
    cmd.pos = *pos;
    strncpy_s(cmd.source, sizeof(cmd.source), source ? source : "pipe", _TRUNCATE);

    EnterCriticalSection(&g_queueLock);
    if (g_queueCount >= kMaxPendingCommands) {
        LeaveCriticalSection(&g_queueLock);
        return false;
    }
    g_pending[g_queueTail] = cmd;
    g_queueTail = (g_queueTail + 1) % kMaxPendingCommands;
    ++g_queueCount;
    LeaveCriticalSection(&g_queueLock);

    if (idOut) {
        *idOut = cmd.id;
    }
    return true;
}

bool pop_teleport(PendingTeleport *out) {
    if (!g_queueReady) {
        return false;
    }
    EnterCriticalSection(&g_queueLock);
    if (g_queueCount == 0) {
        LeaveCriticalSection(&g_queueLock);
        return false;
    }
    *out = g_pending[g_queueHead];
    g_queueHead = (g_queueHead + 1) % kMaxPendingCommands;
    --g_queueCount;
    LeaveCriticalSection(&g_queueLock);
    return true;
}

bool is_local_player(void *player) {
    if (!player) {
        return false;
    }
    if (!g_playerIsLocalPlayer) {
        return true;
    }

    __try {
        return g_playerIsLocalPlayer(player);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        std::printf("[sync_tp] Player::IsLocalPlayer faulted for player=%p\n", player);
        return false;
    }
}

void cache_local_player(void *player) {
    if (g_localPlayer != player) {
        std::printf("[sync_tp] cached local player=%p actor=%p\n", player, player);
    }
    g_localPlayer = player;
    InterlockedIncrement(&g_seenLocalTicks);
}

void execute_pending_teleports(void *player) {
    if (!g_actorSetPosition || !player) {
        return;
    }

    PendingTeleport cmd{};
    while (pop_teleport(&cmd)) {
        std::printf(
            "[sync_tp] command #%ld SetPosition %.1f %.1f %.1f source=%s player=%p actor=%p\n",
            cmd.id,
            cmd.pos.x,
            cmd.pos.y,
            cmd.pos.z,
            cmd.source,
            player,
            player
        );
        g_actorSetPosition(player, &cmd.pos);
        InterlockedIncrement(&g_executedCommands);
    }
}

void __fastcall hooked_player_tick(void *player, void * /*edx*/, float deltaTime) {
    const bool local = is_local_player(player);
    if (local) {
        cache_local_player(player);
    }

    if (g_originalPlayerTick) {
        g_originalPlayerTick(player, deltaTime);
    }

    if (local) {
        execute_pending_teleports(player);
    }
}

void __fastcall hooked_player_chat(void *playerChatThis, void * /*edx*/, const char *text) {
    Vector3 pos{};
    if (parse_chat_tp_command(text, &pos) && g_actorSetPosition) {
        void *actor = actor_from_chat_this(playerChatThis);
        g_localPlayer = actor;
        std::printf(
            "[sync_tp] chat SetPosition %.1f %.1f %.1f chat_this=%p actor=%p\n",
            pos.x,
            pos.y,
            pos.z,
            playerChatThis,
            actor
        );
        g_actorSetPosition(actor, &pos);
        InterlockedIncrement(&g_executedCommands);
    }

    if (g_originalPlayerChat) {
        g_originalPlayerChat(playerChatThis, text);
    }
}

void format_status(char *response, size_t responseSize) {
    std::snprintf(
        response,
        responseSize,
        "ok status player=%p pending=%d ticks=%ld executed=%ld pipe=%s",
        g_localPlayer,
        pending_count(),
        g_seenLocalTicks,
        g_executedCommands,
        kPipeName
    );
}

void handle_pipe_command(char *command, char *response, size_t responseSize) {
    trim_line(command);
    if (command[0] == '\0') {
        std::snprintf(response, responseSize, "err empty command");
        return;
    }

    if (command_word(command, "status")) {
        format_status(response, responseSize);
        return;
    }

    if (command_word(command, "help")) {
        std::snprintf(
            response,
            responseSize,
            "ok commands: status | tp X Y Z | tp GoldenEggN | egg GoldenEggN | egg BallmerPeakEgg"
        );
        return;
    }

    Vector3 pos{};
    if (!parse_teleport_command_body(command, &pos)) {
        std::snprintf(response, responseSize, "err unknown command or bad position: %s", command);
        return;
    }

    LONG id = 0;
    if (!queue_teleport(&pos, "pipe", &id)) {
        std::snprintf(response, responseSize, "err queue full or not initialized");
        return;
    }

    std::snprintf(
        response,
        responseSize,
        "ok queued id=%ld pos=%.1f %.1f %.1f player=%p pending=%d",
        id,
        pos.x,
        pos.y,
        pos.z,
        g_localPlayer,
        pending_count()
    );
}

DWORD WINAPI pipe_thread(void *) {
    std::printf("[sync_tp] pipe listening %s\n", kPipeName);

    while (InterlockedCompareExchange(&g_pipeRunning, 1, 1) != 0) {
        HANDLE pipe = CreateNamedPipeA(
            kPipeName,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            nullptr
        );
        if (pipe == INVALID_HANDLE_VALUE) {
            std::printf("[sync_tp] CreateNamedPipe failed GetLastError=%lu\n", GetLastError());
            Sleep(1000);
            continue;
        }

        const BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            char command[1024]{};
            DWORD bytesRead = 0;
            if (ReadFile(pipe, command, sizeof(command) - 1, &bytesRead, nullptr) && bytesRead > 0) {
                command[bytesRead] = '\0';
                char response[1024]{};
                handle_pipe_command(command, response, sizeof(response));

                DWORD bytesWritten = 0;
                WriteFile(pipe, response, static_cast<DWORD>(std::strlen(response)), &bytesWritten, nullptr);
                WriteFile(pipe, "\n", 1, &bytesWritten, nullptr);
                std::printf("[sync_tp] pipe command: %s\n", response);
            }
        }

        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }

    return 0;
}

DWORD WINAPI hook_thread(void *) {
    AllocConsole();
    FILE *ignored = nullptr;
    freopen_s(&ignored, "CONOUT$", "w", stdout);
    freopen_s(&ignored, "CONOUT$", "w", stderr);

    InitializeCriticalSection(&g_queueLock);
    g_queueReady = true;

    HMODULE gameLogic = nullptr;
    while (!gameLogic) {
        gameLogic = GetModuleHandleA("GameLogic.dll");
        if (!gameLogic) {
            Sleep(100);
        }
    }

    const auto base = reinterpret_cast<BYTE *>(gameLogic);
    g_actorSetPosition = reinterpret_cast<ActorSetPositionFn>(base + kActorSetPositionRva);
    g_playerIsLocalPlayer = reinterpret_cast<PlayerIsLocalPlayerFn>(base + kPlayerIsLocalPlayerRva);
    void *playerTick = base + kPlayerTickRva;
    void *playerChat = base + kPlayerChatRva;

    std::printf("[sync_tp] GameLogic.dll=%p\n", gameLogic);
    std::printf(
        "[sync_tp] Actor::SetPosition=%p Player::IsLocalPlayer=%p Player::Tick=%p Player::Chat=%p\n",
        g_actorSetPosition,
        g_playerIsLocalPlayer,
        playerTick,
        playerChat
    );

    if (!install_hook(&g_tickHook, playerTick, reinterpret_cast<void *>(&hooked_player_tick), kPatchSize, reinterpret_cast<void **>(&g_originalPlayerTick))) {
        std::printf("[sync_tp] Player::Tick hook install failed, GetLastError=%lu\n", GetLastError());
        return 1;
    }

    if (!install_hook(&g_chatHook, playerChat, reinterpret_cast<void *>(&hooked_player_chat), kPatchSize, reinterpret_cast<void **>(&g_originalPlayerChat))) {
        std::printf("[sync_tp] Player::Chat hook install failed, GetLastError=%lu\n", GetLastError());
        return 1;
    }

    HANDLE pipe = CreateThread(nullptr, 0, pipe_thread, nullptr, 0, nullptr);
    if (pipe) {
        CloseHandle(pipe);
    } else {
        std::printf("[sync_tp] pipe thread failed, GetLastError=%lu\n", GetLastError());
    }

    std::printf(
        "[sync_tp] hooks installed; chat: !pa3 tp X Y Z / !pa3 egg GoldenEgg1; "
        "agent pipe: status / tp / egg\n"
    );
    return 0;
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        HANDLE thread = CreateThread(nullptr, 0, hook_thread, nullptr, 0, nullptr);
        if (thread) {
            CloseHandle(thread);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_pipeRunning, 0);
        uninstall_hook(&g_chatHook);
        uninstall_hook(&g_tickHook);
    }
    return TRUE;
}
