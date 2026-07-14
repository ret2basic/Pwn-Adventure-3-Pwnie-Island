// Client-side synchronized teleport hook for Pwn Adventure 3.
//
// Build as a 32-bit DLL and inject into PwnAdventure3-Win32-Shipping.exe.
// The hook keeps the in-game chat commands for demos and also exposes a small
// named-pipe command channel for local control.

#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>
#include <cstdarg>
#include <cmath>

#pragma comment(lib, "dbghelp.lib")

#if !defined(_M_IX86) && !defined(__i386__)
#error Build this hook as a 32-bit DLL. PwnAdventure3-Win32-Shipping.exe is 32-bit.
#endif

namespace {

constexpr DWORD kActorSetPositionRva = 0x1c80;
constexpr DWORD kPlayerIsLocalPlayerRva = 0x4fef0;
constexpr DWORD kPlayerTickRva = 0x50730;
constexpr DWORD kPlayerChatRva = 0x551a0;
constexpr DWORD kPlayerCanJumpRva = 0x51680;
constexpr const char *kPipeName = "\\\\.\\pipe\\pa3_sync_teleport";
constexpr float kDefaultFlyJumpSpeed = 999.0f;
constexpr float kDefaultFlyJumpHoldTime = 99999.0f;
constexpr float kDefaultFlyWalkingSpeed = 800.0f;
constexpr float kMinFlyJumpSpeed = 10.0f;
constexpr float kMaxFlyJumpSpeed = 20000.0f;
constexpr float kMinFlyJumpHoldTime = 0.2f;
constexpr float kMaxFlyJumpHoldTime = 999999.0f;
constexpr float kMinFlyWalkingSpeed = 0.0f;
constexpr float kMaxFlyWalkingSpeed = 20000.0f;
constexpr DWORD kDefaultFarmAttackMs = 350;
constexpr DWORD kDefaultFarmLootMs = 900;
constexpr DWORD kDefaultFarmMoveMs = 2500;
constexpr DWORD kDefaultFarmMoveHoldMs = 320;
constexpr DWORD kDefaultFarmSweepMs = 900;
constexpr LONG kDefaultFarmSweepDx = 120;
constexpr DWORD kMinFarmIntervalMs = 50;
constexpr DWORD kMaxFarmIntervalMs = 60000;
constexpr DWORD kMinFarmHoldMs = 50;
constexpr DWORD kMaxFarmHoldMs = 5000;

// Player::Chat and several IPlayer virtuals are reached through the
// IPlayer-facing subobject. The game code itself passes (this - 0x70) when it
// needs the real Player/Actor object.
constexpr std::ptrdiff_t kPlayerToIPlayerOffset = 0x70;
constexpr std::ptrdiff_t kChatThisToActorOffset = -kPlayerToIPlayerOffset;
constexpr std::ptrdiff_t kPlayerWalkingSpeedOffset = 0x190;
constexpr std::ptrdiff_t kPlayerJumpSpeedOffset = 0x194;
constexpr std::ptrdiff_t kPlayerJumpHoldTimeOffset = 0x198;
constexpr int kCanJumpPatchSize = 5;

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

struct MovementValues {
    float walkingSpeed = 0.0f;
    float jumpSpeed = 0.0f;
    float jumpHoldTime = 0.0f;
};

struct MovementSnapshot {
    void *player = nullptr;
    MovementValues values{};
    bool saved = false;
};

struct FarmConfig {
    bool enabled = false;
    bool attack = true;
    bool loot = true;
    bool move = false;
    bool sweep = false;
    bool requireForeground = true;
    DWORD attackMs = kDefaultFarmAttackMs;
    DWORD lootMs = kDefaultFarmLootMs;
    DWORD moveMs = kDefaultFarmMoveMs;
    DWORD moveHoldMs = kDefaultFarmMoveHoldMs;
    DWORD sweepMs = kDefaultFarmSweepMs;
    LONG sweepDx = kDefaultFarmSweepDx;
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
BYTE *g_playerCanJump = nullptr;

HINSTANCE g_module = nullptr;
char g_logPath[MAX_PATH]{};
char g_dumpPath[MAX_PATH]{};
CRITICAL_SECTION g_queueLock{};
CRITICAL_SECTION g_flyLock{};
CRITICAL_SECTION g_farmLock{};
bool g_queueReady = false;
bool g_flyLockReady = false;
bool g_farmLockReady = false;
PendingTeleport g_pending[kMaxPendingCommands]{};
int g_queueHead = 0;
int g_queueTail = 0;
int g_queueCount = 0;
LONG g_nextCommandId = 0;
LONG g_seenLocalTicks = 0;
LONG g_executedCommands = 0;
LONG g_pipeRunning = 1;
LONG g_tickHookCalls = 0;
LONG g_lastTickHookMs = 0;
LONG g_flyUpdates = 0;
LONG g_flyRestoreUpdates = 0;
void *g_localPlayer = nullptr;
bool g_flyEnabled = false;
bool g_flyRestorePending = false;
bool g_canJumpOriginalSaved = false;
bool g_canJumpPatchActive = false;
BYTE g_canJumpOriginal[kCanJumpPatchSize]{};
float g_flyJumpSpeed = kDefaultFlyJumpSpeed;
float g_flyJumpHoldTime = kDefaultFlyJumpHoldTime;
float g_flyWalkingSpeed = kDefaultFlyWalkingSpeed;
MovementSnapshot g_movementSnapshot{};
FarmConfig g_farm{};
DWORD g_farmLastAttackMs = 0;
DWORD g_farmLastLootMs = 0;
DWORD g_farmLastMoveMs = 0;
DWORD g_farmLastSweepMs = 0;
DWORD g_farmMoveReleaseMs = 0;
bool g_farmMoveKeyDown = false;
WORD g_farmMoveKey = 'W';
int g_farmMoveStep = 0;
int g_farmSweepDir = 1;
LONG g_farmAttackInputs = 0;
LONG g_farmLootInputs = 0;
LONG g_farmMoveInputs = 0;
LONG g_farmSweepInputs = 0;
LONG g_farmFocusSkips = 0;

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

void log_line(const char *format, ...) {
    char message[2048]{};
    va_list args;
    va_start(args, format);
    vsnprintf_s(message, sizeof(message), _TRUNCATE, format, args);
    va_end(args);

    std::printf("%s\n", message);

    if (g_logPath[0] != '\0') {
        FILE *f = nullptr;
        if (fopen_s(&f, g_logPath, "a") == 0 && f) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            std::fprintf(
                f,
                "[%04u-%02u-%02u %02u:%02u:%02u.%03u] %s\n",
                st.wYear,
                st.wMonth,
                st.wDay,
                st.wHour,
                st.wMinute,
                st.wSecond,
                st.wMilliseconds,
                message
            );
            std::fclose(f);
        }
    }
}

LONG WINAPI unhandled_exception_filter(EXCEPTION_POINTERS *exceptionInfo) {
    log_line(
        "[sync_tp] unhandled exception code=0x%08lx address=%p writing dump=%s",
        exceptionInfo && exceptionInfo->ExceptionRecord ? exceptionInfo->ExceptionRecord->ExceptionCode : 0,
        exceptionInfo && exceptionInfo->ExceptionRecord ? exceptionInfo->ExceptionRecord->ExceptionAddress : nullptr,
        g_dumpPath[0] ? g_dumpPath : "(unset)"
    );

    if (g_dumpPath[0] != '\0') {
        HANDLE file = CreateFileA(
            g_dumpPath,
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );
        if (file != INVALID_HANDLE_VALUE) {
            MINIDUMP_EXCEPTION_INFORMATION dumpInfo{};
            dumpInfo.ThreadId = GetCurrentThreadId();
            dumpInfo.ExceptionPointers = exceptionInfo;
            dumpInfo.ClientPointers = FALSE;
            MiniDumpWriteDump(
                GetCurrentProcess(),
                GetCurrentProcessId(),
                file,
                MiniDumpWithDataSegs,
                exceptionInfo ? &dumpInfo : nullptr,
                nullptr,
                nullptr
            );
            CloseHandle(file);
        }
    }

    return EXCEPTION_EXECUTE_HANDLER;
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

    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z)) {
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

bool parse_float_value(const char *p, float *out) {
    p = skip_space(p);
    char *end = nullptr;
    const float value = static_cast<float>(std::strtod(p, &end));
    if (end == p || *skip_space(end) != '\0' || !std::isfinite(value)) {
        return false;
    }
    *out = value;
    return true;
}

bool parse_dword_value(const char *p, DWORD *out, DWORD minValue, DWORD maxValue) {
    p = skip_space(p);
    if (*p == '\0') {
        return false;
    }
    char *end = nullptr;
    const unsigned long value = std::strtoul(p, &end, 10);
    if (end == p || *skip_space(end) != '\0') {
        return false;
    }
    DWORD clamped = static_cast<DWORD>(value);
    if (clamped < minValue) {
        clamped = minValue;
    }
    if (clamped > maxValue) {
        clamped = maxValue;
    }
    *out = clamped;
    return true;
}

bool parse_long_value(const char *p, LONG *out, LONG minValue, LONG maxValue) {
    p = skip_space(p);
    if (*p == '\0') {
        return false;
    }
    char *end = nullptr;
    long value = std::strtol(p, &end, 10);
    if (end == p || *skip_space(end) != '\0') {
        return false;
    }
    if (value < minValue) {
        value = minValue;
    }
    if (value > maxValue) {
        value = maxValue;
    }
    *out = static_cast<LONG>(value);
    return true;
}

bool parse_on_off_word(const char *p, bool *out) {
    p = skip_space(p);
    if (command_word(p, "on") || command_word(p, "true") || command_word(p, "1")) {
        *out = true;
        return true;
    }
    if (command_word(p, "off") || command_word(p, "false") || command_word(p, "0")) {
        *out = false;
        return true;
    }
    return false;
}

void *actor_from_chat_this(void *playerChatThis) {
    return reinterpret_cast<BYTE *>(playerChatThis) + kChatThisToActorOffset;
}

void *iplayer_from_player(void *player) {
    return reinterpret_cast<BYTE *>(player) + kPlayerToIPlayerOffset;
}

float clamp_float(float value, float minValue, float maxValue) {
    if (value < minValue) {
        return minValue;
    }
    if (value > maxValue) {
        return maxValue;
    }
    return value;
}

float read_player_float(void *player, std::ptrdiff_t offset) {
    return *reinterpret_cast<float *>(reinterpret_cast<BYTE *>(player) + offset);
}

void write_player_float(void *player, std::ptrdiff_t offset, float value) {
    *reinterpret_cast<float *>(reinterpret_cast<BYTE *>(player) + offset) = value;
}

bool read_player_movement_values(void *player, MovementValues *out) {
    if (!player || !out) {
        return false;
    }

    __try {
        out->walkingSpeed = read_player_float(player, kPlayerWalkingSpeedOffset);
        out->jumpSpeed = read_player_float(player, kPlayerJumpSpeedOffset);
        out->jumpHoldTime = read_player_float(player, kPlayerJumpHoldTimeOffset);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        log_line("[sync_tp] movement field read faulted for player=%p", player);
        return false;
    }
}

bool write_player_movement_values(void *player, const MovementValues *values, const char *reason) {
    if (!player || !values) {
        return false;
    }

    __try {
        write_player_float(player, kPlayerWalkingSpeedOffset, values->walkingSpeed);
        write_player_float(player, kPlayerJumpSpeedOffset, values->jumpSpeed);
        write_player_float(player, kPlayerJumpHoldTimeOffset, values->jumpHoldTime);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        log_line("[sync_tp] movement field write faulted reason=%s player=%p", reason ? reason : "unknown", player);
        return false;
    }
}

bool game_window_is_foreground() {
    HWND hwnd = GetForegroundWindow();
    if (!hwnd) {
        return false;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    return pid == GetCurrentProcessId();
}

void send_key_input(WORD vk, bool down) {
    INPUT input{};
    input.type = INPUT_KEYBOARD;
    input.ki.wVk = vk;
    input.ki.dwFlags = down ? 0 : KEYEVENTF_KEYUP;
    SendInput(1, &input, sizeof(input));
}

void tap_key(WORD vk) {
    send_key_input(vk, true);
    send_key_input(vk, false);
}

void click_left_mouse() {
    INPUT inputs[2]{};
    inputs[0].type = INPUT_MOUSE;
    inputs[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    inputs[1].type = INPUT_MOUSE;
    inputs[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(2, inputs, sizeof(INPUT));
}

void move_mouse_relative(LONG dx, LONG dy) {
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.dx = dx;
    input.mi.dy = dy;
    input.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &input, sizeof(input));
}

void release_farm_move_key_if_needed() {
    if (g_farmMoveKeyDown) {
        send_key_input(g_farmMoveKey, false);
        g_farmMoveKeyDown = false;
    }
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
        VirtualFree(hook->trampoline, 0, MEM_RELEASE);
        hook->trampoline = nullptr;
        hook->target = nullptr;
        hook->patchSize = 0;
        return false;
    }

    *originalOut = hook->trampoline;
    if (!write_jmp(hook->target, replacement, patchSize)) {
        *originalOut = nullptr;
        VirtualFree(hook->trampoline, 0, MEM_RELEASE);
        hook->trampoline = nullptr;
        hook->target = nullptr;
        hook->patchSize = 0;
        return false;
    }
    return true;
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
        return g_playerIsLocalPlayer(iplayer_from_player(player));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        log_line("[sync_tp] Player::IsLocalPlayer faulted for player=%p", player);
        return false;
    }
}

bool set_actor_position(void *actor, const Vector3 *pos) {
    if (!actor || !pos || !g_actorSetPosition) {
        return false;
    }

    __try {
        g_actorSetPosition(actor, pos);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        log_line("[sync_tp] Actor::SetPosition faulted for actor=%p", actor);
        return false;
    }
}

void cache_local_player(void *player, const char *source) {
    if (player && g_localPlayer != player) {
        log_line("[sync_tp] cached local player=%p source=%s", player, source ? source : "unknown");
        g_localPlayer = player;
    }
    InterlockedIncrement(&g_seenLocalTicks);
}

void set_can_jump_patch(bool enabled) {
    if (!g_playerCanJump) {
        log_line("[sync_tp] Player::CanJump address is unset");
        return;
    }
    if (enabled == g_canJumpPatchActive) {
        return;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(g_playerCanJump, kCanJumpPatchSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        log_line("[sync_tp] VirtualProtect CanJump failed GetLastError=%lu", GetLastError());
        return;
    }

    if (enabled) {
        if (!g_canJumpOriginalSaved) {
            std::memcpy(g_canJumpOriginal, g_playerCanJump, kCanJumpPatchSize);
            g_canJumpOriginalSaved = true;
        }
        const BYTE patch[kCanJumpPatchSize] = {0xB0, 0x01, 0xC3, 0x90, 0x90};  // mov al,1; ret; nop; nop
        std::memcpy(g_playerCanJump, patch, sizeof(patch));
    } else if (g_canJumpOriginalSaved) {
        std::memcpy(g_playerCanJump, g_canJumpOriginal, kCanJumpPatchSize);
    }

    DWORD ignored = 0;
    VirtualProtect(g_playerCanJump, kCanJumpPatchSize, oldProtect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), g_playerCanJump, kCanJumpPatchSize);
    g_canJumpPatchActive = enabled;
    log_line("[sync_tp] Player::CanJump patch %s", enabled ? "enabled" : "restored");
}

void set_fly_enabled(bool enabled, const char *source) {
    if (!g_flyLockReady) {
        return;
    }

    EnterCriticalSection(&g_flyLock);
    g_flyEnabled = enabled;
    if (!enabled) {
        g_flyRestorePending = true;
    }
    const float jumpSpeed = g_flyJumpSpeed;
    const float jumpHold = g_flyJumpHoldTime;
    const float walkingSpeed = g_flyWalkingSpeed;
    LeaveCriticalSection(&g_flyLock);

    set_can_jump_patch(enabled);
    log_line(
        "[sync_tp] fly %s source=%s jump=%.1f hold=%.1f walk=%.1f",
        enabled ? "enabled" : "disabled",
        source ? source : "unknown",
        jumpSpeed,
        jumpHold,
        walkingSpeed
    );
}

void set_fly_jump_speed(float speed, const char *source) {
    if (!g_flyLockReady) {
        return;
    }

    const float clamped = clamp_float(speed, kMinFlyJumpSpeed, kMaxFlyJumpSpeed);
    EnterCriticalSection(&g_flyLock);
    g_flyJumpSpeed = clamped;
    LeaveCriticalSection(&g_flyLock);
    log_line("[sync_tp] fly jump speed %.1f source=%s", clamped, source ? source : "unknown");
}

void set_fly_jump_hold(float hold, const char *source) {
    if (!g_flyLockReady) {
        return;
    }

    const float clamped = clamp_float(hold, kMinFlyJumpHoldTime, kMaxFlyJumpHoldTime);
    EnterCriticalSection(&g_flyLock);
    g_flyJumpHoldTime = clamped;
    LeaveCriticalSection(&g_flyLock);
    log_line("[sync_tp] fly jump hold %.1f source=%s", clamped, source ? source : "unknown");
}

void set_fly_walking_speed(float speed, const char *source) {
    if (!g_flyLockReady) {
        return;
    }

    const float clamped = clamp_float(speed, kMinFlyWalkingSpeed, kMaxFlyWalkingSpeed);
    EnterCriticalSection(&g_flyLock);
    g_flyWalkingSpeed = clamped;
    LeaveCriticalSection(&g_flyLock);
    log_line("[sync_tp] fly walking speed %.1f source=%s", clamped, source ? source : "unknown");
}

void format_fly_status(char *response, size_t responseSize) {
    bool enabled = false;
    bool restorePending = false;
    float jumpSpeed = 0.0f;
    float jumpHold = 0.0f;
    float walkingSpeed = 0.0f;
    bool currentValid = false;
    MovementValues current{};
    MovementSnapshot snapshot{};
    if (g_flyLockReady) {
        EnterCriticalSection(&g_flyLock);
        enabled = g_flyEnabled;
        restorePending = g_flyRestorePending;
        jumpSpeed = g_flyJumpSpeed;
        jumpHold = g_flyJumpHoldTime;
        walkingSpeed = g_flyWalkingSpeed;
        snapshot = g_movementSnapshot;
        LeaveCriticalSection(&g_flyLock);
    }
    if (g_localPlayer) {
        currentValid = read_player_movement_values(g_localPlayer, &current);
    }

    std::snprintf(
        response,
        responseSize,
        "ok fly enabled=%d canjump=%d jump=%.1f hold=%.1f walk=%.1f updates=%ld restores=%ld restore_pending=%d player=%p saved=%d orig_walk=%.1f orig_jump=%.1f orig_hold=%.1f current=%d cur_walk=%.1f cur_jump=%.1f cur_hold=%.3f tick_hook_calls=%ld",
        enabled ? 1 : 0,
        g_canJumpPatchActive ? 1 : 0,
        jumpSpeed,
        jumpHold,
        walkingSpeed,
        g_flyUpdates,
        g_flyRestoreUpdates,
        restorePending ? 1 : 0,
        g_localPlayer,
        snapshot.saved ? 1 : 0,
        snapshot.values.walkingSpeed,
        snapshot.values.jumpSpeed,
        snapshot.values.jumpHoldTime,
        currentValid ? 1 : 0,
        current.walkingSpeed,
        current.jumpSpeed,
        current.jumpHoldTime,
        g_tickHookCalls
    );
}

void read_fly_snapshot(bool *enabledOut, float *jumpSpeedOut, float *jumpHoldOut, float *walkingSpeedOut) {
    bool enabled = false;
    float jumpSpeed = 0.0f;
    float jumpHold = 0.0f;
    float walkingSpeed = 0.0f;

    if (g_flyLockReady) {
        EnterCriticalSection(&g_flyLock);
        enabled = g_flyEnabled;
        jumpSpeed = g_flyJumpSpeed;
        jumpHold = g_flyJumpHoldTime;
        walkingSpeed = g_flyWalkingSpeed;
        LeaveCriticalSection(&g_flyLock);
    }

    if (enabledOut) {
        *enabledOut = enabled;
    }
    if (jumpSpeedOut) {
        *jumpSpeedOut = jumpSpeed;
    }
    if (jumpHoldOut) {
        *jumpHoldOut = jumpHold;
    }
    if (walkingSpeedOut) {
        *walkingSpeedOut = walkingSpeed;
    }
}

FarmConfig read_farm_snapshot() {
    FarmConfig cfg{};
    if (g_farmLockReady) {
        EnterCriticalSection(&g_farmLock);
        cfg = g_farm;
        LeaveCriticalSection(&g_farmLock);
    }
    return cfg;
}

void write_farm_config(const FarmConfig *cfg) {
    if (!cfg || !g_farmLockReady) {
        return;
    }
    EnterCriticalSection(&g_farmLock);
    g_farm = *cfg;
    LeaveCriticalSection(&g_farmLock);
}

void set_farm_enabled(bool enabled, const char *source) {
    if (!g_farmLockReady) {
        return;
    }

    EnterCriticalSection(&g_farmLock);
    g_farm.enabled = enabled;
    const FarmConfig cfg = g_farm;
    LeaveCriticalSection(&g_farmLock);

    if (!enabled) {
        release_farm_move_key_if_needed();
    }
    log_line(
        "[sync_tp] farm %s source=%s attack=%d loot=%d move=%d sweep=%d attack_ms=%lu loot_ms=%lu",
        enabled ? "enabled" : "disabled",
        source ? source : "unknown",
        cfg.attack ? 1 : 0,
        cfg.loot ? 1 : 0,
        cfg.move ? 1 : 0,
        cfg.sweep ? 1 : 0,
        cfg.attackMs,
        cfg.lootMs
    );
}

void format_farm_status(char *response, size_t responseSize) {
    const FarmConfig cfg = read_farm_snapshot();
    std::snprintf(
        response,
        responseSize,
        "ok farm enabled=%d attack=%d loot=%d move=%d sweep=%d foreground=%d attack_ms=%lu loot_ms=%lu move_ms=%lu move_hold_ms=%lu sweep_ms=%lu sweep_dx=%ld attack_inputs=%ld loot_inputs=%ld move_inputs=%ld sweep_inputs=%ld focus_skips=%ld",
        cfg.enabled ? 1 : 0,
        cfg.attack ? 1 : 0,
        cfg.loot ? 1 : 0,
        cfg.move ? 1 : 0,
        cfg.sweep ? 1 : 0,
        cfg.requireForeground ? 1 : 0,
        cfg.attackMs,
        cfg.lootMs,
        cfg.moveMs,
        cfg.moveHoldMs,
        cfg.sweepMs,
        cfg.sweepDx,
        g_farmAttackInputs,
        g_farmLootInputs,
        g_farmMoveInputs,
        g_farmSweepInputs,
        g_farmFocusSkips
    );
}

bool handle_farm_command_body(const char *p, const char *source, char *response, size_t responseSize) {
    p = skip_space(p);
    if (!command_word(p, "farm")) {
        return false;
    }

    p = skip_space(p + 4);
    if (*p == '\0' || command_word(p, "status")) {
        format_farm_status(response, responseSize);
        return true;
    }

    if (command_word(p, "on")) {
        set_farm_enabled(true, source);
        format_farm_status(response, responseSize);
        return true;
    }

    if (command_word(p, "off")) {
        set_farm_enabled(false, source);
        format_farm_status(response, responseSize);
        return true;
    }

    FarmConfig cfg = read_farm_snapshot();

    if (command_word(p, "attack")) {
        p = skip_space(p + 6);
        if (command_word(p, "ms")) {
            DWORD value = 0;
            if (!parse_dword_value(skip_space(p + 2), &value, kMinFarmIntervalMs, kMaxFarmIntervalMs)) {
                std::snprintf(response, responseSize, "err bad farm attack ms");
                return true;
            }
            cfg.attackMs = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm attack_ms=%lu", value);
            return true;
        }
        bool enabled = false;
        if (!parse_on_off_word(p, &enabled)) {
            std::snprintf(response, responseSize, "err farm attack on|off|ms N");
            return true;
        }
        cfg.attack = enabled;
        write_farm_config(&cfg);
        std::snprintf(response, responseSize, "ok farm attack=%d", enabled ? 1 : 0);
        return true;
    }

    if (command_word(p, "loot")) {
        p = skip_space(p + 4);
        if (command_word(p, "ms")) {
            DWORD value = 0;
            if (!parse_dword_value(skip_space(p + 2), &value, kMinFarmIntervalMs, kMaxFarmIntervalMs)) {
                std::snprintf(response, responseSize, "err bad farm loot ms");
                return true;
            }
            cfg.lootMs = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm loot_ms=%lu", value);
            return true;
        }
        bool enabled = false;
        if (!parse_on_off_word(p, &enabled)) {
            std::snprintf(response, responseSize, "err farm loot on|off|ms N");
            return true;
        }
        cfg.loot = enabled;
        write_farm_config(&cfg);
        std::snprintf(response, responseSize, "ok farm loot=%d", enabled ? 1 : 0);
        return true;
    }

    if (command_word(p, "move")) {
        p = skip_space(p + 4);
        if (command_word(p, "ms")) {
            DWORD value = 0;
            if (!parse_dword_value(skip_space(p + 2), &value, kMinFarmIntervalMs, kMaxFarmIntervalMs)) {
                std::snprintf(response, responseSize, "err bad farm move ms");
                return true;
            }
            cfg.moveMs = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm move_ms=%lu", value);
            return true;
        }
        if (command_word(p, "hold")) {
            DWORD value = 0;
            if (!parse_dword_value(skip_space(p + 4), &value, kMinFarmHoldMs, kMaxFarmHoldMs)) {
                std::snprintf(response, responseSize, "err bad farm move hold");
                return true;
            }
            cfg.moveHoldMs = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm move_hold_ms=%lu", value);
            return true;
        }
        bool enabled = false;
        if (!parse_on_off_word(p, &enabled)) {
            std::snprintf(response, responseSize, "err farm move on|off|ms N|hold N");
            return true;
        }
        cfg.move = enabled;
        write_farm_config(&cfg);
        if (!enabled) {
            release_farm_move_key_if_needed();
        }
        std::snprintf(response, responseSize, "ok farm move=%d", enabled ? 1 : 0);
        return true;
    }

    if (command_word(p, "sweep")) {
        p = skip_space(p + 5);
        if (command_word(p, "ms")) {
            DWORD value = 0;
            if (!parse_dword_value(skip_space(p + 2), &value, kMinFarmIntervalMs, kMaxFarmIntervalMs)) {
                std::snprintf(response, responseSize, "err bad farm sweep ms");
                return true;
            }
            cfg.sweepMs = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm sweep_ms=%lu", value);
            return true;
        }
        if (command_word(p, "dx")) {
            LONG value = 0;
            if (!parse_long_value(skip_space(p + 2), &value, 1, 2000)) {
                std::snprintf(response, responseSize, "err bad farm sweep dx");
                return true;
            }
            cfg.sweepDx = value;
            write_farm_config(&cfg);
            std::snprintf(response, responseSize, "ok farm sweep_dx=%ld", value);
            return true;
        }
        bool enabled = false;
        if (!parse_on_off_word(p, &enabled)) {
            std::snprintf(response, responseSize, "err farm sweep on|off|ms N|dx N");
            return true;
        }
        cfg.sweep = enabled;
        write_farm_config(&cfg);
        std::snprintf(response, responseSize, "ok farm sweep=%d", enabled ? 1 : 0);
        return true;
    }

    if (command_word(p, "foreground")) {
        bool enabled = false;
        if (!parse_on_off_word(skip_space(p + 10), &enabled)) {
            std::snprintf(response, responseSize, "err farm foreground on|off");
            return true;
        }
        cfg.requireForeground = enabled;
        write_farm_config(&cfg);
        std::snprintf(response, responseSize, "ok farm foreground=%d", enabled ? 1 : 0);
        return true;
    }

    std::snprintf(
        response,
        responseSize,
        "err farm commands: farm on|off|status|attack on/off/ms N|loot on/off/ms N|move on/off/ms N/hold N|sweep on/off/ms N/dx N|foreground on/off"
    );
    return true;
}

bool handle_fly_command_body(const char *p, const char *source, char *response, size_t responseSize) {
    p = skip_space(p);
    if (!command_word(p, "fly")) {
        return false;
    }

    p = skip_space(p + 3);
    if (*p == '\0' || command_word(p, "status")) {
        format_fly_status(response, responseSize);
        return true;
    }

    if (command_word(p, "on")) {
        set_fly_enabled(true, source);
        float jumpSpeed = 0.0f;
        float jumpHold = 0.0f;
        float walkingSpeed = 0.0f;
        read_fly_snapshot(nullptr, &jumpSpeed, &jumpHold, &walkingSpeed);
        std::snprintf(
            response,
            responseSize,
            "ok fly enabled jump=%.1f hold=%.1f walk=%.1f",
            jumpSpeed,
            jumpHold,
            walkingSpeed
        );
        return true;
    }

    if (command_word(p, "off")) {
        set_fly_enabled(false, source);
        std::snprintf(response, responseSize, "ok fly disabled");
        return true;
    }

    if (command_word(p, "speed") || command_word(p, "jump")) {
        const int prefixLen = command_word(p, "speed") ? 5 : 4;
        float speed = 0.0f;
        if (!parse_float_value(skip_space(p + prefixLen), &speed)) {
            std::snprintf(response, responseSize, "err bad fly jump speed");
            return true;
        }
        set_fly_jump_speed(speed, source);
        std::snprintf(response, responseSize, "ok fly jump %.1f", clamp_float(speed, kMinFlyJumpSpeed, kMaxFlyJumpSpeed));
        return true;
    }

    if (command_word(p, "hold")) {
        float hold = 0.0f;
        if (!parse_float_value(skip_space(p + 4), &hold)) {
            std::snprintf(response, responseSize, "err bad fly hold");
            return true;
        }
        set_fly_jump_hold(hold, source);
        std::snprintf(response, responseSize, "ok fly hold %.1f", clamp_float(hold, kMinFlyJumpHoldTime, kMaxFlyJumpHoldTime));
        return true;
    }

    if (command_word(p, "walk")) {
        float speed = 0.0f;
        if (!parse_float_value(skip_space(p + 4), &speed)) {
            std::snprintf(response, responseSize, "err bad fly walk");
            return true;
        }
        set_fly_walking_speed(speed, source);
        std::snprintf(response, responseSize, "ok fly walk %.1f", clamp_float(speed, kMinFlyWalkingSpeed, kMaxFlyWalkingSpeed));
        return true;
    }

    std::snprintf(response, responseSize, "err fly commands: fly on | fly off | fly status | fly speed N | fly jump N | fly hold N | fly walk N");
    return true;
}

void execute_pending_teleports(void *player) {
    if (!g_actorSetPosition || !player) {
        return;
    }

    PendingTeleport cmd{};
    while (pop_teleport(&cmd)) {
        log_line(
            "[sync_tp] command #%ld SetPosition %.1f %.1f %.1f source=%s player=%p actor=%p",
            cmd.id,
            cmd.pos.x,
            cmd.pos.y,
            cmd.pos.z,
            cmd.source,
            player,
            player
        );
        if (set_actor_position(player, &cmd.pos)) {
            InterlockedIncrement(&g_executedCommands);
        }
    }
}

bool save_movement_values_if_needed(void *player) {
    if (!player || !g_flyLockReady) {
        return false;
    }

    EnterCriticalSection(&g_flyLock);
    if (g_movementSnapshot.saved && g_movementSnapshot.player == player) {
        LeaveCriticalSection(&g_flyLock);
        return true;
    }
    LeaveCriticalSection(&g_flyLock);

    MovementValues values{};
    if (!read_player_movement_values(player, &values)) {
        return false;
    }

    bool savedNow = false;
    EnterCriticalSection(&g_flyLock);
    if (!(g_movementSnapshot.saved && g_movementSnapshot.player == player)) {
        g_movementSnapshot.player = player;
        g_movementSnapshot.values = values;
        g_movementSnapshot.saved = true;
        savedNow = true;
    }
    LeaveCriticalSection(&g_flyLock);

    if (savedNow) {
        log_line(
            "[sync_tp] saved movement player=%p walk=%.1f jump=%.1f hold=%.3f",
            player,
            values.walkingSpeed,
            values.jumpSpeed,
            values.jumpHoldTime
        );
    }
    return true;
}

bool apply_fly_movement(void *player) {
    if (!player || !g_flyLockReady) {
        return false;
    }

    bool enabled = false;
    bool restorePending = false;
    float jumpSpeed = kDefaultFlyJumpSpeed;
    float jumpHold = kDefaultFlyJumpHoldTime;
    float walkingSpeed = kDefaultFlyWalkingSpeed;

    EnterCriticalSection(&g_flyLock);
    enabled = g_flyEnabled;
    restorePending = g_flyRestorePending;
    jumpSpeed = g_flyJumpSpeed;
    jumpHold = g_flyJumpHoldTime;
    walkingSpeed = g_flyWalkingSpeed;
    LeaveCriticalSection(&g_flyLock);

    if (enabled) {
        if (!save_movement_values_if_needed(player)) {
            return false;
        }

        const MovementValues flyValues{walkingSpeed, jumpSpeed, jumpHold};
        if (write_player_movement_values(player, &flyValues, "fly")) {
            InterlockedIncrement(&g_flyUpdates);
            return true;
        }
        return false;
    }

    if (restorePending) {
        EnterCriticalSection(&g_flyLock);
        const bool canRestore = g_movementSnapshot.saved && g_movementSnapshot.player == player;
        MovementValues original = g_movementSnapshot.values;
        g_flyRestorePending = false;
        LeaveCriticalSection(&g_flyLock);
        if (canRestore && write_player_movement_values(player, &original, "restore")) {
            InterlockedIncrement(&g_flyRestoreUpdates);
            log_line(
                "[sync_tp] restored movement player=%p walk=%.1f jump=%.1f hold=%.3f",
                player,
                original.walkingSpeed,
                original.jumpSpeed,
                original.jumpHoldTime
            );
            return true;
        }
    }
    return false;
}

WORD next_farm_move_key() {
    static const WORD keys[] = {'W', 'A', 'D', 'W'};
    const WORD key = keys[g_farmMoveStep % (sizeof(keys) / sizeof(keys[0]))];
    ++g_farmMoveStep;
    return key;
}

void apply_farm_inputs() {
    const FarmConfig cfg = read_farm_snapshot();
    if (!cfg.enabled) {
        release_farm_move_key_if_needed();
        return;
    }

    if (cfg.requireForeground && !game_window_is_foreground()) {
        InterlockedIncrement(&g_farmFocusSkips);
        release_farm_move_key_if_needed();
        return;
    }

    const DWORD now = GetTickCount();

    if (g_farmMoveKeyDown && static_cast<LONG>(now - g_farmMoveReleaseMs) >= 0) {
        release_farm_move_key_if_needed();
    }

    if (cfg.attack && now - g_farmLastAttackMs >= cfg.attackMs) {
        click_left_mouse();
        g_farmLastAttackMs = now;
        InterlockedIncrement(&g_farmAttackInputs);
    }

    if (cfg.loot && now - g_farmLastLootMs >= cfg.lootMs) {
        tap_key('E');
        g_farmLastLootMs = now;
        InterlockedIncrement(&g_farmLootInputs);
    }

    if (cfg.move && !g_farmMoveKeyDown && now - g_farmLastMoveMs >= cfg.moveMs) {
        g_farmMoveKey = next_farm_move_key();
        send_key_input(g_farmMoveKey, true);
        g_farmMoveKeyDown = true;
        g_farmMoveReleaseMs = now + cfg.moveHoldMs;
        g_farmLastMoveMs = now;
        InterlockedIncrement(&g_farmMoveInputs);
    }

    if (cfg.sweep && now - g_farmLastSweepMs >= cfg.sweepMs) {
        move_mouse_relative(cfg.sweepDx * g_farmSweepDir, 0);
        g_farmSweepDir = -g_farmSweepDir;
        g_farmLastSweepMs = now;
        InterlockedIncrement(&g_farmSweepInputs);
    }
}

void __fastcall hooked_player_tick(void *player, void * /*edx*/, float deltaTime) {
    InterlockedIncrement(&g_tickHookCalls);
    InterlockedExchange(&g_lastTickHookMs, static_cast<LONG>(GetTickCount()));
    const bool local = is_local_player(player) || (player && player == g_localPlayer);
    if (local) {
        cache_local_player(player, "tick");
        apply_fly_movement(player);
        apply_farm_inputs();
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
    char flyResponse[256]{};
    char farmResponse[512]{};
    constexpr const char *kPrefix = "!pa3";
    if (
        starts_with_command(text, kPrefix)
        && (
            command_word(skip_space(text + std::strlen(kPrefix)), "fly")
            || command_word(skip_space(text + std::strlen(kPrefix)), "farm")
        )
    ) {
        g_localPlayer = actor_from_chat_this(playerChatThis);
    }

    if (starts_with_command(text, kPrefix) && handle_fly_command_body(text + std::strlen(kPrefix), "chat", flyResponse, sizeof(flyResponse))) {
        log_line("[sync_tp] chat %s", flyResponse);
    } else if (starts_with_command(text, kPrefix) && handle_farm_command_body(text + std::strlen(kPrefix), "chat", farmResponse, sizeof(farmResponse))) {
        log_line("[sync_tp] chat %s", farmResponse);
    } else if (parse_chat_tp_command(text, &pos) && g_actorSetPosition) {
        void *actor = actor_from_chat_this(playerChatThis);
        g_localPlayer = actor;
        log_line(
            "[sync_tp] chat SetPosition %.1f %.1f %.1f chat_this=%p actor=%p",
            pos.x,
            pos.y,
            pos.z,
            playerChatThis,
            actor
        );
        if (set_actor_position(actor, &pos)) {
            InterlockedIncrement(&g_executedCommands);
        }
    }

    if (g_originalPlayerChat) {
        g_originalPlayerChat(playerChatThis, text);
    }
}

void format_status(char *response, size_t responseSize) {
    bool flyEnabled = false;
    bool restorePending = false;
    float jumpSpeed = 0.0f;
    float jumpHold = 0.0f;
    float walkingSpeed = 0.0f;
    if (g_flyLockReady) {
        EnterCriticalSection(&g_flyLock);
        flyEnabled = g_flyEnabled;
        restorePending = g_flyRestorePending;
        jumpSpeed = g_flyJumpSpeed;
        jumpHold = g_flyJumpHoldTime;
        walkingSpeed = g_flyWalkingSpeed;
        LeaveCriticalSection(&g_flyLock);
    }
    const FarmConfig farm = read_farm_snapshot();

    std::snprintf(
        response,
        responseSize,
        "ok status player=%p pending=%d ticks=%ld tick_hook_calls=%ld executed=%ld fly=%d canjump=%d jump=%.1f hold=%.1f walk=%.1f fly_updates=%ld restores=%ld restore_pending=%d farm=%d farm_attack=%ld farm_loot=%ld farm_move=%ld farm_sweep=%ld focus_skips=%ld pipe=%s",
        g_localPlayer,
        pending_count(),
        g_seenLocalTicks,
        g_tickHookCalls,
        g_executedCommands,
        flyEnabled ? 1 : 0,
        g_canJumpPatchActive ? 1 : 0,
        jumpSpeed,
        jumpHold,
        walkingSpeed,
        g_flyUpdates,
        g_flyRestoreUpdates,
        restorePending ? 1 : 0,
        farm.enabled ? 1 : 0,
        g_farmAttackInputs,
        g_farmLootInputs,
        g_farmMoveInputs,
        g_farmSweepInputs,
        g_farmFocusSkips,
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
            "ok commands: status | tp X Y Z | tp GoldenEggN | egg GoldenEggN | fly on/off/status/speed N/jump N/hold N/walk N | farm on/off/status/attack/loot/move/sweep"
        );
        return;
    }

    if (handle_fly_command_body(command, "pipe", response, responseSize)) {
        return;
    }

    if (handle_farm_command_body(command, "pipe", response, responseSize)) {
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
    log_line("[sync_tp] pipe listening %s", kPipeName);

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
            log_line("[sync_tp] CreateNamedPipe failed GetLastError=%lu", GetLastError());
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
                log_line("[sync_tp] pipe command: %s", response);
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

    char modulePath[MAX_PATH]{};
    if (GetModuleFileNameA(g_module, modulePath, sizeof(modulePath))) {
        strncpy_s(g_logPath, sizeof(g_logPath), modulePath, _TRUNCATE);
        char *slash = std::strrchr(g_logPath, '\\');
        if (slash) {
            slash[1] = '\0';
            strncpy_s(g_dumpPath, sizeof(g_dumpPath), g_logPath, _TRUNCATE);
            strncat_s(g_logPath, sizeof(g_logPath), "sync_teleport_hook.log", _TRUNCATE);
            strncat_s(g_dumpPath, sizeof(g_dumpPath), "sync_teleport_crash.dmp", _TRUNCATE);
        }
    }
    SetUnhandledExceptionFilter(unhandled_exception_filter);
    log_line("[sync_tp] log=%s", g_logPath[0] ? g_logPath : "(unset)");
    log_line("[sync_tp] dump=%s", g_dumpPath[0] ? g_dumpPath : "(unset)");

    InitializeCriticalSection(&g_queueLock);
    InitializeCriticalSection(&g_flyLock);
    InitializeCriticalSection(&g_farmLock);
    g_queueReady = true;
    g_flyLockReady = true;
    g_farmLockReady = true;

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
    g_playerCanJump = base + kPlayerCanJumpRva;
    void *playerTick = base + kPlayerTickRva;
    void *playerChat = base + kPlayerChatRva;

    log_line("[sync_tp] GameLogic.dll=%p", gameLogic);
    log_line(
        "[sync_tp] Actor::SetPosition=%p Player::IsLocalPlayer=%p Player::CanJump=%p Player::Tick=%p Player::Chat=%p",
        g_actorSetPosition,
        g_playerIsLocalPlayer,
        g_playerCanJump,
        playerTick,
        playerChat
    );

    if (!install_hook(&g_tickHook, playerTick, reinterpret_cast<void *>(&hooked_player_tick), kPatchSize, reinterpret_cast<void **>(&g_originalPlayerTick))) {
        log_line("[sync_tp] Player::Tick hook install failed, GetLastError=%lu", GetLastError());
        return 1;
    }

    if (!install_hook(&g_chatHook, playerChat, reinterpret_cast<void *>(&hooked_player_chat), kPatchSize, reinterpret_cast<void **>(&g_originalPlayerChat))) {
        log_line("[sync_tp] Player::Chat hook install failed, GetLastError=%lu", GetLastError());
        uninstall_hook(&g_tickHook);
        g_originalPlayerTick = nullptr;
        return 1;
    }

    HANDLE pipe = CreateThread(nullptr, 0, pipe_thread, nullptr, 0, nullptr);
    if (pipe) {
        CloseHandle(pipe);
    } else {
        log_line("[sync_tp] pipe thread failed, GetLastError=%lu", GetLastError());
    }

    log_line(
        "[sync_tp] hooks installed; chat: !pa3 tp X Y Z / !pa3 egg GoldenEgg1; "
        "fly: !pa3 fly on/off/speed/hold/walk; "
        "farm: !pa3 farm on/off/status; pipe: status / tp / egg / fly / farm"
    );
    return 0;
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = instance;
        DisableThreadLibraryCalls(instance);
        HANDLE thread = CreateThread(nullptr, 0, hook_thread, nullptr, 0, nullptr);
        if (thread) {
            CloseHandle(thread);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_pipeRunning, 0);
        if (g_farmLockReady) {
            FarmConfig cfg = read_farm_snapshot();
            cfg.enabled = false;
            write_farm_config(&cfg);
            release_farm_move_key_if_needed();
        }
        set_can_jump_patch(false);
        if (g_flyLockReady && g_localPlayer) {
            EnterCriticalSection(&g_flyLock);
            g_flyEnabled = false;
            g_flyRestorePending = true;
            LeaveCriticalSection(&g_flyLock);
            apply_fly_movement(g_localPlayer);
        }
        uninstall_hook(&g_chatHook);
        uninstall_hook(&g_tickHook);
    }
    return TRUE;
}
