// Standalone test for the thread enumeration used to freeze threads.
// Build from the repository root in an x64 Developer Command Prompt:
//   cl /nologo /O2 /DPATCHED /Isrc /Isrc\hde tests\thread_enum_test.c src\buffer.c src\trampoline.c src\hde\hde64.c
// (For x86, use src\hde\hde32.c and a 32-bit prompt.)
// Without /DPATCHED only the hook enable/disable checks run; those also pass
// against the original snapshot-only code.
#define MINHOOK_TEST_COUNTERS
#include "hook.c"
#include <stdio.h>

#define NHOOKS 40
#define NWORKERS 16

static volatile LONG g_stop = 0;
static volatile LONG64 g_spin[NWORKERS];
static DWORD WINAPI Worker(LPVOID p) { int i = (int)(INT_PTR)p; while (!g_stop) g_spin[i]++; return 0; }

#ifdef PATCHED
// Fake NtGetNextThread implementations for the failure paths.
static HANDLE g_dupSrc;
static LONG NTAPI FakeEmpty(HANDLE p, HANDLE t, ACCESS_MASK a, ULONG h, ULONG f, PHANDLE o)
{ (void)p; (void)t; (void)a; (void)h; (void)f; *o = NULL; return STATUS_NO_MORE_ENTRIES; }
static LONG NTAPI FakeError(HANDLE p, HANDLE t, ACCESS_MASK a, ULONG h, ULONG f, PHANDLE o)
{ (void)p; (void)t; (void)a; (void)h; (void)f; *o = NULL; return (LONG)0xC0000022L; /* STATUS_ACCESS_DENIED */ }
static LONG NTAPI FakeIgnoresCursor(HANDLE p, HANDLE t, ACCESS_MASK a, ULONG h, ULONG f, PHANDLE o)
{   // Always "returns" the same thread, never ending the walk.
    (void)t; (void)h; (void)f;
    return DuplicateHandle(p, g_dupSrc, p, o, a, FALSE, 0) ? 0 : (LONG)0xC0000001L;
}

// Runs EnumerateThreads n times with a fake; checks failures, snapshots and sizes.
static int Case(const char* name, NTGETNEXTTHREAD fake, int n, UINT wantFailures, UINT wantSnapshots, UINT wantSize)
{
    int k, bad = 0; UINT n0 = g_snapshotCalls;
    ResetFastStateForTest(); g_testNtGetNextThread = fake;
    for (k = 0; k < n; ++k) {
        FROZEN_THREADS t = {0};
        if (!EnumerateThreads(&t) || t.size != wantSize) { printf("FAIL %s: call %d size %u (want %u)\n", name, k, t.size, wantSize); bad++; }
        ResetThreads(&t);
    }
    if (g_fastFailures != wantFailures || g_snapshotCalls - n0 != wantSnapshots) {
        printf("FAIL %s: failures %u snapshots %u (want %u, %u)\n", name, g_fastFailures, g_snapshotCalls - n0, wantFailures, wantSnapshots); bad++;
    } else printf("%s: ok\n", name);
    g_testNtGetNextThread = NULL; ResetFastStateForTest();
    return bad;
}
#endif

#define DEF(n) __declspec(noinline) int Target##n(int x) { volatile int y = x * (n + 3); return y + n; } \
               static int (*Orig##n)(int); static int Detour##n(int x) { return Orig##n(x) + 1000; }
DEF(0) DEF(1) DEF(2) DEF(3) DEF(4) DEF(5) DEF(6) DEF(7) DEF(8) DEF(9)
DEF(10) DEF(11) DEF(12) DEF(13) DEF(14) DEF(15) DEF(16) DEF(17) DEF(18) DEF(19)
DEF(20) DEF(21) DEF(22) DEF(23) DEF(24) DEF(25) DEF(26) DEF(27) DEF(28) DEF(29)
DEF(30) DEF(31) DEF(32) DEF(33) DEF(34) DEF(35) DEF(36) DEF(37) DEF(38) DEF(39)
#define E(n) { (void*)Target##n, (void*)Detour##n, (void**)&Orig##n, (int(*)(int))Target##n }
static struct { void* t; void* d; void** o; int (*call)(int); } H[NHOOKS] = {
 E(0),E(1),E(2),E(3),E(4),E(5),E(6),E(7),E(8),E(9),E(10),E(11),E(12),E(13),E(14),E(15),E(16),E(17),E(18),E(19),
 E(20),E(21),E(22),E(23),E(24),E(25),E(26),E(27),E(28),E(29),E(30),E(31),E(32),E(33),E(34),E(35),E(36),E(37),E(38),E(39) };

static int cmp(const void* a, const void* b) { DWORD x = *(DWORD*)a, y = *(DWORD*)b; return x < y ? -1 : x > y; }

int main(void)
{
    HANDLE th[NWORKERS]; int i, fails = 0; LARGE_INTEGER f, a, b; unsigned snapBefore = 0;
    QueryPerformanceFrequency(&f);
    if (MH_Initialize() != MH_OK) { puts("init failed"); return 1; }
#ifdef PATCHED
    {   // No other threads yet and the fast path has never seen one: every
        // empty result must still be confirmed by a snapshot.
        FROZEN_THREADS t = {0}; UINT n0 = g_snapshotCalls, n1, s1;
        EnumerateThreads(&t); s1 = t.size; ResetThreads(&t); n1 = g_snapshotCalls;
        EnumerateThreads(&t); ResetThreads(&t);
        if (s1 != 0) printf("SKIP empty-start check: %u loader threads alive\n", s1);
        else if (n1 - n0 != 1 || g_snapshotCalls - n1 != 1) { printf("FAIL: empty-start snapshots %u, %u (want 1, 1)\n", n1 - n0, g_snapshotCalls - n1); fails++; }
        else puts("empty start: confirmed by snapshot each time (ok)");
    }
#endif
    for (i = 0; i < NWORKERS; ++i) th[i] = CreateThread(NULL, 0, Worker, (LPVOID)(INT_PTR)i, 0, NULL);
#ifdef PATCHED
    {   // Same thread set from both enumerators?
        FROZEN_THREADS x = {0}, y = {0}; BOOL fb;
        BOOL okx = EnumerateThreadsFast(&x, &fb), oky = EnumerateThreadsSnapshot(&y);
        if (okx && oky && x.size == y.size) {
            qsort(x.pItems, x.size, sizeof(DWORD), cmp); qsort(y.pItems, y.size, sizeof(DWORD), cmp);
            if (memcmp(x.pItems, y.pItems, x.size * sizeof(DWORD))) { puts("FAIL: thread sets differ"); fails++; }
            else printf("thread sets match: %u threads\n", x.size);
        } else { printf("FAIL: fast ok=%d n=%u, snapshot ok=%d n=%u\n", okx, x.size, oky, y.size); fails++; }
        ResetThreads(&x); ResetThreads(&y);
    }
    // Failure paths, with NWORKERS live threads for the snapshot to find.
    g_dupSrc = th[0];
    fails += Case("contradicted empty result counts as failure", FakeEmpty, 1, 1, 1, NWORKERS);
    fails += Case("fallback after 3 failures", FakeError, 4, MAX_FAST_FAILURES, 4, NWORKERS);
    fails += Case("cursor-ignoring walk hits the cap", FakeIgnoresCursor, 1, 1, 1, NWORKERS);
    snapBefore = g_snapshotCalls;
#endif

    QueryPerformanceCounter(&a);
    for (i = 0; i < NHOOKS; ++i) {
        if (MH_CreateHook(H[i].t, H[i].d, H[i].o) != MH_OK) { printf("FAIL create %d\n", i); fails++; continue; }
        if (MH_EnableHook(H[i].t) != MH_OK) { printf("FAIL enable %d\n", i); fails++; }
    }
    QueryPerformanceCounter(&b);
    printf("enable %d hooks: %.3f s\n", NHOOKS, (double)(b.QuadPart - a.QuadPart) / f.QuadPart);
#ifdef PATCHED
    if (g_snapshotCalls != snapBefore || g_fastFailures != 0) { printf("FAIL: enable loop used %u snapshots, %u fast failures (want 0, 0)\n", g_snapshotCalls - snapBefore, g_fastFailures); fails++; }
    else puts("enable loop stayed on the fast path: ok");
#endif

    for (i = 0; i < NHOOKS; ++i) {
        int want = 7 * (i + 3) + i + 1000;
        if (H[i].call(7) != want) { printf("FAIL hooked call %d\n", i); fails++; }
    }
    QueryPerformanceCounter(&a);
    if (MH_DisableHook(MH_ALL_HOOKS) != MH_OK) { puts("FAIL disable"); fails++; }
    QueryPerformanceCounter(&b);
    printf("disable all: %.3f s\n", (double)(b.QuadPart - a.QuadPart) / f.QuadPart);
    for (i = 0; i < NHOOKS; ++i)
        if (H[i].call(7) != 7 * (i + 3) + i) { printf("FAIL unhooked call %d\n", i); fails++; }

    g_stop = 1; WaitForMultipleObjects(NWORKERS, th, TRUE, 5000);
    // Workers must all have been resumed (they exited).
    for (i = 0; i < NWORKERS; ++i) if (WaitForSingleObject(th[i], 0) != WAIT_OBJECT_0) { printf("FAIL worker %d still suspended\n", i); fails++; }
    for (i = 0; i < NWORKERS; ++i) CloseHandle(th[i]);
#ifdef PATCHED
    {   // Threads seen earlier, now gone (like process exit): one confirming
        // snapshot, then later empty results are trusted without one.
        FROZEN_THREADS t = {0}; UINT n0 = g_snapshotCalls, n1, s1;
        EnumerateThreads(&t); s1 = t.size; ResetThreads(&t); n1 = g_snapshotCalls;
        EnumerateThreads(&t); ResetThreads(&t);
        if (s1 != 0) printf("SKIP empty-end check: %u threads alive\n", s1);
        else if (n1 - n0 != 1 || g_snapshotCalls - n1 != 0) { printf("FAIL: empty-end snapshots %u, %u (want 1, 0)\n", n1 - n0, g_snapshotCalls - n1); fails++; }
        else puts("empty end: one snapshot, then trusted (ok)");
    }
#endif
    MH_Uninitialize();
    printf(fails ? "RESULT: %d failures\n" : "RESULT: PASS\n", fails);
    return fails != 0;
}
