/*
 * Signal delivery
 *
 * Copyright 2026 elfuse contributors
 * Copyright 2025 Moritz Angermann, zw3rk pte. ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Implements Linux-compatible signal delivery for aarch64 guests. When a signal
 * is queued (e.g., SIGPIPE from write() to broken pipe), signal emulation
 * builds an rt_sigframe on the guest stack matching the kernel's setup_rt_frame
 * layout, then redirects the vCPU to the guest's signal handler. The guest
 * handler eventually calls rt_sigreturn (SYS 139), which restores the saved
 * register state from the frame.
 *
 * Three paths here rebuild EL0 register state behind the guest's back, and each
 * has to answer the same question: does the EL1 shim still hold a saved GPR
 * frame that would overwrite the rebuild on ERET?
 *
 *                         ┌────────────────────┐
 *                         │ rebuilds EL0 state │
 *                         └────────────────────┘
 *              ┌───────────────────┘ └┐└────────────────────┐
 *              │                      │                     │
 *   ┌──────────▾──────────┐   ┌───────▾──────┐   ┌──────────▾─────────┐
 *   │ signal in a syscall │   │ rt_sigreturn │   │ signal at bare EL0 │
 *   └─────────────────────┘   └──────────────┘   └────────────────────┘
 *              └─────────┐ ┌──────────┘           ┌─────────┘
 *                        │ │                      │
 *              ┌─────────▾─▾────────┐   ┌─────────▾────────┐
 *              │ X8 = 2, drop frame │   │ no frame to drop │
 *              └────────────────────┘   └──────────────────┘
 *
 * rt_sigreturn always has a frame to drop, having entered through one.
 * deliver_signal_locked and signal_rt_sigreturn each say why at the point they
 * write the marker. The marker occupies X8, and the tail that consumes it
 * restores no register, so the guest's own X8 has to reach EL0 another way:
 * shim_publish_frame_x8 puts it in the shim frame's X8 slot, and the shim
 * reloads it from there. sys_execve is a fourth rebuilder, in exec.c, and takes
 * neither shape: it re-enters through the shim's MMU-off _start with the GPRs
 * zeroed, so there is no frame to drop and no marker to write.
 *
 * Reference: Linux arch/arm64/kernel/signal.c
 */

#include <stdbool.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <mach/arm/thread_status.h>
#include <sys/ucontext.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>

#include "utils.h"

#include "debug/log.h"
#include <time.h>
#include <sys/time.h>
#include <unistd.h>

#include "hvutil.h"

#include "core/host-sigbus.h"
#include "core/shim-globals.h"
#include "core/vdso.h"

#include "runtime/thread.h"

#include "syscall/linux-wire.h"
#include "syscall/fd.h"   /* signalfd_notify */
#include "syscall/proc.h" /* proc_get_pid, proc_get_uid, SYSCALL_EXEC_HAPPENED */
#include "proved/sigframe.h"
#include "proved/timespec.h"
#include "syscall/signal.h"
#include "syscall/time.h" /* linux_timespec_valid, linux_timespec_to_ns_sat */
#include "syscall/wakeup-pipe.h"

/* sigaltstack rejects a stack below LINUX_MINSIGSTKSZ, and that is the only
 * thing keeping a frame from being placed below the altstack base: the
 * placement subtracts the frame size from the altstack top. The margin is real
 * but not large (4688 against 5120 today), and it shrinks every time the frame
 * grows, so state it rather than leave it to be re-derived. If a future frame
 * breaks this, raise LINUX_MINSIGSTKSZ with it.
 */
_Static_assert(sizeof(linux_rt_sigframe_t) + SIGFRAME_ALIGN - 1 <=
                   LINUX_MINSIGSTKSZ,
               "an altstack at the minimum size must still hold a frame");

/* Signal state (module-level, process-wide). */
static signal_state_t sig_state;
static _Thread_local int termination_wait_status;
static _Thread_local host_sigbus_recovery_t host_sigbus_recovery;

/* Per-thread pending fault info. When a synchronous fault (BRK, segfault, etc.)
 * needs to deliver a signal, the caller sets this before
 * signal_queue()+signal_deliver(). signal_deliver() consumes it to populate
 * si_code/si_addr/fault_address in the signal frame instead of the default
 * SI_USER/si_pid fields. Thread-local because each vCPU thread delivers signals
 * independently.
 */
typedef struct {
    bool valid;    /* True if fault info is pending */
    int si_code;   /* e.g., LINUX_TRAP_BRKPT */
    uint64_t addr; /* Fault address (BRK PC, segfault addr, etc.) */
    uint64_t esr;  /* Raw ESR_EL1 value (0 if not applicable) */
} pending_fault_t;

static _Thread_local pending_fault_t pending_fault;

/* Per-delivery SROP cookie. Stored when signal_deliver builds the frame (in
 * uc_flags), validated when signal_rt_sigreturn reads it back. Thread-local
 * because each vCPU thread delivers independently. A stack of cookies handles
 * nested signals (up to 16 deep).
 */
#define MAX_NESTED_SIGNALS 16
static _Thread_local uint64_t sigreturn_cookies[MAX_NESTED_SIGNALS];
static _Thread_local int sigreturn_cookie_depth;

/* Protects signal actions array. Multiple threads may call rt_sigaction
 * concurrently (e.g., during musl init). Blocked masks are per-thread (each
 * thread_entry_t has its own blocked / saved_blocked). Its place in the
 * acquisition order is the lock-ordering block in src/syscall/internal.h.
 */
static pthread_mutex_t sig_lock = PTHREAD_MUTEX_INITIALIZER;

/* Atomic "maybe pending" hint. signal_queue() sets it before releasing the
 * queue lock, and signal_deliver() clears it after draining visible state. The
 * vCPU hot path uses it to skip the locked signal_pending() check when no
 * thread can possibly observe a queued signal. False positives cost one extra
 * lock acquisition; false negatives would lose delivery, so ordering here stays
 * conservative.
 */
#include <stdatomic.h>
static _Atomic uint64_t sig_pending_hint = 0;

/* Disposition SIGBUS had before the recovery pad took it over. Restored, rather
 * than assuming SIG_DFL, so an unguarded fault still reaches whatever the
 * process had installed.
 */
static struct sigaction host_sigbus_prev;

/* Where a recovered fault resumes. The kernel enters this on handler return, so
 * it is never called directly and runs in ordinary thread context rather than
 * on the handler's.
 *
 * The jump has to happen here rather than in the handler. Jumping straight out
 * of a signal handler never returns through the wrapper a sanitizer installs
 * around it, so ThreadSanitizer's per-thread signal bookkeeping is left
 * inconsistent: measured, the first recovered SIGBUS worked and the second one
 * deadlocked. Returning normally and letting the kernel resume here keeps that
 * bookkeeping balanced, and has the side benefit that the thread-local read
 * below happens outside handler context.
 */
static void host_sigbus_resume(void)
{
    host_sigbus_recovery.armed = 0;
    _longjmp(host_sigbus_recovery.env, 1);
}

static void host_sigbus_handler(int signo, siginfo_t *info, void *ucontext)
{
    /* A null si_addr means the signal was sent rather than raised by an access:
     * measured on Darwin, a hardware fault carries the faulting address and an
     * external kill -BUS carries 0. si_code cannot make this call, since both
     * report 1 and sys/signal.h marks BUS_ADRERR and BUS_OBJERR NOTIMP. A
     * genuine fault at address 0 would be SIGSEGV, not SIGBUS.
     *
     * This is decided before the armed check, not after. A kill -BUS that lands
     * while some thread happens to be inside a guard is not that thread's page
     * fault, and recovering from it would swallow the signal and hand the
     * guarded copy a spurious EFAULT.
     */
    bool fault = info && info->si_addr;

    if (fault && host_sigbus_recovery.armed && ucontext) {
        /* Redirect the interrupted context instead of jumping from here; see
         * host_sigbus_resume. The faulting instruction is never re-executed
         * because the resume address replaces it.
         */
        ucontext_t *uc = ucontext;
        arm_thread_state64_set_pc_fptr(uc->uc_mcontext->__ss,
                                       host_sigbus_resume);
        return;
    }

    /* Sent signals are re-raised so a kill -BUS still kills on the first one.
     * raise() is async-signal-safe; signal() is not, which is why the
     * disposition goes back through sigaction().
     */
    sigaction(signo, &host_sigbus_prev, NULL);
    if (!fault) {
        raise(signo);
        return;
    }

    /* A genuine fault outside any guard is a host bug. Returning re-executes
     * the faulting instruction against the restored disposition, so the process
     * dies on the original siginfo with si_addr and the faulting PC intact,
     * which is the whole point of getting here.
     *
     * The restore is process-wide while the pad is per-thread, so for the few
     * microseconds until this thread re-faults, a guarded fault on another
     * thread would meet the restored disposition rather than recover. That
     * cannot change whether the process dies, only which of the two faults the
     * crash report names.
     */
}

static void host_sigbus_install_once(void)
{
    struct sigaction sa = {0};
    sa.sa_sigaction = host_sigbus_handler;
    sigemptyset(&sa.sa_mask);

    /* SA_NODEFER is not what makes the mask-free _setjmp/_longjmp pair safe:
     * the handler returns normally, so the kernel restores the interrupted mask
     * before host_sigbus_resume runs. It only keeps SIGBUS unblocked while the
     * handler itself runs.
     */
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    if (sigaction(SIGBUS, &sa, &host_sigbus_prev) < 0)
        log_error("sigaction(SIGBUS) failed: %s", strerror(errno));
}

static void host_sigbus_install(void)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, host_sigbus_install_once);
}

host_sigbus_recovery_t *signal_host_sigbus_recovery(void)
{
    return &host_sigbus_recovery;
}

/* Guest ITIMER_REAL emulation. Signal emulation keeps the guest's ITIMER_REAL
 * internally rather than forwarding to the host setitimer(), because macOS
 * shares alarm() and setitimer(ITIMER_REAL) as the same underlying timer, and
 * elfuse needs alarm() for its own vCPU per-iteration timeout. The other guest
 * timers are checked after each syscall in the vCPU loop via
 * signal_check_timer(). A guest that makes no syscall, or is parked in one,
 * never gets there, so for ITIMER_REAL one host thread, shared by the whole
 * process, sleeps until the expiry.
 */
typedef struct {
    _Atomic int active;      /* Non-zero if timer is armed */
    struct timeval expiry;   /* Absolute wall-clock time of next fire */
    struct timeval interval; /* Repeat interval (zero = one-shot) */
} guest_itimer_t;

static guest_itimer_t guest_itimer;      /* ITIMER_REAL -> SIGALRM */
static guest_itimer_t guest_itimer_virt; /* ITIMER_VIRTUAL -> SIGVTALRM */
static guest_itimer_t guest_itimer_prof; /* ITIMER_PROF -> SIGPROF */

/* Set while a periodic ITIMER_REAL has expired and its SIGALRM is still in the
 * shared set. Linux does not start the next period before that signal is
 * dequeued (it_real_fn, posixtimer_rearm_itimer), so a period shorter than the
 * guest takes to run its handler cannot keep it from running anything else.
 * Under sig_lock, as is the condition variable, on which itimer_real_main
 * sleeps.
 */
static bool guest_itimer_fired;
static pthread_cond_t guest_itimer_cond = PTHREAD_COND_INITIALIZER;
static void itimer_real_rearm_locked(void);

/* Whether itimer_real_main runs. Set once, under sig_lock, before it first
 * looks at the timer.
 */
static _Atomic bool itimer_real_running;

/* Whether ITIMER_REAL is armed with no thread to fire it: the thread has not
 * started yet, or could not (itimer_real_start). The timer is then checked
 * after each syscall and in the waits, as the other timers are.
 */
static bool itimer_real_needs_poll(void)
{
    return atomic_load_explicit(&guest_itimer.active, memory_order_acquire) &&
           !atomic_load_explicit(&itimer_real_running, memory_order_acquire);
}

/* Bounded per-process storage; Linux does not inherit POSIX timers at fork. */
#define POSIX_TIMER_MAX 64
typedef enum {
    POSIX_TIMER_NONE,
    POSIX_TIMER_WAITING,
    POSIX_TIMER_QUEUED,
} posix_timer_notification_t;

typedef struct {
    int32_t id, guest_clockid;
    int signum;
    int overruns, last_overrun;
    clockid_t host_clock;
    uint64_t value;
    int64_t expiry_ns, interval_ns;
    bool used;
    posix_timer_notification_t notification;
} guest_posix_timer_t;

/* sig_lock protects slots, IDs and queue positions. Release stores to the
 * polling hint pair with acquire loads in posix_timer_check and
 * signal_attention_needed; slot access still requires sig_lock.
 */
static guest_posix_timer_t posix_timers[POSIX_TIMER_MAX];

static int posix_next_id;
static int posix_timer_next_slot[LINUX_NSIG];
static _Atomic bool posix_timers_need_poll;

static guest_posix_timer_t *posix_timer_find_locked(int id)
{
    for (int i = 0; i < POSIX_TIMER_MAX; i++) {
        if (posix_timers[i].used && posix_timers[i].id == id)
            return &posix_timers[i];
    }
    return NULL;
}

/* Threads parked in rt_sigtimedwait. The signals they wait for are normally
 * blocked everywhere, so signal_should_interrupt() rejects them and the queue
 * paths do not ring the wakeup pipe for them; a queue site rings it itself when
 * anyone is parked. attention_raise() always rings, which covers a timer armed
 * from another thread.
 */
static _Atomic int sigwait_parked;

static void posix_timer_dequeued_locked(signal_rt_info_t *info)
{
    if (info->si_code != LINUX_SI_TIMER)
        return;
    guest_posix_timer_t *timer = posix_timer_find_locked(info->si_pid);
    if (!timer)
        return;
    /* Linux's timer ID and overrun share the siginfo pid/uid union slots. */
    info->si_uid = (uint32_t) timer->overruns;
    timer->last_overrun = timer->overruns;
    timer->overruns = 0;
    timer->notification = POSIX_TIMER_NONE;

    /* A parked waiter skipped this timer while it was queued, so it holds no
     * bound for the timer's next expiry; ring it to recompute. wake_lock is a
     * leaf, so ringing under sig_lock is safe.
     */
    if (atomic_load_explicit(&sigwait_parked, memory_order_seq_cst) > 0)
        wakeup_pipe_signal();
}

/* Default disposition table. Index 0 unused (signals are 1-based). */
static const sig_disposition_t default_dispositions[LINUX_NSIG + 1] = {
    [0] = SIG_DISP_IGN, /* Invalid signal 0 */
    [LINUX_SIGHUP] = SIG_DISP_TERM,
    [LINUX_SIGINT] = SIG_DISP_TERM,
    [LINUX_SIGQUIT] = SIG_DISP_CORE,
    [LINUX_SIGILL] = SIG_DISP_CORE,
    [LINUX_SIGTRAP] = SIG_DISP_CORE,
    [LINUX_SIGABRT] = SIG_DISP_CORE,
    [LINUX_SIGBUS] = SIG_DISP_CORE,
    [LINUX_SIGFPE] = SIG_DISP_CORE,
    [LINUX_SIGKILL] = SIG_DISP_TERM, /* Cannot be caught */
    [LINUX_SIGUSR1] = SIG_DISP_TERM,
    [LINUX_SIGSEGV] = SIG_DISP_CORE,
    [LINUX_SIGUSR2] = SIG_DISP_TERM,
    [LINUX_SIGPIPE] = SIG_DISP_TERM,
    [LINUX_SIGALRM] = SIG_DISP_TERM,
    [LINUX_SIGTERM] = SIG_DISP_TERM,
    [LINUX_SIGSTKFLT] = SIG_DISP_TERM,
    [LINUX_SIGCHLD] = SIG_DISP_IGN,
    [LINUX_SIGCONT] = SIG_DISP_CONT,
    [LINUX_SIGSTOP] = SIG_DISP_STOP, /* Cannot be caught */
    [LINUX_SIGTSTP] = SIG_DISP_STOP,
    [LINUX_SIGTTIN] = SIG_DISP_STOP,
    [LINUX_SIGTTOU] = SIG_DISP_STOP,
    [LINUX_SIGURG] = SIG_DISP_IGN,
    [LINUX_SIGXCPU] = SIG_DISP_CORE,
    [LINUX_SIGXFSZ] = SIG_DISP_CORE,
    [LINUX_SIGVTALRM] = SIG_DISP_TERM,
    [LINUX_SIGPROF] = SIG_DISP_TERM,
    [LINUX_SIGWINCH] = SIG_DISP_IGN,
    [LINUX_SIGIO] = SIG_DISP_TERM,
    [LINUX_SIGPWR] = SIG_DISP_TERM,
    [LINUX_SIGSYS] = SIG_DISP_CORE,
    /* 32-64 (RT signals): default TERM */
};

static sig_disposition_t signal_default_disposition(int signum)
{
    if (signum < 1 || signum > LINUX_NSIG)
        return SIG_DISP_IGN;
    if (signum >= LINUX_SIGRTMIN)
        return SIG_DISP_TERM;
    return default_dispositions[signum];
}

/* Helpers. */

/* Convert signal number (1-based) to bitmask position. */
static inline uint64_t sig_bit(int signum)
{
    if (signum < 1 || signum > LINUX_NSIG)
        return 0;
    return BIT64(signum - 1);
}

/* Signals that cannot be caught, blocked, or ignored. */
static inline int sig_uncatchable(int signum)
{
    return signum == LINUX_SIGKILL || signum == LINUX_SIGSTOP;
}

static signal_rt_info_t signal_default_info(int signum)
{
    return (signal_rt_info_t) {
        .signum = signum,
        .si_code = LINUX_SI_USER,
        .si_pid = (int32_t) proc_get_pid(),
        .si_uid = proc_get_uid(),
        .si_int = 0,
        .si_ptr = 0,
    };
}

static void signal_standard_enqueue_locked(signal_pending_t *p,
                                           int signum,
                                           const signal_rt_info_t *info)
{
    int idx = signum - 1;
    uint64_t bit = sig_bit(signum);

    uint64_t cur = pending_load(&p->pending);
    if (!(cur & bit)) {
        p->std_info[idx] = info ? *info : signal_default_info(signum);
        p->std_info_valid[idx] = info != NULL;
    }
    pending_store(&p->pending, cur | bit);
}

static signal_rt_info_t signal_standard_peek_locked(signal_pending_t *p,
                                                    int signum)
{
    int idx = signum - 1;
    if (p->std_info_valid[idx])
        return p->std_info[idx];
    return signal_default_info(signum);
}

static void signal_rt_enqueue_locked(signal_pending_t *p,
                                     int signum,
                                     const signal_rt_info_t *info)
{
    int idx = signum - LINUX_SIGRTMIN;
    signal_rt_info_t fallback = signal_default_info(signum);
    const signal_rt_info_t *entry = info ? info : &fallback;

    pending_or(&p->pending, sig_bit(signum));
    if (p->rt_queue[idx] >= RT_SIGQUEUE_MAX)
        return;

    int tail = (p->rt_head[idx] + p->rt_queue[idx]) % RT_SIGQUEUE_MAX;
    p->rt_info[idx][tail] = *entry;
    p->rt_queue[idx]++;
}

static bool signal_rt_dequeue_locked(signal_pending_t *p,
                                     int signum,
                                     signal_rt_info_t *out)
{
    int idx = signum - LINUX_SIGRTMIN;
    if (p->rt_queue[idx] <= 0) {
        pending_clear(&p->pending, sig_bit(signum));
        return false;
    }

    signal_rt_info_t info = p->rt_info[idx][p->rt_head[idx]];
    posix_timer_dequeued_locked(&info);
    if (out)
        *out = info;
    p->rt_head[idx] = (uint8_t) ((p->rt_head[idx] + 1) % RT_SIGQUEUE_MAX);
    p->rt_queue[idx]--;
    if (p->rt_queue[idx] == 0) {
        pending_clear(&p->pending, sig_bit(signum));
        p->rt_head[idx] = 0;
    }
    return true;
}

/* Route a signal into a specific pending set (shared or a thread's private). */
static void signal_enqueue_locked(signal_pending_t *p,
                                  int signum,
                                  const signal_rt_info_t *info)
{
    if (signum >= LINUX_SIGRTMIN)
        signal_rt_enqueue_locked(p, signum, info);
    else
        signal_standard_enqueue_locked(p, signum, info);
}

/* Recompute the global "maybe pending" hint from the shared set plus every
 * thread's private set. Caller holds sig_lock. The hint never produces a false
 * negative (a real pending bit is always represented), so signal_pending()'s
 * lock-free fast path can trust a zero result; false positives only cost one
 * extra locked recheck.
 */
static void refresh_pending_hint_locked(void)
{
    uint64_t hint =
        pending_load(&sig_state.shared.pending) | thread_pending_union();
    atomic_store_explicit(&sig_pending_hint, hint, memory_order_release);

    /* Every dequeue comes through here. */
    if (guest_itimer_fired &&
        !(pending_load(&sig_state.shared.pending) & sig_bit(LINUX_SIGALRM)))
        itimer_real_rearm_locked();
}

/* Process-directed signals a waiter has claimed, and the thread that did.
 *
 * A claim leaves the signal in the shared set, where rt_sigpending and a fork
 * snapshot still see it, and hides it from every other thread for as long as
 * the claimer leaves it unblocked. Moving it into the claimer's private set
 * instead would make it thread-directed for good: a mask restored over it or
 * the claimer exiting would strand it where no other thread can take it. Any
 * dequeue from the shared set releases the claim on that signal. Caller holds
 * sig_lock for all of these.
 */
static thread_entry_t *shared_claim_owner[LINUX_NSIG];
static uint64_t shared_claimed;

static void shared_claim_release_locked(int signum)
{
    shared_claimed &= ~sig_bit(signum);
    shared_claim_owner[signum - 1] = NULL;
}

/* A negative ID removes all POSIX timer signals at exec. Keep other entries in
 * order, including user signals with the same signal number.
 */
static void posix_timer_discard_pending_locked(signal_pending_t *p, int id)
{
    for (uint64_t bits = pending_load(&p->pending); bits; bits &= bits - 1) {
        int signum = bit_ctz64(bits) + 1;
        if (signum < LINUX_SIGRTMIN) {
            int idx = signum - 1;
            const signal_rt_info_t *info = &p->std_info[idx];
            if (!p->std_info_valid[idx] || info->si_code != LINUX_SI_TIMER ||
                (id >= 0 && info->si_pid != id))
                continue;
            p->std_info_valid[idx] = false;
            pending_clear(&p->pending, sig_bit(signum));
        } else {
            int idx = signum - LINUX_SIGRTMIN;
            int kept = 0;
            for (int n = 0; n < p->rt_queue[idx]; n++) {
                int slot = (p->rt_head[idx] + n) % RT_SIGQUEUE_MAX;
                signal_rt_info_t info = p->rt_info[idx][slot];
                if (info.si_code == LINUX_SI_TIMER &&
                    (id < 0 || info.si_pid == id))
                    continue;
                int dest = (p->rt_head[idx] + kept++) % RT_SIGQUEUE_MAX;
                p->rt_info[idx][dest] = info;
            }
            if (kept == p->rt_queue[idx])
                continue;
            p->rt_queue[idx] = kept;
            if (!kept) {
                p->rt_head[idx] = 0;
                pending_clear(&p->pending, sig_bit(signum));
            }
        }
        if (p == &sig_state.shared &&
            !(pending_load(&p->pending) & sig_bit(signum)))
            shared_claim_release_locked(signum);
    }
}

/* Discard as a dequeue does, so a POSIX timer whose signal it was fires again.
 */
static void sigchld_discard_locked(signal_pending_t *p)
{
    if (!(pending_load(&p->pending) & sig_bit(LINUX_SIGCHLD)))
        return;
    signal_rt_info_t info = signal_standard_peek_locked(p, LINUX_SIGCHLD);
    posix_timer_dequeued_locked(&info);
    p->std_info_valid[LINUX_SIGCHLD - 1] = false;
    pending_clear(&p->pending, sig_bit(LINUX_SIGCHLD));
}

static void sigchld_discard_thread_cb(thread_entry_t *t, void *ctx)
{
    (void) ctx;
    sigchld_discard_locked(&t->tpending);
}

/* flush_sigqueue_mask for SIGCHLD: drop it from the shared set and from every
 * thread's. Caller holds sig_lock.
 */
static void sigchld_flush_pending_locked(void)
{
    sigchld_discard_locked(&sig_state.shared);
    shared_claim_release_locked(LINUX_SIGCHLD);
    thread_for_each(sigchld_discard_thread_cb, NULL);
    refresh_pending_hint_locked();
}

/* The shared set as the current thread may take it. */
static uint64_t shared_visible_locked(void)
{
    uint64_t shared = pending_load(&sig_state.shared.pending);
    for (uint64_t c = shared_claimed & shared; c; c &= c - 1) {
        int idx = bit_ctz64(c);
        thread_entry_t *owner = shared_claim_owner[idx];
        if (owner == current_thread)
            continue;
        uint64_t owner_blocked =
            atomic_load_explicit(&owner->blocked, memory_order_acquire);
        if (!(owner_blocked & BIT64(idx)))
            shared &= ~BIT64(idx);
    }
    return shared;
}

/* Signals pending for the current thread: its private (thread-directed) set
 * unioned with the shared (process-directed) set. Caller holds sig_lock.
 */
static inline uint64_t self_pending_locked(void)
{
    uint64_t pending = shared_visible_locked();
    if (current_thread)
        pending |= pending_load(&current_thread->tpending.pending);
    return pending;
}

/* Per-thread signal mask accessors. POSIX requires each thread to have its own
 * blocked mask. Falls back to sig_state.blocked when current_thread is NULL
 * (early startup, before threads are initialized).
 */
static inline _Atomic uint64_t *thread_blocked_ptr(void)
{
    if (current_thread)
        return &current_thread->blocked;
    return &sig_state.blocked;
}
static inline uint64_t *thread_saved_blocked_ptr(void)
{
    if (current_thread)
        return &current_thread->saved_blocked;
    return &sig_state.saved_blocked;
}
static inline bool *thread_saved_valid_ptr(void)
{
    if (current_thread)
        return &current_thread->saved_blocked_valid;
    return &sig_state.saved_blocked_valid;
}

/* Public API. */

/* Singleton guest pointer used by attention-flag setters in this file. elfuse
 * runs one VM per process so a single global is correct. The setter
 * (signal_set_shim_globals_guest) asserts NULL-or-same to catch a lifecycle bug
 * in any future multi-VM design.
 *
 * Atomic because attention_raise runs on every signal queue from any thread
 * without holding sig_lock, while signal_init clears it across the execve reset
 * window and launch_destroy_guest clears it before the unmap. ARM64 aligned
 * 64-bit pointer writes are single-copy atomic, but plain reads/writes have no
 * ordering, so a concurrent attention_raise could observe a stale value or fail
 * to see a fresh registration. Each store releases and each load acquires; the
 * clear before the unmap also pairs with attention_writers below.
 */
static guest_t *_Atomic attention_guest;

/* Threads between attention_writer_enter and attention_writer_leave, each of
 * which may write the shim page named by the guest it loaded. Clearing the
 * guest waits for this to reach zero, so the teardown that unmaps the page next
 * never overlaps a write in flight.
 */
static _Atomic unsigned attention_writers;

/* Set while the guest is cleared for the teardown, read by attention_skipped.
 */
static _Atomic bool attention_released;

/* The count and the guest form a Dekker pair: a writer increments, then loads
 * the guest; a clear stores NULL, then loads the count. Sequential consistency
 * makes at least one side see the other, so a writer either reads NULL or is
 * counted before the clear waits.
 */
static guest_t *attention_writer_enter(void)
{
    atomic_fetch_add_explicit(&attention_writers, 1, memory_order_seq_cst);
    return atomic_load_explicit(&attention_guest, memory_order_seq_cst);
}

/* Release pairs with the load of the count in signal_set_shim_globals_guest: a
 * clear that reads the count after this decrement finds this writer's shim-page
 * stores finished before guest_destroy unmaps the page.
 */
static void attention_writer_leave(void)
{
    atomic_fetch_sub_explicit(&attention_writers, 1, memory_order_release);
}

/* Logs at debug level, once per process for each @writer, that it found the
 * guest cleared by the teardown and skipped its shim-page store. The teardown
 * lanes look for the attention_raise line, so a run that passes has had a
 * signal reach the teardown, whatever the other writer did. Called after
 * attention_writer_leave, since logging takes a lock.
 */
static void attention_skipped(_Atomic bool *logged, const char *writer)
{
    if (atomic_load_explicit(&attention_released, memory_order_relaxed) &&
        !atomic_exchange_explicit(logged, true, memory_order_relaxed))
        log_debug("signal: shim page released, %s write skipped", writer);
}

void signal_init(void)
{
    host_sigbus_install();

    /* One memset over the whole struct, atomic members included. Both callers
     * (bootstrap and the fork-child receive) run before any sibling vCPU
     * exists, so there is no concurrent reader to race, and guest.h asserts the
     * atomic members are laid out like their plain types. Enumerating the
     * fields instead would silently drop a field added later.
     */
    memset(&sig_state, 0, sizeof(sig_state));

    /* Clear the attention singleton on every init pass. Bootstrap and the
     * fork-child receive path both call this before
     * signal_set_shim_globals_guest publishes the live g; the reset keeps the
     * setter's NULL-or-same assertion from latching onto a stale parent pointer
     * in the child process. Release-store so a sibling thread that loads the
     * slot after init observes NULL and leaves the shim page alone instead of
     * writing through a stale parent pointer.
     */
    atomic_store_explicit(&attention_guest, NULL, memory_order_release);

    /* Altstack is now per-thread (in thread_entry_t), initialized to SS_DISABLE
     * by thread_register_main() and thread_alloc().
     */
}

void signal_set_shim_globals_guest(guest_t *g)
{
    guest_t *cur = atomic_load_explicit(&attention_guest, memory_order_acquire);
    if (g && cur && cur != g) {
        log_error(
            "signal: shim-globals guest already registered to %p, "
            "refusing to re-register with %p",
            (void *) cur, (void *) g);
        return;
    }
    atomic_store_explicit(&attention_guest, g, memory_order_seq_cst);
    bool waited = false;
    while (!g &&
           atomic_load_explicit(&attention_writers, memory_order_seq_cst)) {
        waited = true;
        sched_yield();
    }
    atomic_store_explicit(&attention_released, !g, memory_order_relaxed);

    /* test-teardown-sigio-inflight looks for this line: without it, the watcher
     * finished its store before the clear and the run proved nothing.
     */
    if (waited)
        log_debug("signal: teardown waited for a shim-page write in flight");
}

/* Set the signal lane of the shim-globals attention word if the singleton has
 * been registered, then kick every vCPU. A vCPU spinning on an EL1 fast path
 * never traps, so without the kick it never reads the new attention value and a
 * SIGALRM queued for it would wait out its host timeslice; the bit goes up
 * first so that the kicked vCPU finds it. The writer count covers the store
 * alone: the kick takes thread_lock, and a writer takes no lock while counted.
 *
 * Also poke the wakeup pipe so a thread parked in a host poll/select/epoll/read
 * wait -- which hv_vcpus_exit cannot reach because it is not inside hv_vcpu_run
 * -- wakes and rechecks signal_pending(). Matches how exit_group and
 * futex_interrupt already signal the pipe.
 *
 * A futex wait is on neither, so it gets a kick of its own. The shared set is
 * read without sig_lock, like the pending hint: a signal queued before this
 * call is in it, and a bit that has since been taken costs one spare kick.
 */
static inline void attention_raise(void)
{
    /* ELFUSE_ATTENTION_DELAY_US=N, a test-only knob, holds the raise N
     * microseconds between loading the guest and writing its shim page. It is
     * read before the writer count, because its first read takes the
     * environment lock and a counted writer takes no lock.
     */
    static _Atomic long attention_delay = -1;
    long hold_us = test_delay_us("ELFUSE_ATTENTION_DELAY_US", &attention_delay);

    guest_t *g = attention_writer_enter();
    if (hold_us > 0)
        usleep((useconds_t) hold_us);
    if (g)
        shim_globals_attn_or(g, ATTN_BIT_SIGTIMER);
    attention_writer_leave();
    static _Atomic bool raise_logged;
    if (!g)
        attention_skipped(&raise_logged, "attention");
    thread_interrupt_all();
    wakeup_pipe_signal();
    thread_kick_futex_waiters(pending_load(&sig_state.shared.pending));
}

/* Predicate matches the deliverability gate used by signal_queue and
 * signal_queue_info: SIGKILL/SIGSTOP are uncatchable and must always interrupt;
 * other signals only interrupt when at least one active thread does not block
 * them.
 */
static inline bool signal_should_interrupt(int signum)
{
    return sig_uncatchable(signum) ||
           thread_signal_deliverable(sig_bit(signum));
}

static void sigchld_disp_refresh_locked(void);

void signal_reset_for_exec(void)
{
    thread_entry_t *t = current_thread;

    pthread_mutex_lock(&sig_lock);
    posix_timer_discard_pending_locked(&sig_state.shared, -1);
    if (t)
        posix_timer_discard_pending_locked(&t->tpending, -1);
    refresh_pending_hint_locked();
    memset(posix_timers, 0, sizeof(posix_timers));
    memset(posix_timer_next_slot, 0, sizeof(posix_timer_next_slot));
    atomic_store_explicit(&posix_timers_need_poll, false, memory_order_release);
    for (int i = 0; i < LINUX_NSIG; i++) {
        /* POSIX: handlers reset to SIG_DFL, except SIG_IGN stays SIG_IGN.
         * Non-timer pending signals and the signal mask survive exec.
         */
        if (sig_state.actions[i].sa_handler != LINUX_SIG_IGN) {
            sig_state.actions[i].sa_handler = LINUX_SIG_DFL;
            sig_state.actions[i].sa_flags = 0;
            sig_state.actions[i].sa_restorer = 0;
            sig_state.actions[i].sa_mask = 0;
        }
    }
    sigchld_disp_refresh_locked();
    signal_sigchld_republish();

    /* Clear saved sigsuspend state (both global and per-thread) */
    sig_state.saved_blocked_valid = false;

    /* Every claimer but this thread is gone after exec. */
    shared_claimed = 0;
    for (int i = 0; i < LINUX_NSIG; i++)
        shared_claim_owner[i] = NULL;
    if (t)
        t->saved_blocked_valid = false;

    /* POSIX disables the alternate signal stack across exec. */
    if (t) {
        t->altstack_sp = 0;
        t->altstack_flags = LINUX_SS_DISABLE;
        t->altstack_size = 0;
        t->on_altstack = false;
    }
    pthread_mutex_unlock(&sig_lock);

    /* Clear any stale pending fault info so it does not leak into the new
     * program's first signal delivery (e.g., if a BRK handler called execve
     * with pending_fault still valid).
     */
    pending_fault.valid = false;
}

static void sigwait_wake(void)
{
    if (atomic_load_explicit(&sigwait_parked, memory_order_seq_cst) > 0)
        wakeup_pipe_signal();
}

/* Every queue site but that of ITIMER_REAL (itimer_real_wake) calls this once
 * the signal is in a pending set and sig_lock is dropped.
 */
static void signal_notify_waiters(int signum)
{
    signalfd_notify(signum);
    sigwait_wake();
}

enum { SIGCHLD_DISP_HANDLER, SIGCHLD_DISP_DFL, SIGCHLD_DISP_IGN };

/* SIGCHLD's action in one word, so a reader never pairs a new disposition with
 * an old autoreap bit: the disposition class in the low bits, and
 * SIGCHLD_ACTION_AUTOREAPS when the action reaps a child at its exit (SIG_IGN
 * or SA_NOCLDWAIT). Written under sig_lock. Relaxed: the writer then
 * republishes under sigchld_pub_lock, which orders this store before the load
 * of whichever publisher runs last. signal_set_state does not; it runs in a
 * fork child before a second thread exists, so the child's own first republish
 * loads it.
 */
#define SIGCHLD_ACTION_DISP_MASK 3
#define SIGCHLD_ACTION_AUTOREAPS 4
static _Atomic int sigchld_action = SIGCHLD_DISP_DFL;

static bool sigaction_autoreaps_sigchld(const linux_sigaction_t *act);

static void sigchld_disp_refresh_locked(void)
{
    const linux_sigaction_t *act = &sig_state.actions[LINUX_SIGCHLD - 1];
    uint64_t handler = act->sa_handler;
    int disp = handler == LINUX_SIG_IGN   ? SIGCHLD_DISP_IGN
               : handler == LINUX_SIG_DFL ? SIGCHLD_DISP_DFL
                                          : SIGCHLD_DISP_HANDLER;
    int autoreaps =
        sigaction_autoreaps_sigchld(act) ? SIGCHLD_ACTION_AUTOREAPS : 0;
    atomic_store_explicit(&sigchld_action, disp | autoreaps,
                          memory_order_relaxed);
}

/* Serializes recompute-and-publish, so the last publisher has seen every action
 * and mask store before it. See the lock order in syscall/internal.h.
 */
static pthread_mutex_t sigchld_pub_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t sigchld_published = UINT64_MAX; /* under sigchld_pub_lock */

/* How many times rt_sigaction has dropped pending SIGCHLD. Written under both
 * sig_lock and sigchld_pub_lock, so either one is enough to read it.
 */
static uint64_t sigchld_drops;

/* sig_ignored (kernel/signal.c) never discards a blocked signal, so a SIGCHLD
 * sent with kill is discarded under SIG_IGN or SIG_DFL only when no thread
 * blocks it.
 */
static bool sigchld_kill_discards(int disp, bool blocked)
{
    return disp != SIGCHLD_DISP_HANDLER && !blocked;
}

/* Caller holds sigchld_pub_lock. */
static void sigchld_publish_locked(void)
{
    /* Bit 0 is for an exit: do_notify_parent drops SIGCHLD under SIG_IGN
     * whatever the mask; under SIG_DFL, prepare_signal keeps it when the target
     * thread blocks it. That target is the thread that forked or, once it
     * exits, the thread that find_new_reaper (kernel/exit.c) makes the child's
     * parent; this reads every thread's mask, so it keeps a SIGCHLD that only
     * another thread blocks, which Linux discards. Bit 1 is for a kill. Bit 2
     * says the exit also reaps the child (do_notify_parent's autoreap).
     */
    int action = atomic_load_explicit(&sigchld_action, memory_order_relaxed);
    int disp = action & SIGCHLD_ACTION_DISP_MASK;
    bool blocked = thread_signal_blocked_any(sig_bit(LINUX_SIGCHLD));
    bool exit_discarded =
        disp == SIGCHLD_DISP_IGN || (disp == SIGCHLD_DISP_DFL && !blocked);
    bool kill_discarded = sigchld_kill_discards(disp, blocked);
    bool autoreaps = action & SIGCHLD_ACTION_AUTOREAPS;
    uint64_t word = sigchld_drops << 3 | (uint64_t) autoreaps << 2 |
                    (uint64_t) kill_discarded << 1 | exit_discarded;
    if (sigchld_published != word && proc_publish_sigchld_state(word))
        sigchld_published = word;
}

void signal_sigchld_republish(void)
{
    pthread_mutex_lock(&sigchld_pub_lock);
    sigchld_publish_locked();
    pthread_mutex_unlock(&sigchld_pub_lock);
}

/* do_sigaction's flush_sigqueue_mask for SIGCHLD, after the new action is
 * stored: count the drop in the same word as the new flags, so a record that an
 * exiting child or a kill sender decided before it is dropped at the drain,
 * then drop what is already pending. Caller holds sig_lock.
 */
static void sigchld_drop_and_republish_locked(void)
{
    pthread_mutex_lock(&sigchld_pub_lock);
    sigchld_drops++;
    sigchld_publish_locked();
    pthread_mutex_unlock(&sigchld_pub_lock);
    sigchld_flush_pending_locked();
}

/* This thread's mask enters the published value only through its SIGCHLD bit,
 * so a mask store that leaves the bit alone cannot flip it.
 */
static void sigchld_mask_changed(uint64_t old_mask, uint64_t new_mask)
{
    if ((old_mask ^ new_mask) & sig_bit(LINUX_SIGCHLD))
        signal_sigchld_republish();
}

static void signal_queued_wake(int signum);

static void queue_process_signal(int signum,
                                 const signal_rt_info_t *info,
                                 bool by_kill)
{
    if (signum < 1 || signum > LINUX_NSIG)
        return;
    pthread_mutex_lock(&sig_lock);
    if (by_kill && signum == LINUX_SIGCHLD &&
        sigchld_kill_discards(
            atomic_load_explicit(&sigchld_action, memory_order_relaxed) &
                SIGCHLD_ACTION_DISP_MASK,
            thread_signal_blocked_any(sig_bit(LINUX_SIGCHLD)))) {
        pthread_mutex_unlock(&sig_lock);
        return;
    }
    signal_enqueue_locked(&sig_state.shared, signum, info);
    /* Publish hint before releasing lock so vCPU hot path sees it. */
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);
    signal_queued_wake(signum);
}

void signal_queue(int signum)
{
    queue_process_signal(signum, NULL, false);
}

void signal_queue_kill(int signum)
{
    queue_process_signal(signum, NULL, true);
}

void signal_queue_sigchld_kept(uint64_t drops)
{
    pthread_mutex_lock(&sig_lock);
    bool current = drops == sigchld_drops;
    if (current) {
        signal_enqueue_locked(&sig_state.shared, LINUX_SIGCHLD, NULL);
        refresh_pending_hint_locked();
    }
    pthread_mutex_unlock(&sig_lock);
    if (current)
        signal_queued_wake(LINUX_SIGCHLD);
}

static void signal_queued_interrupt(int signum)
{
    /* Only force vCPUs out of hv_vcpu_run(), and only force the shim's identity
     * fast path off, if the signal is actually deliverable to at least one
     * thread. SIGKILL/SIGSTOP cannot be blocked and always need interruption.
     * For other signals, check per-thread blocked masks to avoid spurious
     * context switches -- Go, JVM, and Node.js mask signals in worker threads,
     * causing thousands of unnecessary ~1000ns VM exit+re-entry cycles per
     * second if signal emulation interrupts unconditionally.
     *
     * Race: if a thread concurrently unblocks this signal via rt_sigprocmask,
     * the pending signal could be missed here. signal_rt_sigprocmask handles
     * this by re-checking pending signals after unblocking and interrupting the
     * current thread if delivery became possible.
     */
    if (signal_should_interrupt(signum))
        attention_raise();
}

/* Wake what waits for @signum, which the caller has just queued. */
static void signal_queued_wake(int signum)
{
    /* Notify any signalfd instances whose mask includes this signal. This makes
     * the signalfd pipe readable so poll/epoll sees it.
     */
    signal_notify_waiters(signum);
    signal_queued_interrupt(signum);
}

void signal_queue_info(int signum,
                       int32_t si_code,
                       int32_t si_pid,
                       uint32_t si_uid,
                       int32_t si_int,
                       uint64_t si_ptr)
{
    signal_rt_info_t info = {
        .signum = signum,
        .si_code = si_code,
        .si_pid = si_pid,
        .si_uid = si_uid,
        .si_int = si_int,
        .si_ptr = si_ptr,
    };
    queue_process_signal(signum, &info, true);
}

/* Thread-directed queueing (tgkill/tkill/pthread_kill). The signal lands in the
 * target thread's private pending set, so only that thread consumes it and
 * standard signals do not coalesce across threads. The target is resolved and
 * the enqueue performed while holding thread_lock so a concurrent thread exit
 * or slot reuse cannot misroute the signal.
 *
 * Returns true if the target was found. Lock order: sig_lock (4) then
 * thread_lock (5).
 */
static bool signal_queue_thread_common(int64_t tid,
                                       int signum,
                                       const signal_rt_info_t *info)
{
    if (signum < 1 || signum > LINUX_NSIG)
        return false;

    bool found = false;
    uint64_t blocked = 0;
    pthread_mutex_lock(&sig_lock);
    pthread_mutex_lock(thread_get_lock());
    thread_entry_t *t = thread_find_locked(tid);
    if (t) {
        signal_enqueue_locked(&t->tpending, signum, info);
        refresh_pending_hint_locked();
        blocked = thread_blocked_load(t);
        found = true;
    }
    pthread_mutex_unlock(thread_get_lock());
    pthread_mutex_unlock(&sig_lock);

    if (!found)
        return false;

    /* Wake signalfd waiters. Linux backs every signalfd with the one shared
     * sighand wait queue, so a queued signal (directed or not) wakes it and
     * each reader re-evaluates against its own pending: the target thread finds
     * the signal (its private set), a sibling finds nothing and reads EAGAIN.
     * Skipping this for directed signals would leave the target thread's own
     * signalfd wait unwoken -- the standard "block the signal, drain it via
     * signalfd" pattern -- which matters far more than sparing a sibling a
     * spurious wake.
     */
    signal_notify_waiters(signum);

    /* Interrupt only if the signal can actually reach the target: uncatchable
     * signals always, otherwise the target must not block it. A concurrent
     * rt_sigprocmask unblock re-checks pending afterwards.
     */
    if (sig_uncatchable(signum) || !(blocked & sig_bit(signum)))
        attention_raise();
    return true;
}

bool signal_queue_thread(int64_t tid, int signum)
{
    return signal_queue_thread_common(tid, signum, NULL);
}

bool signal_queue_thread_info(int64_t tid,
                              int signum,
                              int32_t si_code,
                              int32_t si_pid,
                              uint32_t si_uid,
                              int32_t si_int,
                              uint64_t si_ptr)
{
    signal_rt_info_t info = {
        .signum = signum,
        .si_code = si_code,
        .si_pid = si_pid,
        .si_uid = si_uid,
        .si_int = si_int,
        .si_ptr = si_ptr,
    };
    return signal_queue_thread_common(tid, signum, &info);
}

void signal_set_fault_info(int si_code, uint64_t addr, uint64_t esr)
{
    pending_fault.valid = true;
    pending_fault.si_code = si_code;
    pending_fault.addr = addr;
    pending_fault.esr = esr;
}

int signal_pending(void)
{
    /* Fast path: check atomic hint to avoid locking on the hot path. If the
     * hint says nothing is pending, skip the lock entirely. The hint can have
     * false positives (stale pending bit after mask change) but never false
     * negatives (signal_queue always sets it before unlock).
     */
    uint64_t hint =
        atomic_load_explicit(&sig_pending_hint, memory_order_acquire);
    uint64_t blocked =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    if ((hint & ~blocked) == 0)
        return 0;

    /* Slow path: confirm under lock. Deliverable = this thread's private set
     * (thread-directed) plus the shared set (process-directed), minus blocked.
     */
    pthread_mutex_lock(&sig_lock);
    blocked = atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    int result = (self_pending_locked() & ~blocked) != 0;
    pthread_mutex_unlock(&sig_lock);
    return result;
}

bool signal_attention_needed(void)
{
    /* Cheap atomic load on the sig-pending hint first; if a signal is queued
     * and deliverable to at least one active thread, the shim should drop to
     * the slow path even before we touch the itimer state. A pending signal
     * blocked by every active thread is not useful slow-path work and should
     * not keep identity syscalls out of the fast path indefinitely.
     */
    uint64_t hint =
        atomic_load_explicit(&sig_pending_hint, memory_order_acquire);
    if (hint != 0 && thread_signal_deliverable(hint))
        return true;

    /* signal_check_timer needs an HVC #5 epilogue to see expired timers or
     * retry POSIX notifications waiting for queue space. ITIMER_REAL does not
     * while its thread runs, so a guest that keeps an alarm() as a watchdog
     * keeps the fast paths.
     */
    if (itimer_real_needs_poll() ||
        atomic_load_explicit(&guest_itimer_virt.active, memory_order_acquire) ||
        atomic_load_explicit(&guest_itimer_prof.active, memory_order_acquire) ||
        atomic_load_explicit(&posix_timers_need_poll, memory_order_acquire))
        return true;
    return false;
}

bool signal_pending_interruption(bool *restart_out)
{
    /* Same lock-free fast path as signal_pending(): the fd waits ask this
     * before every host wait.
     */
    uint64_t hint =
        atomic_load_explicit(&sig_pending_hint, memory_order_acquire);
    uint64_t hint_blocked =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    if ((hint & ~hint_blocked) == 0) {
        if (restart_out)
            *restart_out = false;
        return false;
    }

    pthread_mutex_lock(&sig_lock);
    uint64_t blocked =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    uint64_t deliverable = self_pending_locked() & ~blocked;
    if (deliverable == 0) {
        pthread_mutex_unlock(&sig_lock);
        if (restart_out)
            *restart_out = false;
        return false;
    }

    /* Ignored/default-ignore signals are discarded by signal_deliver and must
     * not interrupt waits. Any guest-visible delivery must escape the wait so
     * the syscall epilogue can run the handler/default action; restart_out only
     * tells FUSE whether all visible handlers are SA_RESTART.
     */
    bool any_interrupt = false;
    bool all_restart = true;
    uint64_t bits = deliverable;
    while (bits) {
        int idx = bit_ctz64(bits);
        bits &= bits - 1;
        if (!RANGE_CHECK(idx, 0, LINUX_NSIG)) {
            any_interrupt = true;
            all_restart = false;
            break;
        }
        linux_sigaction_t *act = &sig_state.actions[idx];
        if (act->sa_handler == LINUX_SIG_IGN) {
            continue;
        } else if (act->sa_handler == LINUX_SIG_DFL) {
            /* Mirror signal_deliver's SIG_DFL switch: IGN, CONT, and STOP are
             * all discarded with no guest-visible effect on elfuse (STOP/CONT
             * are not meaningful here), so they cannot legitimately interrupt a
             * wait.
             */
            sig_disposition_t disp = signal_default_disposition(idx + 1);
            if (disp == SIG_DISP_IGN || disp == SIG_DISP_CONT ||
                disp == SIG_DISP_STOP)
                continue;
            any_interrupt = true;
            all_restart = false;
        } else {
            any_interrupt = true;
            if ((act->sa_flags & LINUX_SA_RESTART) == 0)
                all_restart = false;
        }
    }

    pthread_mutex_unlock(&sig_lock);
    if (restart_out)
        *restart_out = any_interrupt && all_restart;
    return any_interrupt;
}

bool signal_pending_fatal(void)
{
    bool fatal = false;
    pthread_mutex_lock(&sig_lock);
    uint64_t bits =
        self_pending_locked() &
        ~atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    for (; bits && !fatal; bits &= bits - 1) {
        int idx = bit_ctz64(bits);
        sig_disposition_t disp = signal_default_disposition(idx + 1);
        fatal = sig_state.actions[idx].sa_handler == LINUX_SIG_DFL &&
                (disp == SIG_DISP_TERM || disp == SIG_DISP_CORE);
    }
    pthread_mutex_unlock(&sig_lock);
    return fatal;
}

void signal_get_state(signal_state_snapshot_t *state)
{
    /* Populate IPC-serializable fields from per-thread state under the lock to
     * avoid data races with concurrent sigaction calls. This ensures fork
     * children inherit the parent thread's blocked mask and altstack (POSIX:
     * fork preserves signal mask).
     */
    if (!state)
        return;

    /* Zero outside the lock: the only bytes this contributes are the struct
     * padding the field-by-field fill below cannot reach, and the snapshot goes
     * to a socket, so uninitialized padding would be written to the child.
     * state is the caller's local, so nothing else can see it yet.
     */
    memset(state, 0, sizeof(*state));

    pthread_mutex_lock(&sig_lock);
    uint64_t self_blocked =
        atomic_load_explicit(&sig_state.blocked, memory_order_relaxed);
    if (current_thread) {
        self_blocked = thread_blocked_load(current_thread);
        atomic_store_explicit(&sig_state.blocked, self_blocked,
                              memory_order_relaxed);
        sig_state.altstack.ss_sp = current_thread->altstack_sp;
        sig_state.altstack.ss_flags = current_thread->altstack_flags;
        sig_state.altstack._pad = 0;
        sig_state.altstack.ss_size = current_thread->altstack_size;
        sig_state.on_altstack = current_thread->on_altstack;
    }
    memcpy(state->actions, sig_state.actions, sizeof(state->actions));
    state->shared.pending = pending_load(&sig_state.shared.pending);
    memcpy(state->shared.std_info_valid, sig_state.shared.std_info_valid,
           sizeof(state->shared.std_info_valid));
    memcpy(state->shared.std_info, sig_state.shared.std_info,
           sizeof(state->shared.std_info));
    memcpy(state->shared.rt_queue, sig_state.shared.rt_queue,
           sizeof(state->shared.rt_queue));
    memcpy(state->shared.rt_head, sig_state.shared.rt_head,
           sizeof(state->shared.rt_head));
    memcpy(state->shared.rt_info, sig_state.shared.rt_info,
           sizeof(state->shared.rt_info));
    state->blocked = self_blocked;
    state->saved_blocked = sig_state.saved_blocked;
    state->saved_blocked_valid = sig_state.saved_blocked_valid;
    state->altstack = sig_state.altstack;
    state->on_altstack = sig_state.on_altstack;
    pthread_mutex_unlock(&sig_lock);
}

static bool sigaction_autoreaps_sigchld(const linux_sigaction_t *act)
{
    return act->sa_handler == LINUX_SIG_IGN ||
           (act->sa_flags & LINUX_SA_NOCLDWAIT) != 0;
}

bool signal_sigchld_autoreap(void)
{
    bool result;
    pthread_mutex_lock(&sig_lock);
    const linux_sigaction_t *act = &sig_state.actions[LINUX_SIGCHLD - 1];
    result = sigaction_autoreaps_sigchld(act);
    pthread_mutex_unlock(&sig_lock);
    return result;
}

bool signal_refresh_identity_cache(void)
{
    int64_t pid = proc_get_pid(), ppid = proc_get_ppid();
    guest_t *g = attention_writer_enter();
    if (g)
        shim_globals_publish_pid(g, pid, ppid);
    attention_writer_leave();
    static _Atomic bool identity_logged;
    if (!g)
        attention_skipped(&identity_logged, "identity");
    return g != NULL;
}

void signal_set_state(const signal_state_snapshot_t *state)
{
    if (!state)
        return;
    pthread_mutex_lock(&sig_lock);
    memcpy(sig_state.actions, state->actions, sizeof(sig_state.actions));
    sigchld_disp_refresh_locked();
    atomic_store_explicit(&sig_state.shared.pending, state->shared.pending,
                          memory_order_relaxed);
    memcpy(sig_state.shared.std_info_valid, state->shared.std_info_valid,
           sizeof(sig_state.shared.std_info_valid));
    memcpy(sig_state.shared.std_info, state->shared.std_info,
           sizeof(sig_state.shared.std_info));
    memcpy(sig_state.shared.rt_queue, state->shared.rt_queue,
           sizeof(sig_state.shared.rt_queue));
    memcpy(sig_state.shared.rt_head, state->shared.rt_head,
           sizeof(sig_state.shared.rt_head));
    memcpy(sig_state.shared.rt_info, state->shared.rt_info,
           sizeof(sig_state.shared.rt_info));
    atomic_store_explicit(&sig_state.blocked, state->blocked,
                          memory_order_relaxed);
    sig_state.saved_blocked = state->saved_blocked;
    sig_state.saved_blocked_valid = state->saved_blocked_valid;
    shared_claimed = 0;
    for (int i = 0; i < LINUX_NSIG; i++)
        shared_claim_owner[i] = NULL;
    sig_state.altstack = state->altstack;
    sig_state.on_altstack = state->on_altstack;

    /* Restore per-thread state from deserialized signal state (fork child).
     * POSIX: fork preserves blocked mask, altstack, and on_altstack.
     */
    if (current_thread) {
        thread_blocked_store(current_thread, state->blocked);
        current_thread->altstack_sp = state->altstack.ss_sp;
        current_thread->altstack_flags = state->altstack.ss_flags;
        current_thread->altstack_size = state->altstack.ss_size;
        current_thread->on_altstack = state->on_altstack;
    }
    pthread_mutex_unlock(&sig_lock);
}

uint64_t signal_shared_pending_load(void)
{
    return pending_load(&sig_state.shared.pending);
}

uint64_t signal_blocked_load(void)
{
    return atomic_load_explicit(thread_blocked_ptr(), memory_order_relaxed);
}

size_t signal_peek_signalfd(uint64_t mask,
                            signal_rt_info_t *out,
                            uint8_t *src,
                            size_t max)
{
    size_t total = 0;

    /* Per-set RT read cursor so a peek does not re-report the same queued
     * instance.
     */
    int rt_offset[RT_SIGNAL_COUNT];

    /* signalfd observes the reading thread's private (thread-directed) set and
     * the shared (process-directed) set, in Linux dequeue order: task->pending
     * is drained before shared_pending. Iterate sets outer, signums inner so
     * every private signal precedes every shared one. Consumption is a separate
     * step (signal_take_signalfd_exact), so this only reads.
     */
    signal_pending_t *sets[2];
    size_t nsets = 0;
    if (current_thread)
        sets[nsets++] = &current_thread->tpending;
    sets[nsets++] = &sig_state.shared;

    pthread_mutex_lock(&sig_lock);
    for (size_t s = 0; s < nsets && total < max; s++) {
        signal_pending_t *sp = sets[s];
        memset(rt_offset, 0, sizeof(rt_offset));

        /* signum runs 1..LINUX_NSIG inclusive (64 is the highest valid RT
         * signal on aarch64 Linux). Bare-musl applications can target SIGRTMAX
         * directly, so the inclusive bound matters even though glibc reserves
         * the top of the RT range for itself.
         */
        for (int signum = 1; signum <= LINUX_NSIG && total < max; signum++) {
            uint64_t bit = BIT64(signum - 1);
            uint64_t avail = sp == &sig_state.shared
                                 ? shared_visible_locked()
                                 : pending_load(&sp->pending);
            if (!(mask & bit) || !(avail & bit))
                continue;

            if (signum >= LINUX_SIGRTMIN) {
                int idx = signum - LINUX_SIGRTMIN;
                while (rt_offset[idx] < sp->rt_queue[idx] && total < max) {
                    int head = sp->rt_head[idx];
                    int slot = (head + rt_offset[idx]) % RT_SIGQUEUE_MAX;
                    if (out)
                        out[total] = sp->rt_info[idx][slot];
                    if (src)
                        src[total] = (uint8_t) s;
                    rt_offset[idx]++;
                    total++;
                }
            } else {
                if (out)
                    out[total] = signal_standard_peek_locked(sp, signum);
                if (src)
                    src[total] = (uint8_t) s;
                total++;
            }
        }
    }
    pthread_mutex_unlock(&sig_lock);

    return total;
}

uint64_t signal_signalfd_pending_mask(void)
{
    pthread_mutex_lock(&sig_lock);
    uint64_t m = self_pending_locked();
    pthread_mutex_unlock(&sig_lock);
    return m;
}

void signal_refresh_pending_hint(void)
{
    pthread_mutex_lock(&sig_lock);
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);
}

size_t signal_take_signalfd_exact(const signal_rt_info_t *expected,
                                  const uint8_t *src,
                                  size_t max)
{
    size_t total = 0;

    signal_pending_t *sets[2];
    size_t nsets = 0;
    if (current_thread)
        sets[nsets++] = &current_thread->tpending;
    sets[nsets++] = &sig_state.shared;

    pthread_mutex_lock(&sig_lock);
    for (; total < max; total++) {
        int signum = expected[total].signum;
        if (signum <= 0 || signum > LINUX_NSIG)
            break;

        /* Consume from the exact set this entry was peeked from. A same-valued
         * instance in the other set must not be substituted -- that would drop
         * a signal the reader never returned.
         */
        size_t s = src[total];
        if (s >= nsets)
            break;
        signal_pending_t *sp = sets[s];
        uint64_t bit = sig_bit(signum);
        if (!(pending_load(&sp->pending) & bit))
            break;

        const signal_rt_info_t *want = &expected[total];
        if (signum >= LINUX_SIGRTMIN) {
            int idx = signum - LINUX_SIGRTMIN;
            if (sp->rt_queue[idx] <= 0)
                break;
            const signal_rt_info_t *head = &sp->rt_info[idx][sp->rt_head[idx]];

            /* Compare field by field. The gap between si_int and si_ptr is a
             * named _pad member rather than compiler padding, so its bytes are
             * defined, but it carries no meaning and memcmp would weigh it the
             * same as a payload field.
             */
            if (head->signum != want->signum ||
                head->si_code != want->si_code ||
                head->si_pid != want->si_pid || head->si_uid != want->si_uid ||
                head->si_int != want->si_int || head->si_ptr != want->si_ptr)
                break;
            signal_rt_dequeue_locked(sp, signum, NULL);
        } else {
            signal_rt_info_t current = signal_standard_peek_locked(sp, signum);
            if (current.signum != want->signum ||
                current.si_code != want->si_code ||
                current.si_pid != want->si_pid ||
                current.si_uid != want->si_uid ||
                current.si_int != want->si_int ||
                current.si_ptr != want->si_ptr)
                break;
            posix_timer_dequeued_locked(&current);
            sp->std_info_valid[signum - 1] = false;
            pending_clear(&sp->pending, bit);
        }
        if (sp == &sig_state.shared)
            shared_claim_release_locked(signum);
    }
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);

    return total;
}

uint64_t signal_save_blocked(void)
{
    pthread_mutex_lock(&sig_lock);
    uint64_t saved =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_relaxed);
    pthread_mutex_unlock(&sig_lock);
    return saved;
}

void signal_set_blocked(uint64_t mask)
{
    uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);
    pthread_mutex_lock(&sig_lock);
    uint64_t old_mask =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_relaxed);
    atomic_store_explicit(thread_blocked_ptr(), mask & ~unmaskable,
                          memory_order_release);
    sigchld_mask_changed(old_mask, mask & ~unmaskable);
    pthread_mutex_unlock(&sig_lock);
}

void signal_restore_blocked(uint64_t saved)
{
    uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);
    pthread_mutex_lock(&sig_lock);
    uint64_t old_mask =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_relaxed);
    atomic_store_explicit(thread_blocked_ptr(), saved & ~unmaskable,
                          memory_order_release);
    sigchld_mask_changed(old_mask, saved & ~unmaskable);
    pthread_mutex_unlock(&sig_lock);
}

void signal_defer_restore_blocked(uint64_t saved)
{
    uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);
    pthread_mutex_lock(&sig_lock);
    *thread_saved_blocked_ptr() = saved & ~unmaskable;
    *thread_saved_valid_ptr() = true;
    pthread_mutex_unlock(&sig_lock);
}

void signal_restore_saved_blocked(void)
{
    /* Every syscall epilogue calls this, so skip sig_lock when nothing was
     * left. Only the owning thread writes its saved_blocked_valid, which makes
     * the unlocked read its own.
     */
    bool *valid = thread_saved_valid_ptr();
    if (!*valid)
        return;

    pthread_mutex_lock(&sig_lock);
    if (*valid) {
        uint64_t old_mask =
            atomic_load_explicit(thread_blocked_ptr(), memory_order_relaxed);
        atomic_store_explicit(thread_blocked_ptr(), *thread_saved_blocked_ptr(),
                              memory_order_release);
        sigchld_mask_changed(old_mask, *thread_saved_blocked_ptr());
        *valid = false;
    }
    pthread_mutex_unlock(&sig_lock);
}

void signal_release_claims(struct thread_entry *t)
{
    if (!t)
        return;

    bool released = false;
    pthread_mutex_lock(&sig_lock);
    for (uint64_t c = shared_claimed; c; c &= c - 1) {
        int idx = bit_ctz64(c);
        if (shared_claim_owner[idx] == t) {
            shared_claim_release_locked(idx + 1);
            released = true;
        }
    }
    pthread_mutex_unlock(&sig_lock);

    /* A released signal is visible to the other threads again; wake the ones
     * parked in a wait so they look.
     */
    if (released)
        attention_raise();
}

/* Guest ITIMER_REAL API. */

/* Get monotonic time as timeval. Uses CLOCK_MONOTONIC to avoid NTP drift;
 * wall-clock adjustments must not affect timer expiry calculations.
 */
static struct timeval monotonic_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (struct timeval) {.tv_sec = ts.tv_sec,
                             .tv_usec = (int) (ts.tv_nsec / 1000)};
}

/* Helper: compare timevals. Returns <0, 0, >0. */
static int timeval_cmp(const struct timeval *a, const struct timeval *b)
{
    if (a->tv_sec != b->tv_sec)
        return (a->tv_sec < b->tv_sec) ? -1 : 1;
    if (a->tv_usec != b->tv_usec)
        return (a->tv_usec < b->tv_usec) ? -1 : 1;
    return 0;
}

/* Helper: add two timevals with overflow saturation. Uses pre-check to avoid
 * signed overflow UB.
 */
static struct timeval timeval_add(const struct timeval *a,
                                  const struct timeval *b)
{
    /* Pre-check for overflow (avoid UB from signed addition) */
    if (a->tv_sec > 0 && b->tv_sec > 0 &&
        a->tv_sec > __LONG_MAX__ - b->tv_sec) {
        return (struct timeval) {.tv_sec = __LONG_MAX__, .tv_usec = 999999};
    }
    struct timeval r = {
        .tv_sec = a->tv_sec + b->tv_sec,
        .tv_usec = a->tv_usec + b->tv_usec,
    };
    if (r.tv_usec >= 1000000) {
        if (r.tv_sec == __LONG_MAX__) {
            r.tv_usec = 999999; /* Saturate */
        } else {
            r.tv_sec += 1;
            r.tv_usec -= 1000000;
        }
    }
    return r;
}

/* Helper: subtract b from a (a must be >= b). Clamps to zero if a < b to avoid
 * negative results.
 */
static struct timeval timeval_sub(const struct timeval *a,
                                  const struct timeval *b)
{
    struct timeval r = {
        .tv_sec = a->tv_sec - b->tv_sec,
        .tv_usec = a->tv_usec - b->tv_usec,
    };
    if (r.tv_usec < 0) {
        r.tv_sec -= 1;
        r.tv_usec += 1000000;
    }
    /* Clamp underflow to zero */
    if (r.tv_sec < 0) {
        r.tv_sec = 0;
        r.tv_usec = 0;
    }
    return r;
}

/* Start the next period of a periodic ITIMER_REAL whose SIGALRM was dequeued:
 * the first multiple of the interval that is still to come, as hrtimer_forward
 * does, so the periods missed meanwhile are dropped and the phase is kept.
 */
static void itimer_real_rearm_locked(void)
{
    struct timeval now = monotonic_now();
    struct timeval late = timeval_sub(&now, &guest_itimer.expiry);
    int64_t late_ns = timespec_to_ns_sat(late.tv_sec, late.tv_usec * 1000);
    int64_t interval_ns = timespec_to_ns_sat(
        guest_itimer.interval.tv_sec, guest_itimer.interval.tv_usec * 1000);
    int64_t step_ns;
    if (__builtin_mul_overflow(late_ns / interval_ns + 1, interval_ns,
                               &step_ns))
        step_ns = INT64_MAX;
    struct timeval step = {
        .tv_sec = (time_t) (step_ns / NSEC_PER_SEC),
        .tv_usec = (suseconds_t) (step_ns % NSEC_PER_SEC / 1000),
    };
    guest_itimer.expiry = timeval_add(&guest_itimer.expiry, &step);
    guest_itimer_fired = false;
    pthread_cond_signal(&guest_itimer_cond);
}

/* Queue SIGALRM when ITIMER_REAL has expired. The timer changes state and the
 * signal becomes pending under one hold of sig_lock, so a guest that disarms
 * the timer gets no SIGALRM after that call returns, and one that reads the
 * timer as expired finds the signal pending. Every signalfd is ready by then
 * too, so itimer_real_settle has nothing to wait for when this ran on another
 * thread.
 *
 * Returns whether it queued one; the caller drops sig_lock and calls
 * itimer_real_wake then.
 */
static bool itimer_real_expire_locked(const struct timeval *now)
{
    if (!atomic_load_explicit(&guest_itimer.active, memory_order_relaxed) ||
        guest_itimer_fired || timeval_cmp(now, &guest_itimer.expiry) < 0)
        return false;

    /* Linux sends it as SEND_SIG_PRIV: from the kernel, with no sender. */
    const signal_rt_info_t info = {
        .signum = LINUX_SIGALRM,
        .si_code = LINUX_SI_KERNEL,
    };
    signal_enqueue_locked(&sig_state.shared, LINUX_SIGALRM, &info);
    refresh_pending_hint_locked();
    signalfd_notify(LINUX_SIGALRM);

    /* Last, because itimer_real_settle reads active without sig_lock. */
    if (guest_itimer.interval.tv_sec != 0 || guest_itimer.interval.tv_usec != 0)
        guest_itimer_fired = true;
    else
        atomic_store_explicit(&guest_itimer.active, 0, memory_order_release);
    return true;
}

/* signal_queued_wake for a SIGALRM of itimer_real_expire_locked, which has
 * notified every signalfd already.
 */
static void itimer_real_wake(void)
{
    sigwait_wake();
    signal_queued_interrupt(LINUX_SIGALRM);
}

/* The longest itimer_real_main sleeps before it looks at the clock again. The
 * expiry is on CLOCK_MONOTONIC, which counts the time the Mac is asleep, and
 * the host's timed wait does not. So a SIGALRM that came due during such a
 * sleep is late by at most this once the Mac is awake.
 */
#define ITIMER_REAL_MAX_WAIT_S 1

/* Sleeps until ITIMER_REAL expires and queues SIGALRM then, which kicks a vCPU
 * out of a loop with no syscalls and wakes a thread parked in any host wait. It
 * runs for the rest of the process, like the preemption thread in proc.c, and
 * is safe at teardown for the same reason: attention_raise leaves the shim page
 * alone once the guest is cleared.
 */
static void *itimer_real_main(void *arg)
{
    (void) arg;
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    pthread_mutex_lock(&sig_lock);
    if (atomic_load_explicit(&itimer_real_running, memory_order_relaxed)) {
        pthread_mutex_unlock(&sig_lock);
        return NULL;
    }
    atomic_store_explicit(&itimer_real_running, true, memory_order_release);
    for (;;) {
        if (!atomic_load_explicit(&guest_itimer.active, memory_order_relaxed) ||
            guest_itimer_fired) {
            pthread_cond_wait(&guest_itimer_cond, &sig_lock);
            continue;
        }

        struct timeval now = monotonic_now();
        if (itimer_real_expire_locked(&now)) {
            pthread_mutex_unlock(&sig_lock);
            itimer_real_wake();
            pthread_mutex_lock(&sig_lock);
            continue;
        }

        struct timeval left = timeval_sub(&guest_itimer.expiry, &now);
        struct timespec rel = {
            .tv_sec = left.tv_sec,
            .tv_nsec = (long) left.tv_usec * 1000,
        };
        if (rel.tv_sec >= ITIMER_REAL_MAX_WAIT_S)
            rel = (struct timespec) {.tv_sec = ITIMER_REAL_MAX_WAIT_S};
        pthread_cond_timedwait_relative_np(&guest_itimer_cond, &sig_lock, &rel);
    }
    return NULL;
}

/* Whether the timer thread was created. Under sig_lock. */
static bool itimer_real_started;

/* Tell the thread that the timer was armed.
 *
 * Returns true when there is no thread yet; the caller then drops sig_lock and
 * calls itimer_real_start. Callers that overlap each do so, because the start
 * that one of them could leave it to may fail; itimer_real_main lets one thread
 * stay.
 */
static bool itimer_real_armed_locked(void)
{
    pthread_cond_signal(&guest_itimer_cond);
    return !itimer_real_started;
}

/* ELFUSE_ITIMER_THREAD_FAULT=N, a test-only knob, fails the first N starts of
 * the timer thread, each after 1 ms, so that another thread can arm the timer
 * meanwhile. The test-itimer-no-thread lane drives it.
 */
static bool itimer_real_start_fault(void)
{
    static _Atomic long starts;
    const char *fault = getenv("ELFUSE_ITIMER_THREAD_FAULT");
    if (!fault || atomic_fetch_add_explicit(&starts, 1, memory_order_relaxed) >=
                      strtol(fault, NULL, 10))
        return false;
    usleep(1000);
    return true;
}

/* Start the timer thread. When that fails, the next setitimer that arms the
 * timer tries again, as the host may only be short of threads or memory for a
 * moment. Until then the timer is checked after each syscall and in the waits,
 * which is all setitimer can offer, as it has no error for this. Only the first
 * failure is logged.
 */
static void itimer_real_start(void)
{
    static bool logged;
    pthread_t t;
    int err = itimer_real_start_fault()
                  ? EAGAIN
                  : pthread_create(&t, NULL, itimer_real_main, NULL);
    if (err == 0)
        pthread_detach(t);

    pthread_mutex_lock(&sig_lock);
    if (err == 0)
        itimer_real_started = true;
    bool log = err != 0 && !logged;
    logged |= log;
    pthread_mutex_unlock(&sig_lock);
    if (log)
        log_error("signal: cannot start the ITIMER_REAL thread: %s",
                  strerror(err));
}

void signal_set_itimer(const struct timeval *value,
                       const struct timeval *interval,
                       struct timeval *old_value,
                       struct timeval *old_interval)
{
    pthread_mutex_lock(&sig_lock);
    struct timeval now = monotonic_now();

    /* An expiry that has passed sends its SIGALRM even when this call replaces
     * or disarms the timer before anything else has looked at it.
     */
    bool expired = itimer_real_expire_locked(&now);

    /* Return old timer state */
    if (old_interval)
        *old_interval = guest_itimer.interval;
    if (old_value) {
        if (atomic_load_explicit(&guest_itimer.active, memory_order_relaxed) &&
            timeval_cmp(&guest_itimer.expiry, &now) > 0) {
            *old_value = timeval_sub(&guest_itimer.expiry, &now);
        } else {
            old_value->tv_sec = 0;
            old_value->tv_usec = 0;
        }
    }

    /* Set new timer (value may be NULL when caller only queries old state) */
    if (!value) {
        pthread_mutex_unlock(&sig_lock);
        if (expired)
            itimer_real_wake();
        return;
    }
    bool arm = (value->tv_sec != 0 || value->tv_usec != 0);
    bool start_thread = false;
    guest_itimer_fired = false;
    if (!arm) {
        /* Disarm */
        atomic_store_explicit(&guest_itimer.active, 0, memory_order_release);
    } else {
        /* Publish expiry and interval BEFORE the release-store of active.
         * signal_check_timer and signal_attention_needed ACQUIRE-load active
         * without holding sig_lock; if active is published before its
         * associated fields, a consumer can observe active=1 with stale
         * expiry/interval and decide an early or late SIGALRM. Matches the
         * field order in signal_set_itimer_virt.
         */
        guest_itimer.expiry = timeval_add(&now, value);
        guest_itimer.interval = interval ? *interval : (struct timeval) {0, 0};
        atomic_store_explicit(&guest_itimer.active, 1, memory_order_release);
        start_thread = itimer_real_armed_locked();
    }
    pthread_mutex_unlock(&sig_lock);

    if (expired)
        itimer_real_wake();
    if (start_thread)
        itimer_real_start();

    /* Until the thread runs, the shim's identity fast path has to drop to the
     * slow path so signal_check_timer can see the expiry. Nothing clears that
     * explicitly: signal_attention_needed returns false at an HVC epilogue
     * recompute once the thread runs or the timer is off.
     */
    if (itimer_real_needs_poll())
        attention_raise();
}

void signal_get_itimer(struct timeval *value, struct timeval *interval)
{
    pthread_mutex_lock(&sig_lock);
    struct timeval now = monotonic_now();
    bool expired = itimer_real_expire_locked(&now);
    if (interval)
        *interval = guest_itimer.interval;
    if (value) {
        if (atomic_load_explicit(&guest_itimer.active, memory_order_relaxed)) {
            if (timeval_cmp(&guest_itimer.expiry, &now) > 0) {
                *value = timeval_sub(&guest_itimer.expiry, &now);
            } else {
                value->tv_sec = 0;
                value->tv_usec = 0;
            }
        } else {
            value->tv_sec = 0;
            value->tv_usec = 0;
        }
    }
    pthread_mutex_unlock(&sig_lock);
    if (expired)
        itimer_real_wake();
}

static int64_t posix_timer_now(clockid_t clockid)
{
    struct timespec now;
    clock_gettime(clockid, &now);
    return timespec_to_ns_sat(now.tv_sec, now.tv_nsec);
}

static void posix_timer_refresh_poll_hint_locked(void)
{
    bool needs_poll = false;
    for (int i = 0; i < POSIX_TIMER_MAX; i++) {
        const guest_posix_timer_t *timer = &posix_timers[i];
        needs_poll |=
            timer->used && timer->signum &&
            (timer->expiry_ns || timer->notification == POSIX_TIMER_WAITING);
    }
    atomic_store_explicit(&posix_timers_need_poll, needs_poll,
                          memory_order_release);
}

/* Count expired periods, then disarm or advance past now. */
static uint64_t posix_timer_advance_locked(guest_posix_timer_t *timer)
{
    if (!timer->used || !timer->expiry_ns)
        return 0;
    int64_t now = posix_timer_now(timer->host_clock);
    if (now < timer->expiry_ns)
        return 0;
    if (!timer->interval_ns) {
        timer->expiry_ns = 0;
        return 1;
    }

    int64_t elapsed = now - timer->expiry_ns;
    uint64_t count = 1 + (uint64_t) (elapsed / timer->interval_ns);
    int64_t step = timer->interval_ns - elapsed % timer->interval_ns;
    if (__builtin_add_overflow(now, step, &timer->expiry_ns))
        timer->expiry_ns = INT64_MAX;
    return count;
}

static void posix_timer_value_locked(guest_posix_timer_t *timer,
                                     linux_itimerspec_t *value)
{
    /* Silent timers have no delivery work, so advance them only on query. */
    if (!timer->signum)
        posix_timer_advance_locked(timer);
    int64_t now = posix_timer_now(timer->host_clock);
    int64_t remaining = timer->expiry_ns > now ? timer->expiry_ns - now : 0;
    *value = (linux_itimerspec_t) {
        .it_interval_sec = timer->interval_ns / NSEC_PER_SEC,
        .it_interval_nsec = timer->interval_ns % NSEC_PER_SEC,
        .it_value_sec = remaining / NSEC_PER_SEC,
        .it_value_nsec = remaining % NSEC_PER_SEC,
    };
}

/* signalfd peeks before consuming, so its queued copy needs current overruns.
 */
static void posix_timer_update_pending_locked(const guest_posix_timer_t *timer)
{
    signal_pending_t *shared = &sig_state.shared;
    if (timer->signum < LINUX_SIGRTMIN) {
        signal_rt_info_t *info = &shared->std_info[timer->signum - 1];
        if (info->si_code == LINUX_SI_TIMER && info->si_pid == timer->id)
            info->si_uid = (uint32_t) timer->overruns;
        return;
    }

    int idx = timer->signum - LINUX_SIGRTMIN;
    for (int n = 0; n < shared->rt_queue[idx]; n++) {
        int slot = (shared->rt_head[idx] + n) % RT_SIGQUEUE_MAX;
        signal_rt_info_t *info = &shared->rt_info[idx][slot];
        if (info->si_code == LINUX_SI_TIMER && info->si_pid == timer->id)
            info->si_uid = (uint32_t) timer->overruns;
    }
}

static bool posix_timer_enqueue_waiting_locked(int signum)
{
    bool queued = false;
    int start = posix_timer_next_slot[signum - 1];

    /* Resume after the last queued timer so fast periodic timers cannot keep
     * taking queue space from another timer on the same signal.
     */
    for (int offset = 0; offset < POSIX_TIMER_MAX; offset++) {
        int i = (start + offset) % POSIX_TIMER_MAX;
        guest_posix_timer_t *timer = &posix_timers[i];
        if (!timer->used || timer->signum != signum ||
            timer->notification != POSIX_TIMER_WAITING)
            continue;

        /* Each timer retains its notification until the shared queue has room,
         * including when another timer holds the same standard signal.
         */
        if (signum < LINUX_SIGRTMIN &&
            (pending_load(&sig_state.shared.pending) & sig_bit(signum)))
            break;
        if (signum >= LINUX_SIGRTMIN &&
            sig_state.shared.rt_queue[signum - LINUX_SIGRTMIN] >=
                RT_SIGQUEUE_MAX)
            break;
        signal_rt_info_t info = {
            .signum = timer->signum,
            .si_code = LINUX_SI_TIMER,
            .si_pid = timer->id,
            .si_uid = (uint32_t) timer->overruns,
            .si_int = (int32_t) timer->value,
            .si_ptr = timer->value,
        };
        signal_enqueue_locked(&sig_state.shared, timer->signum, &info);
        timer->notification = POSIX_TIMER_QUEUED;
        posix_timer_next_slot[signum - 1] = (i + 1) % POSIX_TIMER_MAX;
        queued = true;
    }
    return queued;
}

static void posix_timer_check(void)
{
    if (!atomic_load_explicit(&posix_timers_need_poll, memory_order_acquire))
        return;
    uint64_t waiting = 0, notify = 0;
    pthread_mutex_lock(&sig_lock);
    for (int i = 0; i < POSIX_TIMER_MAX; i++) {
        guest_posix_timer_t *timer = &posix_timers[i];
        if (!timer->used || !timer->signum)
            continue;
        uint64_t count = posix_timer_advance_locked(timer);
        if (count) {
            uint64_t missed = count;
            if (timer->notification == POSIX_TIMER_NONE) {
                timer->notification = POSIX_TIMER_WAITING;
                missed--;
            }
            timer->overruns = missed > (uint64_t) (INT32_MAX - timer->overruns)
                                  ? INT32_MAX
                                  : timer->overruns + (int) missed;
        }
        if (timer->notification == POSIX_TIMER_QUEUED)
            posix_timer_update_pending_locked(timer);
        else if (timer->notification == POSIX_TIMER_WAITING)
            waiting |= sig_bit(timer->signum);
    }
    for (uint64_t pending = waiting; pending; pending &= pending - 1) {
        int signum = bit_ctz64(pending) + 1;
        if (posix_timer_enqueue_waiting_locked(signum))
            notify |= sig_bit(signum);
    }
    posix_timer_refresh_poll_hint_locked();
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);
    for (uint64_t pending = notify; pending; pending &= pending - 1)
        signal_notify_waiters(bit_ctz64(pending) + 1);
    if (notify)
        attention_raise();
}

int signal_posix_timer_create(int clockid,
                              int notify,
                              int signum,
                              uint64_t value,
                              bool default_event)
{
    if (clockid != LINUX_CLOCK_REALTIME && clockid != LINUX_CLOCK_MONOTONIC &&
        clockid != LINUX_CLOCK_BOOTTIME)
        return -LINUX_EINVAL;
    if (notify == LINUX_SIGEV_THREAD_ID)
        return -LINUX_ENOSYS;
    if (notify != LINUX_SIGEV_SIGNAL && notify != LINUX_SIGEV_NONE)
        return -LINUX_EINVAL;
    if (notify == LINUX_SIGEV_SIGNAL && !RANGE_CHECK(signum, 1, LINUX_NSIG))
        return -LINUX_EINVAL;
    int ret = -LINUX_EAGAIN;
    pthread_mutex_lock(&sig_lock);
    for (int i = 0; i < POSIX_TIMER_MAX; i++) {
        if (posix_timers[i].used)
            continue;
        do {
            ret = posix_next_id;
            posix_next_id = ret == INT32_MAX ? 0 : ret + 1;
        } while (posix_timer_find_locked(ret));
        posix_timers[i] = (guest_posix_timer_t) {
            .id = ret,
            .guest_clockid = clockid,
            .host_clock = CLOCK_MONOTONIC,
            .signum = notify == LINUX_SIGEV_SIGNAL ? signum : 0,
            .value = default_event ? (uint64_t) ret : value,
            .used = true,
        };
        break;
    }
    pthread_mutex_unlock(&sig_lock);
    return ret;
}

int signal_posix_timer_get(int id, linux_itimerspec_t *value)
{
    posix_timer_check();
    pthread_mutex_lock(&sig_lock);
    guest_posix_timer_t *timer = posix_timer_find_locked(id);
    if (timer)
        posix_timer_value_locked(timer, value);
    pthread_mutex_unlock(&sig_lock);
    return timer ? 0 : -LINUX_EINVAL;
}

int signal_posix_timer_set(int id,
                           int flags,
                           const linux_itimerspec_t *value,
                           linux_itimerspec_t *old)
{
    posix_timer_check();
    pthread_mutex_lock(&sig_lock);
    guest_posix_timer_t *timer = posix_timer_find_locked(id);
    if (!timer) {
        pthread_mutex_unlock(&sig_lock);
        return -LINUX_EINVAL;
    }
    posix_timer_value_locked(timer, old);

    /* Queue removal and rearming share sig_lock, so an old notification cannot
     * consume the new arm's overrun state.
     */
    posix_timer_discard_pending_locked(&sig_state.shared, id);
    timer->notification = POSIX_TIMER_NONE;
    timer->overruns = 0;
    timer->last_overrun = 0;
    bool absolute = (flags & LINUX_TIMER_ABSTIME) != 0;
    /* Relative realtime timers must ignore wall-clock adjustments. */
    timer->host_clock = absolute && timer->guest_clockid == LINUX_CLOCK_REALTIME
                            ? CLOCK_REALTIME
                            : CLOCK_MONOTONIC;
    int64_t value_ns =
        timespec_to_ns_sat(value->it_value_sec, value->it_value_nsec);
    timer->expiry_ns = value_ns;
    if (value_ns && !absolute &&
        __builtin_add_overflow(posix_timer_now(timer->host_clock), value_ns,
                               &timer->expiry_ns))
        timer->expiry_ns = INT64_MAX;
    timer->interval_ns = value_ns ? timespec_to_ns_sat(value->it_interval_sec,
                                                       value->it_interval_nsec)
                                  : 0;
    bool notify = value_ns && timer->signum;
    posix_timer_refresh_poll_hint_locked();
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);
    if (notify)
        attention_raise();
    return 0;
}

int signal_posix_timer_delete(int id)
{
    pthread_mutex_lock(&sig_lock);
    guest_posix_timer_t *timer = posix_timer_find_locked(id);
    if (timer) {
        posix_timer_discard_pending_locked(&sig_state.shared, id);
        memset(timer, 0, sizeof(*timer));
    }
    posix_timer_refresh_poll_hint_locked();
    refresh_pending_hint_locked();
    pthread_mutex_unlock(&sig_lock);
    return timer ? 0 : -LINUX_EINVAL;
}

int signal_posix_timer_overrun(int id)
{
    pthread_mutex_lock(&sig_lock);
    guest_posix_timer_t *timer = posix_timer_find_locked(id);
    int ret = timer ? timer->last_overrun : -LINUX_EINVAL;
    pthread_mutex_unlock(&sig_lock);
    return ret;
}

/* Check a single timer; if expired, re-arm or deactivate, return signal to
 * queue. Must be called with sig_lock held.
 *
 * Returns 0 if not expired.
 */
static bool check_one_timer(guest_itimer_t *timer, const struct timeval *now)
{
    if (!atomic_load_explicit(&timer->active, memory_order_relaxed))
        return false;
    if (timeval_cmp(now, &timer->expiry) < 0)
        return false;

    if (timer->interval.tv_sec != 0 || timer->interval.tv_usec != 0) {
        timer->expiry = timeval_add(&timer->expiry, &timer->interval);
    } else {
        atomic_store_explicit(&timer->active, 0, memory_order_release);
    }
    return true; /* expired */
}

/* cpu_timers selects whether ITIMER_VIRTUAL and ITIMER_PROF are advanced along
 * with ITIMER_REAL. All three are measured against the monotonic clock here,
 * which is an approximation for the two that Linux charges to CPU time, and it
 * only holds where the guest was actually running. A caller parked in a host
 * wait burns no guest CPU, so advancing them there would expire a virtual timer
 * out of wall clock the guest never spent.
 *
 * This narrows that error, it does not remove it. The expiry stays an absolute
 * monotonic instant, so a wait that spans it still leaves it expired, and the
 * next full check delivers SIGVTALRM or SIGPROF for time the guest did not
 * execute. Skipping the check inside the wait only stops the signal landing
 * while the thread is parked. Removing the error needs guest CPU-time
 * accounting, so that a wait can hold both timers rather than merely decline to
 * read them, and elfuse tracks no such clock today. ITIMER_REAL is exact either
 * way, because wall clock is what it counts.
 */
static void signal_check_timers(bool cpu_timers)
{
    posix_timer_check();
    if (!itimer_real_needs_poll() &&
        (!cpu_timers || (!atomic_load_explicit(&guest_itimer_virt.active,
                                               memory_order_acquire) &&
                         !atomic_load_explicit(&guest_itimer_prof.active,
                                               memory_order_acquire))))
        return;

    struct timeval now = monotonic_now();
    int sig_virt = 0, sig_prof = 0;

    pthread_mutex_lock(&sig_lock);
    bool real = itimer_real_expire_locked(&now);
    if (cpu_timers) {
        if (check_one_timer(&guest_itimer_virt, &now))
            sig_virt = 26; /* SIGVTALRM */
        if (check_one_timer(&guest_itimer_prof, &now))
            sig_prof = 27; /* SIGPROF */
    }
    pthread_mutex_unlock(&sig_lock);

    if (real)
        itimer_real_wake();
    if (sig_virt)
        signal_queue(sig_virt);
    if (sig_prof)
        signal_queue(sig_prof);
}

void signal_check_timer(void)
{
    signal_check_timers(true);
}

/* For a caller about to block, or already looping in a retry wait. */
void signal_check_timer_real(void)
{
    signal_check_timers(false);
}

void itimer_real_settle(void)
{
    if (!atomic_load_explicit(&guest_itimer.active, memory_order_acquire))
        return;

    struct timeval now = monotonic_now();
    pthread_mutex_lock(&sig_lock);
    bool expired = itimer_real_expire_locked(&now);
    pthread_mutex_unlock(&sig_lock);
    if (expired)
        itimer_real_wake();
}

/* Set/get ITIMER_VIRTUAL (which=1) or ITIMER_PROF (which=2) */
void signal_set_itimer_virt(int which,
                            const struct timeval *value,
                            const struct timeval *interval,
                            struct timeval *old_value,
                            struct timeval *old_interval)
{
    guest_itimer_t *timer =
        (which == 1) ? &guest_itimer_virt : &guest_itimer_prof;
    struct timeval now = monotonic_now();

    pthread_mutex_lock(&sig_lock);
    if (old_interval)
        *old_interval = timer->interval;
    if (old_value) {
        if (atomic_load_explicit(&timer->active, memory_order_relaxed) &&
            timeval_cmp(&timer->expiry, &now) > 0)
            *old_value = timeval_sub(&timer->expiry, &now);
        else
            *old_value = (struct timeval) {0, 0};
    }
    bool arm = value && (value->tv_sec != 0 || value->tv_usec != 0);
    if (value) {
        if (!arm) {
            atomic_store_explicit(&timer->active, 0, memory_order_release);
        } else {
            timer->expiry = timeval_add(&now, value);
            timer->interval = interval ? *interval : (struct timeval) {0, 0};
            atomic_store_explicit(&timer->active, 1, memory_order_release);
        }
    }
    pthread_mutex_unlock(&sig_lock);

    if (arm)
        attention_raise();
}

void signal_get_itimer_virt(int which,
                            struct timeval *value,
                            struct timeval *interval)
{
    guest_itimer_t *timer =
        (which == 1) ? &guest_itimer_virt : &guest_itimer_prof;

    pthread_mutex_lock(&sig_lock);
    if (interval)
        *interval = timer->interval;
    if (value) {
        if (atomic_load_explicit(&timer->active, memory_order_relaxed)) {
            struct timeval now = monotonic_now();
            if (timeval_cmp(&timer->expiry, &now) > 0)
                *value = timeval_sub(&timer->expiry, &now);
            else
                *value = (struct timeval) {0, 0};
        } else {
            *value = (struct timeval) {0, 0};
        }
    }
    pthread_mutex_unlock(&sig_lock);
}

/* rt_sigaction. */

int64_t signal_rt_sigaction(guest_t *g,
                            int signum,
                            uint64_t act_gva,
                            uint64_t oldact_gva,
                            uint64_t sigsetsize)
{
    if (sigsetsize != 8)
        return -LINUX_EINVAL;
    if (signum < 1 || signum > LINUX_NSIG)
        return -LINUX_EINVAL;

    /* Linux allows querying (oldact != NULL, act == NULL) for SIGKILL/SIGSTOP
     * but rejects installing a handler for them.
     */
    if (sig_uncatchable(signum) && act_gva)
        return -LINUX_EINVAL;

    int idx = signum - 1;

    /* Read the new action before writing the old one, as Linux does, so the two
     * may share a buffer.
     */
    linux_sigaction_t act;
    if (act_gva && guest_read_small(g, act_gva, &act, sizeof(act)) < 0)
        return -LINUX_EFAULT;

    /* do_sigaction discards a pending SIGCHLD that the new action ignores.
     * Drain first, so a record whose sender could not read the flag file is
     * pending when that runs.
     */
    bool flush_sigchld =
        act_gva && signum == LINUX_SIGCHLD &&
        (act.sa_handler == LINUX_SIG_IGN || act.sa_handler == LINUX_SIG_DFL);
    if (flush_sigchld)
        proc_drain_signal_transport(false);

    bool reap_exited_sigchld = false;
    pthread_mutex_lock(&sig_lock);

    /* Return old action if requested */
    if (oldact_gva) {
        if (guest_write_small(g, oldact_gva, &sig_state.actions[idx],
                              sizeof(linux_sigaction_t)) < 0) {
            pthread_mutex_unlock(&sig_lock);
            return -LINUX_EFAULT;
        }
    }

    /* Install new action if provided */
    if (act_gva) {
        log_debug(
            "rt_sigaction(%d): handler=0x%llx flags=0x%llx "
            "restorer=0x%llx mask=0x%llx%s%s%s%s",
            signum, (unsigned long long) act.sa_handler,
            (unsigned long long) act.sa_flags,
            (unsigned long long) act.sa_restorer,
            (unsigned long long) act.sa_mask,
            (act.sa_flags & LINUX_SA_SIGINFO) ? " SA_SIGINFO" : "",
            (act.sa_flags & LINUX_SA_ONSTACK) ? " SA_ONSTACK" : "",
            (act.sa_flags & LINUX_SA_RESETHAND) ? " SA_RESETHAND" : "",
            (act.sa_flags & LINUX_SA_NODEFER) ? " SA_NODEFER" : "");

        /* If SIGCHLD was in an automatic-reap disposition, consume children
         * that reached a terminal lifecycle state before replacing it. This
         * closes the exit-notification race where the guest restores SIG_DFL
         * after observing child teardown but before the transport doorbell is
         * drained.
         */
        reap_exited_sigchld =
            signum == LINUX_SIGCHLD &&
            sigaction_autoreaps_sigchld(&sig_state.actions[idx]);
        sig_state.actions[idx] = act;
        if (signum == LINUX_SIGCHLD) {
            sigchld_disp_refresh_locked();
            if (flush_sigchld)
                sigchld_drop_and_republish_locked();
            else
                signal_sigchld_republish();
        }
    }

    pthread_mutex_unlock(&sig_lock);
    if (reap_exited_sigchld)
        proc_autoreap_exited_children();
    return 0;
}

/* rt_sigprocmask. */

int64_t signal_rt_sigprocmask(guest_t *g,
                              int how,
                              uint64_t set_gva,
                              uint64_t oldset_gva,
                              uint64_t sigsetsize)
{
    if (sigsetsize != 8)
        return -LINUX_EINVAL;

    /* A signal that is pending when the call unblocks it is handled before the
     * call returns.
     */
    itimer_real_settle();
    pthread_mutex_lock(&sig_lock);
    _Atomic uint64_t *blocked = thread_blocked_ptr();

    /* Return old mask if requested. Load the value out first: handing
     * guest_write_small the _Atomic object copies its representation rather
     * than performing an atomic read of it.
     */
    if (oldset_gva) {
        uint64_t old_mask = atomic_load_explicit(blocked, memory_order_relaxed);
        if (guest_write_small(g, oldset_gva, &old_mask, sizeof(old_mask)) < 0) {
            pthread_mutex_unlock(&sig_lock);
            return -LINUX_EFAULT;
        }
    }

    /* Apply new mask if provided */
    if (set_gva) {
        uint64_t set;
        if (guest_read_small(g, set_gva, &set, sizeof(set)) < 0) {
            pthread_mutex_unlock(&sig_lock);
            return -LINUX_EFAULT;
        }

        /* Never allow blocking SIGKILL or SIGSTOP */
        uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);

        uint64_t old_blocked =
            atomic_load_explicit(blocked, memory_order_relaxed);

        uint64_t new_mask;
        switch (how) {
        case LINUX_SIG_BLOCK:
            new_mask = old_blocked | set;
            break;
        case LINUX_SIG_UNBLOCK:
            new_mask = old_blocked & ~set;
            break;
        case LINUX_SIG_SETMASK:
            new_mask = set;
            break;
        default:
            pthread_mutex_unlock(&sig_lock);
            return -LINUX_EINVAL;
        }
        new_mask &= ~unmaskable;

        /* Atomic store: thread_signal_deliverable reads this field lock-free
         * via atomic_load_explicit. Without atomic stores, the concurrent read
         * is a C data race (UB).
         */
        atomic_store_explicit(blocked, new_mask, memory_order_release);
        sigchld_mask_changed(old_blocked, new_mask);

        /* If this mask change makes a queued signal deliverable on the current
         * thread, refresh the global hint. The caller is already returning
         * through the vCPU loop, so the next signal_pending() check will
         * observe the updated mask without broadcasting a host thread
         * interrupt.
         *
         * This closes the race where signal_queue() saw the signal blocked on
         * every thread, skipped the interrupt path, and this thread then
         * unblocked it.
         */
        uint64_t newly_unblocked = old_blocked & ~new_mask;
        if (newly_unblocked & self_pending_locked())
            refresh_pending_hint_locked();
    }

    pthread_mutex_unlock(&sig_lock);
    return 0;
}

/* True when any signal in @candidates would actually reach the guest, and so
 * should end a wait: one with a handler installed, or a SIG_DFL disposition
 * that terminates or dumps core. SIG_IGN, and the SIG_DFL dispositions that
 * ignore/stop/continue, are discarded by signal_deliver() without the guest
 * ever observing them, so they must not wake a sleeper. An out-of-range bit
 * counts as a wake so a malformed set can never pin a thread asleep forever.
 * Caller holds sig_lock.
 */
static int signal_first_waking_locked(uint64_t candidates)
{
    uint64_t bits = candidates;
    while (bits) {
        int idx = bit_ctz64(bits);
        bits &= bits - 1;
        if (!RANGE_CHECK(idx, 0, LINUX_NSIG))
            return idx + 1;
        linux_sigaction_t *act = &sig_state.actions[idx];
        if (act->sa_handler == LINUX_SIG_IGN)
            continue;
        if (act->sa_handler == LINUX_SIG_DFL) {
            sig_disposition_t disp = signal_default_disposition(idx + 1);
            if (disp == SIG_DISP_IGN || disp == SIG_DISP_CONT ||
                disp == SIG_DISP_STOP)
                continue;
        }
        return idx + 1;
    }
    return 0;
}

/* The first signal under @blocked that would wake this thread, claimed for it
 * when it came from the shared set (see shared_claim_owner).
 *
 * signal_deliver() drains the shared set on whichever thread reaches it first,
 * so a waiter that woke on a shared signal can lose it to another vCPU and
 * return with no handler to run -- and, for sigsuspend, with its temporary mask
 * still installed and nothing left to restore it. Claiming the signal while
 * still holding sig_lock makes this thread's delivery the one that happens.
 * Private set first, matching signal_deliver()'s dequeue order: a
 * thread-directed signal is already bound here. Without a thread to claim for
 * there is only one vCPU to race with. Caller holds sig_lock.
 */
static int signal_claim_waking_locked(uint64_t blocked)
{
    signal_pending_t *tp = current_thread ? &current_thread->tpending : NULL;

    int signum = signal_first_waking_locked(
        tp ? pending_load(&tp->pending) & ~blocked : 0);
    if (signum)
        return signum;

    signum = signal_first_waking_locked(shared_visible_locked() & ~blocked);
    if (signum && tp) {
        shared_claimed |= sig_bit(signum);
        shared_claim_owner[signum - 1] = current_thread;
    }
    return signum;
}

bool signal_claim_interruption(void)
{
    posix_timer_check();
    /* Same lock-free fast path as signal_pending(). */
    uint64_t hint =
        atomic_load_explicit(&sig_pending_hint, memory_order_acquire);
    uint64_t blocked =
        atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    if ((hint & ~blocked) == 0)
        return false;

    pthread_mutex_lock(&sig_lock);
    blocked = atomic_load_explicit(thread_blocked_ptr(), memory_order_acquire);
    bool claimed = signal_claim_waking_locked(blocked) != 0;
    pthread_mutex_unlock(&sig_lock);
    return claimed;
}

/* rt_sigsuspend. */

int64_t signal_rt_sigsuspend(guest_t *g, uint64_t mask_gva, uint64_t sigsetsize)
{
#define SIGSUSPEND_CHUNK_NS 1000000LL /* 1ms chunks */

    if (sigsetsize != 8)
        return -LINUX_EINVAL;

    if (mask_gva) {
        uint64_t mask;
        if (guest_read_small(g, mask_gva, &mask, sizeof(mask)) < 0)
            return -LINUX_EFAULT;

        pthread_mutex_lock(&sig_lock);
        _Atomic uint64_t *blocked = thread_blocked_ptr();

        /* Save original blocked mask for restoration after signal delivery */
        uint64_t saved_blocked =
            atomic_load_explicit(blocked, memory_order_relaxed);

        /* Temporarily set blocked mask (never block SIGKILL/SIGSTOP) */
        uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);
        atomic_store_explicit(blocked, mask & ~unmaskable,
                              memory_order_release);
        sigchld_mask_changed(saved_blocked, mask & ~unmaskable);
        pthread_mutex_unlock(&sig_lock);

        /* Suspend until a signal that will actually reach the guest becomes
         * deliverable under the temporary mask.
         *
         * Returning -EINTR immediately and leaving the caller to retry looks
         * equivalent, because the guest does loop -- but sigsuspend() carries
         * no timeout and has nothing to interleave between retries, so that
         * loop degenerates into a spin that pins a core. glibc waits for
         * SIGCHLD this way, so a program doing nothing but waiting burns a
         * whole CPU and never makes progress.
         *
         * Delivery itself still belongs to the vCPU loop: this only waits for
         * the signal to become deliverable, then returns -EINTR so the handler
         * runs on the way back out.
         */
        bool woke = false;
        while (!thread_stop_requested()) {
            /* Drain any expired guest itimer so its SIGALRM / SIGVTALRM /
             * SIGPROF queues into the pending set. Nothing else advances the
             * last two while this thread is parked here, nor ITIMER_REAL while
             * itimer_real_needs_poll() holds (its thread has not started yet,
             * or could not).
             */
            signal_check_timer();

            pthread_mutex_lock(&sig_lock);
            uint64_t now_blocked = atomic_load_explicit(thread_blocked_ptr(),
                                                        memory_order_acquire);
            woke = signal_claim_waking_locked(now_blocked) != 0;
            pthread_mutex_unlock(&sig_lock);
            if (woke)
                break;

            struct timespec req = {
                .tv_sec = 0,
                .tv_nsec = SIGSUSPEND_CHUNK_NS,
            };

            /* A host EINTR just means recheck sooner; the loop condition above
             * is the only thing that decides when to stop.
             */
            nanosleep(&req, NULL);
        }

        pthread_mutex_lock(&sig_lock);
        if (woke) {
            /* Leave the temporary mask installed so the handler runs under it,
             * but hand signal_deliver() the pre-suspend mask to stamp into
             * uc_sigmask, so rt_sigreturn restores what the guest had before
             * the suspend rather than the sigsuspend mask.
             */
            *thread_saved_blocked_ptr() = saved_blocked;
            *thread_saved_valid_ptr() = true;
        } else {
            /* Left the loop without a signal (exit_group). No handler will run,
             * so nothing would restore the mask: put it back here.
             * signal_pending() and thread_signal_deliverable() read this field
             * lock-free, so store it the same way rt_sigprocmask does.
             */
            uint64_t old_mask = atomic_load_explicit(thread_blocked_ptr(),
                                                     memory_order_relaxed);
            atomic_store_explicit(thread_blocked_ptr(), saved_blocked,
                                  memory_order_release);
            sigchld_mask_changed(old_mask, saved_blocked);
        }
        pthread_mutex_unlock(&sig_lock);
    }

    /* Always return -EINTR. */
    return -LINUX_EINTR;

#undef SIGSUSPEND_CHUNK_NS
}

/* rt_sigpending. */

int64_t signal_rt_sigpending(guest_t *g, uint64_t set_gva, uint64_t sigsetsize)
{
    if (sigsetsize != 8)
        return -LINUX_EINVAL;
    if (!set_gva)
        return -LINUX_EFAULT;

    itimer_real_settle();
    pthread_mutex_lock(&sig_lock);

    /* Return all pending signals (matching Linux kernel do_sigpending): the
     * calling thread's private set unioned with the shared set. In practice
     * unblocked signals are delivered before sigpending can observe them, but
     * returning the full set is strictly correct.
     */
    uint64_t result = self_pending_locked();
    pthread_mutex_unlock(&sig_lock);

    if (guest_write_small(g, set_gva, &result, sizeof(result)) < 0)
        return -LINUX_EFAULT;
    return 0;
}

/* rt_sigtimedwait. */

/* Try to consume one signal from the set under sig_lock.
 * Returns the signal number if one was found and dequeued, 0 otherwise.
 * Populates *info_out with the queued siginfo metadata.
 */
static int sigtimedwait_try_dequeue(uint64_t mask, signal_rt_info_t *info_out)
{
    pthread_mutex_lock(&sig_lock);

    /* Private (thread-directed) set first, then shared (process-directed),
     * matching Linux dequeue_signal() priority.
     */
    signal_pending_t *tp = current_thread ? &current_thread->tpending : NULL;
    uint64_t thread_m = tp ? (pending_load(&tp->pending) & mask) : 0;
    uint64_t shared_m = shared_visible_locked() & mask;

    if ((thread_m | shared_m) == 0) {
        pthread_mutex_unlock(&sig_lock);
        return 0;
    }

    int signum;
    signal_pending_t *src;
    if (thread_m) {
        signum = bit_ctz64(thread_m) + 1;
        src = tp;
    } else {
        signum = bit_ctz64(shared_m) + 1;
        src = &sig_state.shared;
    }

    /* Dequeue: same logic as signal_deliver. */
    if (signum >= LINUX_SIGRTMIN) {
        /* Seed before dequeuing, the same way signal_deliver does. A pending RT
         * bit whose queue holds no saved siginfo is reachable, and
         * signal_rt_dequeue_locked leaves the descriptor untouched when it hits
         * one, so without the seed the caller copies uninitialized host stack
         * into the guest's siginfo_t. Linux collect_signal() fills the same
         * default rather than withholding the signal, so the signum is still
         * reported.
         */
        *info_out = signal_default_info(signum);
        signal_rt_dequeue_locked(src, signum, info_out);
    } else {
        *info_out = signal_standard_peek_locked(src, signum);
        posix_timer_dequeued_locked(info_out);
        src->std_info_valid[signum - 1] = false;
        pending_clear(&src->pending, sig_bit(signum));
    }
    if (src == &sig_state.shared)
        shared_claim_release_locked(signum);
    refresh_pending_hint_locked();

    pthread_mutex_unlock(&sig_lock);
    return signum;
}

#define SIGWAIT_IDLE_NS 1000000000LL
#define SIGWAIT_WAITING_NS 1000000LL

int64_t signal_rt_sigtimedwait(guest_t *g,
                               uint64_t set_gva,
                               uint64_t info_gva,
                               uint64_t timeout_gva,
                               uint64_t sigsetsize)
{
    if (sigsetsize != 8)
        return -LINUX_EINVAL;
    if (!set_gva)
        return -LINUX_EFAULT;

    uint64_t mask;
    if (guest_read_small(g, set_gva, &mask, sizeof(mask)) < 0)
        return -LINUX_EFAULT;

    /* SIGKILL and SIGSTOP cannot be caught or waited for. Remove them from the
     * wait mask silently, matching Linux do_sigtimedwait behavior.
     */
    uint64_t unmaskable = sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP);
    mask &= ~unmaskable;

    /* Determine deadline: NULL timeout_gva means block indefinitely. Zero
     * timespec means poll once.
     */
    bool has_timeout = (timeout_gva != 0);
    int64_t remaining_ns = 0;

    if (has_timeout) {
        linux_timespec_t lts;
        if (guest_read_small(g, timeout_gva, &lts, sizeof(lts)) < 0)
            return -LINUX_EFAULT;
        if (!linux_timespec_valid(&lts))
            return -LINUX_EINVAL;
        remaining_ns = linux_timespec_to_ns_sat(&lts);
    }

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int64_t timeout_ns = remaining_ns;
    int64_t ret;

    /* Raised before the first test, so a queue site that misses the count has
     * queued before that test.
     */
    atomic_fetch_add_explicit(&sigwait_parked, 1, memory_order_seq_cst);

    while (1) {
        /* Read the wake counter before testing anything, so a signal queued
         * between the test and the park moves it and the park returns at once.
         */
        uint64_t counter = wakeup_counter();

        signal_rt_info_t info;
        posix_timer_check();
        itimer_real_settle();
        int signum = sigtimedwait_try_dequeue(mask, &info);
        if (signum > 0) {
            /* Populate guest siginfo_t if the caller wants it. */
            if (info_gva) {
                linux_siginfo_t si;
                memset(&si, 0, sizeof(si));
                si.si_signo = signum;
                si.si_code = info.si_code;
                si.si_pid = info.si_pid;
                si.si_uid = (int32_t) info.si_uid;
                si.si_value = info.si_ptr;
                if (guest_write_small(g, info_gva, &si, sizeof(si)) < 0) {
                    ret = -LINUX_EFAULT;
                    break;
                }
            }
            ret = signum;
            break;
        }

        /* For a zero timeout (poll-once), bail immediately. */
        if (has_timeout && remaining_ns <= 0) {
            ret = -LINUX_EAGAIN;
            break;
        }

        /* Exit if the process, or just this thread, is tearing down. Time
         * already spent came out of the guest's timeout, so a restart of the
         * original request would grant it the full span again.
         */
        if (thread_stop_requested()) {
            if (has_timeout)
                syscall_restart_forbid();
            ret = -LINUX_EINTR;
            break;
        }

        /* If a non-waited, guest-visible signal is pending, return -EINTR.
         * Mirror signal_pending_interruption()'s disposition filter: SIG_IGN
         * signals and signals whose default disposition is ignore, stop, or
         * continue are silently discarded by signal_deliver and must NOT
         * interrupt the wait. Only a signal with a real handler, or a SIG_DFL
         * TERM/CORE disposition, justifies waking the caller with -EINTR.
         * Claimed, not just seen, so a sibling woken by the same
         * process-directed signal does not report EINTR for it too.
         */
        pthread_mutex_lock(&sig_lock);
        _Atomic uint64_t *blocked = thread_blocked_ptr();
        bool interrupt =
            signal_claim_waking_locked(
                atomic_load_explicit(blocked, memory_order_relaxed) | mask) !=
            0;
        if (interrupt) {
            pthread_mutex_unlock(&sig_lock);
            if (has_timeout)
                syscall_restart_forbid();
            ret = -LINUX_EINTR;
            break;
        }

        /* Recheck periodically for realtime clock changes and missed wakes. */
        int64_t sleep_ns = has_timeout && remaining_ns < SIGWAIT_IDLE_NS
                               ? remaining_ns
                               : SIGWAIT_IDLE_NS;
        for (int i = 0; i < POSIX_TIMER_MAX; i++) {
            const guest_posix_timer_t *timer = &posix_timers[i];

            if (!timer->used || !timer->signum)
                continue;

            /* A fired timer parked behind a pending signal retries its enqueue
             * only when a check runs after that signal is consumed, and the
             * consumer may be another thread or a different signal source, so
             * poll at the old 1 ms rate while one exists.
             */
            if (timer->notification == POSIX_TIMER_WAITING &&
                sleep_ns > SIGWAIT_WAITING_NS)
                sleep_ns = SIGWAIT_WAITING_NS;

            /* A queued timer's later expiries only add overruns, which the next
             * check folds in; waking per period for them is pure cost.
             */
            if (!timer->expiry_ns || timer->notification == POSIX_TIMER_QUEUED)
                continue;
            int64_t now = posix_timer_now(timer->host_clock);
            int64_t until = timer->expiry_ns > now ? timer->expiry_ns - now : 0;
            if (until < sleep_ns)
                sleep_ns = until;
        }

        /* Without the timer thread only the check at the top of the loop
         * advances ITIMER_REAL, so bound the park by its expiry the same way.
         * Once SIGALRM is pending, later periods coalesce into it, so they are
         * not worth a wake. guest_itimer_fired covers one that another thread
         * has claimed, which self_pending_locked leaves out: the expiry is then
         * in the past until that thread takes it. The seconds test keeps the
         * nanosecond conversion in range for a far-off expiry.
         */
        if (itimer_real_needs_poll() && !guest_itimer_fired &&
            !(self_pending_locked() & sig_bit(LINUX_SIGALRM))) {
            struct timeval now = monotonic_now();
            struct timeval left = timeval_sub(&guest_itimer.expiry, &now);
            int64_t until = left.tv_sec > sleep_ns / NSEC_PER_SEC
                                ? sleep_ns
                                : (int64_t) left.tv_sec * NSEC_PER_SEC +
                                      left.tv_usec * 1000LL;
            if (until < sleep_ns)
                sleep_ns = until;
        }

        pthread_mutex_unlock(&sig_lock);
        wakeup_wait_ns(sleep_ns, counter);

        /* Charge the time that actually passed: the wake is process-wide and
         * the park may return spuriously.
         */
        if (has_timeout) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            remaining_ns = timeout_ns - ((int64_t) (now.tv_sec - start.tv_sec) *
                                             1000000000LL +
                                         (now.tv_nsec - start.tv_nsec));
        }
    }

    atomic_fetch_sub_explicit(&sigwait_parked, 1, memory_order_seq_cst);
    return ret;
}


int64_t signal_sigaltstack(guest_t *g, uint64_t ss_gva, uint64_t old_ss_gva)
{
    thread_entry_t *t = current_thread;
    if (!t)
        return -LINUX_EFAULT;

    /* Return current per-thread altstack if requested */
    if (old_ss_gva) {
        linux_stack_t old_ss;
        old_ss.ss_sp = t->altstack_sp;
        old_ss.ss_flags = t->altstack_flags;
        old_ss._pad = 0;
        old_ss.ss_size = t->altstack_size;
        if (t->on_altstack)
            old_ss.ss_flags |= LINUX_SS_ONSTACK;
        if (guest_write_small(g, old_ss_gva, &old_ss, sizeof(old_ss)) < 0)
            return -LINUX_EFAULT;
    }

    /* Install new altstack if provided */
    if (ss_gva) {
        if (t->on_altstack)
            return -LINUX_EPERM;

        linux_stack_t ss;
        if (guest_read_small(g, ss_gva, &ss, sizeof(ss)) < 0)
            return -LINUX_EFAULT;

        if (ss.ss_flags & LINUX_SS_DISABLE) {
            t->altstack_sp = 0;
            t->altstack_flags = LINUX_SS_DISABLE;
            t->altstack_size = 0;
        } else {
            if (ss.ss_size < LINUX_MINSIGSTKSZ)
                return -LINUX_ENOMEM;

            /* Reject a stack whose extent wraps: delivery computes the top as
             * altstack_sp + altstack_size, and a wrapping pair yields a low
             * address unrelated to the stack the guest described. Stricter than
             * Linux, whose do_sigaltstack checks only the minimum size; this is
             * what makes the placement floor unable to reject a delivery the
             * pre-proof code would have accepted.
             */
            if (ss.ss_sp > UINT64_MAX - ss.ss_size)
                return -LINUX_EINVAL;
            t->altstack_sp = ss.ss_sp;
            t->altstack_flags = 0;
            t->altstack_size = ss.ss_size;
        }
    }

    return 0;
}

/* Signal delivery. */

/* FPSIMD context header (required by musl for setjmp/longjmp). Linux places
 * this immediately after sigcontext.__reserved starts.
 */
#define FPSIMD_MAGIC 0x46508001U
#define FPSIMD_CONTEXT_SIZE (8 + 4 + 4 + 32 * 16) /* 528 bytes */

/* ESR context header (Linux places this after FPSIMD for synchronous faults).
 * SIGTRAP handlers read this to determine the BRK immediate value.
 */
#define ESR_MAGIC 0x45535201U
#define ESR_CONTEXT_SIZE 16 /* { __u32 magic, size; __u64 esr; } */

/* Worst case the chain below writes: both records plus the terminator. The
 * assert is what keeps the contract on build_sigcontext_reserved honest if a
 * record grows or a third one is added.
 */
#define SIGCONTEXT_CHAIN_MAX_BYTES (FPSIMD_CONTEXT_SIZE + ESR_CONTEXT_SIZE + 8)

_Static_assert(SIGCONTEXT_CHAIN_MAX_BYTES <= SIGCONTEXT_RESERVED_BYTES,
               "sigcontext record chain must fit the reserved area");

/* The proved offset bound in src/proved/sigframe.h derives the record size
 * independently. Both spell 528 today and nothing else ties them, so a change
 * to either would leave the proof describing a record that no longer exists.
 */
_Static_assert(FPSIMD_CONTEXT_SIZE == SIGFRAME_FPSIMD_BYTES,
               "proved FPSIMD record size must match the one written here");

/* Build the extended context chain in the __reserved area. Linux kernel
 * (arch/arm64/kernel/signal.c) builds:
 *   1. FPSIMD context (always present)
 *   2. ESR context (present for synchronous faults: BRK, segfault, etc.)
 *   3. Terminator (magic=0, size=0)
 * The @esr parameter is the raw ESR_EL1 value; if non-zero, the ESR context
 * block is included.
 *
 * The contract states the buffer the caller owes, which is what lets the
 * running offset be proved in bounds rather than merely read as obviously so.
 */
/*@
  requires \valid(reserved + (0 .. SIGCONTEXT_CHAIN_MAX_BYTES - 1));
  assigns reserved[0 .. SIGCONTEXT_CHAIN_MAX_BYTES - 1];
 */
static void build_sigcontext_reserved(uint8_t *reserved,
                                      uint64_t esr,
                                      hv_vcpu_t vcpu)
{
    uint32_t off = 0;

    /* 1. FPSIMD context: save actual FP/SIMD state so it is correctly restored
     * by rt_sigreturn. Without this, a signal handler that modifies FP
     * registers would corrupt the interrupted code's state.
     */
    uint32_t fpsimd_magic = FPSIMD_MAGIC, fpsimd_size = FPSIMD_CONTEXT_SIZE;
    memcpy(reserved + off, &fpsimd_magic, 4);
    memcpy(reserved + off + 4, &fpsimd_size, 4);

    /* Save FPSR and FPCR (32-bit each, at offsets 8 and 12) */
    uint64_t fpsr_val = 0, fpcr_val = 0;
    hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &fpsr_val);
    hv_vcpu_get_reg(vcpu, HV_REG_FPCR, &fpcr_val);
    uint32_t fpsr32 = (uint32_t) fpsr_val, fpcr32 = (uint32_t) fpcr_val;
    memcpy(reserved + off + 8, &fpsr32, 4);
    memcpy(reserved + off + 12, &fpcr32, 4);

    /* Save V0-V31 (128-bit each, at offset 16) off is still zero here: FPSIMD
     * is the first record in the chain, and the invariant says so rather than
     * leaving the prover to guess, which is what bounds the 32 stores below
     * inside the reserved area.
     */
    hv_simd_fp_uchar16_t vreg;
    /*@
      loop invariant 0 <= i <= SIGFRAME_FPSIMD_VREG_COUNT;
      loop invariant off == 0;
      loop assigns i, vreg, reserved[0 .. SIGCONTEXT_CHAIN_MAX_BYTES - 1];
      loop variant SIGFRAME_FPSIMD_VREG_COUNT - i;
     */
    for (uint32_t i = 0; i < SIGFRAME_FPSIMD_VREG_COUNT; i++) {
        vreg = vcpu_get_simd(vcpu, i);
        memcpy(reserved + off + sigframe_fpsimd_vreg_offset(i), &vreg,
               SIGFRAME_FPSIMD_VREG_BYTES);
    }
    off += FPSIMD_CONTEXT_SIZE;

    /* 2. ESR context (only for synchronous faults with valid ESR) */
    if (esr != 0) {
        uint32_t esr_magic = ESR_MAGIC, esr_size = ESR_CONTEXT_SIZE;
        memcpy(reserved + off, &esr_magic, 4);
        memcpy(reserved + off + 4, &esr_size, 4);
        memcpy(reserved + off + 8, &esr, 8);
        off += ESR_CONTEXT_SIZE;
    }

    /* 3. Terminator: zero magic/size */
    memset(reserved + off, 0, 8);
}

/* The EL1 shim's exception frame: 256 bytes, saved X8 at byte 64. SAVE_GPRS in
 * src/core/shim.S lays it out and exec_drop_frame reloads X8 from that slot;
 * scripts/check-svc-tails.py holds the two sides to the same number.
 */
#define SHIM_FRAME_BYTES 256
#define SHIM_FRAME_OFF_X8 64

/* The guest's own X8 while the host borrows the register, handed from the
 * rt_sigreturn that borrowed it to a signal delivered later in the same host
 * epilogue.
 *
 * The shim is told to drop its saved exception frame by a marker the host puts
 * in X8, and the tail that consumes the marker restores no register, so X8 is
 * the one register that cannot hold guest state across that return. Publishing
 * the value into the frame slot covers the return itself. It does not cover a
 * signal delivered before the vCPU is resumed: that delivery snapshots the live
 * registers, and the live X8 is still the marker, so the frame it builds would
 * record the marker as the guest's X8 and its rt_sigreturn would hand that
 * back.
 *
 * What makes substituting this safe is that it cannot outlive that window.
 * signal_forget_sigreturn_x8 drops the record at every vCPU resume, so the only
 * reader that can ever see one is a delivery between the rt_sigreturn that
 * wrote it and the guest running again, which is exactly the stretch where the
 * live register is not the guest's. Consumption drops it too, so a second
 * delivery in the same epilogue reads the register.
 *
 * The ELR it was parked for is kept and compared, the way syscall_restart_arm
 * recognizes its own rewind, but it is an identity check and not the bound: one
 * thing moves the guest inside an epilogue and it re-keys the record as it
 * does, so a delivery that still finds a different ELR is on a path this did
 * not anticipate and reads the register instead.
 *
 * One path moves the guest inside the epilogue: a ptrace stop consumed on this
 * same tail, where the tracer writes a new PC before the epilogue delivers a
 * signal. ELR_EL1 is then the tracer's PC, and the comparison would miss the
 * one delivery this record is genuinely for, leaving it to read the marker out
 * of the register. signal_repark_sigreturn_x8 re-keys the record on the PC the
 * stop left behind instead of widening the comparison away, because only the
 * address moved: the guest, its epilogue and the X8 owed to it are the same,
 * and every delivery that did not come through that stop still has to match.
 * What the stop hands the tracer through PTRACE_GETREGSET, and what the shim
 * does with an X8 the tracer writes back, are pre-existing and out of this
 * record's reach; docs/internals.md measures both.
 *
 * Per-vCPU: TLS, like cpu_tlbi_req and cpu_restart_req.
 */
static _Thread_local struct {
    bool valid;
    uint64_t elr; /* ELR_EL1 the value belongs to */
    uint64_t x8;  /* what the guest had in X8 at that ELR */
} sigreturn_x8;

void signal_forget_sigreturn_x8(void)
{
    sigreturn_x8.valid = false;
}

void signal_repark_sigreturn_x8(hv_vcpu_t vcpu)
{
    if (!sigreturn_x8.valid)
        return;
    sigreturn_x8.elr = vcpu_get_sysreg(vcpu, HV_SYS_REG_ELR_EL1);
}

/* Hand the shim the X8 that EL0 must see when it drops the frame it is holding,
 * by writing it into the frame's own X8 slot.
 *
 * That slot cannot collide with the marker the way a second register would: it
 * is EL1-only memory on this vCPU's exception stack, unreachable from EL0 and
 * unshared with any other vCPU, it holds nothing live once the frame is being
 * dropped, and the shim's pop retires it. A drop that reaches the tail without
 * a value published here gets the X8 the exception was taken with, which is
 * guest state rather than a wire value.
 *
 * Two callers publish, each because its X8 can differ from the one the frame
 * was entered with and each where the frame is provably live. rt_sigreturn
 * rebuilds the register set and always arrives through HVC #5. The BRK ptrace
 * stop on HVC #10 hands the registers to a tracer that may write them, and
 * handle_brk loads the frame without popping it.
 *
 * The bound is the EL1 stack region, not the shim data block that contains it.
 * The block holds the shim-globals cache at the bottom -- identity slots,
 * urandom ring, attention bitmask -- and only the slots thread_alloc_sp_el1
 * carves from the top are stack. An SP_EL1 that is wrong but still inside the
 * block would otherwise pass, and the write would land in that cache: silent
 * corruption of live shim state where the whole point of the check is to
 * report. thread_sp_el1_region derives the slots from the constants the
 * allocator hands them out with.
 */
static void shim_publish_frame_x8(hv_vcpu_t vcpu,
                                  const guest_t *g,
                                  uint64_t x8_for_el0)
{
    uint64_t sp_el1 = vcpu_get_sysreg(vcpu, HV_SYS_REG_SP_EL1);
    uint64_t lo, hi;

    thread_sp_el1_region(g, &lo, &hi);

    if (sp_el1 < lo || sp_el1 > hi - SHIM_FRAME_BYTES) {
        /* Nothing that took an exception through the shim can be here. Report
         * it rather than write; the shim then hands EL0 the X8 the frame was
         * entered with.
         */
        log_error(
            "shim frame: SP_EL1 0x%llx is outside the EL1 stack region "
            "[0x%llx, 0x%llx)",
            (unsigned long long) sp_el1, (unsigned long long) lo,
            (unsigned long long) hi);
        return;
    }

    uint8_t *frame = (uint8_t *) g->host_base + sp_el1;
    memcpy(frame + SHIM_FRAME_OFF_X8, &x8_for_el0, sizeof(x8_for_el0));
}

void signal_publish_live_x8(hv_vcpu_t vcpu, const guest_t *g)
{
    shim_publish_frame_x8(vcpu, g, vcpu_get_gpr(vcpu, 8));
}

/* Fill the rt_sigframe for delivering @signum: siginfo from the pending fault
 * or the queued RT metadata, a ucontext carrying a fresh SROP cookie (also
 * returned in *cookie_out) and the mask rt_sigreturn must restore, the saved
 * register file, the extended context chain, and the thread's altstack
 * description. Consumes the pending fault and the sigsuspend saved mask, so it
 * runs once per delivery, after the vCPU state has been captured.
 */
static void signal_build_frame(hv_vcpu_t vcpu,
                               int signum,
                               signal_rt_info_t rt_info,
                               const uint64_t saved_regs[31],
                               uint64_t saved_sp,
                               uint64_t saved_pc,
                               uint64_t saved_pstate,
                               linux_rt_sigframe_t *frame,
                               uint64_t *cookie_out)
{
    _Atomic uint64_t *blocked = thread_blocked_ptr();
    uint64_t *saved_ptr = thread_saved_blocked_ptr();
    bool *valid_ptr = thread_saved_valid_ptr();

    memset(frame, 0, sizeof(*frame));

    /* siginfo: fault signals use si_code/si_addr from pending_fault; queued RT
     * signals preserve sender metadata and sigval.
     */
    frame->info.si_signo = signum;
    if (pending_fault.valid) {
        frame->info.si_code = pending_fault.si_code;

        /* si_addr overlaps si_pid/si_uid at offset 16 in the siginfo union. On
         * aarch64-linux, si_addr is a 64-bit pointer occupying both int32_t
         * fields. Write it via memcpy to avoid strict aliasing.
         */
        memcpy(&frame->info.si_pid, &pending_fault.addr, 8);
    } else {
        frame->info.si_code = rt_info.si_code;
        frame->info.si_pid = rt_info.si_pid;
        frame->info.si_uid = (int32_t) rt_info.si_uid;
        frame->info.si_value = rt_info.si_ptr;
    }

    /* ucontext: embed a per-delivery cookie in uc_flags for SROP validation.
     * rt_sigreturn checks this before restoring state. Low priority (guest is
     * same trust domain) but prevents accidental frame corruption from
     * redirecting execution.
     */
    uint64_t cookie;
    arc4random_buf(&cookie, sizeof(cookie));
    cookie |=
        1; /* Ensure nonzero because zero uc_flags means uncookied frame */
    frame->uc.uc_flags = cookie;
    *cookie_out = cookie;
    frame->uc.uc_link = 0;

    /* If delivering from sigsuspend, store the ORIGINAL blocked mask so
     * rt_sigreturn restores it (not the temporary sigsuspend mask).
     */
    if (*valid_ptr) {
        frame->uc.uc_sigmask = *saved_ptr;
        *valid_ptr = false;
    } else {
        frame->uc.uc_sigmask =
            atomic_load_explicit(blocked, memory_order_relaxed);
    }

    /* sigcontext: save all registers. fault_address: for synchronous faults
     * (BRK, segfault), set to the faulting address; for asynchronous signals,
     * zero. frame_esr: raw ESR_EL1 for the extended context chain. SIGTRAP
     * handlers read this to determine the BRK immediate value.
     */
    uint64_t frame_esr = 0;
    if (pending_fault.valid) {
        frame->uc.uc_mcontext.fault_address = pending_fault.addr;
        frame_esr = pending_fault.esr;
        pending_fault.valid = false; /* Consume (one-shot) */
    }

    memcpy(frame->uc.uc_mcontext.regs, saved_regs, 31 * sizeof(uint64_t));
    frame->uc.uc_mcontext.sp = saved_sp;
    frame->uc.uc_mcontext.pc = saved_pc;
    frame->uc.uc_mcontext.pstate = saved_pstate;

    /* Extended context chain in __reserved area (FPSIMD + optional ESR). The
     * ESR context lets signal handlers read the exception syndrome (e.g., BRK
     * immediate from ESR ISS[15:0]) to determine trap type.
     */
    build_sigcontext_reserved(frame->uc.uc_mcontext.__reserved, frame_esr,
                              vcpu);

    /* Save the per-thread altstack info in uc_stack for gdb/tools */
    thread_entry_t *thr = current_thread;
    frame->uc.uc_stack.ss_sp = thr ? thr->altstack_sp : 0;
    frame->uc.uc_stack.ss_flags = thr ? thr->altstack_flags : LINUX_SS_DISABLE;
    frame->uc.uc_stack._pad = 0;
    frame->uc.uc_stack.ss_size = thr ? thr->altstack_size : 0;
    if (thr && thr->on_altstack)
        frame->uc.uc_stack.ss_flags |= LINUX_SS_ONSTACK;
}

/* Build and install the rt_sigframe for `signum` on the current thread, with
 * sig_lock held on entry and released on every return path. Shared by
 * signal_deliver() (signal selected from the process-wide pending set) and
 * signal_deliver_fault() (synchronous fault forced onto the faulting thread).
 * rt_info supplies si_code/si_pid/sigval when no thread-local pending_fault is
 * set; the pending_fault is consumed (one-shot) when valid.
 *
 * Returns 1 if a handler frame was installed, 0 if the signal was ignored, and
 * -1 (with *exit_code set) when the default disposition terminates the guest.
 */
static int deliver_signal_locked(hv_vcpu_t vcpu,
                                 guest_t *g,
                                 int signum,
                                 signal_rt_info_t rt_info,
                                 int *exit_code)
{
    _Atomic uint64_t *blocked = thread_blocked_ptr();

    /* signum is 1..64 from the caller; the static analyzer cannot see the
     * bound, so gate the array access defensively.
     */
    int idx = signum - 1;
    if (!RANGE_CHECK(idx, 0, LINUX_NSIG)) {
        pthread_mutex_unlock(&sig_lock);
        return 0;
    }
    linux_sigaction_t *act = &sig_state.actions[idx];

    /* Check handler type */
    if (act->sa_handler == LINUX_SIG_IGN) {
        /* Ignored; discard signal. Clear any stale fault info so it does not
         * leak into a later signal delivery.
         */
        pending_fault.valid = false;
        pthread_mutex_unlock(&sig_lock);
        return 0;
    }

    if (act->sa_handler == LINUX_SIG_DFL) {
        /* Apply default disposition */
        sig_disposition_t disp = signal_default_disposition(signum);
        pending_fault.valid = false;
        switch (disp) {
        case SIG_DISP_TERM:
        case SIG_DISP_CORE:
            *exit_code = 128 + signum;
            pthread_mutex_unlock(&sig_lock);
            return -1; /* Terminate */
        case SIG_DISP_IGN:
        case SIG_DISP_CONT:
        case SIG_DISP_STOP:
            pthread_mutex_unlock(&sig_lock);
            return 0; /* Ignore (STOP/CONT not meaningful for elfuse) */
        }
    }

    /* Deliver to user handler: build rt_sigframe on guest stack */

    /* Past every disposition that discards the signal, so this is the point a
     * handler frame is committed to. An armed SVC restart has to come off here,
     * before the state below is snapshotted: the frame would otherwise capture
     * the rewound PC together with the live X8, which is the shim's TLBI wire
     * value rather than the syscall number, and rt_sigreturn would re-execute
     * the SVC as whatever syscall that value names. Undoing the rewind also
     * gives the guest back the EINTR it was going to get, which this signal now
     * explains. See syscall_restart_arm in syscall/proc.h.
     *
     * Only on the syscall-return path, though. A vCPU kicked at EL0 after the
     * ERET has already taken the restart: PC sits on the rewound SVC with the
     * guest's argument still in X0 and the shim frame's X8 restored, and
     * ELR_EL1 still holds the rewound value because no exception has replaced
     * it. Cancel would match that stale ELR and write the EINTR into the live
     * X0, the frame would save it, and the SVC would run after rt_sigreturn
     * with -4 as its first argument. Leaving the restart alone is what Linux
     * shows: the handler runs before the restarted call. The armed record is
     * left alone, but the handler's own first syscall (rt_sigreturn at the
     * latest) is the next dispatch, fails the ELR and syscall-number witness,
     * and clears it. The SVC re-executed after rt_sigreturn therefore reads as
     * a fresh call, so syscall_is_restarted() is false there: a connect that
     * finished while the handler ran reports EISCONN where Linux returns 0.
     * Narrow (a leader-work EINTR, then an EL0 kick before the rewound SVC
     * runs), and left as is: keeping the record alive across the handler would
     * let it match an unrelated later call at the same SVC site.
     */
    uint64_t cur_cpsr = 0;
    hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &cur_cpsr);
    bool el0_preempt = (cur_cpsr & 0xfULL) == 0;
    if (!el0_preempt)
        syscall_restart_cancel(vcpu);

    /* 1. Save current vCPU state.
     *
     * ELR_EL1/SPSR_EL1 hold the interrupted EL0 return state only while the
     * guest is unwinding a syscall (it is at EL1 in the shim, about to ERET).
     * When the vCPU was preempted while executing EL0 code -- a tight compute
     * loop interrupted by SIGALRM, or the cross-process guest-signal transport
     * (SIGUSR2) firing mid-execution -- the live interrupted state is in
     * HV_REG_PC / HV_REG_CPSR and ELR_EL1 is stale from the previous syscall.
     * Redirecting via ELR_EL1 alone is then a no-op because the resume uses
     * HV_REG_PC, so the handler never runs and the X0..X2 writes below clobber
     * the interrupted registers instead. Detect the EL0-preemption case from
     * the live PSTATE (M[3:0]==0 => EL0t) and use PC for both save and
     * redirect.
     */
    uint64_t saved_regs[31];
    uint64_t saved_sp, saved_pc, saved_pstate;

    vcpu_snapshot_gprs(vcpu, saved_regs);
    saved_sp = vcpu_get_sysreg(vcpu, HV_SYS_REG_SP_EL0);
    if (el0_preempt) {
        hv_vcpu_get_reg(vcpu, HV_REG_PC, &saved_pc);
        saved_pstate = cur_cpsr;
    } else {
        saved_pc = vcpu_get_sysreg(vcpu, HV_SYS_REG_ELR_EL1);
        saved_pstate = vcpu_get_sysreg(vcpu, HV_SYS_REG_SPSR_EL1);
    }

    /* X8 is not the guest's while the drop-frame marker occupies it, and an
     * rt_sigreturn earlier in this same epilogue leaves the marker live with
     * ELR_EL1 on the instruction the guest is about to resume, which can be an
     * SVC it has not executed yet. Snapshotting the register there would record
     * the marker as the guest's X8, and the handler's own rt_sigreturn would
     * hand it back, so that SVC would run as syscall 2. Take what rt_sigreturn
     * parked instead. A record exists only inside the epilogue that wrote it,
     * so there is no later delivery for this to reach; see sigreturn_x8.
     */
    if (!el0_preempt && sigreturn_x8.valid && sigreturn_x8.elr == saved_pc) {
        saved_regs[8] = sigreturn_x8.x8;
        sigreturn_x8.valid = false;
    }

    /* 1b. rseq abort: if the thread is in a restartable sequence critical
     * section, abort it. Linux does this on every signal delivery.
     */
    if (current_thread) {
        int rseq_rc = rseq_try_abort(g, current_thread->rseq_gva,
                                     current_thread->rseq_signature, &saved_pc);
        if (rseq_rc == 1)
            hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, saved_pc);
        if (rseq_rc == -1) {
            *exit_code = 128 + 11; /* SIGSEGV */
            pthread_mutex_unlock(&sig_lock);
            return -1;
        }
    }

    /* 2. Build the rt_sigframe */
    linux_rt_sigframe_t frame;
    uint64_t cookie;
    signal_build_frame(vcpu, signum, rt_info, saved_regs, saved_sp, saved_pc,
                       saved_pstate, &frame, &cookie);
    thread_entry_t *thr = current_thread;

    /* 3. Determine stack for signal frame: use altstack if SA_ONSTACK is set,
     * an altstack is configured, and the thread is not already on it. Across
     * fork, only the forking thread's altstack is preserved (via
     * signal_get_state). Worker thread altstacks start as SS_DISABLE in the
     * child, matching Linux kernel per-thread altstack semantics.
     */
    uint64_t signal_sp = saved_sp;
    bool use_altstack = false;
    if (thr && (act->sa_flags & LINUX_SA_ONSTACK) &&
        !(thr->altstack_flags & LINUX_SS_DISABLE) && !thr->on_altstack) {
        /* Place frame at top of altstack (stack grows down) */
        signal_sp = thr->altstack_sp + thr->altstack_size;
        use_altstack = true;
    }

    /* Proved in src/proved/sigframe.h: on success the frame is 16-byte aligned,
     * sits wholly below signal_sp without the subtraction wrapping, and stays
     * at or above the floor. The floor is the altstack base when running on
     * one, the bound signal_sp alone cannot express; on the normal stack it is
     * 0 and only the fits-below-SP bound applies.
     */
    uint64_t frame_sp;
    if (!sigframe_base(signal_sp, sizeof(frame),
                       use_altstack && thr ? thr->altstack_sp : 0, &frame_sp)) {
        log_error(
            "signal_deliver: no room for frame "
            "(signal_sp=0x%llx floor=0x%llx signum=%d)",
            (unsigned long long) signal_sp,
            (unsigned long long) (use_altstack && thr ? thr->altstack_sp : 0),
            signum);
        *exit_code = 128 + signum;
        pthread_mutex_unlock(&sig_lock);
        return -1;
    }

    /* Push the SROP cookie for validation on rt_sigreturn. If nesting exceeds
     * MAX_NESTED_SIGNALS, skip the cookie entirely (set uc_flags=0) so
     * rt_sigreturn does not mis-validate.
     */
    bool pushed_cookie = false;
    if (sigreturn_cookie_depth < MAX_NESTED_SIGNALS) {
        sigreturn_cookies[sigreturn_cookie_depth++] = cookie;
        pushed_cookie = true;
    } else {
        frame.uc.uc_flags = 0;
    }

    if (guest_write_small(g, frame_sp, &frame, sizeof(frame)) < 0) {
        /* Frame write failure terminates with default disposition */
        log_error(
            "signal_deliver: guest_write failed for "
            "frame_sp=0x%llx (signal_sp=0x%llx signum=%d frame_size=%zu)",
            (unsigned long long) frame_sp, (unsigned long long) signal_sp,
            signum, sizeof(frame));
        if (pushed_cookie)
            sigreturn_cookie_depth--;
        *exit_code = 128 + signum;
        pthread_mutex_unlock(&sig_lock);
        return -1;
    }

    /* 4. Redirect vCPU to signal handler */
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, frame_sp);
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, act->sa_handler);
    /* SPSR_EL1: EL0t (user mode) */
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1, 0);

    /* EL0-preemption delivery: the resume runs from HV_REG_PC, not via an ERET
     * that consumes ELR_EL1, so redirect the live PC/PSTATE directly. The
     * ELR_EL1/SPSR_EL1 writes above still cover the rt_sigreturn path, which
     * unwinds back to EL0 through the shim ERET.
     */
    if (el0_preempt) {
        hv_vcpu_set_reg(vcpu, HV_REG_PC, act->sa_handler);
        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0); /* EL0t */
    }

    /* X0 = signal number */
    hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t) signum);

    /* X30 (LR) = return address for signal handler. On aarch64-linux, the
     * kernel always sets LR to the vDSO's __kernel_rt_sigreturn (mov x8,#139;
     * svc #0; ret). The sa_restorer field is architecturally unused on aarch64;
     * the kernel ignores it. glibc leaves sa_restorer uninitialized (garbage);
     * musl sets it to __restore_rt. Match the kernel: always use the vDSO
     * trampoline.
     */
    hv_vcpu_set_reg(vcpu, HV_REG_X30, VDSO_BASE + VDSO_OFF_SIGRET);

    if (act->sa_flags & LINUX_SA_SIGINFO) {
        /* X1 = pointer to siginfo, X2 = pointer to ucontext */
        uint64_t siginfo_addr = frame_sp;
        uint64_t ucontext_addr = frame_sp + sizeof(linux_siginfo_t);
        hv_vcpu_set_reg(vcpu, HV_REG_X1, siginfo_addr);
        hv_vcpu_set_reg(vcpu, HV_REG_X2, ucontext_addr);
    }

    /* 5. Update blocked mask during handler execution. Sibling threads scan
     * this field atomically in thread_signal_deliverable, so a sequence of
     * plain read-modify-writes races with that scan. Compute the mask locally
     * and publish it once. No compare-and-swap: the only writers are the owning
     * thread and, before its pthread exists, the parent that cloned it, so the
     * two can never overlap.
     */
    uint64_t old_blocked = atomic_load_explicit(blocked, memory_order_relaxed);
    uint64_t new_blocked = old_blocked;
    if (!(act->sa_flags & LINUX_SA_NODEFER))
        new_blocked |= sig_bit(signum);
    new_blocked |= act->sa_mask;
    /* Never block SIGKILL/SIGSTOP */
    new_blocked &= ~(sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP));
    atomic_store_explicit(blocked, new_blocked, memory_order_release);

    /* 6. Track per-thread altstack usage */
    if (use_altstack && thr)
        thr->on_altstack = true;

    /* 7. Reset to SIG_DFL if SA_RESETHAND is set */
    if (act->sa_flags & LINUX_SA_RESETHAND) {
        act->sa_handler = LINUX_SIG_DFL;
        act->sa_flags &= ~LINUX_SA_SIGINFO;
        if (signum == LINUX_SIGCHLD) {
            sigchld_disp_refresh_locked();
            signal_sigchld_republish();
        }
    }
    sigchld_mask_changed(old_blocked, new_blocked);

    /* If delivery happens while returning from the syscall HVC path, the shim
     * still has the interrupted syscall frame on its EL1 stack. Tell it to drop
     * that frame so the handler PC/SP/LR/args installed above are not
     * overwritten before ERET. HVC #9 fault fallback uses the same marker when
     * it materializes a SIGSEGV frame; HVC #11 and BRK delivery paths do not
     * consume it. The EL0-preemption path resumes straight into the handler at
     * EL0 with no shim frame to drop, so the marker is neither needed nor
     * consulted.
     *
     * The marker is all this writes. What EL0 sees in X8 on that drop is
     * whatever stands in the frame's X8 slot: the value the exception was taken
     * with, or the one a publisher left there, which is an rt_sigreturn earlier
     * in this same epilogue or the BRK ptrace stop whose tracer injected this
     * signal. Neither is the marker, which is the whole point;
     * shim_publish_frame_x8 says why the slot and not a register.
     */
    if (!el0_preempt)
        hv_vcpu_set_reg(vcpu, HV_REG_X8, 2);

    pthread_mutex_unlock(&sig_lock);
    return 1;
}

static void signal_record_termination(int signum)
{
    termination_wait_status = signum;
    if (signal_default_disposition(signum) == SIG_DISP_CORE)
        termination_wait_status |= 0x80;
}

int signal_take_termination_wait_status(void)
{
    int status = termination_wait_status;
    termination_wait_status = 0;
    return status;
}

/* signal_deliver_one() consumed a signal the guest never observes, so the
 * caller should look at the next one. Distinct from the documented 0/1/-1
 * contract of deliver_signal_locked() and never escapes signal_deliver().
 */
#define SIGNAL_DELIVER_DISCARDED 2

static int signal_deliver_one(hv_vcpu_t vcpu, guest_t *g, int *exit_code);

int signal_deliver(hv_vcpu_t vcpu, guest_t *g, int *exit_code)
{
    /* Callers invoke this once per syscall epilogue, so stopping at the first
     * signal that turns out to be discarded (SIG_IGN, or a SIG_DFL disposition
     * of ignore/stop/continue) would let a lower-numbered ignored signal mask a
     * higher-numbered one the guest can actually see. Waiters decide whether to
     * wake using the same disposition filter -- see
     * signal_pending_interruption() and signal_first_waking_locked() -- so a
     * mismatch here strands them: rt_sigsuspend in particular returns expecting
     * a handler to run and restore its temporary mask, and nothing else does.
     *
     * Keep going past discarded signals to the first one that reaches the
     * guest. Each pass dequeues its signal, so the pending set shrinks and the
     * loop terminates.
     */
    for (;;) {
        int result = signal_deliver_one(vcpu, g, exit_code);
        if (result != SIGNAL_DELIVER_DISCARDED)
            return result;
    }
}

/* Select, dequeue, and act on one pending signal.
 *
 * Returns SIGNAL_DELIVER_DISCARDED when the signal was consumed without the
 * guest observing it, so the caller can move on to the next one.
 */
static int signal_deliver_one(hv_vcpu_t vcpu, guest_t *g, int *exit_code)
{
    pthread_mutex_lock(&sig_lock);
    _Atomic uint64_t *blocked = thread_blocked_ptr();

    /* Consider this thread's private (thread-directed) set plus the shared
     * (process-directed) set. Linux dequeue_signal() drains task->pending
     * before signal->shared_pending, so for a given signum the private instance
     * wins.
     */
    signal_pending_t *tp = current_thread ? &current_thread->tpending : NULL;
    uint64_t self_blocked = atomic_load_explicit(blocked, memory_order_relaxed);
    uint64_t thread_d = tp ? (pending_load(&tp->pending) & ~self_blocked) : 0;
    uint64_t shared_d = shared_visible_locked() & ~self_blocked;
    if ((thread_d | shared_d) == 0) {
        pthread_mutex_unlock(&sig_lock);
        return 0;
    }

    /* A wait that left its temporary mask for this delivery hands the saved
     * mask to the first frame built, so that frame goes to the signal the wait
     * claimed. A thread-directed signal delivered first would put the original
     * mask back at its rt_sigreturn, over the claimed one.
     */
    uint64_t claimed_here = 0;
    if (tp && *thread_saved_valid_ptr()) {
        for (uint64_t c = shared_claimed & shared_d; c; c &= c - 1) {
            int idx = bit_ctz64(c);
            if (shared_claim_owner[idx] == current_thread)
                claimed_here |= BIT64(idx);
        }
    }

    /* Linux dequeue_signal() drains task->pending before shared_pending, so the
     * private set wins even when the shared set holds a lower signal number.
     * Within the chosen set, pick the lowest pending unblocked signal.
     */
    int signum;
    signal_pending_t *src;
    if (claimed_here) {
        signum = bit_ctz64(claimed_here) + 1;
        src = &sig_state.shared;
    } else if (thread_d) {
        signum = bit_ctz64(thread_d) + 1;
        src = tp;
    } else {
        signum = bit_ctz64(shared_d) + 1;
        src = &sig_state.shared;
    }
    signal_rt_info_t rt_info = signal_default_info(signum);

    /* Dequeue: for RT signals, decrement count and only clear the pending bit
     * when the queue is empty. Standard signals are always cleared (single
     * instance, bitmask semantics).
     */
    if (signum >= LINUX_SIGRTMIN) {
        signal_rt_dequeue_locked(src, signum, &rt_info);
    } else {
        rt_info = signal_standard_peek_locked(src, signum);
        posix_timer_dequeued_locked(&rt_info);
        src->std_info_valid[signum - 1] = false;
        pending_clear(&src->pending, sig_bit(signum));
    }
    if (src == &sig_state.shared)
        shared_claim_release_locked(signum);

    /* A directed dequeue cleared a bit that only this thread's set held, so the
     * global hint must be recomputed from the surviving pending state.
     */
    refresh_pending_hint_locked();

    int result = deliver_signal_locked(vcpu, g, signum, rt_info, exit_code);
    if (result < 0) {
        signal_record_termination(signum);
        return result;
    }
    /* 0 means the signal was dequeued but never reached the guest. */
    return result == 0 ? SIGNAL_DELIVER_DISCARDED : result;
}

int signal_deliver_fault(hv_vcpu_t vcpu, guest_t *g, int signum, int *exit_code)
{
    /* Synchronous faults (SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP) are specific to
     * the thread that triggered them and must be delivered to that thread with
     * the thread-local fault info set by signal_set_fault_info(). Routing them
     * through the process-wide pending bitmask (signal_queue + signal_deliver)
     * is racy: another vCPU thread can dequeue the bit and deliver it with no
     * fault info (si_code becomes SI_USER, which makes a JVM treat a
     * recoverable implicit null-check as a fatal external signal), and two
     * threads faulting on the same signal collapse into one bit so one fault is
     * lost. Deliver directly here, never touching sig_state.pending.
     */
    pthread_mutex_lock(&sig_lock);

    /* Linux force_sig_info_to_task(): a forced synchronous fault cannot be
     * postponed or ignored. If the disposition is SIG_IGN or the signum is
     * blocked, reset to SIG_DFL and unblock before delivery, so the default
     * disposition terminates the process instead of resuming at the faulting PC
     * (SIG_IGN would re-fault forever) or running a handler the guest asked to
     * block.
     */
    int idx = signum - 1;
    if (RANGE_CHECK(idx, 0, LINUX_NSIG)) {
        _Atomic uint64_t *blocked = thread_blocked_ptr();
        linux_sigaction_t *act = &sig_state.actions[idx];
        uint64_t cur = atomic_load_explicit(blocked, memory_order_relaxed);
        if (act->sa_handler == LINUX_SIG_IGN || (cur & sig_bit(signum))) {
            act->sa_handler = LINUX_SIG_DFL;
            act->sa_flags &= ~LINUX_SA_SIGINFO;

            /* Published in one release store for the same reason
             * deliver_signal_locked does: siblings load this field lock-free
             * (signal_queue_thread_common, thread_signal_deliverable), so a
             * plain read-modify-write here races that scan.
             */
            atomic_store_explicit(blocked, cur & ~sig_bit(signum),
                                  memory_order_release);
            sigchld_mask_changed(cur, cur & ~sig_bit(signum));
        }
    }

    signal_rt_info_t rt_info = signal_default_info(signum);
    int result = deliver_signal_locked(vcpu, g, signum, rt_info, exit_code);
    if (result < 0)
        signal_record_termination(signum);
    return result;
}

/* rt_sigreturn. */

int signal_rt_sigreturn(hv_vcpu_t vcpu, guest_t *g)
{
    /* Read SP_EL0; frame was pushed at current SP */
    uint64_t sp;
    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SP_EL0, &sp);

    /* Read the rt_sigframe from guest stack */
    linux_rt_sigframe_t frame;
    if (guest_read_small(g, sp, &frame, sizeof(frame)) < 0)
        return -LINUX_EFAULT;

    /* Validate SROP cookie from uc_flags. Zero means the cookie was skipped
     * (nesting overflow or pre-existing frame); allow those.
     */
    uint64_t frame_cookie = frame.uc.uc_flags;
    if (frame_cookie != 0 && sigreturn_cookie_depth > 0) {
        uint64_t expected = sigreturn_cookies[sigreturn_cookie_depth - 1];
        if (frame_cookie != expected) {
            log_error(
                "rt_sigreturn: SROP cookie mismatch "
                "(expected=0x%llx got=0x%llx)",
                (unsigned long long) expected,
                (unsigned long long) frame_cookie);
            return -LINUX_EFAULT;
        }
        sigreturn_cookie_depth--;
    }

    /* Validate restored PC before touching any vCPU state. Reject addresses in
     * the EL1 shim or page table pool region; a crafted signal frame could
     * redirect execution into EL1 code. Must happen before GPR/SP/PSTATE
     * restore so that a failed check does not leave the vCPU with
     * partially-attacker-controlled state. The infra reserve sits at high IPA
     * (just below g->interp_base); use the runtime check rather than
     * compile-time constants.
     */
    uint64_t restored_pc = frame.uc.uc_mcontext.pc;
    if (guest_addr_in_infra(g, restored_pc))
        return -LINUX_EFAULT;

    /* Restore all 31 GPRs */
    vcpu_restore_gprs(vcpu, frame.uc.uc_mcontext.regs);

    /* Restore SP, PC, PSTATE */
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SP_EL0, frame.uc.uc_mcontext.sp);
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, restored_pc);

    /* Sanitize PSTATE: preserve EL0-safe bits, clear everything else. Bit
     * fields preserved (matching Linux kernel's valid_user_regs):
     *   [31:28] NZCV:   condition flags
     *   [27:26] RES0:   cleared
     *   [25]    TCO:    tag check override (MTE, EL0-accessible)
     *   [24]    DIT:    data independent timing (crypto, EL0-accessible)
     *   [23]    UAO:    cleared (EL1-only)
     *   [22]    PAN:    cleared (EL1-only)
     *   [21]    SS:     cleared (software step, debug)
     *   [20]    IL:     cleared (illegal state)
     *   [12]    SSBS:   speculative store bypass (EL0-accessible)
     *   [11:10] BTYPE:  BTI branch type (EL0-accessible, harmless)
     *   [9:0]   cleared (DAIF, mode bits)
     * Mask: 0xF3001C00
     */
    hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1,
                        frame.uc.uc_mcontext.pstate & 0xF3001C00ULL);

    /* Restore FPSIMD state from the sigcontext __reserved area. The FPSIMD
     * context starts at offset 0 of __reserved (after magic/size).
     */
    const uint8_t *reserved = frame.uc.uc_mcontext.__reserved;
    uint32_t fpsimd_magic;
    memcpy(&fpsimd_magic, reserved, 4);
    if (fpsimd_magic == FPSIMD_MAGIC) {
        uint32_t fpsr32, fpcr32;
        memcpy(&fpsr32, reserved + 8, 4);
        memcpy(&fpcr32, reserved + 12, 4);
        hv_vcpu_set_reg(vcpu, HV_REG_FPSR, fpsr32);
        hv_vcpu_set_reg(vcpu, HV_REG_FPCR, fpcr32);
        for (int i = 0; i < 32; i++) {
            hv_simd_fp_uchar16_t vreg;
            memcpy(&vreg, reserved + 16 + (size_t) i * 16, 16);
            vcpu_set_simd(vcpu, (unsigned) i, vreg);
        }
    }

    /* Restore signal mask and update altstack-in-use flag. If the restored SP
     * is still within the altstack range (nested signal case), keep
     * on_altstack=1. Matches Linux kernel's restore_altstack.
     *
     * The mask can unblock SIGALRM, as in signal_rt_sigprocmask.
     */
    itimer_real_settle();
    pthread_mutex_lock(&sig_lock);
    _Atomic uint64_t *blocked = thread_blocked_ptr();

    /* Published in one release store, not built up in place. sig_lock only
     * serializes the writers; thread_signal_deliverable reads this field
     * lock-free from the run loop, so a plain two-step update is a data race
     * that ThreadSanitizer reports and that can expose the intermediate value.
     * signal_restore_blocked publishes the same field the same way.
     */
    uint64_t restored_mask = frame.uc.uc_sigmask &
                             ~(sig_bit(LINUX_SIGKILL) | sig_bit(LINUX_SIGSTOP));
    uint64_t old_mask = atomic_load_explicit(blocked, memory_order_relaxed);
    atomic_store_explicit(blocked, restored_mask, memory_order_release);
    sigchld_mask_changed(old_mask, restored_mask);
    if (current_thread) {
        uint64_t restored_sp = frame.uc.uc_mcontext.sp;
        if (current_thread->altstack_sp &&
            restored_sp >= current_thread->altstack_sp &&
            restored_sp <
                current_thread->altstack_sp + current_thread->altstack_size)
            current_thread->on_altstack = true;
        else
            current_thread->on_altstack = false;
    }
    pthread_mutex_unlock(&sig_lock);

    /* Tell the EL1 shim to drop its saved syscall frame. rt_sigreturn has
     * restored the complete guest register state here; letting the shim restore
     * X1-X30 from the rt_sigreturn syscall entry would corrupt the interrupted
     * context.
     *
     * X8 is restored above with the other 30 GPRs and then handed over again,
     * because the marker is written into the same register. Without that second
     * hand-off the marker is what the ERET delivers, and a frame whose saved PC
     * sits on an SVC issues it as syscall 2. The same value is parked for a
     * signal delivered later in this epilogue, which snapshots the register
     * itself and would otherwise write the marker into the frame it builds. The
     * park dies at the next vCPU resume whether or not anything took it.
     */
    uint64_t restored_x8 = frame.uc.uc_mcontext.regs[8];
    shim_publish_frame_x8(vcpu, g, restored_x8);
    sigreturn_x8.valid = true;
    sigreturn_x8.elr = restored_pc;
    sigreturn_x8.x8 = restored_x8;
    hv_vcpu_set_reg(vcpu, HV_REG_X8, 2);

    /* Return SYSCALL_EXEC_HAPPENED to skip the normal X0 writeback, since
     * sigreturn has restored the entire register set.
     */
    return SYSCALL_EXEC_HAPPENED;
}
