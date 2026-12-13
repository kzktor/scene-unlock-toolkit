// notexit.c -- 全线程版：拦住 daemon 的 exit_group，并吞掉 kill 类信号
//
// 与上一版的区别：上一版只 trace 主线程 tid，信号/退出落到别的线程就拦不到。
// 这一版：遍历 /proc/<pid>/task 全部线程逐个 attach，用 waitpid(-1, __WALL)
// 统一收割，PTRACE_O_TRACECLONE 跟随新线程。
//
// 规则：
//   x8 == 94 (exit_group)  -> 改成非法号（ENOSYS），进程继续
//   x8 == 93 (exit)        -> 放行（线程退出，Go runtime 需要）
//   其它信号停             -> 打印并吞掉（SIGKILL/SIGSTOP 由内核处理）
//
// 用法: notexit <pid>

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/types.h>

#define NT_PRSTATUS 1
#define SYS_exit_group_num 94

struct arm64_regs {
    unsigned long long regs[31];
    unsigned long long sp, pc, pstate;
};

static int get_regs(pid_t pid, struct arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void *) NT_PRSTATUS, &iov);
}
static int set_regs(pid_t pid, struct arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void *) NT_PRSTATUS, &iov);
}

/* 已 attach 的线程表 */
#define MAXT 512
static pid_t tids[MAXT];
static int ntids = 0;

static int has(pid_t t) { for (int i = 0; i < ntids; i++) if (tids[i] == t) return 1; return 0; }
static void add(pid_t t) { if (!has(t) && ntids < MAXT) tids[ntids++] = t; }
static void del(pid_t t) { for (int i = 0; i < ntids; i++) if (tids[i] == t) { tids[i] = tids[--ntids]; return; } }

static void attach_thread(pid_t t) {
    if (ptrace(PTRACE_ATTACH, t, 0, 0) == 0) {
        int st;
        waitpid(t, &st, __WALL);
        ptrace(PTRACE_SETOPTIONS, t, 0,
               (void *) (long) (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE));
        add(t);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <pid>\n", argv[0]); return 2; }
    pid_t pid = (pid_t) atoi(argv[1]);

    /* 1) attach 所有现存线程 */
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *d = opendir(path);
    if (!d) { fprintf(stderr, "open %s: %s\n", path, strerror(errno)); return 3; }
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        attach_thread((pid_t) atoi(e->d_name));
    }
    closedir(d);
    if (ntids == 0) { fprintf(stderr, "no thread attached\n"); return 4; }
    fprintf(stderr, "[notexit] attached %d threads of %d\n", ntids, pid);

    long blocked = 0, swallowed = 0;
    for (;;) {
        int st;
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) {
            if (errno == ECHILD) break;          /* 所有线程都没了 */
            if (errno == EINTR) continue;
            break;
        }

        if (WIFEXITED(st) || WIFSIGNALED(st)) {
            del(t);
            if (ntids == 0) break;
            continue;
        }
        if (!WIFSTOPPED(st)) continue;

        int sig = WSTOPSIG(st);
        int ev = (st >> 16) & 0xff;

        if (ev == PTRACE_EVENT_CLONE) {
            unsigned long ntid = 0;
            ptrace(PTRACE_GETEVENTMSG, t, 0, &ntid);
            add((pid_t) ntid);
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }

        if (sig == (SIGTRAP | 0x80)) {
            struct arm64_regs r;
            if (get_regs(t, &r) == 0 && r.regs[8] == SYS_exit_group_num) {
                fprintf(stderr, "[notexit] blocked exit_group(%llu) tid=%d pc=%#llx\n",
                        r.regs[0], (int) t, (unsigned long long) r.pc);
                r.regs[8] = 0xFFFF;              /* 非法系统调用 -> ENOSYS */
                set_regs(t, &r);
                blocked++;
            }
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }

        if (sig == SIGTRAP) {                     /* 普通 trap：放行 */
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }

        /* 其它信号：吞掉（SIGKILL 不会走到这里） */
        fprintf(stderr, "[notexit] swallowed %d (%s) tid=%d\n", sig, strsignal(sig), (int) t);
        swallowed++;
        ptrace(PTRACE_SYSCALL, t, 0, 0);
    }

    fprintf(stderr, "[notexit] done: blocked=%ld swallowed=%ld\n", blocked, swallowed);
    return 0;
}
