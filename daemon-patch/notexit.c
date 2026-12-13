// notexit.c -- 拦住 scene-daemon 的 exit/exit_group，让自校验失败后也活下来
//
// 原理：PTRACE_SYSCALL 单步，命中 x8==94(exit_group) / 93(exit) 时把系统调用号
// 改成非法值（ENOSYS），进程继续跑；其余系统调用原样放行。
// 用法: notexit <pid>
// 说明：需要 root；tracer 退出后守护进程继续运行（detach 时恢复）。

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <signal.h>
#include <time.h>

#define SYS_exit        93
#define SYS_exit_group  94
#define NT_PRSTATUS     1

struct arm64_regs {
    unsigned long long regs[31];
    unsigned long long sp;
    unsigned long long pc;
    unsigned long long pstate;
};

static int get_regs(pid_t pid, struct arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void *) NT_PRSTATUS, &iov);
}

static int set_regs(pid_t pid, struct arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void *) NT_PRSTATUS, &iov);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <pid>\n", argv[0]); return 2; }
    pid_t pid = (pid_t) atoi(argv[1]);

    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        fprintf(stderr, "attach failed: %s\n", strerror(errno));
        return 3;
    }
    int st = 0;
    waitpid(pid, &st, 0);

    // 只跟主线程 + 其它线程可选；这里跟全部线程由 in-thread 处理太复杂，
    // 简化：只跟主线程（daemon 的 exit 一般来自主 goroutine 或任意 goroutine，
    // 但 Go 的 os.Exit 最终会落到 exit_group，主线程被拦即可让进程不死）。
    ptrace(PTRACE_SETOPTIONS, pid, 0, (void *) PTRACE_O_TRACESYSGOOD);

    int blocked = 0;
    for (;;) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0) break;
        if (waitpid(pid, &st, 0) < 0) break;
        if (WIFEXITED(st) || WIFSIGNALED(st)) break;

        int sig = WSTOPSIG(st);
        if (sig == (SIGTRAP | 0x80)) {
            struct arm64_regs r;
            if (get_regs(pid, &r) != 0) continue;
            // 系统调用入口：x8 = 调用号
            if (r.regs[8] == SYS_exit_group || r.regs[8] == SYS_exit) {
                fprintf(stderr, "[notexit] blocked %s(%llu) at pc=%#llx\n",
                        r.regs[8] == SYS_exit ? "exit" : "exit_group",
                        r.regs[0], (unsigned long long) r.pc);
                r.regs[8] = 0xFFFF;      // 非法系统调用号 -> ENOSYS
                set_regs(pid, &r);
                blocked++;
            }
        } else if (sig != 0 && sig != SIGTRAP) {
            ptrace(PTRACE_SYSCALL, pid, 0, (void *) (long) sig);
        }
    }
    printf("tracer exiting, blocked=%d\n", blocked);
    return 0;
}
