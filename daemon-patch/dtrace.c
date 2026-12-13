// dtrace.c -- 璁板綍 daemon 涓存鍓嶇殑绯荤粺璋冪敤涓庝俊鍙凤紙PTRACE_SYSCALL锛?//
// 鐢ㄦ硶: dtrace <pid> [outfile]
// 浼?attach 鍒扮洰鏍囨墍鏈夌嚎绋嬶紝璁板綍锛?//   - 鏀跺埌鐨勪俊鍙?//   - 鍏虫敞闆嗗悎閲岀殑绯荤粺璋冪敤锛坈lose/exit/exit_group/kill/tgkill/flock/fcntl/execve鈥︼級
// 杩涚▼缁撴潫鎴?tracer 閫€鍑烘椂锛屾妸鏈€杩?64 鏉¤褰曞啓鍒?outfile锛堥粯璁?/data/local/tmp/dtrace.log锛?
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <stdarg.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>

#define NT_PRSTATUS 1
struct arm64_regs { unsigned long long r[31]; unsigned long long sp, pc, pstate; };

static int get_regs(pid_t p, struct arm64_regs *r) {
    struct iovec io = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, p, (void *)NT_PRSTATUS, &io);
}

#define MAXREC 512
static struct { char line[160]; } ring[MAXREC];
static int rn = 0;

static void rec(const char *fmt, ...) {
    va_list ap;
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    char body[128];
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    snprintf(ring[rn % MAXREC].line, sizeof(ring[rn % MAXREC].line),
             "%02d:%02d:%02d %s", tm.tm_hour, tm.tm_min, tm.tm_sec, body);
    rn++;
}

static const char *sysname(long nr) {
    switch (nr) {
        case 57: return "close";
        case 93: return "exit";
        case 94: return "exit_group";
        case 129: return "kill";
        case 130: return "tkill";
        case 131: return "tgkill";
        case 32: return "flock";
        case 25: return "fcntl";
        case 221: return "execve";
        case 260: return "wait4";
        case 220: return "clone";
        case 117: return "ptrace";
        default: return NULL;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <pid> [out]\n", argv[0]); return 2; }
    pid_t pid = atoi(argv[1]);
    const char *out = argc > 2 ? argv[2] : "/data/local/tmp/dtrace.log";

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *d = opendir(path);
    if (!d) { fprintf(stderr, "opendir: %s\n", strerror(errno)); return 3; }
    struct dirent *e;
    int n = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        pid_t t = atoi(e->d_name);
        if (ptrace(PTRACE_ATTACH, t, 0, 0) == 0) {
            int st; waitpid(t, &st, __WALL);
            ptrace(PTRACE_SETOPTIONS, t, 0, (void *)(long)(PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE));
            n++;
        }
    }
    closedir(d);
    rec("attached %d threads of %d", n, pid);

    for (;;) {
        int st;
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) { if (errno == ECHILD) break; if (errno == EINTR) continue; break; }
        if (WIFEXITED(st)) { rec("tid %d exited code=%d", t, WEXITSTATUS(st)); continue; }
        if (WIFSIGNALED(st)) { rec("tid %d killed by signal %d", t, WTERMSIG(st)); continue; }
        if (!WIFSTOPPED(st)) continue;

        int sig = WSTOPSIG(st);
        int ev = (st >> 16) & 0xff;
        if (ev == PTRACE_EVENT_CLONE) {
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }
        if (sig == (SIGTRAP | 0x80)) {
            struct arm64_regs r;
            if (get_regs(t, &r) == 0) {
                const char *nm = sysname((long)r.r[8]);
                if (nm) rec("tid %d sys %s(%ld) a0=%#llx", t, nm, (long)r.r[8], r.r[0]);
            }
            ptrace(PTRACE_SYSCALL, t, 0, 0);
            continue;
        }
        if (sig != SIGTRAP) {
            rec("tid %d signal %d (%s)", t, sig, strsignal(sig));
        }
        ptrace(PTRACE_SYSCALL, t, 0, 0);
    }

    FILE *f = fopen(out, "w");
    if (f) {
        int start = rn > MAXREC ? rn - MAXREC : 0;
        for (int i = start; i < rn; i++) fprintf(f, "%s\n", ring[i % MAXREC].line);
        fclose(f);
    }
    return 0;
}

