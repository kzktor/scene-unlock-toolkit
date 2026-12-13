// dwatch.c -- 闆跺紑閿€鐨?daemon 閫€鍑哄彇璇?//
// 涓庝笂涓€鐗堜笉鍚岋細鐢?PTRACE_SEIZE + PTRACE_O_TRACEEXIT锛?// 鍙湪**杩涚▼閫€鍑洪偅涓€鍒?*鍋滀竴娆★紝骞虫椂瀹屽叏涓嶅仠锛堜笉鍋?PTRACE_SYSCALL锛夈€?//
// 鐢ㄦ硶: dwatch <pid> [logfile]
// 璁板綍锛?//   - PTRACE_EVENT_EXIT锛氱嚎绋?pid銆侀€€鍑虹姸鎬侊紙exit code 鎴?signal锛?//   - 浠讳綍閫佽揪鐨勪俊鍙?// 鏃ュ織瀹炴椂 append + fsync锛宼racer 琚潃涔熶笉涓€?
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

static FILE *LOG;
static void logf_(const char *fmt, ...) {
    va_list ap;
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    if (!LOG) return;
    fprintf(LOG, "%02d:%02d:%02d ", tm.tm_hour, tm.tm_min, tm.tm_sec);
    va_start(ap, fmt);
    vfprintf(LOG, fmt, ap);
    va_end(ap);
    fputc('\n', LOG);
    fflush(LOG);
    fsync(fileno(LOG));
}

static void seize_all(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *d = opendir(path);
    if (!d) { logf_("opendir(%s) failed: %s", path, strerror(errno)); return; }
    struct dirent *e;
    int n = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        pid_t t = atoi(e->d_name);
        long opts = PTRACE_O_TRACEEXIT | PTRACE_O_TRACECLONE;
        if (ptrace(PTRACE_SEIZE, t, 0, (void *)opts) == 0) n++;
        else logf_("seize %d failed: %s", t, strerror(errno));
    }
    closedir(d);
    logf_("seized %d threads of %d", n, pid);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <pid> [log]\n", argv[0]); return 2; }
    pid_t pid = atoi(argv[1]);
    const char *path = argc > 2 ? argv[2] : "/data/local/tmp/dwatch.log";
    LOG = fopen(path, "a");
    if (!LOG) { perror("fopen"); return 3; }

    logf_("=== dwatch start for pid %d ===", pid);
    seize_all(pid);

    for (;;) {
        int st;
        pid_t t = waitpid(-1, &st, __WALL);
        if (t < 0) {
            if (errno == ECHILD) { logf_("no tracees left (ECHILD)"); break; }
            if (errno == EINTR) continue;
            logf_("waitpid: %s", strerror(errno));
            break;
        }
        if (WIFEXITED(st)) { logf_("tid %d WIFEXITED code=%d", t, WEXITSTATUS(st)); continue; }
        if (WIFSIGNALED(st)) { logf_("tid %d WIFSIGNALED sig=%d (%s)", t, WTERMSIG(st), strsignal(WTERMSIG(st))); continue; }
        if (!WIFSTOPPED(st)) continue;

        int sig = WSTOPSIG(st);
        int ev = (st >> 16) & 0xff;

        if (ev == PTRACE_EVENT_EXIT) {
            unsigned long msg = 0;
            ptrace(PTRACE_GETEVENTMSG, t, 0, &msg);
            logf_("*** PTRACE_EVENT_EXIT tid=%d status=%#lx (exit_code=%lu signal=%lu)",
                  t, msg, (msg >> 8) & 0xff, msg & 0x7f);
        } else if (ev == PTRACE_EVENT_CLONE) {
            unsigned long ntid = 0;
            ptrace(PTRACE_GETEVENTMSG, t, 0, &ntid);
            ptrace(PTRACE_CONT, t, 0, 0);
            continue;
        } else if (sig != SIGTRAP && sig != 0) {
            logf_("tid %d signal %d (%s)", t, sig, strsignal(sig));
        }

        ptrace(PTRACE_CONT, t, 0, (sig == SIGTRAP || ev) ? 0 : (void *)(long)sig);
    }

    logf_("=== dwatch end ===");
    fclose(LOG);
    return 0;
}

