// memread.c -- 通过 ptrace + process_vm_readv 读另一个进程的内存（root 下用）
// 用法: memread <pid> <start_hex> <len_hex> <outfile>
// 例:   memread 1234 7e37872000 30b000 /data/local/tmp/ro.bin
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/syscall.h>
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <pid> <start_hex> <len_hex> <outfile>\n", argv[0]);
        return 2;
    }
    pid_t pid = (pid_t) atoi(argv[1]);
    unsigned long long start = strtoull(argv[2], NULL, 16);
    unsigned long long len = strtoull(argv[3], NULL, 16);
    const char *out = argv[4];

    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        fprintf(stderr, "attach failed: %s\n", strerror(errno));
        return 3;
    }
    int st = 0;
    waitpid(pid, &st, 0);

    FILE *f = fopen(out, "wb");
    if (!f) { fprintf(stderr, "open out failed: %s\n", strerror(errno)); ptrace(PTRACE_DETACH, pid, 0, 0); return 4; }

    unsigned char buf[65536];
    unsigned long long done = 0;
    while (done < len) {
        size_t n = (size_t) ((len - done) > sizeof(buf) ? sizeof(buf) : (len - done));
        struct iovec local = { buf, n };
        struct iovec remote = { (void *) (start + done), n };
        ssize_t r = (ssize_t) syscall(__NR_process_vm_readv, pid, &local, 1UL, &remote, 1UL, 0UL);
        if (r <= 0) {
            // 读不到（未映射/权限），补零继续，保证偏移对齐
            memset(buf, 0, n);
            fwrite(buf, 1, n, f);
            done += n;
            continue;
        }
        fwrite(buf, 1, (size_t) r, f);
        done += (unsigned long long) r;
    }
    fclose(f);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    printf("read %llu bytes from %#llx -> %s\n", done, start, out);
    return 0;
}
