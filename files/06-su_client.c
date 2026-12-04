// 06-su_client.c — 连 05-root_daemon 的 su 客户端。
//
// 原理：
//   su 本身不是 setuid 二进制，普通 exec 即可。它只负责连 daemon 的抽象 socket，
//   把命令交过去，再双向转发 stdin/stdout。真正的 uid 0 由 daemon fork 的 shell 提供。
//   这样可以绕开 app 的 no_new_privs / SELinux exec 限制。
//
// 用法：
//   su                     交互 root shell
//   su -c "id"             执行一条命令
//   su cmd arg...          执行命令（拼成 sh -c 参数）
//
// 编译：
//   $NDK/clang --target=aarch64-linux-android21 -static -O2 -o su 06-su_client.c

#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCK "rootsu"

/* 追加格式化内容；返回值 >= 0 是新的偏移，-1 表示放不下。 */
static int appendf(char *buf, size_t cap, size_t off, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (off >= cap)
        return -1;
    va_start(ap, fmt);
    n = vsnprintf(buf + off, cap - off, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - off)
        return -1;
    return (int)(off + (size_t)n);
}

static int connect_daemon(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    socklen_t len;

    if (fd < 0)
        return -1;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    a.sun_path[0] = '\0';
    strncpy(a.sun_path + 1, SOCK, sizeof(a.sun_path) - 2);
    len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(SOCK));

    if (connect(fd, (struct sockaddr *)&a, len) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    char req[4096];
    size_t off = 0;
    int fd;
    char buf[8192];
    int stdin_open = 1;
    int plen;

    if (argc >= 3 && strcmp(argv[1], "-c") == 0) {
        plen = appendf(req, sizeof(req), off, "EXEC %s\n", argv[2]);
        if (plen < 0)
            goto too_long;
        off = (size_t)plen;
    } else if (argc >= 2) {
        int i;
        plen = appendf(req, sizeof(req), off, "EXEC");
        if (plen < 0)
            goto too_long;
        off = (size_t)plen;
        for (i = 1; i < argc; i++) {
            plen = appendf(req, sizeof(req), off, " %s", argv[i]);
            if (plen < 0)
                goto too_long;
            off = (size_t)plen;
        }
        plen = appendf(req, sizeof(req), off, "\n");
        if (plen < 0)
            goto too_long;
        off = (size_t)plen;
    } else {
        memcpy(req, "SHELL\n", 7);
        off = 6;
    }

    fd = connect_daemon();
    if (fd < 0) {
        fprintf(stderr, "su: daemon not running (@%s)\n", SOCK);
        return 1;
    }
    if (write(fd, req, off) < 0) {
        close(fd);
        return 1;
    }

    for (;;) {
        fd_set rf;
        int r;
        FD_ZERO(&rf);
        if (stdin_open)
            FD_SET(STDIN_FILENO, &rf);
        FD_SET(fd, &rf);

        r = select(fd + 1, &rf, NULL, NULL, NULL);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (stdin_open && FD_ISSET(STDIN_FILENO, &rf)) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) {
                stdin_open = 0;
                shutdown(fd, SHUT_WR);
            } else if (write(fd, buf, n) < 0) {
                break;
            }
        }

        if (FD_ISSET(fd, &rf)) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (write(STDOUT_FILENO, buf, n) < 0)
                break;
        }
    }
    close(fd);
    return 0;

too_long:
    fprintf(stderr, "su: command too long (max %zu bytes)\n", sizeof(req) - 1);
    return 1;
}
