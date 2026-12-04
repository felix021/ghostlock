// 05-root_daemon.c — uid 0 命令通道 daemon（精简参考实现）。
//
// 用途：
//   exploit 落地后，root 进程可能不适合 exec（X30 Max 的 graft 后 exec 会 panic），
//   或者你希望把 root 能力留在 daemon 里，通过 socket 下发命令。
//
// 协议（一行文本，'\n' 结尾）：
//   客户端 -> "EXEC <cmd>" 或 "SHELL"
//   注意：SHELL 只是把 daemon 的 stdin/stdout 接到 /bin/sh，没有分配 PTY。
//   job control、isatty、vim/top 这类交互程序不能正常工作；需要完整终端时，
//   在 daemon 里用 openpty + TIOCSCTTY 启动 shell，或在 root 下跑 dropbear。
//   daemon -> 执行 /system/bin/sh -c <cmd>，或起交互 sh
//
// 安全：
//   - 用 SO_PEERCRED 拿请求方真实 uid。
//   - 默认只允许 uid 0 和 2000（shell）；其他 uid 拒绝。
//   - 生产环境应加白名单/弹窗授权，这里只做最小示例。
//
// 编译（NDK）：
//   $NDK/clang --target=aarch64-linux-android21 -static -O2 \
//       05-root_daemon.c -o root_daemon
//
// 运行：
//   由 exploit 的 root 子进程 fork+exec 拉起，或由 root shell 手动启动。
//   daemon 自己保持 uid 0；它 fork 出的 sh 继承 uid 0。

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCK "rootsu"
#define MAX_CLIENTS 32

struct client {
    int fd;
    int uid;
    int is_shell;
    char cmd[2048];
};

static struct client clients[MAX_CLIENTS];
static int nclients = 0;

static int make_listen_fd(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    socklen_t len;

    if (fd < 0) {
        perror("socket");
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    a.sun_path[0] = '\0'; /* 抽象命名空间 */
    strncpy(a.sun_path + 1, SOCK, sizeof(a.sun_path) - 2);
    len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(SOCK));

    if (bind(fd, (struct sockaddr *)&a, len) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

static void remove_client(struct client *cl)
{
    int idx = (int)(cl - clients);
    close(cl->fd);
    memmove(&clients[idx], &clients[idx + 1],
            (nclients - idx - 1) * sizeof(struct client));
    nclients--;
}

static void spawn_shell(struct client *cl)
{
    pid_t p = fork();
    if (p < 0)
        return;
    if (p == 0) {
        int fd;
        dup2(cl->fd, 0);
        dup2(cl->fd, 1);
        dup2(cl->fd, 2);
        for (fd = 3; fd < 256; fd++)
            close(fd);
        if (cl->is_shell)
            execl("/system/bin/sh", "sh", (char *)NULL);
        else
            execl("/system/bin/sh", "sh", "-c", cl->cmd, (char *)NULL);
        _exit(127);
    }
}

static void handle_client(struct client *cl)
{
    char line[4096];
    ssize_t n;
    char *e;
    struct ucred cr;
    socklen_t clen = sizeof(cr);

    n = read(cl->fd, line, sizeof(line) - 1);
    if (n <= 0) {
        remove_client(cl);
        return;
    }
    line[n] = '\0';
    e = strpbrk(line, "\r\n");
    if (e)
        *e = '\0';

    if (getsockopt(cl->fd, SOL_SOCKET, SO_PEERCRED, &cr, &clen) == 0)
        cl->uid = cr.uid;

    if (strncmp(line, "EXEC ", 5) == 0) {
        cl->is_shell = 0;
        snprintf(cl->cmd, sizeof(cl->cmd), "%s", line + 5);
    } else if (strcmp(line, "SHELL") == 0) {
        cl->is_shell = 1;
    } else {
        write(cl->fd, "bad request\n", 12);
        remove_client(cl);
        return;
    }

    /* 最小授权：uid 0 和 shell(2000) 放行。
     * 生产环境改成读策略文件或弹窗确认。 */
    if (cl->uid != 0 && cl->uid != 2000) {
        write(cl->fd, "Permission denied\n", 18);
        remove_client(cl);
        return;
    }

    spawn_shell(cl);
    remove_client(cl);
}

int main(void)
{
    int lfd;

    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    lfd = make_listen_fd();
    if (lfd < 0)
        return 1;

    fprintf(stderr, "[root_daemon] listening @%s pid=%d uid=%d\n",
            SOCK, getpid(), getuid());

    for (;;) {
        fd_set rf;
        int maxfd = lfd;
        int r;
        int i;

        FD_ZERO(&rf);
        FD_SET(lfd, &rf);
        for (i = 0; i < nclients; i++) {
            FD_SET(clients[i].fd, &rf);
            if (clients[i].fd > maxfd)
                maxfd = clients[i].fd;
        }

        r = select(maxfd + 1, &rf, NULL, NULL, NULL);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (FD_ISSET(lfd, &rf)) {
            int c = accept(lfd, NULL, NULL);
            if (c >= 0) {
                if (nclients < MAX_CLIENTS) {
                    clients[nclients].fd = c;
                    clients[nclients].uid = -1;
                    clients[nclients].is_shell = 0;
                    clients[nclients].cmd[0] = '\0';
                    nclients++;
                } else {
                    close(c);
                }
            }
        }

        for (i = 0; i < nclients;) {
            struct client *cl = &clients[i];
            if (FD_ISSET(cl->fd, &rf))
                handle_client(cl);
            else
                i++;
        }
    }
    return 0;
}
