#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"
#include "tests/extra_probes.h"

#define MAX_CLIENTS 64
#define MAX_LINE_BYTES 1024
#define BUF_SIZE 2048

struct client_conn {
    int fd;
    char inbuf[BUF_SIZE];
    size_t inlen;
    char outbuf[BUF_SIZE * 2];
    size_t outlen;
    size_t outsent;
    bool closing;
};

static int make_listener(int port)
{
    if (port <= 0 || port > 65535)
        die_msg("invalid port number");

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) die("socket");

    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0)
        die("setsockopt(SO_REUSEADDR)");

    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, "127.0.0.1", &a.sin_addr) != 1)
        die_msg("inet_pton failed");

    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

static void close_client(struct client_conn *c)
{
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->inlen = 0;
    c->outlen = 0;
    c->outsent = 0;
    c->closing = false;
}

static bool queue_upper_line(struct client_conn *c, const char *line, size_t len_with_nl)
{
    if (len_with_nl > MAX_LINE_BYTES) {
        return false;
    }
    if (c->outlen + len_with_nl > sizeof(c->outbuf)) {
        return false;
    }
    for (size_t i = 0; i < len_with_nl; i++) {
        unsigned char ch = (unsigned char)line[i];
        c->outbuf[c->outlen++] = (char)toupper(ch);
    }
    return true;
}

/* Try to push pending output. Returns false if the client must be closed. */
static bool flush_client(struct client_conn *c)
{
    while (c->outsent < c->outlen) {
        ssize_t w = send(c->fd, c->outbuf + c->outsent,
                         c->outlen - c->outsent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
            return false;
        }
        c->outsent += (size_t)w;
    }
    c->outsent = 0;
    c->outlen = 0;
    return true;
}

static void process_client_input(struct client_conn *c)
{
    size_t consumed = 0;
    while (consumed < c->inlen) {
        size_t i = consumed;
        bool found_nl = false;
        while (i < c->inlen) {
            /* Check line length before newline exceeds 1024 bytes */
            size_t cur_len = (i - consumed) + 1;
            if (cur_len > MAX_LINE_BYTES) {
                c->closing = true;
                return;
            }
            if (c->inbuf[i] == '\n') {
                found_nl = true;
                break;
            }
            i++;
        }

        if (found_nl) {
            size_t line_len = (i - consumed) + 1;
            if (!queue_upper_line(c, c->inbuf + consumed, line_len)) {
                c->closing = true;
                return;
            }
            consumed = i + 1;
        } else {
            /* Partial line without '\n' yet; if already > 1024 bytes, close */
            if ((c->inlen - consumed) > MAX_LINE_BYTES) {
                c->closing = true;
                return;
            }
            break;
        }
    }

    if (consumed > 0) {
        size_t rem = c->inlen - consumed;
        if (rem > 0) {
            memmove(c->inbuf, c->inbuf + consumed, rem);
        }
        c->inlen = rem;
    }
}

static void serve(int lfd)
{
    struct client_conn clients[MAX_CLIENTS];
    for (int i = 0; i < MAX_CLIENTS; i++) {
        clients[i].fd = -1;
        clients[i].inlen = 0;
        clients[i].outlen = 0;
        clients[i].outsent = 0;
        clients[i].closing = false;
    }

    for (;;) {
        struct pollfd pfds[1 + MAX_CLIENTS];
        nfds_t nfds = 0;

        pfds[nfds].fd = lfd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        int slot_map[MAX_CLIENTS];
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].fd >= 0) {
                short ev = POLLIN;
                if (clients[i].outsent < clients[i].outlen) {
                    ev |= POLLOUT;
                }
                pfds[nfds].fd = clients[i].fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                slot_map[nfds] = i;
                nfds++;
            }
        }

        int ready = poll(pfds, nfds, -1);
        if (ready < 0) {
            if (errno == EINTR) continue;
            die("poll");
        }

        if (pfds[0].revents & POLLIN) {
            int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    fprintf(stderr, "accept: %s\n", strerror(errno));
                }
            } else {
                int slot = -1;
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i].fd < 0) {
                        slot = i;
                        break;
                    }
                }
                if (slot < 0) {
                    close(cfd);
                } else {
                    clients[slot].fd = cfd;
                    clients[slot].inlen = 0;
                    clients[slot].outlen = 0;
                    clients[slot].outsent = 0;
                    clients[slot].closing = false;
                }
            }
        }

        for (nfds_t idx = 1; idx < nfds; idx++) {
            int i = slot_map[idx];
            if (clients[i].fd < 0) continue;

            short rev = pfds[idx].revents;
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                close_client(&clients[i]);
                continue;
            }

            if (rev & POLLIN) {
                if (clients[i].inlen == sizeof(clients[i].inbuf)) {
                    close_client(&clients[i]);
                    continue;
                }
                ssize_t r = recv(clients[i].fd,
                                 clients[i].inbuf + clients[i].inlen,
                                 sizeof(clients[i].inbuf) - clients[i].inlen, 0);
                if (r <= 0) {
                    if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                        /* try later */
                    } else {
                        (void)flush_client(&clients[i]);   /* EOF: deliver pending replies */
                        close_client(&clients[i]);
                        continue;
                    }
                } else {
                    clients[i].inlen += (size_t)r;
                    process_client_input(&clients[i]);
                    if (clients[i].closing) {
                        close_client(&clients[i]);
                        continue;
                    }
                    if (!flush_client(&clients[i])) {
                        close_client(&clients[i]);
                        continue;
                    }
                }
            }

            if (clients[i].fd >= 0 && (rev & POLLOUT) &&
                clients[i].outsent < clients[i].outlen) {
                if (!flush_client(&clients[i])) {
                    close_client(&clients[i]);
                    continue;
                }
            }
        }
    }
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);

    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = atoi(optarg);  break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    int lfd = make_listener(port);   /* bind before dropping privileges */
    o.listen_fd = lfd;
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        if (r == PROBE_ERROR)
            r = run_extra_probe(probe);  /* our own additional probes */
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}
