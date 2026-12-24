/* Bounded, one-way workload for the two isolated longbench namespaces.
 * No remote address option. The sole sender uses a preconnected fixture fd.
 * Both namespaces share CLOCK_MONOTONIC, including across a CPU migration. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum { PORT = 31521, MAX = 1000000, WARM = 5, TEST = 30 };
static const uint64_t sec = 1000000000;
static unsigned char seen[MAX];
static double latency[MAX];

static void require(bool ok, const char *why) {
    if (!ok) {
        fprintf(stderr, "UDP fixture: %s\n", why);
        exit(1);
    }
}

static uint64_t now(void) {
    struct timespec ts;
    require(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock");
    return sec * ts.tv_sec + ts.tv_nsec;
}

static void send_test(int fd, unsigned size, double mbps) {
    struct sockaddr_in dest = {0};
    socklen_t len = sizeof dest;
    require(if_nametoindex("ov-a") && !if_nametoindex("eth0"), "requires client namespace");
    require(getpeername(fd, (void *)&dest, &len) == 0 && dest.sin_family == AF_INET, "connected IPv4 fd");
    bool socks = dest.sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    require(socks || (dest.sin_addr.s_addr == inet_addr("198.18.0.2") && ntohs(dest.sin_port) == PORT),
            "private fixture only");
    require(mbps >= 1 && mbps <= 190 && mbps * 1e6 / (8 * size) <= 25000, "invalid fixture load");
    unsigned char buffer[1210] = {0, 0, 0, 1, 192, 0, 2, 1, PORT >> 8, PORT & 255};
    unsigned char *payload = buffer + 10;
    const unsigned n = size + (socks ? 10 : 0);
    uint64_t period = (uint64_t)llround(size * 8000.0 / mbps);
    uint64_t first = now(), start = first + sec*WARM, end = start + sec*TEST;
    unsigned count = 0, skipped = 0, errors = 0;
    for (uint64_t due = first; due < end; due += period) {
        if (now() < due) {
            struct timespec ts = {due / sec, due % sec};
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
        }
        uint64_t t = now();
        if (t >= end) break;
        if (t > due + 2000000 && t-due >= period) {
            unsigned missed = (t-due)/period;
            if (due >= start) skipped += missed;
            due += missed * period;
        }
        uint32_t id = t < start ? UINT32_MAX : count;
        memcpy(payload, &id, 4);
        memcpy(payload + 4, &t, 8);
        if (send(fd, socks ? buffer : payload, n, MSG_DONTWAIT) != n) {
            if (id != UINT32_MAX) errors++;
        } else if (id != UINT32_MAX) count++;
    }
    struct timespec stop = {end/sec, end%sec};
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &stop, NULL) == EINTR) {}
    printf("{\"sent\":%u,\"send_errors\":%u,\"missed\":%u,\"first\":%.9f,\"end\":%.9f}\n",
           count, errors, skipped, first/1e9, now()/1e9);
}

static int compare(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double percentile(unsigned n, unsigned q) {
    return n ? latency[(n*q+99)/100-1] : 0;
}

static void receive_test(unsigned size) {
    require(if_nametoindex("ov-b") && !if_nametoindex("eth0"), "requires server namespace");
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = {0, 100000};
    int cap = 8 << 20;
    socklen_t len = sizeof cap;
    require(fd >= 0 && setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0, "socket");
    require(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cap, sizeof cap) == 0 &&
            getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cap, &len) == 0, "buffer");
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(PORT)};
    require(bind(fd, (void *)&addr, sizeof addr) == 0, "bind");
    uint64_t stop = now() + sec*55;
    unsigned count = 0, reordered = 0, duplicate = 0, high = 0;
    unsigned char buffer[2048];
    double jitter = 0;
    while (now() < stop) {
        ssize_t n = recv(fd, buffer, sizeof buffer, 0);
        if (n < 0) {
            require(errno == EAGAIN || errno == EINTR, "recv");
            if (access("udp.stop", F_OK) == 0) break;
            continue;
        }
        uint64_t t = now(), sent;
        uint32_t id;
        require(n == size, "unexpected datagram length");
        memcpy(&id, buffer, 4);
        if (id == UINT32_MAX) continue;
        require(id < MAX && count < MAX, "sequence outside experiment");
        if (seen[id]) { duplicate++; continue; }
        seen[id] = 1;
        if (id < high) reordered++;
        else high = id;
        memcpy(&sent, buffer+4, 8);
        require(t >= sent && t-sent < sec*55, "invalid timestamp");
        latency[count] = (t-sent)/1e6;
        if (count) jitter += fabs(latency[count]-latency[count-1]);
        count++;
    }
    qsort(latency, count, sizeof(double), compare);
    FILE *out = fopen("rx.tmp", "w");
    require(out != NULL, "result");
    fprintf(out, "{\"received\":%u,\"duplicates\":%u,\"reordered\":%u,\"rb\":%d,"
            "\"p50\":%.5f,\"p95\":%.5f,\"p99\":%.5f,\"max\":%.5f,\"jitter\":%.5f}\n",
            count, duplicate, reordered, cap, percentile(count, 50), percentile(count, 95),
            percentile(count, 99), percentile(count, 100), count > 1 ? jitter/(count-1) : 0);
    require(fclose(out) == 0 && rename("rx.tmp", "rx.done") == 0, "publish");
    close(fd);
}

int main(int argc, char **argv) {
    require(argc == 3 || argc == 5, "argument count");
    unsigned size = (unsigned)atoi(argv[2]);
    require(size == 128 || size == 512 || size == 1000 || size == 1200, "payload size");
    if (!strcmp(argv[1], "recv") && argc == 3) receive_test(size);
    else if (!strcmp(argv[1], "send") && argc == 5) send_test(atoi(argv[3]), size, atof(argv[4]));
    else require(false, "role");
    return 0;
}
