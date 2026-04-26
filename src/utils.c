/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Utility Helpers
 * ════════════════════════════════════════════════════════════════════════════════
 *  IP conversion, monotonic clocks, uptime formatting, and thread-safe logging.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <arpa/inet.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  IPv4 Conversion
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_ip_to_str — Convert a 32-bit IPv4 address (host byte order) to
 *                dotted-quad string.
 *
 * We do manual extraction instead of inet_ntop to avoid implicit
 * byte-order assumptions.
 */
void ns_ip_to_str(uint32_t ip, char out[NS_IP_STR_MAX])
{
    snprintf(out, NS_IP_STR_MAX, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF,
             (ip >> 16) & 0xFF,
             (ip >>  8) & 0xFF,
              ip        & 0xFF);
}

/*
 * ns_str_to_ip — Convert a dotted-quad string to 32-bit IPv4 (host byte order).
 *
 * Returns 0 on parse failure.
 */
uint32_t ns_str_to_ip(const char *str)
{
    struct in_addr addr;
    if (inet_pton(AF_INET, str, &addr) != 1) {
        return 0;
    }
    return ntohl(addr.s_addr);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Monotonic Clock
 * ══════════════════════════════════════════════════════════════════════════════ */

void ns_clock_now(struct timespec *ts)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
}

double ns_clock_elapsed(const struct timespec *start, const struct timespec *end)
{
    double sec  = (double)(end->tv_sec  - start->tv_sec);
    double nsec = (double)(end->tv_nsec - start->tv_nsec) / 1e9;
    return sec + nsec;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Uptime Formatter
 * ══════════════════════════════════════════════════════════════════════════════ */

void ns_format_uptime(double seconds, char *buf, size_t buf_size)
{
    int total = (int)seconds;
    int h = total / 3600;
    int m = (total % 3600) / 60;
    int s = total % 60;
    snprintf(buf, buf_size, "%02d:%02d:%02d", h, m, s);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Thread-Safe Logging
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Static mutex to serialize log output from multiple threads.
 * PTHREAD_MUTEX_INITIALIZER avoids a separate init call.
 */
static pthread_mutex_t log_mutex = PTHREAD_MUTEX_INITIALIZER;

void ns_log(const char *level, const char *fmt, ...)
{
    /* Grab wall-clock time for log timestamps */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    struct tm tm_buf;
    localtime_r(&ts.tv_sec, &tm_buf);

    /* ANSI color by severity */
    const char *color = "\033[0m";
    if      (strcmp(level, "INFO")  == 0) color = "\033[38;5;39m";   /* blue    */
    else if (strcmp(level, "WARN")  == 0) color = "\033[38;5;214m";  /* orange  */
    else if (strcmp(level, "ERROR") == 0) color = "\033[38;5;196m";  /* red     */
    else if (strcmp(level, "FATAL") == 0) color = "\033[1;38;5;196m";/* bold red */

    pthread_mutex_lock(&log_mutex);

    fprintf(stderr, "\033[38;5;242m%02d:%02d:%02d.%03ld\033[0m %s%-5s\033[0m ",
            tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
            ts.tv_nsec / 1000000,
            color, level);

    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");

    pthread_mutex_unlock(&log_mutex);
}
