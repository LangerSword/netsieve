/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Network Engine (AF_PACKET Raw Socket Capture)
 * ════════════════════════════════════════════════════════════════════════════════
 *  Binds directly to a NIC via AF_PACKET to sniff raw Ethernet frames in
 *  promiscuous mode.  Runs a dedicated capture thread that acquires pool
 *  nodes, copies frames, and enqueues them for analysis.
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE             /* struct ifreq, IFNAMSIZ, timeval    */

#include "netsieve.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Capture Thread
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * capture_loop — Worker thread function.
 *
 * Runs in a tight loop:
 *   1. recvfrom() to read a raw Ethernet frame
 *   2. ns_pool_acquire() to get a free node (drop on exhaustion)
 *   3. Copy frame data + populate metadata
 *   4. ns_queue_enqueue() to hand off to the analysis pipeline
 */
static void *capture_loop(void *arg)
{
    ns_net_engine *engine = (ns_net_engine *)arg;

    uint8_t recv_buf[NS_MAX_PACKET_SIZE];

    NS_LOG_INFO("Capture thread started on %s (fd=%d)",
                engine->iface, engine->sock_fd);

    while (engine->running) {
        /* Blocking receive with a short timeout (set via SO_RCVTIMEO) */
        ssize_t n = recvfrom(engine->sock_fd, recv_buf, sizeof(recv_buf),
                             0, NULL, NULL);

        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;   /* Timeout or signal — recheck running flag */
            }
            NS_LOG_ERROR("recvfrom() failed: %s", strerror(errno));
            break;
        }

        if (n == 0) continue;

        /* Acquire a pool node */
        ns_pool_node *node = ns_pool_acquire(engine->pool);
        if (!node) {
            /* Pool exhaustion — back-pressure, drop this frame */
            engine->packets_dropped++;
            continue;
        }

        /* Copy raw frame into the pool node */
        uint16_t pkt_len = (n > NS_MAX_PACKET_SIZE) ? NS_MAX_PACKET_SIZE
                                                     : (uint16_t)n;
        memcpy(node->raw, recv_buf, pkt_len);
        node->meta.packet_len = pkt_len;
        ns_clock_now(&node->meta.timestamp);

        /* Enqueue for analysis */
        ns_queue_enqueue(engine->queue, node);

        engine->packets_captured++;
        engine->bytes_total += (uint64_t)pkt_len;
    }

    NS_LOG_INFO("Capture thread exiting (%lu captured, %lu dropped)",
                (unsigned long)engine->packets_captured,
                (unsigned long)engine->packets_dropped);

    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Initialization
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_net_init — Create an AF_PACKET raw socket, bind to the specified NIC,
 *               and enable promiscuous mode.
 *
 * Returns 0 on success, -1 on failure (logged).
 */
int ns_net_init(ns_net_engine *engine, const char *iface,
                ns_object_pool *pool, ns_ingestion_queue *queue)
{
    memset(engine, 0, sizeof(ns_net_engine));
    strncpy(engine->iface, iface, NS_IFACE_NAME_MAX - 1);
    engine->pool  = pool;
    engine->queue = queue;

    /* Create raw socket capturing all EtherTypes */
    engine->sock_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (engine->sock_fd < 0) {
        NS_LOG_ERROR("socket(AF_PACKET) failed: %s (need root?)",
                     strerror(errno));
        return -1;
    }

    /* Resolve interface index */
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);

    if (ioctl(engine->sock_fd, SIOCGIFINDEX, &ifr) < 0) {
        NS_LOG_ERROR("ioctl(SIOCGIFINDEX) failed for %s: %s",
                     iface, strerror(errno));
        close(engine->sock_fd);
        return -1;
    }

    /* Bind to the specific interface */
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_ifindex  = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);

    if (bind(engine->sock_fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        NS_LOG_ERROR("bind(AF_PACKET) failed for %s: %s",
                     iface, strerror(errno));
        close(engine->sock_fd);
        return -1;
    }

    /* Enable promiscuous mode */
    struct packet_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = ifr.ifr_ifindex;
    mreq.mr_type    = PACKET_MR_PROMISC;

    if (setsockopt(engine->sock_fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                   &mreq, sizeof(mreq)) < 0) {
        NS_LOG_WARN("Failed to enable promiscuous mode on %s: %s",
                    iface, strerror(errno));
        /* Non-fatal — continue in normal mode */
    }

    /* Set a receive timeout so the capture thread can periodically
     * check the running flag and exit cleanly */
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(engine->sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    NS_LOG_INFO("Network engine initialized on %s (fd=%d, ifindex=%d)",
                iface, engine->sock_fd, ifr.ifr_ifindex);

    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Start / Stop
 * ══════════════════════════════════════════════════════════════════════════════ */

int ns_net_start(ns_net_engine *engine)
{
    engine->running = true;

    if (pthread_create(&engine->capture_thread, NULL,
                       capture_loop, engine) != 0) {
        NS_LOG_ERROR("Failed to create capture thread");
        engine->running = false;
        return -1;
    }

    return 0;
}

void ns_net_stop(ns_net_engine *engine)
{
    engine->running = false;

    /* Close socket to unblock any blocking recvfrom() */
    if (engine->sock_fd >= 0) {
        close(engine->sock_fd);
        engine->sock_fd = -1;
    }

    pthread_join(engine->capture_thread, NULL);

    NS_LOG_INFO("Network engine stopped");
}

void ns_net_destroy(ns_net_engine *engine)
{
    if (engine->sock_fd >= 0) {
        close(engine->sock_fd);
        engine->sock_fd = -1;
    }
}
