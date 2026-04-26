/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Protocol Dissection Engine
 * ════════════════════════════════════════════════════════════════════════════════
 *  Parses raw Ethernet frames layer by layer, pushing each protocol header
 *  onto the dissector stack and populating packet metadata.
 *
 *  Supports: Ethernet II → IPv4 → TCP / UDP / ICMP
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"
#include <string.h>
#include <arpa/inet.h>

/* ── Ethernet Header Layout ──────────────────────────────────────────────── */

#define ETH_HLEN        14
#define ETH_P_IP        0x0800
#define ETH_P_ARP       0x0806
#define ETH_P_IPV6      0x86DD

/* ── IPv4 Header Layout ─────────────────────────────────────────────────── */

#define IP_PROTO_ICMP   1
#define IP_PROTO_TCP    6
#define IP_PROTO_UDP    17

/* ── Minimum Header Sizes ────────────────────────────────────────────────── */

#define IPV4_MIN_HLEN   20
#define TCP_MIN_HLEN    20
#define UDP_HLEN        8
#define ICMP_HLEN       8

/* ══════════════════════════════════════════════════════════════════════════════
 *  Checksum Helpers
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Internet checksum (RFC 1071) — one's complement of the one's complement
 * sum of all 16-bit words in the header.
 */
static uint16_t compute_checksum(const uint8_t *data, size_t len)
{
    uint32_t sum = 0;

    /* Sum all 16-bit words */
    while (len > 1) {
        sum += ((uint16_t)data[0] << 8) | data[1];
        data += 2;
        len  -= 2;
    }

    /* Add remaining byte (padded with zero) */
    if (len == 1) {
        sum += (uint16_t)data[0] << 8;
    }

    /* Fold 32-bit sum to 16 bits */
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (uint16_t)(~sum & 0xFFFF);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Layer Parsers
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * parse_ethernet — Extract EtherType and push the Ethernet layer.
 *
 * Returns the EtherType (host order) or 0 on error.
 */
static uint16_t parse_ethernet(const uint8_t *raw, uint16_t len,
                               ns_dissector_stack *stack)
{
    if (len < ETH_HLEN) return 0;

    uint16_t ethertype = ((uint16_t)raw[12] << 8) | raw[13];

    ns_layer_data layer = {
        .type            = NS_LAYER_ETHERNET,
        .header_start    = raw,
        .header_len      = ETH_HLEN,
        .payload_len     = (uint16_t)(len - ETH_HLEN),
        .checksum_valid  = true  /* Ethernet FCS is stripped by the NIC */
    };

    ns_stack_push(stack, &layer);
    return ethertype;
}

/*
 * parse_ipv4 — Parse the IPv4 header, validate checksum, extract fields.
 *
 * Returns the IP protocol number or -1 on error.
 */
static int parse_ipv4(const uint8_t *raw, uint16_t len,
                      ns_dissector_stack *stack, ns_packet_meta *meta)
{
    if (len < IPV4_MIN_HLEN) return -1;

    /* IHL = lower nibble of byte 0, in 32-bit words */
    uint8_t  ihl      = (raw[0] & 0x0F) * 4;
    if (ihl < IPV4_MIN_HLEN || ihl > len) return -1;

    uint16_t total_len = ((uint16_t)raw[2] << 8) | raw[3];
    uint8_t  protocol  = raw[9];

    /* Source and destination IPs (network byte order → host) */
    uint32_t src_ip = ((uint32_t)raw[12] << 24) | ((uint32_t)raw[13] << 16)
                    | ((uint32_t)raw[14] <<  8) |  (uint32_t)raw[15];
    uint32_t dst_ip = ((uint32_t)raw[16] << 24) | ((uint32_t)raw[17] << 16)
                    | ((uint32_t)raw[18] <<  8) |  (uint32_t)raw[19];

    /* Header checksum validation */
    uint16_t stored_cksum  = ((uint16_t)raw[10] << 8) | raw[11];
    uint16_t computed_cksum = compute_checksum(raw, ihl);

    ns_layer_data layer = {
        .type              = NS_LAYER_IPV4,
        .header_start      = raw,
        .header_len        = ihl,
        .payload_len       = (total_len > ihl) ? (uint16_t)(total_len - ihl) : 0,
        .checksum_expected = stored_cksum,
        .checksum_computed = computed_cksum,
        .checksum_valid    = (computed_cksum == 0)  /* Valid if result is 0 */
    };

    ns_stack_push(stack, &layer);

    /* Populate metadata */
    meta->src_ip   = src_ip;
    meta->dst_ip   = dst_ip;
    meta->protocol = protocol;

    return (int)protocol;
}

/*
 * parse_tcp — Parse TCP header, extract ports.
 */
static void parse_tcp(const uint8_t *raw, uint16_t len,
                      ns_dissector_stack *stack, ns_packet_meta *meta)
{
    if (len < TCP_MIN_HLEN) return;

    uint8_t  data_offset = ((raw[12] >> 4) & 0x0F) * 4;
    if (data_offset < TCP_MIN_HLEN || data_offset > len) {
        data_offset = TCP_MIN_HLEN;
    }

    uint16_t src_port = ((uint16_t)raw[0] << 8) | raw[1];
    uint16_t dst_port = ((uint16_t)raw[2] << 8) | raw[3];

    ns_layer_data layer = {
        .type            = NS_LAYER_TCP,
        .header_start    = raw,
        .header_len      = data_offset,
        .payload_len     = (len > data_offset) ? (uint16_t)(len - data_offset) : 0,
        .checksum_valid  = true  /* Full TCP checksum requires pseudo-header */
    };

    ns_stack_push(stack, &layer);

    meta->src_port = src_port;
    meta->dst_port = dst_port;
}

/*
 * parse_udp — Parse UDP header, extract ports.
 */
static void parse_udp(const uint8_t *raw, uint16_t len,
                      ns_dissector_stack *stack, ns_packet_meta *meta)
{
    if (len < UDP_HLEN) return;

    uint16_t src_port = ((uint16_t)raw[0] << 8) | raw[1];
    uint16_t dst_port = ((uint16_t)raw[2] << 8) | raw[3];

    ns_layer_data layer = {
        .type            = NS_LAYER_UDP,
        .header_start    = raw,
        .header_len      = UDP_HLEN,
        .payload_len     = (len > UDP_HLEN) ? (uint16_t)(len - UDP_HLEN) : 0,
        .checksum_valid  = true
    };

    ns_stack_push(stack, &layer);

    meta->src_port = src_port;
    meta->dst_port = dst_port;
}

/*
 * parse_icmp — Parse ICMP header (minimal — type/code).
 */
static void parse_icmp(const uint8_t *raw, uint16_t len,
                       ns_dissector_stack *stack)
{
    if (len < ICMP_HLEN) return;

    ns_layer_data layer = {
        .type            = NS_LAYER_ICMP,
        .header_start    = raw,
        .header_len      = ICMP_HLEN,
        .payload_len     = (len > ICMP_HLEN) ? (uint16_t)(len - ICMP_HLEN) : 0,
        .checksum_valid  = true
    };

    ns_stack_push(stack, &layer);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Main Dissection Entry Point
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_dissect_packet — Parse a raw Ethernet frame through all protocol layers.
 *
 * Resets the stack, then pushes layers as they are parsed:
 *   Ethernet → IPv4 → TCP/UDP/ICMP → Payload
 *
 * Returns 0 on success, -1 on parse failure (corrupted/truncated frame).
 */
int ns_dissect_packet(const uint8_t *raw, uint16_t len,
                      ns_dissector_stack *stack, ns_packet_meta *meta)
{
    ns_stack_reset(stack);
    memset(meta, 0, sizeof(ns_packet_meta));
    meta->packet_len = len;

    /* ── Layer 2: Ethernet ── */
    uint16_t ethertype = parse_ethernet(raw, len, stack);
    if (ethertype == 0) return -1;

    const uint8_t *l3_start = raw + ETH_HLEN;
    uint16_t       l3_len   = (uint16_t)(len - ETH_HLEN);

    /* ── Layer 3: Network ── */
    switch (ethertype) {
    case ETH_P_IP: {
        int protocol = parse_ipv4(l3_start, l3_len, stack, meta);
        if (protocol < 0) return -1;

        /* Calculate L4 offset from IHL */
        uint8_t ihl = (l3_start[0] & 0x0F) * 4;
        const uint8_t *l4_start = l3_start + ihl;
        uint16_t       l4_len   = (l3_len > ihl) ? (uint16_t)(l3_len - ihl) : 0;

        /* ── Layer 4: Transport ── */
        switch (protocol) {
        case IP_PROTO_TCP:
            parse_tcp(l4_start, l4_len, stack, meta);
            break;
        case IP_PROTO_UDP:
            parse_udp(l4_start, l4_len, stack, meta);
            break;
        case IP_PROTO_ICMP:
            parse_icmp(l4_start, l4_len, stack);
            break;
        default:
            break;
        }
        break;
    }
    case ETH_P_ARP: {
        ns_layer_data layer = {
            .type         = NS_LAYER_ARP,
            .header_start = l3_start,
            .header_len   = (l3_len < 28) ? l3_len : 28,
            .payload_len  = 0,
            .checksum_valid = true
        };
        ns_stack_push(stack, &layer);
        break;
    }
    default:
        /* Unknown EtherType — push as unknown layer */
        {
            ns_layer_data layer = {
                .type           = NS_LAYER_UNKNOWN,
                .header_start   = l3_start,
                .header_len     = l3_len,
                .payload_len    = 0,
                .checksum_valid = true
            };
            ns_stack_push(stack, &layer);
        }
        break;
    }

    return 0;
}
