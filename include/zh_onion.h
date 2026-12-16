/* zh_onion.h - onion circuits over the mesh, C only, no third party: layers of the tree's own keyed mix (aether/ae4). See src/zh_onion.c. */
#ifndef ZH_ONION_H
#define ZH_ONION_H
#include <stdint.h>
#define ZH_ONION_MAXHOPS 6
typedef struct { uint32_t ip; uint16_t port; uint8_t key[32]; } zh_onion_hop_t;      /* ip in network order; key is that relay's own secret */
typedef struct zh_onion_relay zh_onion_relay_t;
/* Listen as a relay on bind_ip:port with this node's secret. src_ip (0 = any) is the address the relay dials its next hop or the destination from. */
zh_onion_relay_t *zh_onion_relay_start(uint32_t bind_ip, uint16_t port, const uint8_t key[32], uint32_t src_ip);
uint32_t zh_onion_relay_last_peer(const zh_onion_relay_t *r);                        /* the address of the last connection this relay accepted (for tests) */
/* Build a circuit through n hops (1..ZH_ONION_MAXHOPS) to dest. Returns a plain connected fd (a local socket) or -1. */
int zh_onion_open(const zh_onion_hop_t *hops, int n, uint32_t dest_ip, uint16_t dest_port, uint32_t src_ip);
#endif
