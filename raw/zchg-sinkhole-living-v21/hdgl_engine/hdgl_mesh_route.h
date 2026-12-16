/*
 * hdgl_mesh_route.h - stateless O(1) next-hop routing on the Z[phi] lattice
 * (Josef's directive, section 5): FIX delivers, NULL cancels an
 * opposite-parity duplicate, DUAL crosses the conjugate partition, STEP / S
 * move toward the target's depth, ROT90 detours around a busy hop.
 */
#ifndef HDGL_MESH_ROUTE_H
#define HDGL_MESH_ROUTE_H

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include "hdgl_core.h"

typedef enum {
    HDGL_HOP_FIX    = 0,
    HDGL_HOP_NULL   = 1,
    HDGL_HOP_STEP   = 2,
    HDGL_HOP_UNSTEP = 3,
    HDGL_HOP_DUAL   = 4,
    HDGL_HOP_ROT90  = 5
} hdgl_hop_op_t;

typedef struct {
    hdgl_xi_t     next_hop;
    hdgl_hop_op_t op;
    uint8_t       atom_port;   /* 0..84 */
} hdgl_route_decision_t;

static inline uint64_t hdgl_l1_depth(const hdgl_xi_t *st) {
    uint64_t ua = (st->a < 0) ? (uint64_t)(-(st->a + 1)) + 1ULL : (uint64_t)st->a;
    uint64_t ub = (st->b < 0) ? (uint64_t)(-(st->b + 1)) + 1ULL : (uint64_t)st->b;
    return ua + ub;
}

static inline hdgl_route_decision_t hdgl_mesh_route(const hdgl_xi_t *here, const hdgl_xi_t *target,
                                                    int8_t incoming_sign, bool primary_busy) {
    hdgl_route_decision_t out = { *here, HDGL_HOP_FIX, 0 };

    int64_t local_norm = hdgl_norm_phi(here);                        /* NULL */
    if (incoming_sign != 0 && (int64_t)incoming_sign == -local_norm) { out.op = HDGL_HOP_NULL; return out; }

    if (here->a == target->a && here->b == target->b) {                /* FIX */
        out.op = HDGL_HOP_FIX;
        out.atom_port = hdgl_psi_atom_index(here);
        return out;
    }

    bool here_neg = (here->a < 0) ^ (here->b < 0);                     /* DUAL */
    bool target_neg = (target->a < 0) ^ (target->b < 0);
    if (here_neg != target_neg) {
        out.next_hop.a = here->b - here->a;
        out.next_hop.b = here->b;
        out.op = HDGL_HOP_DUAL;
        out.atom_port = hdgl_psi_atom_index(&out.next_hop);
        return out;
    }

    if (hdgl_l1_depth(here) < hdgl_l1_depth(target)) {                 /* STEP / S */
        out.next_hop.a = here->a + here->b; out.next_hop.b = here->a; out.op = HDGL_HOP_STEP;
    } else {
        out.next_hop.a = here->b; out.next_hop.b = here->a - here->b; out.op = HDGL_HOP_UNSTEP;
    }

    if (primary_busy) {                                                /* ROT90 */
        int64_t da = out.next_hop.a - here->a, db = out.next_hop.b - here->b;
        out.next_hop.a = here->a - db;
        out.next_hop.b = here->b + da;
        out.op = HDGL_HOP_ROT90;
    }
    out.atom_port = hdgl_psi_atom_index(&out.next_hop);
    return out;
}

static inline void run_hdgl_mesh_verification(void) {
    hdgl_xi_t n1 = {1, 1, 3};
    hdgl_xi_t n3 = {3, 2, 18};
    hdgl_route_decision_t r1 = hdgl_mesh_route(&n1, &n3, 0, false);
    assert(r1.op == HDGL_HOP_STEP && r1.next_hop.a == 2 && r1.next_hop.b == 1);
    hdgl_route_decision_t r2 = hdgl_mesh_route(&r1.next_hop, &n3, 0, false);
    assert(r2.op == HDGL_HOP_STEP && r2.next_hop.a == 3 && r2.next_hop.b == 2);
    hdgl_route_decision_t r3 = hdgl_mesh_route(&r2.next_hop, &n3, 0, false);
    assert(r3.op == HDGL_HOP_FIX);
    hdgl_route_decision_t rev = hdgl_mesh_route(&n3, &n1, 0, false);
    assert(rev.op == HDGL_HOP_UNSTEP && rev.next_hop.a == 2 && rev.next_hop.b == 1);
    hdgl_route_decision_t dup = hdgl_mesh_route(&n1, &n3, -1, false);
    assert(dup.op == HDGL_HOP_NULL);
    hdgl_route_decision_t lat = hdgl_mesh_route(&n1, &n3, 0, true);
    assert(lat.op == HDGL_HOP_ROT90 && lat.atom_port < 85);
    (void)r3; (void)rev; (void)dup; (void)lat;
}

#endif
