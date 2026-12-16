/* pipe_lib.h - the hybrid pipe as a library: many peers, one UDP socket, long-lived sessions, whole messages in order. Libc, libm and pthread only.
 *
 * What it is: for each peer, an authenticated, encrypted, order-free, loss-tolerant message channel in each direction (the protocol of pipe_udp.c: mutual hello under the
 * shared secret, a session key, a 12-byte tag on every datagram, encrypted frame bodies, a genome that keeps learning, frames numbered so arrival order does not matter,
 * selective resend). Messages are small byte strings (a DNS query, a signed cluster frame); each arrives whole, once, in the order sent, or not at all.
 *
 * How to drive it: one thread calls pipe_run() in a loop; any thread may call pipe_send() and pipe_up(). The message callback runs on the pipe_run() thread.
 * Datagrams carry one leading byte: 1 = to the receiving role (hello, reset, frames), 2 = to the sending role (hello answer, acks). */
#ifndef PIPE_LIB_H
#define PIPE_LIB_H
#include <stddef.h>
#include <stdint.h>

typedef struct pipe_ctx pipe_ctx;
typedef void (*pipe_msg_cb)(void *user, uint32_t peer_ip_be, const uint8_t *msg, size_t len);

/* bind_ip: dotted quad or NULL for any. key: the shared secret (copied). genome_dir: where each peer's genomes are kept, or NULL for none. */
pipe_ctx *pipe_new(const char *bind_ip, int port, const uint8_t *key, size_t klen, const char *genome_dir, pipe_msg_cb cb, void *user);
int  pipe_add_peer(pipe_ctx *p, uint32_t ip_be, int port);          /* allow this peer and send to it at ip:port; 0 ok */
int  pipe_add_peer_rx(pipe_ctx *p, uint32_t ip_be);                 /* receive-only peer: its sessions are accepted, none is ever started toward it */
int  pipe_send(pipe_ctx *p, uint32_t ip_be, const uint8_t *msg, size_t len);   /* 0 queued; -1 no session (yet), unknown peer, too long (max 1400) or queue full */
int  pipe_up(pipe_ctx *p, uint32_t ip_be);                          /* 1 if the outbound session to this peer is established */
void pipe_run(pipe_ctx *p, int timeout_ms);                         /* one pass: read, ack, resend, send; waits at most timeout_ms for a datagram */
void pipe_save(pipe_ctx *p);                                        /* write every genome now */
void pipe_free(pipe_ctx *p);                                        /* saves, then frees */
int  pipe_fd(const pipe_ctx *p);

typedef struct { uint64_t msgs_out, msgs_in, frames_out, frames_in, resends, rejected, sessions_out, sessions_in, wire_out, wire_in, bytes_out, bytes_in; } pipe_stats;
void pipe_stats_get(const pipe_ctx *p, pipe_stats *s);

/* The frame codec this end SENDS with. The receiving end needs no setting: every frame says which codec made it, so ends with different codecs still talk.
 *   hybrid  the genome and dense steps (the default: fewest bytes on the wire)
 *   plain   the bytes, encrypted and tagged, no coding at all (the wire costs about 1.0x)
 *   spiral8 the bytes are the symbols of Spiral8 dense step frames; no genome
 *   wave    the aether wave link: the bytes shaped as waves on the phi ring, 434 bytes a frame; no genome */
#define PIPE_CODEC_HYBRID 0
#define PIPE_CODEC_PLAIN 1
#define PIPE_CODEC_SPIRAL8 2
#define PIPE_CODEC_WAVE 3
void pipe_set_codec(pipe_ctx *p, int codec);
int  pipe_codec_by_name(const char *name);                        /* "hybrid", "plain", "spiral8", "wave": the codec, or -1 for any other name */

/* tests and tuning */
void pipe_set_impair(pipe_ctx *p, int loss_pct, int swap_pct, int dup_pct);   /* applied to what this end sends */
void pipe_set_delay(pipe_ctx *p, int delay_ms, int jitter_ms);                  /* what this end sends is held back this long (+- jitter) first: a long link, in a test */
void pipe_set_limits(pipe_ctx *p, uint32_t frames_per_session, int window);   /* rekey after this many frames (default 1<<22); window of frames in flight (default 32) */
#endif
