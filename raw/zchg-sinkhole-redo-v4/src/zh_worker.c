/*
 * zh_worker.c - tiny thread pool.
 *
 * Rules that keep the rest of the sinkhole lock-free:
 *   - j->run executes on a worker thread and may only touch the job itself
 *     (plus read-only, immutable data such as the SSL_CTX).
 *   - j->done always executes on the MAIN thread (the ZCHG select loop), after
 *     the main loop is woken through the eventfd.
 *   - zh_worker_call_main() lets a non-main thread (the HTTPS acceptor) run a
 *     function on the main thread and wait for it. This is how the admin API
 *     stays single-threaded.
 */
#define _GNU_SOURCE
#include "zchg_hole.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#define ZH_QUEUE_MAX 4096
#define ZH_MAX_THREADS 128

static pthread_t       g_thr[ZH_MAX_THREADS];
static int             g_nthr;
static pthread_mutex_t g_mx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cv = PTHREAD_COND_INITIALIZER;
static zh_job_t       *g_q_head, *g_q_tail;           /* waiting for a worker */
static zh_job_t       *g_d_head, *g_d_tail;           /* finished, waiting for main */
static int             g_qlen;
static int             g_efd = -1;
static volatile int    g_stop;

static void push(zh_job_t **head, zh_job_t **tail, zh_job_t *j) {
    j->next = NULL;
    if (*tail) (*tail)->next = j; else *head = j;
    *tail = j;
}

static zh_job_t *pop(zh_job_t **head, zh_job_t **tail) {
    zh_job_t *j = *head;
    if (!j) return NULL;
    *head = j->next;
    if (!*head) *tail = NULL;
    j->next = NULL;
    return j;
}

static void wake_main(void) {
    uint64_t one = 1;
    if (write(g_efd, &one, sizeof(one)) < 0) { /* eventfd full is fine: main is already awake */ }
}

static void *worker_main(void *arg) {
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);           /* signals are handled by the main thread */
    for (;;) {
        pthread_mutex_lock(&g_mx);
        while (!g_q_head && !g_stop) pthread_cond_wait(&g_cv, &g_mx);
        if (g_stop) { pthread_mutex_unlock(&g_mx); return NULL; }
        zh_job_t *j = pop(&g_q_head, &g_q_tail);
        g_qlen--;
        pthread_mutex_unlock(&g_mx);

        /* A job whose client has already been answered (SERVFAIL by
         * zh_dns_tick at JOB_MAX_MS) is skipped rather than run: running it
         * anyway tied up a worker for a result nobody would read, so a burst
         * bigger than the pool kept the queue full of dead work and every
         * NEW query timed out behind it - the "works, then a few minutes
         * later nothing resolves" failure in recursive mode. */
        if (j->run) {
            if (j->deadline_ms && zh_now_ms() >= j->deadline_ms) j->out_len = -1;
            else { zh_job_deadline_ms = j->deadline_ms; j->run(j); zh_job_deadline_ms = 0; }
        }

        pthread_mutex_lock(&g_mx);
        push(&g_d_head, &g_d_tail, j);
        pthread_mutex_unlock(&g_mx);
        wake_main();
    }
}

int zh_worker_init(int nthreads) {
    if (g_efd >= 0) return 0;
    if (nthreads < 1) nthreads = 1;
    if (nthreads > ZH_MAX_THREADS) nthreads = ZH_MAX_THREADS;
    g_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (g_efd < 0) { perror("[ZH] eventfd"); return -1; }
    for (int i = 0; i < nthreads; i++) {
        if (pthread_create(&g_thr[g_nthr], NULL, worker_main, NULL) != 0) break;
        g_nthr++;
    }
    if (g_nthr == 0) { fprintf(stderr, "[ZH] cannot start worker threads\n"); return -1; }
    return 0;
}

int zh_worker_submit(zh_job_t *j) {
    pthread_mutex_lock(&g_mx);
    if (g_qlen >= ZH_QUEUE_MAX) { pthread_mutex_unlock(&g_mx); return -1; }
    push(&g_q_head, &g_q_tail, j);
    g_qlen++;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mx);
    return 0;
}

void zh_worker_call_main(zh_job_t *j) {
    pthread_mutex_init(&j->wm, NULL);
    pthread_cond_init(&j->wc, NULL);
    j->wait = 1;
    j->finished = 0;
    j->run = NULL;
    pthread_mutex_lock(&g_mx);
    push(&g_d_head, &g_d_tail, j);
    pthread_mutex_unlock(&g_mx);
    wake_main();
    pthread_mutex_lock(&j->wm);
    while (!j->finished) pthread_cond_wait(&j->wc, &j->wm);
    pthread_mutex_unlock(&j->wm);
    pthread_mutex_destroy(&j->wm);
    pthread_cond_destroy(&j->wc);
}

int zh_worker_efd(void) { return g_efd; }

void zh_worker_service(void) {
    if (g_efd < 0) return;
    uint64_t v;
    if (read(g_efd, &v, sizeof(v)) < 0) { /* EAGAIN: nothing signalled */ }
    for (;;) {
        pthread_mutex_lock(&g_mx);
        zh_job_t *j = pop(&g_d_head, &g_d_tail);
        pthread_mutex_unlock(&g_mx);
        if (!j) break;
        if (j->done) j->done(j);
        if (j->wait) {
            pthread_mutex_lock(&j->wm);
            j->finished = 1;
            pthread_cond_signal(&j->wc);
            pthread_mutex_unlock(&j->wm);          /* the waiting thread owns and frees j */
        } else {
            free(j);
        }
    }
}
