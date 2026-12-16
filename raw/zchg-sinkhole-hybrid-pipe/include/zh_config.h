/*
 * zh_config.h - settings registry: a schema for every environment variable the
 * daemon reads, backing the dashboard's Settings tab and an on-disk env file
 * so changes survive a restart even without systemd's EnvironmentFile=.
 */
#ifndef ZH_CONFIG_H
#define ZH_CONFIG_H

#include "zchg_hole.h"

/* Reads ZH_ENV_FILE (default /etc/zchg-hole.env), if it exists, and
 * setenv(key, val, 0)'s each KEY=VALUE line into the process environment -
 * never overriding a variable already set (so systemd's own
 * EnvironmentFile=, or a real shell export, always wins). Call once, as the
 * very first thing zh_init() does, before load_config() reads any of this
 * via getenv(). Safe to call with no file present (silently does nothing). */
void zh_config_load_env_file(void);

/* Emits the full settings schema (every registered field: key, category,
 * kind, current value, default, restart_required, secret, help) as a JSON
 * object body (not wrapped) into *sb, for GET /api/config. */
void zh_config_json(zh_sb_t *sb);

/* Validates and applies one setting: writes it into the live process
 * environment, persists it to the env file, and - for the subset of fields
 * the registry marks safe - live-applies it into the running ZH.* state
 * immediately. Returns 0 on success (restart_required tells the caller
 * whether the live-apply happened or a restart is needed for it to take
 * effect) or -1 if `key` isn't a recognized setting. On success, *out_restart
 * is set to 1 if this field requires a restart to take effect, else 0. */
int zh_config_set(const char *key, const char *value, int *out_restart);

/* Best-effort `systemctl restart zchg-hole`, run detached so the HTTP
 * response for the request that triggered it can still be sent. Does
 * nothing (and the caller's response should say so) if that isn't the
 * deploy target - it just won't do anything harmful either way. */
void zh_config_restart_daemon(void);

#endif /* ZH_CONFIG_H */
