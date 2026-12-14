#ifndef LOGCORR_ENGINE_H
#define LOGCORR_ENGINE_H

#include "common.h"
#include "event.h"
#include "config.h"
#include "hashmap.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int64_t       timestamp_utc;
    LogSourceType source;
    EventAction   action;
    int           status_code;
    bool          is_high_value;
    char          peer_id[MAX_USER_LEN];     /* IP軸ならuser、User軸ならsrc_ipを保持 */
    char          detail[MAX_RESOURCE_LEN];
} StateEventEntry;

typedef struct {
    char            entity_key[MAX_ENTITY_KEY_LEN];
    int64_t         first_seen_utc;
    int64_t         last_seen_utc;
    int64_t         last_offhours_login_utc;
    int             cumulative_risk;

    /* 認証・特権・重要API専用リングバッファ */
    StateEventEntry sec_ring[MAX_SEC_EVENTS];
    size_t          sec_head;
    size_t          sec_count;

    /* 一般HTTP/APIアクセス用リングバッファ */
    StateEventEntry gen_ring[MAX_GEN_EVENTS];
    size_t          gen_head;
    size_t          gen_count;
} EntityState;

typedef struct {
    HashMap *entities; /* key: "IP:<ip>" or "USR:<user>", value: EntityState */
    int64_t  last_gc_utc;
    uint64_t total_gc_evicted;
} StateStore;

typedef struct {
    int64_t  last_alert_utc;
    uint32_t suppressed_count;
} SuppressionEntry;

typedef struct {
    HashMap *cooldown_map; /* key: "<rule_id>|<entity_key>", value: SuppressionEntry */
    uint64_t total_whitelisted;
    uint64_t total_cooldown_suppressed;
    uint64_t total_emitted;
} Suppressor;

/* =========================================================================
 * 状態ストア (src/engine/state_store.c)
 * ========================================================================= */
StateStore  *state_store_create(size_t initial_capacity);
void         state_store_destroy(StateStore *store);
EntityState *state_store_get_or_create(StateStore *store, const char *entity_key, int64_t now_utc);
void         state_store_record_event(EntityState *state, const NormalizedEvent *ev, bool is_ip_axis);
size_t       state_store_maybe_gc(StateStore *store, int64_t now_utc, const RuleConfig *rules);

/* =========================================================================
 * 相関ルール評価エンジン (src/engine/rules.c)
 * ========================================================================= */
#define MAX_EVAL_ALERTS 4

size_t rules_evaluate(StateStore *store,
                      const EngineConfig *cfg,
                      const NormalizedEvent *ev,
                      uint64_t *alert_seq_io,
                      AlertRecord out_alerts[MAX_EVAL_ALERTS]);

/* =========================================================================
 * 抑制・重複集約エンジン (src/engine/suppressor.c)
 * ========================================================================= */
Suppressor  *suppressor_create(size_t initial_capacity);
void         suppressor_destroy(Suppressor *sup);
bool         suppressor_is_event_whitelisted(const EngineConfig *cfg, const NormalizedEvent *ev);
EngineStatus suppressor_check_and_update(Suppressor *sup,
                                         const EngineConfig *cfg,
                                         AlertRecord *alert_io);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_ENGINE_H */