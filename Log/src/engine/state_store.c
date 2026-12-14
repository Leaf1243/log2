#include "engine.h"

StateStore *state_store_create(size_t initial_capacity) {
    StateStore *store = (StateStore *)calloc(1U, sizeof(StateStore));
    if (store == NULL) {
        return NULL;
    }

    store->entities = hashmap_create(initial_capacity, sizeof(EntityState));
    if (store->entities == NULL) {
        free(store);
        return NULL;
    }

    store->last_gc_utc = 0;
    store->total_gc_evicted = 0;
    return store;
}

void state_store_destroy(StateStore *store) {
    if (store == NULL) {
        return;
    }
    hashmap_destroy(store->entities);
    free(store);
}

EntityState *state_store_get_or_create(StateStore *store, const char *entity_key, int64_t now_utc) {
    if (store == NULL || str_is_empty(entity_key)) {
        return NULL;
    }

    void *existing = NULL;
    if (hashmap_get(store->entities, entity_key, &existing) == STATUS_OK) {
        EntityState *st = (EntityState *)existing;
        if (now_utc > st->last_seen_utc) {
            st->last_seen_utc = now_utc;
        }
        return st;
    }

    EntityState fresh;
    memset(&fresh, 0, sizeof(fresh));
    str_safe_copy(fresh.entity_key, sizeof(fresh.entity_key), entity_key);
    fresh.first_seen_utc = now_utc;
    fresh.last_seen_utc  = now_utc;
    fresh.last_offhours_login_utc = 0;

    if (hashmap_put(store->entities, entity_key, &fresh, NULL) != STATUS_OK) {
        return NULL;
    }

    existing = NULL;
    if (hashmap_get(store->entities, entity_key, &existing) != STATUS_OK) {
        return NULL;
    }
    return (EntityState *)existing;
}

static bool is_security_ring_event(const NormalizedEvent *ev) {
    if (ev->action == ACT_LOGIN_FAILURE ||
        ev->action == ACT_LOGIN_SUCCESS ||
        ev->action == ACT_PRIV_ASSIGNED) {
        return true;
    }
    if (ev->action == ACT_API_CALL && ev->is_high_value) {
        return true;
    }
    return false;
}

void state_store_record_event(EntityState *state, const NormalizedEvent *ev, bool is_ip_axis) {
    if (state == NULL || ev == NULL) {
        return;
    }

    if (state->first_seen_utc == 0 || ev->timestamp_utc < state->first_seen_utc) {
        state->first_seen_utc = ev->timestamp_utc;
    }
    if (ev->timestamp_utc > state->last_seen_utc) {
        state->last_seen_utc = ev->timestamp_utc;
    }

    StateEventEntry entry;
    memset(&entry, 0, sizeof(entry));
    entry.timestamp_utc = ev->timestamp_utc;
    entry.source        = ev->source;
    entry.action        = ev->action;
    entry.status_code   = ev->status_code;
    entry.is_high_value = ev->is_high_value;
    str_safe_copy(entry.detail, sizeof(entry.detail), ev->target_resource);

    if (is_ip_axis) {
        if (ev->has_user) {
            str_safe_copy(entry.peer_id, sizeof(entry.peer_id), ev->user);
        }
    } else {
        if (ev->has_src_ip) {
            str_safe_copy(entry.peer_id, sizeof(entry.peer_id), ev->src_ip);
        }
    }

    if (is_security_ring_event(ev)) {
        state->sec_ring[state->sec_head] = entry;
        state->sec_head = (state->sec_head + 1U) % MAX_SEC_EVENTS;
        if (state->sec_count < MAX_SEC_EVENTS) {
            state->sec_count++;
        }
    } else {
        state->gen_ring[state->gen_head] = entry;
        state->gen_head = (state->gen_head + 1U) % MAX_GEN_EVENTS;
        if (state->gen_count < MAX_GEN_EVENTS) {
            state->gen_count++;
        }
    }
}

typedef struct {
    int64_t cutoff_utc;
} GcContext;

static bool is_entity_expired(const char *key, const void *value, void *user_ctx) {
    UNUSED_PARAM(key);
    const EntityState *st = (const EntityState *)value;
    const GcContext *ctx = (const GcContext *)user_ctx;
    return (st->last_seen_utc < ctx->cutoff_utc);
}

size_t state_store_maybe_gc(StateStore *store, int64_t now_utc, const RuleConfig *rules) {
    if (store == NULL || rules == NULL || now_utc <= 0) {
        return 0U;
    }

    int interval = (rules->state_gc_interval_sec > 0) ? rules->state_gc_interval_sec : 60;
    if (store->last_gc_utc != 0 && (now_utc - store->last_gc_utc) < interval) {
        return 0U;
    }
    store->last_gc_utc = now_utc;

    int ttl = (rules->entity_idle_ttl_sec > 0) ? rules->entity_idle_ttl_sec : 3600;
    GcContext ctx;
    ctx.cutoff_utc = now_utc - (int64_t)ttl;

    size_t evicted = hashmap_remove_if(store->entities, is_entity_expired, &ctx);
    store->total_gc_evicted += (uint64_t)evicted;
    return evicted;
}