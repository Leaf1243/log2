#include "engine.h"

Suppressor *suppressor_create(size_t initial_capacity) {
    Suppressor *sup = (Suppressor *)calloc(1U, sizeof(Suppressor));
    if (sup == NULL) {
        return NULL;
    }

    sup->cooldown_map = hashmap_create(initial_capacity, sizeof(SuppressionEntry));
    if (sup->cooldown_map == NULL) {
        free(sup);
        return NULL;
    }

    return sup;
}

void suppressor_destroy(Suppressor *sup) {
    if (sup == NULL) {
        return;
    }
    hashmap_destroy(sup->cooldown_map);
    free(sup);
}

static bool is_ip_whitelisted(const EngineConfig *cfg, const char *ip_str, bool is_ipv6) {
    if (cfg == NULL || str_is_empty(ip_str)) {
        return false;
    }

    if (!is_ipv6) {
        struct in_addr addr;
        if (inet_pton(AF_INET, ip_str, &addr) != 1) {
            return false;
        }
        for (size_t i = 0; i < cfg->ipv4_allowlist_count; ++i) {
            const Ipv4CidrRule *rule = &cfg->ipv4_allowlist[i];
            if ((addr.s_addr & rule->netmask_be) == rule->network_be) {
                return true;
            }
        }
        return false;
    } else {
        for (size_t i = 0; i < cfg->ipv6_allowlist_count; ++i) {
            if (strcmp(cfg->ipv6_allowlist[i].ip_str, ip_str) == 0) {
                return true;
            }
        }
        return false;
    }
}

static bool is_user_whitelisted(const EngineConfig *cfg, const char *user_lower) {
    if (cfg == NULL || str_is_empty(user_lower)) {
        return false;
    }
    for (size_t i = 0; i < cfg->user_allowlist_count; ++i) {
        if (strcmp(cfg->user_allowlist[i].username_lower, user_lower) == 0) {
            return true;
        }
    }
    return false;
}

bool suppressor_is_event_whitelisted(const EngineConfig *cfg, const NormalizedEvent *ev) {
    if (cfg == NULL || ev == NULL) {
        return false;
    }

    if (ev->has_src_ip && is_ip_whitelisted(cfg, ev->src_ip, ev->is_ipv6)) {
        return true;
    }
    if (ev->has_user && is_user_whitelisted(cfg, ev->user)) {
        return true;
    }
    return false;
}

EngineStatus suppressor_check_and_update(Suppressor *sup,
                                         const EngineConfig *cfg,
                                         AlertRecord *alert_io) {
    if (sup == NULL || cfg == NULL || alert_io == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    if (alert_io->has_src_ip) {
        bool is_v6 = (strchr(alert_io->src_ip, ':') != NULL);
        if (is_ip_whitelisted(cfg, alert_io->src_ip, is_v6)) {
            sup->total_whitelisted++;
            return STATUS_INFO_SUPPRESSED;
        }
    }
    if (alert_io->has_user && is_user_whitelisted(cfg, alert_io->user)) {
        sup->total_whitelisted++;
        return STATUS_INFO_SUPPRESSED;
    }

    int cooldown = (cfg->rules.cooldown_sec > 0) ? cfg->rules.cooldown_sec : 600;
    char key[MAX_RULE_ID_LEN + MAX_ENTITY_KEY_LEN + 4];
    snprintf(key, sizeof(key), "%s|%s", alert_io->rule_id, alert_io->entity_key);

    void *existing = NULL;
    if (hashmap_get(sup->cooldown_map, key, &existing) == STATUS_OK) {
        SuppressionEntry *ent = (SuppressionEntry *)existing;
        int64_t elapsed = alert_io->detected_at_utc - ent->last_alert_utc;
        if (elapsed >= 0 && elapsed < (int64_t)cooldown) {
            ent->suppressed_count++;
            sup->total_cooldown_suppressed++;
            return STATUS_INFO_SUPPRESSED;
        }

        /* クールダウン経過：抑制期間中の重複件数を保持して通知へ反映 */
        alert_io->suppressed_duplicates = ent->suppressed_count;
        ent->last_alert_utc = alert_io->detected_at_utc;
        ent->suppressed_count = 0;
        sup->total_emitted++;
        return STATUS_OK;
    }

    SuppressionEntry fresh;
    fresh.last_alert_utc   = alert_io->detected_at_utc;
    fresh.suppressed_count = 0;
    if (hashmap_put(sup->cooldown_map, key, &fresh, NULL) != STATUS_OK) {
        return STATUS_ERR_NOMEM;
    }

    alert_io->suppressed_duplicates = 0;
    sup->total_emitted++;
    return STATUS_OK;
}