#include "engine.h"
#include "time_util.h"

/* リングバッファから古い順（時系列昇順）に i 番目の要素を取得する */
static const StateEventEntry *sec_ring_at(const EntityState *st, size_t idx_from_oldest) {
    if (st == NULL || idx_from_oldest >= st->sec_count) {
        return NULL;
    }
    size_t oldest = (st->sec_head + MAX_SEC_EVENTS - st->sec_count) % MAX_SEC_EVENTS;
    size_t pos = (oldest + idx_from_oldest) % MAX_SEC_EVENTS;
    return &st->sec_ring[pos];
}

static void init_alert_base(AlertRecord *al,
                            uint64_t *seq_io,
                            int64_t detected_utc,
                            const char *rule_id,
                            const char *rule_name,
                            AlertSeverity sev,
                            const NormalizedEvent *ev,
                            const char *entity_key,
                            int risk_delta) {
    memset(al, 0, sizeof(*al));
    uint64_t next_seq = (seq_io != NULL) ? (++(*seq_io)) : 1ULL;
    unsigned int seq4 = (unsigned int)(next_seq % 10000ULL);

    char compact_ts[16];
    if (!time_format_compact_utc(detected_utc, compact_ts, sizeof(compact_ts))) {
        str_safe_copy(compact_ts, sizeof(compact_ts), "00000000-000000");
    }
    snprintf(al->alert_id, sizeof(al->alert_id), "ALT-%.15s-%04u",
             compact_ts, seq4);

    al->detected_at_utc = detected_utc;
    str_safe_copy(al->rule_id, sizeof(al->rule_id), rule_id);
    str_safe_copy(al->rule_name, sizeof(al->rule_name), rule_name);
    al->severity = sev;
    al->risk_delta = risk_delta;

    if (ev != NULL && ev->has_src_ip) {
        str_safe_copy(al->src_ip, sizeof(al->src_ip), ev->src_ip);
        al->has_src_ip = true;
    }
    if (ev != NULL && ev->has_user) {
        str_safe_copy(al->user, sizeof(al->user), ev->user);
        al->has_user = true;
    }
    str_safe_copy(al->entity_key, sizeof(al->entity_key), entity_key);
}

static void append_evidence(AlertRecord *al, const StateEventEntry *ent) {
    if (al == NULL || ent == NULL || al->evidence_count >= MAX_EVIDENCE_ITEMS) {
        return;
    }
    EvidenceItem *item = &al->evidence[al->evidence_count++];
    item->timestamp_utc = ent->timestamp_utc;
    item->source        = ent->source;
    item->action        = ent->action;
    item->status_code   = ent->status_code;
    if (!str_is_empty(ent->peer_id)) {
        snprintf(item->detail, sizeof(item->detail), "%s (%s)", ent->detail, ent->peer_id);
    } else {
        str_safe_copy(item->detail, sizeof(item->detail), ent->detail);
    }
}

static void append_event_evidence(AlertRecord *al, const NormalizedEvent *ev) {
    if (al == NULL || ev == NULL || al->evidence_count >= MAX_EVIDENCE_ITEMS) {
        return;
    }
    EvidenceItem *item = &al->evidence[al->evidence_count++];
    item->timestamp_utc = ev->timestamp_utc;
    item->source        = ev->source;
    item->action        = ev->action;
    item->status_code   = ev->status_code;
    str_safe_copy(item->detail, sizeof(item->detail), ev->target_resource);
}

/* 同一タイムスタンプのエビデンス重複追加を防ぐヘルパー */
static bool has_same_evidence(const AlertRecord *al, int64_t ts, LogSourceType src, EventAction act) {
    for (size_t i = 0; i < al->evidence_count; ++i) {
        if (al->evidence[i].timestamp_utc == ts &&
            al->evidence[i].source == src &&
            al->evidence[i].action == act) {
            return true;
        }
    }
    return false;
}

/* R001: 短時間連続認証失敗（Brute Force）
 * 今回の失敗イベント自身も含めてウィンドウ内の失敗回数を集計する */
static bool eval_r001_brute_force(const EntityState *ip_st,
                                  const EngineConfig *cfg,
                                  const NormalizedEvent *ev,
                                  uint64_t *seq_io,
                                  AlertRecord *out_al) {
    if (ip_st == NULL || ev->action != ACT_LOGIN_FAILURE) {
        return false;
    }

    int64_t win_start = ev->timestamp_utc - (int64_t)cfg->rules.r001_window_sec;
    int fail_count = 0;
    const StateEventEntry *matched[MAX_EVIDENCE_ITEMS];
    size_t matched_cnt = 0;

    for (size_t i = 0; i < ip_st->sec_count; ++i) {
        const StateEventEntry *ent = sec_ring_at(ip_st, i);
        if (ent->timestamp_utc >= win_start &&
            ent->timestamp_utc <= ev->timestamp_utc &&
            ent->action == ACT_LOGIN_FAILURE) {
            fail_count++;
            if (matched_cnt < MAX_EVIDENCE_ITEMS) {
                matched[matched_cnt++] = ent;
            }
        }
    }

    if (fail_count < cfg->rules.r001_fail_threshold) {
        return false;
    }

    init_alert_base(out_al, seq_io, ev->timestamp_utc,
                    "R001", "BruteForceLoginFailures", SEV_MEDIUM,
                    ev, ip_st->entity_key, cfg->rules.r001_risk_score);
    snprintf(out_al->correlation_summary, sizeof(out_al->correlation_summary),
             "%d failed login attempts from %s within %ds window",
             fail_count, ev->src_ip, cfg->rules.r001_window_sec);

    for (size_t i = 0; i < matched_cnt; ++i) {
        append_evidence(out_al, matched[i]);
    }
    return true;
}

/* 単一の EntityState から指定ウィンドウ内の過去失敗（厳密に ev->timestamp_utc より前）を集計 */
static int collect_prior_failures_from_state(const EntityState *st,
                                             int64_t win_start,
                                             int64_t now_utc,
                                             EventAction current_action,
                                             LogSourceType current_source,
                                             bool *cross_source_out,
                                             const StateEventEntry *samples_out[MAX_EVIDENCE_ITEMS - 1U],
                                             size_t *sample_cnt_io) {
    if (st == NULL) {
        return 0;
    }
    int fails = 0;
    for (size_t i = 0; i < st->sec_count; ++i) {
        const StateEventEntry *ent = sec_ring_at(st, i);
        if (ent->timestamp_utc >= win_start &&
            ent->timestamp_utc < now_utc &&
            ent->action == ACT_LOGIN_FAILURE) {
            /* 同一イベントを二重記録しないよう、現在イベントと完全一致するものは除外 */
            if (ent->timestamp_utc == now_utc &&
                ent->source == current_source &&
                ent->action == current_action) {
                continue;
            }
            fails++;
            if (ent->source != current_source && cross_source_out != NULL) {
                *cross_source_out = true;
            }
            if (*sample_cnt_io < (MAX_EVIDENCE_ITEMS - 1U)) {
                samples_out[(*sample_cnt_io)++] = ent;
            }
        }
    }
    return fails;
}

/* R002: クロスソース連続失敗後の認証成功（Credential Compromise）
 * ip_st と usr_st の両軸で過去失敗を集計し、IP変更を伴う同一ユーザ突破も検知する */
static bool eval_r002_cross_source_success(const EntityState *ip_st,
                                           const EntityState *usr_st,
                                           const EngineConfig *cfg,
                                           const NormalizedEvent *ev,
                                           uint64_t *seq_io,
                                           AlertRecord *out_al) {
    if (ev->action != ACT_LOGIN_SUCCESS) {
        return false;
    }
    if (ip_st == NULL && usr_st == NULL) {
        return false;
    }

    int64_t win_start = ev->timestamp_utc - (int64_t)cfg->rules.r002_window_sec;
    bool cross_source_seen = false;
    const StateEventEntry *samples[MAX_EVIDENCE_ITEMS - 1U];
    size_t sample_cnt = 0;

    int ip_fails = collect_prior_failures_from_state(
        ip_st, win_start, ev->timestamp_utc, ev->action, ev->source,
        &cross_source_seen, samples, &sample_cnt);

    int usr_fails = collect_prior_failures_from_state(
        usr_st, win_start, ev->timestamp_utc, ev->action, ev->source,
        &cross_source_seen, samples, &sample_cnt);

    int prior_fails = (usr_fails > ip_fails) ? usr_fails : ip_fails;
    if (prior_fails < cfg->rules.r002_prior_fail_min) {
        return false;
    }

    const char *primary_key = (usr_fails >= ip_fails && usr_st != NULL)
                            ? usr_st->entity_key
                            : ((ip_st != NULL) ? ip_st->entity_key : usr_st->entity_key);

    AlertSeverity sev = cross_source_seen ? SEV_HIGH : SEV_MEDIUM;
    init_alert_base(out_al, seq_io, ev->timestamp_utc,
                    "R002", "LoginSuccessAfterFailures", sev,
                    ev, primary_key, cfg->rules.r002_risk_score);
    snprintf(out_al->correlation_summary, sizeof(out_al->correlation_summary),
             "Login succeeded on %s after %d prior failures within %ds%s",
             source_type_str(ev->source),
             prior_fails,
             cfg->rules.r002_window_sec,
             cross_source_seen ? " (cross-source)" : "");

    for (size_t i = 0; i < sample_cnt; ++i) {
        if (!has_same_evidence(out_al, samples[i]->timestamp_utc,
                               samples[i]->source, samples[i]->action)) {
            append_evidence(out_al, samples[i]);
        }
    }
    append_event_evidence(out_al, ev);
    return true;
}

/* R003A: 単一IPからの複数アカウント試行（Password Spray） */
static bool eval_r003a_password_spray(const EntityState *ip_st,
                                      const EngineConfig *cfg,
                                      const NormalizedEvent *ev,
                                      uint64_t *seq_io,
                                      AlertRecord *out_al) {
    if (ip_st == NULL || ev->action != ACT_LOGIN_FAILURE || !ev->has_user) {
        return false;
    }

    int64_t win_start = ev->timestamp_utc - (int64_t)cfg->rules.r003a_window_sec;
    char seen_users[MAX_SEC_EVENTS][MAX_USER_LEN];
    size_t distinct_users = 0;
    const StateEventEntry *samples[MAX_EVIDENCE_ITEMS];
    size_t sample_cnt = 0;

    for (size_t i = 0; i < ip_st->sec_count; ++i) {
        const StateEventEntry *ent = sec_ring_at(ip_st, i);
        if (ent->timestamp_utc >= win_start &&
            ent->timestamp_utc <= ev->timestamp_utc &&
            ent->action == ACT_LOGIN_FAILURE &&
            !str_is_empty(ent->peer_id)) {

            bool dup = false;
            for (size_t u = 0; u < distinct_users; ++u) {
                if (strcmp(seen_users[u], ent->peer_id) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup && distinct_users < MAX_SEC_EVENTS) {
                str_safe_copy(seen_users[distinct_users++], MAX_USER_LEN, ent->peer_id);
                if (sample_cnt < MAX_EVIDENCE_ITEMS) {
                    samples[sample_cnt++] = ent;
                }
            }
        }
    }

    if ((int)distinct_users < cfg->rules.r003a_distinct_users) {
        return false;
    }

    init_alert_base(out_al, seq_io, ev->timestamp_utc,
                    "R003A", "PasswordSprayDetected", SEV_HIGH,
                    ev, ip_st->entity_key, cfg->rules.r003_risk_score);
    snprintf(out_al->correlation_summary, sizeof(out_al->correlation_summary),
             "Source IP %s targeted %zu distinct users within %ds",
             ev->src_ip, distinct_users, cfg->rules.r003a_window_sec);

    for (size_t i = 0; i < sample_cnt; ++i) {
        append_evidence(out_al, samples[i]);
    }
    return true;
}

/* R003B: 単一ユーザに対する複数IPからの認証成功（Impossible Travel / IP急変） */
static bool eval_r003b_multi_ip_login(const EntityState *usr_st,
                                      const EngineConfig *cfg,
                                      const NormalizedEvent *ev,
                                      uint64_t *seq_io,
                                      AlertRecord *out_al) {
    if (usr_st == NULL || ev->action != ACT_LOGIN_SUCCESS || !ev->has_src_ip) {
        return false;
    }

    int64_t win_start = ev->timestamp_utc - (int64_t)cfg->rules.r003b_window_sec;
    char seen_ips[MAX_SEC_EVENTS][MAX_IP_STR_LEN];
    size_t distinct_ips = 0;
    const StateEventEntry *samples[MAX_EVIDENCE_ITEMS];
    size_t sample_cnt = 0;

    for (size_t i = 0; i < usr_st->sec_count; ++i) {
        const StateEventEntry *ent = sec_ring_at(usr_st, i);
        if (ent->timestamp_utc >= win_start &&
            ent->timestamp_utc <= ev->timestamp_utc &&
            ent->action == ACT_LOGIN_SUCCESS &&
            !str_is_empty(ent->peer_id)) {

            bool dup = false;
            for (size_t k = 0; k < distinct_ips; ++k) {
                if (strcmp(seen_ips[k], ent->peer_id) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup && distinct_ips < MAX_SEC_EVENTS) {
                str_safe_copy(seen_ips[distinct_ips++], MAX_IP_STR_LEN, ent->peer_id);
                if (sample_cnt < MAX_EVIDENCE_ITEMS) {
                    samples[sample_cnt++] = ent;
                }
            }
        }
    }

    if ((int)distinct_ips < cfg->rules.r003b_distinct_ips) {
        return false;
    }

    init_alert_base(out_al, seq_io, ev->timestamp_utc,
                    "R003B", "MultiIpUserLoginAnomaly", SEV_HIGH,
                    ev, usr_st->entity_key, cfg->rules.r003_risk_score);
    snprintf(out_al->correlation_summary, sizeof(out_al->correlation_summary),
             "User '%s' authenticated from %zu distinct IPs within %ds",
             ev->user, distinct_ips, cfg->rules.r003b_window_sec);

    for (size_t i = 0; i < sample_cnt; ++i) {
        append_evidence(out_al, samples[i]);
    }
    return true;
}

/* R004: 業務時間外ログイン＋直後の特権付与または重要クラウドAPI操作相関 */
static bool eval_r004_offhours_priv_or_api(const EntityState *usr_st,
                                          const EntityState *ip_st,
                                          const EngineConfig *cfg,
                                          const NormalizedEvent *ev,
                                          uint64_t *seq_io,
                                          AlertRecord *out_al) {
    bool is_priv_or_hv_api = (ev->action == ACT_PRIV_ASSIGNED) ||
                             (ev->action == ACT_API_CALL && ev->is_high_value);
    if (!is_priv_or_hv_api) {
        return false;
    }

    if (!time_is_off_hours(ev->timestamp_utc, cfg->tz_offset_minutes, &cfg->rules)) {
        return false;
    }

    const EntityState *st = (usr_st != NULL) ? usr_st : ip_st;
    if (st == NULL || st->last_offhours_login_utc <= 0) {
        return false;
    }

    int64_t diff = ev->timestamp_utc - st->last_offhours_login_utc;
    if (diff < 0 || diff > (int64_t)cfg->rules.r004_login_window_sec) {
        return false;
    }

    init_alert_base(out_al, seq_io, ev->timestamp_utc,
                    "R004", "OffHoursPrivilegeOrHighValueApi", SEV_CRITICAL,
                    ev, st->entity_key, cfg->rules.r004_risk_score);
    snprintf(out_al->correlation_summary, sizeof(out_al->correlation_summary),
             "Off-hours %s (%s) %llds after off-hours login",
             event_action_str(ev->action),
             ev->target_resource,
             (long long)diff);

    for (size_t i = st->sec_count; i > 0; --i) {
        const StateEventEntry *ent = sec_ring_at(st, i - 1U);
        if (ent->action == ACT_LOGIN_SUCCESS &&
            ent->timestamp_utc <= ev->timestamp_utc &&
            (ev->timestamp_utc - ent->timestamp_utc) <= (int64_t)cfg->rules.r004_login_window_sec) {
            append_evidence(out_al, ent);
            break;
        }
    }
    append_event_evidence(out_al, ev);
    return true;
}

size_t rules_evaluate(StateStore *store,
                      const EngineConfig *cfg,
                      const NormalizedEvent *ev,
                      uint64_t *alert_seq_io,
                      AlertRecord out_alerts[MAX_EVAL_ALERTS]) {
    if (store == NULL || cfg == NULL || ev == NULL || out_alerts == NULL) {
        return 0U;
    }

    state_store_maybe_gc(store, ev->timestamp_utc, &cfg->rules);

    EntityState *ip_st = NULL;
    EntityState *usr_st = NULL;

    if (ev->has_src_ip) {
        char ip_key[MAX_ENTITY_KEY_LEN];
        snprintf(ip_key, sizeof(ip_key), "IP:%s", ev->src_ip);
        ip_st = state_store_get_or_create(store, ip_key, ev->timestamp_utc);
        if (ip_st != NULL) {
            state_store_record_event(ip_st, ev, true);
        }
    }

    if (ev->has_user) {
        char usr_key[MAX_ENTITY_KEY_LEN];
        snprintf(usr_key, sizeof(usr_key), "USR:%s", ev->user);
        usr_st = state_store_get_or_create(store, usr_key, ev->timestamp_utc);
        if (usr_st != NULL) {
            state_store_record_event(usr_st, ev, false);
        }
    }

    if (ev->action == ACT_LOGIN_SUCCESS &&
        time_is_off_hours(ev->timestamp_utc, cfg->tz_offset_minutes, &cfg->rules)) {
        if (usr_st != NULL) {
            usr_st->last_offhours_login_utc = ev->timestamp_utc;
        }
        if (ip_st != NULL) {
            ip_st->last_offhours_login_utc = ev->timestamp_utc;
        }
    }

    size_t count = 0U;
    if (count < MAX_EVAL_ALERTS &&
        eval_r001_brute_force(ip_st, cfg, ev, alert_seq_io, &out_alerts[count])) {
        if (ip_st != NULL) ip_st->cumulative_risk += out_alerts[count].risk_delta;
        count++;
    }

    if (count < MAX_EVAL_ALERTS &&
        eval_r002_cross_source_success(ip_st, usr_st, cfg, ev, alert_seq_io, &out_alerts[count])) {
        if (ip_st != NULL)  ip_st->cumulative_risk  += out_alerts[count].risk_delta;
        if (usr_st != NULL) usr_st->cumulative_risk += out_alerts[count].risk_delta;
        count++;
    }

    if (count < MAX_EVAL_ALERTS &&
        eval_r003a_password_spray(ip_st, cfg, ev, alert_seq_io, &out_alerts[count])) {
        if (ip_st != NULL) ip_st->cumulative_risk += out_alerts[count].risk_delta;
        count++;
    }

    if (count < MAX_EVAL_ALERTS &&
        eval_r003b_multi_ip_login(usr_st, cfg, ev, alert_seq_io, &out_alerts[count])) {
        if (usr_st != NULL) usr_st->cumulative_risk += out_alerts[count].risk_delta;
        count++;
    }

    if (count < MAX_EVAL_ALERTS &&
        eval_r004_offhours_priv_or_api(usr_st, ip_st, cfg, ev, alert_seq_io, &out_alerts[count])) {
        if (usr_st != NULL) usr_st->cumulative_risk += out_alerts[count].risk_delta;
        if (ip_st != NULL)  ip_st->cumulative_risk  += out_alerts[count].risk_delta;
        count++;
    }

    return count;
}