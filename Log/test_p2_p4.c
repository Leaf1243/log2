#include "config.h"
#include "time_util.h"
#include "hashmap.h"
#include "json_extract.h"
#include "parsers.h"
#include "engine.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static bool expired_pred(const char *key, const void *value, void *ctx) {
    (void)key;
    const int *v = (const int *)value;
    const int *threshold = (const int *)ctx;
    return (*v < *threshold);
}

int main(void) {
    /* 1. HashMap + hashmap_remove_if */
    HashMap *map = hashmap_create(16, sizeof(int));
    assert(map != NULL);
    int v1 = 10, v2 = 50;
    assert(hashmap_put(map, "k1", &v1, NULL) == STATUS_OK);
    assert(hashmap_put(map, "k2", &v2, NULL) == STATUS_OK);
    int thresh = 20;
    size_t removed = hashmap_remove_if(map, expired_pred, &thresh);
    assert(removed == 1);
    assert(hashmap_size(map) == 1);
    hashmap_destroy(map);

    /* 2. JSON 抽出（ネストキー・\uXXXX） */
    const char *json_line =
        "{\"eventTime\":\"2026-11-29T03:00:00Z\","
        "\"sourceIPAddress\":\"203.0.113.50\","
        "\"userIdentity\":{\"userName\":\"Alice\"},"
        "\"\\u0065ventName\":\"ConsoleLogin\"}";
    char user_out[MAX_USER_LEN];
    char ev_out[MAX_RESOURCE_LEN];
    assert(json_extract_string(json_line, "userIdentity.userName", user_out, sizeof(user_out)) == STATUS_OK);
    assert(strcmp(user_out, "Alice") == 0);
    assert(json_extract_string(json_line, "eventName", ev_out, sizeof(ev_out)) == STATUS_OK);
    assert(strcmp(ev_out, "ConsoleLogin") == 0);

    /* 3. 設定・状態ストア・相関ルール・抑制 */
    EngineConfig cfg;
    config_set_defaults(&cfg);
    cfg.rules.r001_fail_threshold = 3;
    cfg.rules.r001_window_sec = 120;
    cfg.rules.r002_prior_fail_min = 3;
    cfg.rules.r002_window_sec = 300;
    cfg.rules.cooldown_sec = 600;

    StateStore *store = state_store_create(64);
    Suppressor *sup = suppressor_create(64);
    assert(store != NULL && sup != NULL);

    uint64_t seq = 0;
    uint64_t ev_id = 0;
    AlertRecord alerts[MAX_EVAL_ALERTS];

    const char *fail_lines[3] = {
        "203.0.113.50 - alice [29/Nov/2026:12:00:00 +0900] \"POST /login HTTP/1.1\" 401 120 \"-\" \"curl\"",
        "203.0.113.50 - alice [29/Nov/2026:12:00:10 +0900] \"POST /login HTTP/1.1\" 401 120 \"-\" \"curl\"",
        "203.0.113.50 - alice [29/Nov/2026:12:00:20 +0900] \"POST /login HTTP/1.1\" 401 120 \"-\" \"curl\""
    };

    size_t r001_emitted = 0;
    for (int i = 0; i < 3; ++i) {
        RawLogRecord raw;
        memset(&raw, 0, sizeof(raw));
        raw.source = SRC_WEB_ACCESS;
        snprintf(raw.raw_text, sizeof(raw.raw_text), "%s", fail_lines[i]);

        NormalizedEvent nev;
        assert(normalizer_process_raw(&raw, &cfg, ++ev_id, &nev) == STATUS_OK);
        assert(!suppressor_is_event_whitelisted(&cfg, &nev));

        size_t n_al = rules_evaluate(store, &cfg, &nev, &seq, alerts);
        for (size_t a = 0; a < n_al; ++a) {
            if (suppressor_check_and_update(sup, &cfg, &alerts[a]) == STATUS_OK) {
                r001_emitted++;
            }
        }
    }
    assert(r001_emitted == 1);

    /* クロスソース成功（クラウドJSON）で R002 発火を検証 */
    RawLogRecord cloud_raw;
    memset(&cloud_raw, 0, sizeof(cloud_raw));
    cloud_raw.source = SRC_CLOUD_API;
    snprintf(cloud_raw.raw_text, sizeof(cloud_raw.raw_text),
             "{\"eventTime\":\"2026-11-29T03:01:00Z\","
             "\"sourceIPAddress\":\"::ffff:203.0.113.50\","
             "\"userIdentity\":{\"userName\":\"alice\"},"
             "\"eventName\":\"ConsoleLogin\"}");

    NormalizedEvent cloud_ev;
    assert(normalizer_process_raw(&cloud_raw, &cfg, ++ev_id, &cloud_ev) == STATUS_OK);
    assert(strcmp(cloud_ev.src_ip, "203.0.113.50") == 0);
    assert(cloud_ev.is_ipv6 == false);

    size_t n_al2 = rules_evaluate(store, &cfg, &cloud_ev, &seq, alerts);
    bool r002_fired = false;
    for (size_t a = 0; a < n_al2; ++a) {
        if (strcmp(alerts[a].rule_id, "R002") == 0) {
            if (suppressor_check_and_update(sup, &cfg, &alerts[a]) == STATUS_OK) {
                r002_fired = true;
            }
        }
    }
    assert(r002_fired);

    suppressor_destroy(sup);
    state_store_destroy(store);

    printf("Phase 2-4 integration test passed!\n");
    return 0;
}