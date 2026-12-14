#include "common.h"
#include "config.h"
#include "time_util.h"
#include "parsers.h"
#include "engine.h"
#include "io_pipeline.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const EngineConfig *cfg;
    StateStore         *store;
    Suppressor         *sup;
    AlertReporter      *reporter;
    uint64_t            event_seq;
    uint64_t            alert_seq;
    size_t              emitted_count;
    char                last_rule_id[MAX_RULE_ID_LEN];
    uint32_t            last_suppressed_dups;
} TestHarness;

static void feed_record(const RawLogRecord *raw_opt,
                        const NormalizedEvent *prebuilt_opt,
                        void *user_ctx) {
    TestHarness *h = (TestHarness *)user_ctx;
    NormalizedEvent nev;
    EngineStatus st = STATUS_ERR_INVALID_ARG;

    if (prebuilt_opt != NULL) {
        nev = *prebuilt_opt;
        st = normalizer_finalize_event(h->cfg, ++h->event_seq, &nev);
    } else if (raw_opt != NULL) {
        st = normalizer_process_raw(raw_opt, h->cfg, ++h->event_seq, &nev);
    }
    assert(st == STATUS_OK);

    if (suppressor_is_event_whitelisted(h->cfg, &nev)) {
        return;
    }

    AlertRecord alerts[MAX_EVAL_ALERTS];
    size_t n = rules_evaluate(h->store, h->cfg, &nev, &h->alert_seq, alerts);
    for (size_t i = 0; i < n; ++i) {
        if (suppressor_check_and_update(h->sup, h->cfg, &alerts[i]) == STATUS_OK) {
            assert(reporter_write_alert(h->reporter, &alerts[i], false) == STATUS_OK);
            h->emitted_count++;
            str_safe_copy(h->last_rule_id, sizeof(h->last_rule_id), alerts[i].rule_id);
            h->last_suppressed_dups = alerts[i].suppressed_duplicates;
        }
    }
}

static void push_web_line(TestHarness *h, const char *line) {
    RawLogRecord raw;
    memset(&raw, 0, sizeof(raw));
    raw.source = SRC_WEB_ACCESS;
    str_safe_copy(raw.raw_text, sizeof(raw.raw_text), line);
    feed_record(&raw, NULL, h);
}

static void push_cloud_line(TestHarness *h, const char *line) {
    RawLogRecord raw;
    memset(&raw, 0, sizeof(raw));
    raw.source = SRC_CLOUD_API;
    str_safe_copy(raw.raw_text, sizeof(raw.raw_text), line);
    feed_record(&raw, NULL, h);
}

int main(void) {
    CreateDirectoryA("build", NULL);
    CreateDirectoryA("build/test_out", NULL);
    DeleteFileA("build/test_out/alerts.jsonl");

    EngineConfig cfg;
    config_set_defaults(&cfg);
    cfg.tz_offset_minutes = 540; /* JST +09:00 */
    cfg.rules.r001_fail_threshold = 3;
    cfg.rules.r001_window_sec = 120;
    cfg.rules.r002_prior_fail_min = 3;
    cfg.rules.r002_window_sec = 1200; /* 22:01:20 の失敗から 22:14:00 の成功までを包含 */
    cfg.rules.r003a_distinct_users = 3;
    cfg.rules.r003a_window_sec = 180;
    cfg.rules.r003b_distinct_ips = 2;
    cfg.rules.r003b_window_sec = 300;
    cfg.rules.r004_login_window_sec = 900;
    cfg.rules.cooldown_sec = 600;
    str_safe_copy(cfg.alert_output_path, sizeof(cfg.alert_output_path),
                  "build/test_out/alerts.jsonl");

    /* 重要クラウドAPI登録 */
    str_safe_copy(cfg.high_value_apis[0].api_name,
                  sizeof(cfg.high_value_apis[0].api_name),
                  "CreateAccessKey");
    cfg.high_value_api_count = 1U;

    TestHarness h;
    memset(&h, 0, sizeof(h));
    h.cfg      = &cfg;
    h.store    = state_store_create(128U);
    h.sup      = suppressor_create(128U);
    h.reporter = reporter_create(&cfg);
    assert(h.store != NULL && h.sup != NULL && h.reporter != NULL);

    /* 1. R001 検証: 同一IPから3回連続ログイン失敗（GET /login 200 はログイン成功扱いしない点も確認） */
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:00:00 +0900] \"GET /login HTTP/1.1\" 200 512 \"-\" \"Mozilla\"");
    assert(h.emitted_count == 0);

    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:01:00 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:01:10 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    assert(h.emitted_count == 0);

    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:01:20 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    assert(h.emitted_count == 1);
    assert(strcmp(h.last_rule_id, "R001") == 0);

    /* クールダウン中（+60秒後）の4回目の失敗は抑制される */
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:02:20 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    assert(h.emitted_count == 1);

    /* クールダウン経過後（+700秒後）：直近120秒以内に3回失敗させて再発火を確認 */
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:12:40 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:12:50 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    push_web_line(&h, "198.51.100.10 - alice [29/Nov/2026:22:13:00 +0900] \"POST /login HTTP/1.1\" 401 128 \"-\" \"curl\"");
    assert(h.emitted_count == 2);
    assert(h.last_suppressed_dups >= 1U);

    /* 2. R002 + R004 検証:
     * 業務時間外（JST 22:14）に alice が ConsoleLogin 成功 -> R002 発火
     * 直後（JST 22:15）に CreateAccessKey 呼び出し -> R004 発火 */
    push_cloud_line(&h,
        "{\"eventTime\":\"2026-11-29T13:14:00Z\","
        "\"sourceIPAddress\":\"198.51.100.10\","
        "\"userIdentity\":{\"userName\":\"alice\"},"
        "\"eventName\":\"ConsoleLogin\"}");
    assert(h.emitted_count == 3);
    assert(strcmp(h.last_rule_id, "R002") == 0);

    push_cloud_line(&h,
        "{\"eventTime\":\"2026-11-29T13:15:00Z\","
        "\"sourceIPAddress\":\"198.51.100.10\","
        "\"userIdentity\":{\"userName\":\"alice\"},"
        "\"eventName\":\"CreateAccessKey\"}");
    assert(h.emitted_count == 4);
    assert(strcmp(h.last_rule_id, "R004") == 0);

    /* 3. R003A 検証: 単一IP (203.0.113.77) から3別ユーザへ失敗
     * 同一IPの3連続失敗なので R001 と R003A の両方が出力され emitted_count は +2 (4 -> 6) */
    push_web_line(&h, "203.0.113.77 - u1 [29/Nov/2026:22:20:00 +0900] \"POST /login HTTP/1.1\" 401 100 \"-\" \"bot\"");
    push_web_line(&h, "203.0.113.77 - u2 [29/Nov/2026:22:20:05 +0900] \"POST /login HTTP/1.1\" 401 100 \"-\" \"bot\"");
    push_web_line(&h, "203.0.113.77 - u3 [29/Nov/2026:22:20:10 +0900] \"POST /login HTTP/1.1\" 401 100 \"-\" \"bot\"");
    assert(h.emitted_count == 6);
    assert(strcmp(h.last_rule_id, "R003A") == 0);

    /* 4. R003B 検証: 単一ユーザ (bob) が2別IPからログイン成功 */
    push_cloud_line(&h,
        "{\"eventTime\":\"2026-11-29T13:25:00Z\","
        "\"sourceIPAddress\":\"198.51.100.81\","
        "\"userIdentity\":{\"userName\":\"bob\"},"
        "\"eventName\":\"ConsoleLogin\"}");
    push_cloud_line(&h,
        "{\"eventTime\":\"2026-11-29T13:26:00Z\","
        "\"sourceIPAddress\":\"198.51.100.82\","
        "\"userIdentity\":{\"userName\":\"bob\"},"
        "\"eventName\":\"ConsoleLogin\"}");
    assert(h.emitted_count == 7);
    assert(strcmp(h.last_rule_id, "R003B") == 0);

    /* alerts.jsonl に7行出力されていることを確認 */
    FILE *fp = fopen("build/test_out/alerts.jsonl", "rb");
    assert(fp != NULL);
    int lines = 0;
    char lbuf[8192];
    while (fgets(lbuf, sizeof(lbuf), fp) != NULL) {
        if (lbuf[0] != '\0' && lbuf[0] != '\n') {
            lines++;
        }
    }
    fclose(fp);
    assert(lines == 7);

    reporter_destroy(h.reporter);
    suppressor_destroy(h.sup);
    state_store_destroy(h.store);

    printf("Phase 6 E2E test passed! (emitted=%zu, jsonl_lines=%d)\n",
           h.emitted_count, lines);
    return 0;
}