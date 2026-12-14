// test_p1.c（確認後削除してOK）
#include "config.h"
#include "time_util.h"
#include <assert.h>

int main(void) {
    EngineConfig cfg;
    config_set_defaults(&cfg);
    assert(config_add_ipv4_cidr(&cfg, "10.0.0.0/8") == STATUS_OK);

    int64_t ep_clf = 0, ep_iso = 0;
    assert(time_parse_clf("[29/Nov/2026:12:00:00 +0900]", &ep_clf) == STATUS_OK);
    assert(time_parse_iso8601("2026-11-29T03:00:00Z", &ep_iso) == STATUS_OK);
    assert(ep_clf == ep_iso); // JST 12:00 == UTC 03:00

    char escaped[64];
    assert(str_escape_json(escaped, sizeof(escaped), "a\"b\nc") == true);
    printf("OK! epoch=%lld, escaped=%s\n", (long long)ep_iso, escaped);
    return 0;
}