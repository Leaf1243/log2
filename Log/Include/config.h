#ifndef LOGCORR_CONFIG_H
#define LOGCORR_CONFIG_H

#include "common.h"
#include "event.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t network_be;   /* ネットワークバイトオーダーのIPv4ネットワーク部 */
    uint32_t netmask_be;   /* ネットワークバイトオーダーのIPv4サブネットマスク */
    char     cidr_text[32];
} Ipv4CidrRule;

typedef struct {
    char ip_str[MAX_IP_STR_LEN];
} Ipv6AllowEntry;

typedef struct {
    char username_lower[MAX_USER_LEN];
} UserAllowEntry;

typedef struct {
    char api_name[MAX_RESOURCE_LEN];
} HighValueApiEntry;

typedef struct {
    /* R001: 短時間連続失敗 (Brute Force) */
    int      r001_window_sec;          /* デフォルト: 60 */
    int      r001_fail_threshold;      /* デフォルト: 5 */
    int      r001_risk_score;          /* デフォルト: 25 */

    /* R002: クロスソース認証成功相関 */
    int      r002_window_sec;          /* デフォルト: 300 */
    int      r002_prior_fail_min;      /* デフォルト: 5 */
    int      r002_risk_score;          /* デフォルト: 50 */

    /* R003: Password Spray (IP軸) / IP急変 (User軸) */
    int      r003a_window_sec;         /* デフォルト: 180 */
    int      r003a_distinct_users;     /* デフォルト: 5 */
    int      r003b_window_sec;         /* デフォルト: 600 */
    int      r003b_distinct_ips;       /* デフォルト: 3 */
    int      r003_risk_score;          /* デフォルト: 45 */

    /* R004: 業務時間外アクセス＋特権/重要API操作相関 */
    int      r004_login_window_sec;    /* デフォルト: 900 */
    int      r004_business_start_min;  /* 営業時間開始（分単位、06:00 -> 360） */
    int      r004_business_end_min;    /* 営業時間終了（分単位、22:00 -> 1320） */
    bool     r004_allow_weekends;      /* 土日を営業時間とみなすか（通常 false） */
    int      r004_risk_score;          /* デフォルト: 60 */

    /* 状態GCとクールダウン抑制 */
    int      state_gc_interval_sec;    /* デフォルト: 60 */
    int      entity_idle_ttl_sec;      /* デフォルト: 3600 */
    int      cooldown_sec;             /* デフォルト: 600 */
} RuleConfig;

#define MAX_IPV4_CIDR_RULES    64
#define MAX_IPV6_ALLOW_ENTRIES 32
#define MAX_USER_ALLOW_ENTRIES 64
#define MAX_HIGH_VALUE_APIS    64

typedef struct {
    RunMode           run_mode;
    double            replay_speed;
    uint32_t          poll_interval_ms;
    int               tz_offset_minutes;

    bool              enable_win_evtx;
    char              win_evtx_channel[64];
    char              win_evtx_bookmark_path[MAX_PATH_LEN];

    char              web_log_path[MAX_PATH_LEN];
    char              cloud_log_path[MAX_PATH_LEN];

    char              alert_output_path[MAX_PATH_LEN];
    uint64_t          alert_max_bytes;
    int               alert_max_rotated_files;
    int               summary_interval_sec;

    RuleConfig        rules;
    Ipv4CidrRule      ipv4_allowlist[MAX_IPV4_CIDR_RULES];
    size_t            ipv4_allowlist_count;
    Ipv6AllowEntry    ipv6_allowlist[MAX_IPV6_ALLOW_ENTRIES];
    size_t            ipv6_allowlist_count;
    UserAllowEntry    user_allowlist[MAX_USER_ALLOW_ENTRIES];
    size_t            user_allowlist_count;
    HighValueApiEntry high_value_apis[MAX_HIGH_VALUE_APIS];
    size_t            high_value_api_count;
} EngineConfig;

void         config_set_defaults(EngineConfig *cfg);
EngineStatus config_add_ipv4_cidr(EngineConfig *cfg, const char *cidr_str);
EngineStatus config_add_ipv6_allow(EngineConfig *cfg, const char *ipv6_str);
EngineStatus config_add_user_allow(EngineConfig *cfg, const char *username);
EngineStatus config_add_high_value_api(EngineConfig *cfg, const char *api_name);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_CONFIG_H */