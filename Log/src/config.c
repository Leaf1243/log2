#include "config.h"

const char *source_type_str(LogSourceType source) {
    switch (source) {
        case SRC_WIN_AUTH:   return "WIN_AUTH";
        case SRC_WEB_ACCESS: return "WEB_ACCESS";
        case SRC_CLOUD_API:  return "CLOUD_API";
        default:             return "UNKNOWN";
    }
}

const char *event_action_str(EventAction action) {
    switch (action) {
        case ACT_LOGIN_SUCCESS: return "LOGIN_SUCCESS";
        case ACT_LOGIN_FAILURE: return "LOGIN_FAILURE";
        case ACT_PRIV_ASSIGNED: return "PRIV_ASSIGNED";
        case ACT_HTTP_REQUEST:  return "HTTP_REQUEST";
        case ACT_API_CALL:      return "API_CALL";
        default:                return "UNKNOWN";
    }
}

const char *alert_severity_str(AlertSeverity severity) {
    switch (severity) {
        case SEV_LOW:      return "LOW";
        case SEV_MEDIUM:   return "MEDIUM";
        case SEV_HIGH:     return "HIGH";
        case SEV_CRITICAL: return "CRITICAL";
        default:           return "LOW";
    }
}

void config_set_defaults(EngineConfig *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));

    cfg->run_mode          = RUN_MODE_LIVE;
    cfg->replay_speed      = 10.0;
    cfg->poll_interval_ms  = 500;
    cfg->tz_offset_minutes = 540; /* JST (+09:00) */

    cfg->enable_win_evtx = false;
    str_safe_copy(cfg->win_evtx_channel, sizeof(cfg->win_evtx_channel), "Security");
    str_safe_copy(cfg->win_evtx_bookmark_path, sizeof(cfg->win_evtx_bookmark_path), "state/evtx_bookmark.xml");

    str_safe_copy(cfg->alert_output_path, sizeof(cfg->alert_output_path), "alerts.jsonl");
    cfg->alert_max_bytes         = 50ULL * 1024ULL * 1024ULL; /* 50 MB */
    cfg->alert_max_rotated_files = 5;
    cfg->summary_interval_sec    = 0;

    cfg->rules.r001_window_sec         = 60;
    cfg->rules.r001_fail_threshold     = 5;
    cfg->rules.r001_risk_score         = 25;

    cfg->rules.r002_window_sec         = 300;
    cfg->rules.r002_prior_fail_min     = 5;
    cfg->rules.r002_risk_score         = 50;

    cfg->rules.r003a_window_sec        = 180;
    cfg->rules.r003a_distinct_users    = 5;
    cfg->rules.r003b_window_sec        = 600;
    cfg->rules.r003b_distinct_ips      = 3;
    cfg->rules.r003_risk_score         = 45;

    cfg->rules.r004_login_window_sec   = 900;
    cfg->rules.r004_business_start_min = 6 * 60;   /* 06:00 */
    cfg->rules.r004_business_end_min   = 22 * 60;  /* 22:00 */
    cfg->rules.r004_allow_weekends     = false;
    cfg->rules.r004_risk_score         = 60;

    cfg->rules.state_gc_interval_sec   = 60;
    cfg->rules.entity_idle_ttl_sec     = 3600;
    cfg->rules.cooldown_sec            = 600;

    /* 標準システムアカウントを初期ホワイトリストへ登録 */
    config_add_user_allow(cfg, "system");
    config_add_user_allow(cfg, "local service");
    config_add_user_allow(cfg, "network service");

    /* 標準重要クラウドAPIを初期登録 */
    config_add_high_value_api(cfg, "CreateAccessKey");
    config_add_high_value_api(cfg, "AttachUserPolicy");
    config_add_high_value_api(cfg, "AttachRolePolicy");
    config_add_high_value_api(cfg, "AuthorizeSecurityGroupIngress");
    config_add_high_value_api(cfg, "ModifySecurityGroupRules");
    config_add_high_value_api(cfg, "PutBucketPolicy");
}

EngineStatus config_add_ipv4_cidr(EngineConfig *cfg, const char *cidr_str) {
    if (cfg == NULL || str_is_empty(cidr_str)) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (cfg->ipv4_allowlist_count >= MAX_IPV4_CIDR_RULES) {
        return STATUS_ERR_FULL;
    }

    char buf[32];
    if (!str_safe_copy(buf, sizeof(buf), cidr_str)) {
        return STATUS_ERR_PARSE;
    }
    str_trim_whitespace(buf);

    int prefix = 32;
    char *slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash = '\0';
        char *endptr = NULL;
        long val = strtol(slash + 1, &endptr, 10);
        if (slash[1] == '\0' || *endptr != '\0' || val < 0 || val > 32) {
            return STATUS_ERR_PARSE;
        }
        prefix = (int)val;
    }

    struct in_addr addr;
    if (inet_pton(AF_INET, buf, &addr) != 1) {
        return STATUS_ERR_PARSE;
    }

    uint32_t mask_host = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    uint32_t mask_be   = htonl(mask_host);
    uint32_t net_be    = addr.s_addr & mask_be;

    Ipv4CidrRule *rule = &cfg->ipv4_allowlist[cfg->ipv4_allowlist_count];
    rule->network_be = net_be;
    rule->netmask_be = mask_be;
    int n = snprintf(rule->cidr_text, sizeof(rule->cidr_text), "%s/%d", buf, prefix);
    if (n < 0 || (size_t)n >= sizeof(rule->cidr_text)) {
        rule->cidr_text[sizeof(rule->cidr_text) - 1] = '\0';
        return STATUS_ERR_TRUNCATED;
    }
    cfg->ipv4_allowlist_count++;
    return STATUS_OK;
}

EngineStatus config_add_ipv6_allow(EngineConfig *cfg, const char *ipv6_str) {
    if (cfg == NULL || str_is_empty(ipv6_str)) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (cfg->ipv6_allowlist_count >= MAX_IPV6_ALLOW_ENTRIES) {
        return STATUS_ERR_FULL;
    }

    struct in6_addr addr6;
    if (inet_pton(AF_INET6, ipv6_str, &addr6) != 1) {
        return STATUS_ERR_PARSE;
    }

    char norm[MAX_IP_STR_LEN];
    if (inet_ntop(AF_INET6, &addr6, norm, sizeof(norm)) == NULL) {
        return STATUS_ERR_PARSE;
    }
    str_to_lower_ascii(norm);

    Ipv6AllowEntry *entry = &cfg->ipv6_allowlist[cfg->ipv6_allowlist_count];
    str_safe_copy(entry->ip_str, sizeof(entry->ip_str), norm);
    cfg->ipv6_allowlist_count++;
    return STATUS_OK;
}

EngineStatus config_add_user_allow(EngineConfig *cfg, const char *username) {
    if (cfg == NULL || str_is_empty(username)) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (cfg->user_allowlist_count >= MAX_USER_ALLOW_ENTRIES) {
        return STATUS_ERR_FULL;
    }

    UserAllowEntry *entry = &cfg->user_allowlist[cfg->user_allowlist_count];
    if (!str_safe_copy(entry->username_lower, sizeof(entry->username_lower), username)) {
        return STATUS_ERR_TRUNCATED;
    }
    str_trim_whitespace(entry->username_lower);
    str_to_lower_ascii(entry->username_lower);
    cfg->user_allowlist_count++;
    return STATUS_OK;
}

EngineStatus config_add_high_value_api(EngineConfig *cfg, const char *api_name) {
    if (cfg == NULL || str_is_empty(api_name)) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (cfg->high_value_api_count >= MAX_HIGH_VALUE_APIS) {
        return STATUS_ERR_FULL;
    }

    HighValueApiEntry *entry = &cfg->high_value_apis[cfg->high_value_api_count];
    if (!str_safe_copy(entry->api_name, sizeof(entry->api_name), api_name)) {
        return STATUS_ERR_TRUNCATED;
    }
    str_trim_whitespace(entry->api_name);
    cfg->high_value_api_count++;
    return STATUS_OK;
}