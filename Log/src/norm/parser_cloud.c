#include "parsers.h"
#include "json_extract.h"
#include "time_util.h"

static bool is_empty_or_dash(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return true;
    }
    return (strcmp(s, "-") == 0 || strcmp(s, "AnonymousUser") == 0);
}

static bool is_benign_error_string(const char *err_str) {
    if (str_is_empty(err_str)) {
        return true;
    }
    char lower[64];
    if (!str_safe_copy(lower, sizeof(lower), err_str)) {
        return false;
    }
    str_trim_whitespace(lower);
    str_to_lower_ascii(lower);

    return (strcmp(lower, "none") == 0 ||
            strcmp(lower, "null") == 0 ||
            strcmp(lower, "success") == 0 ||
            strcmp(lower, "ok") == 0 ||
            strcmp(lower, "0") == 0);
}

static void extract_first_non_empty(const char *line,
                                    const char *const *paths, size_t path_count,
                                    char *dst, size_t dst_size) {
    dst[0] = '\0';
    for (size_t i = 0; i < path_count; ++i) {
        char tmp[MAX_RESOURCE_LEN];
        EngineStatus st = json_extract_string(line, paths[i], tmp, sizeof(tmp));
        if ((st == STATUS_OK || st == STATUS_ERR_TRUNCATED) && !is_empty_or_dash(tmp)) {
            str_safe_copy(dst, dst_size, tmp);
            return;
        }
    }
}

static bool is_configured_high_value_api(const EngineConfig *cfg, const char *api_name) {
    if (cfg == NULL || str_is_empty(api_name)) {
        return false;
    }
    char target_lower[MAX_RESOURCE_LEN];
    str_safe_copy(target_lower, sizeof(target_lower), api_name);
    str_trim_whitespace(target_lower);
    str_to_lower_ascii(target_lower);

    for (size_t i = 0; i < cfg->high_value_api_count; ++i) {
        char entry_lower[MAX_RESOURCE_LEN];
        str_safe_copy(entry_lower, sizeof(entry_lower), cfg->high_value_apis[i].api_name);
        str_trim_whitespace(entry_lower);
        str_to_lower_ascii(entry_lower);
        if (strcmp(entry_lower, target_lower) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_login_event_name(const char *ev_name) {
    if (str_is_empty(ev_name)) {
        return false;
    }
    char lower[MAX_RESOURCE_LEN];
    str_safe_copy(lower, sizeof(lower), ev_name);
    str_to_lower_ascii(lower);
    return (strstr(lower, "consolelogin") != NULL ||
            strstr(lower, "signin") != NULL ||
            strstr(lower, "authenticate") != NULL ||
            strstr(lower, "login") != NULL);
}

EngineStatus parser_cloud_parse_line(const RawLogRecord *raw, const EngineConfig *cfg,
                                     NormalizedEvent *out_ev) {
    if (raw == NULL || out_ev == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (str_is_empty(raw->raw_text)) {
        return STATUS_ERR_PARSE;
    }

    memset(out_ev, 0, sizeof(*out_ev));
    out_ev->source = SRC_CLOUD_API;
    str_sanitize_excerpt(out_ev->raw_excerpt, sizeof(out_ev->raw_excerpt), raw->raw_text);

    static const char *const k_time_paths[] = {
        "eventTime", "timestamp", "@timestamp", "time"
    };
    char ts_str[64];
    extract_first_non_empty(raw->raw_text, k_time_paths, ARRAY_LEN(k_time_paths),
                            ts_str, sizeof(ts_str));

    int64_t ts_utc = 0;
    if (!str_is_empty(ts_str) && time_parse_iso8601(ts_str, &ts_utc) == STATUS_OK) {
        out_ev->timestamp_utc = ts_utc;
    } else if (raw->hint_timestamp_utc > 0) {
        out_ev->timestamp_utc = raw->hint_timestamp_utc;
    } else {
        return STATUS_ERR_PARSE;
    }

    static const char *const k_ip_paths[] = {
        "sourceIPAddress", "src_ip", "clientIp", "requestParameters.sourceIPAddress"
    };
    extract_first_non_empty(raw->raw_text, k_ip_paths, ARRAY_LEN(k_ip_paths),
                            out_ev->src_ip, sizeof(out_ev->src_ip));

    static const char *const k_user_paths[] = {
        "userIdentity.userName",
        "userIdentity.principalId",
        "userName",
        "user",
        "actor"
    };
    char user_buf[MAX_USER_LEN];
    extract_first_non_empty(raw->raw_text, k_user_paths, ARRAY_LEN(k_user_paths),
                            user_buf, sizeof(user_buf));
    if (!is_empty_or_dash(user_buf)) {
        str_safe_copy(out_ev->user, sizeof(out_ev->user), user_buf);
        str_trim_whitespace(out_ev->user);
        str_to_lower_ascii(out_ev->user);
        out_ev->has_user = !str_is_empty(out_ev->user);
    } else {
        out_ev->user[0] = '\0';
        out_ev->has_user = false;
    }

    static const char *const k_ev_paths[] = {
        "eventName", "action", "operationName", "methodName"
    };
    extract_first_non_empty(raw->raw_text, k_ev_paths, ARRAY_LEN(k_ev_paths),
                            out_ev->target_resource, sizeof(out_ev->target_resource));
    if (str_is_empty(out_ev->target_resource)) {
        str_safe_copy(out_ev->target_resource, sizeof(out_ev->target_resource), "UnknownApi");
    }

    int64_t code_num = 0;
    bool has_error = false;
    if (json_extract_int64(raw->raw_text, "statusCode", &code_num) == STATUS_OK) {
        out_ev->status_code = (int)code_num;
        if (code_num >= 400) {
            has_error = true;
        }
    } else if (json_extract_int64(raw->raw_text, "errorCode", &code_num) == STATUS_OK) {
        out_ev->status_code = (int)code_num;
        if (code_num != 0) {
            has_error = true;
        }
    } else {
        char err_str[64];
        if (json_extract_string(raw->raw_text, "errorCode", err_str, sizeof(err_str)) == STATUS_OK &&
            !is_empty_or_dash(err_str) && !is_benign_error_string(err_str)) {
            has_error = true;
            out_ev->status_code = 403;
        }
    }

    bool hv_api = is_configured_high_value_api(cfg, out_ev->target_resource);
    bool is_login = is_login_event_name(out_ev->target_resource);

    if (is_login && has_error) {
        out_ev->action = ACT_LOGIN_FAILURE;
        out_ev->is_high_value = true;
    } else if (is_login && !has_error) {
        out_ev->action = ACT_LOGIN_SUCCESS;
        out_ev->is_high_value = true;
    } else {
        out_ev->action = ACT_API_CALL;
        out_ev->is_high_value = hv_api || has_error;
    }

    return STATUS_OK;
}