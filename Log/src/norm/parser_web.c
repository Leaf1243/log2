#include "parsers.h"
#include "time_util.h"

#include <ctype.h>

static bool is_empty_or_dash(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return true;
    }
    return (strcmp(s, "-") == 0);
}

static const char *skip_spaces(const char *p) {
    while (p != NULL && *p != '\0' && (*p == ' ' || *p == '\t')) {
        ++p;
    }
    return p;
}

/* 空白区切りトークンを dst へコピーし、直後のポインタを返す */
static const char *read_space_token(const char *p, char *dst, size_t dst_size) {
    p = skip_spaces(p);
    if (p == NULL || *p == '\0') {
        if (dst != NULL && dst_size > 0) dst[0] = '\0';
        return NULL;
    }

    size_t idx = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t') {
        if (dst != NULL && idx + 1 < dst_size) {
            dst[idx++] = *p;
        }
        ++p;
    }
    if (dst != NULL && dst_size > 0) {
        dst[idx] = '\0';
    }
    return p;
}

/* 引用符 "..." 内の文字列をコピーし、閉じ引用符の直後を返す */
static const char *read_quoted_string(const char *p, char *dst, size_t dst_size) {
    p = skip_spaces(p);
    if (p == NULL || *p != '\"') {
        if (dst != NULL && dst_size > 0) dst[0] = '\0';
        return NULL;
    }
    ++p;

    size_t idx = 0;
    while (*p != '\0') {
        if (*p == '\\') {
            ++p;
            if (*p == '\0') {
                if (dst != NULL && dst_size > 0) dst[idx] = '\0';
                return NULL;
            }
            if (dst != NULL && idx + 1 < dst_size) {
                dst[idx++] = *p;
            }
            ++p;
            continue;
        }
        if (*p == '\"') {
            if (dst != NULL && dst_size > 0) {
                dst[idx] = '\0';
            }
            return p + 1;
        }
        if (dst != NULL && idx + 1 < dst_size) {
            dst[idx++] = *p;
        }
        ++p;
    }

    if (dst != NULL && dst_size > 0) {
        dst[idx] = '\0';
    }
    return NULL;
}

static void extract_request_parts(const char *req_line,
                                  char *method_dst, size_t method_size,
                                  char *path_dst, size_t path_size) {
    if (method_dst != NULL && method_size > 0) method_dst[0] = '\0';
    if (path_dst != NULL && path_size > 0) path_dst[0] = '\0';

    if (str_is_empty(req_line) || strcmp(req_line, "-") == 0) {
        return;
    }

    /* "METHOD /path?query HTTP/1.1" から METHOD と /path を抽出 */
    const char *p = skip_spaces(req_line);
    size_t m_idx = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t') {
        if (method_dst != NULL && m_idx + 1 < method_size) {
            method_dst[m_idx++] = *p;
        }
        ++p;
    }
    if (method_dst != NULL && method_size > 0) {
        method_dst[m_idx] = '\0';
    }

    p = skip_spaces(p);
    if (*p == '\0') {
        if (path_dst != NULL && path_size > 0) {
            str_safe_copy(path_dst, path_size, req_line);
        }
        return;
    }

    size_t p_idx = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '?') {
        if (path_dst != NULL && p_idx + 1 < path_size) {
            path_dst[p_idx++] = *p;
        }
        ++p;
    }
    if (path_dst != NULL && path_size > 0) {
        path_dst[p_idx] = '\0';
    }
}

static bool is_auth_endpoint_path(const char *path) {
    if (str_is_empty(path)) {
        return false;
    }
    char lower[MAX_RESOURCE_LEN];
    str_safe_copy(lower, sizeof(lower), path);
    str_to_lower_ascii(lower);

    return (strstr(lower, "/login") != NULL ||
            strstr(lower, "/signin") != NULL ||
            strstr(lower, "/auth") != NULL ||
            strstr(lower, "/session") != NULL ||
            strstr(lower, "/token") != NULL ||
            strstr(lower, "/wp-login") != NULL);
}

static bool is_sensitive_path(const char *path) {
    if (str_is_empty(path)) {
        return false;
    }
    char lower[MAX_RESOURCE_LEN];
    str_safe_copy(lower, sizeof(lower), path);
    str_to_lower_ascii(lower);

    return (is_auth_endpoint_path(lower) ||
            strstr(lower, "/admin") != NULL ||
            strstr(lower, "/api/") != NULL);
}

EngineStatus parser_web_parse_line(const RawLogRecord *raw, const EngineConfig *cfg,
                                   NormalizedEvent *out_ev) {
    UNUSED_PARAM(cfg);
    if (raw == NULL || out_ev == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (str_is_empty(raw->raw_text)) {
        return STATUS_ERR_PARSE;
    }

    memset(out_ev, 0, sizeof(*out_ev));
    out_ev->source = SRC_WEB_ACCESS;
    str_sanitize_excerpt(out_ev->raw_excerpt, sizeof(out_ev->raw_excerpt), raw->raw_text);

    char ip_tok[MAX_IP_STR_LEN];
    char ident_tok[32];
    char user_tok[MAX_USER_LEN];

    const char *p = read_space_token(raw->raw_text, ip_tok, sizeof(ip_tok));
    if (p == NULL || is_empty_or_dash(ip_tok)) {
        return STATUS_ERR_PARSE;
    }
    str_safe_copy(out_ev->src_ip, sizeof(out_ev->src_ip), ip_tok);

    p = read_space_token(p, ident_tok, sizeof(ident_tok));
    if (p == NULL) {
        return STATUS_ERR_PARSE;
    }

    p = read_space_token(p, user_tok, sizeof(user_tok));
    if (p == NULL) {
        return STATUS_ERR_PARSE;
    }

    if (!is_empty_or_dash(user_tok)) {
        str_safe_copy(out_ev->user, sizeof(out_ev->user), user_tok);
        str_trim_whitespace(out_ev->user);
        str_to_lower_ascii(out_ev->user);
        out_ev->has_user = !str_is_empty(out_ev->user);
    } else {
        out_ev->user[0] = '\0';
        out_ev->has_user = false;
    }

    /* [DD/Mon/YYYY:HH:MM:SS +HHMM] */
    p = skip_spaces(p);
    if (p == NULL || *p != '[') {
        return STATUS_ERR_PARSE;
    }
    const char *close_br = strchr(p + 1, ']');
    if (close_br == NULL) {
        return STATUS_ERR_PARSE;
    }

    size_t ts_len = (size_t)(close_br - (p + 1));
    if (ts_len == 0 || ts_len >= 64) {
        return STATUS_ERR_PARSE;
    }
    char ts_buf[64];
    memcpy(ts_buf, p + 1, ts_len);
    ts_buf[ts_len] = '\0';

    int64_t ts_utc = 0;
    if (time_parse_clf(ts_buf, &ts_utc) != STATUS_OK) {
        return STATUS_ERR_PARSE;
    }
    out_ev->timestamp_utc = ts_utc;

    /* "METHOD /path HTTP/1.1" */
    char req_buf[256];
    p = read_quoted_string(close_br + 1, req_buf, sizeof(req_buf));
    if (p == NULL) {
        return STATUS_ERR_PARSE;
    }

    char method_buf[16];
    extract_request_parts(req_buf,
                          method_buf, sizeof(method_buf),
                          out_ev->target_resource, sizeof(out_ev->target_resource));
    for (size_t i = 0; method_buf[i] != '\0'; ++i) {
        method_buf[i] = (char)toupper((unsigned char)method_buf[i]);
    }

    /* %>s (HTTPステータスコード) */
    char status_tok[16];
    p = read_space_token(p, status_tok, sizeof(status_tok));
    if (p == NULL || is_empty_or_dash(status_tok)) {
        return STATUS_ERR_PARSE;
    }
    char *endptr = NULL;
    long http_code = strtol(status_tok, &endptr, 10);
    if (endptr == status_tok || *endptr != '\0' || http_code < 100 || http_code > 599) {
        return STATUS_ERR_PARSE;
    }
    out_ev->status_code = (int)http_code;

    bool is_post = (strcmp(method_buf, "POST") == 0);
    bool auth_ep = is_auth_endpoint_path(out_ev->target_resource);
    bool sensitive = is_sensitive_path(out_ev->target_resource);

    /* GET /login の画面表示による誤検知を避け、認証送信（POST）の失敗/成功を判別 */
    if (is_post && auth_ep && (out_ev->status_code == 401 || out_ev->status_code == 403)) {
        out_ev->action = ACT_LOGIN_FAILURE;
        out_ev->is_high_value = true;
    } else if (is_post && auth_ep && (out_ev->status_code == 200 || out_ev->status_code == 302)) {
        out_ev->action = ACT_LOGIN_SUCCESS;
        out_ev->is_high_value = true;
    } else {
        out_ev->action = ACT_HTTP_REQUEST;
        out_ev->is_high_value = (out_ev->status_code == 401 || out_ev->status_code == 403 || sensitive);
    }

    return STATUS_OK;
}