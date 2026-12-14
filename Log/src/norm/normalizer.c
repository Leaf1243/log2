#include "parsers.h"

static bool is_v4_mapped_ipv6(const struct in6_addr *v6) {
    /* ::ffff:0:0/96 (先頭10バイトが 0x00、11〜12バイト目が 0xff) */
    for (int i = 0; i < 10; ++i) {
        if (v6->s6_addr[i] != 0U) {
            return false;
        }
    }
    return (v6->s6_addr[10] == 0xFFU && v6->s6_addr[11] == 0xFFU);
}

static void strip_ip_brackets(char *ip_buf) {
    if (ip_buf == NULL || ip_buf[0] == '\0') {
        return;
    }
    str_trim_whitespace(ip_buf);
    size_t len = strlen(ip_buf);
    if (len >= 2 && ip_buf[0] == '[' && ip_buf[len - 1] == ']') {
        memmove(ip_buf, ip_buf + 1, len - 2);
        ip_buf[len - 2] = '\0';
        str_trim_whitespace(ip_buf);
    }
}

static void validate_and_set_ip(NormalizedEvent *ev) {
    if (ev == NULL) {
        return;
    }
    ev->has_src_ip = false;
    ev->is_ipv6 = false;

    if (str_is_empty(ev->src_ip) || strcmp(ev->src_ip, "-") == 0) {
        ev->src_ip[0] = '\0';
        return;
    }

    strip_ip_brackets(ev->src_ip);

    struct in_addr v4;
    if (inet_pton(AF_INET, ev->src_ip, &v4) == 1) {
        ev->has_src_ip = true;
        ev->is_ipv6 = false;
        return;
    }

    struct in6_addr v6;
    if (inet_pton(AF_INET6, ev->src_ip, &v6) == 1) {
        if (is_v4_mapped_ipv6(&v6)) {
            struct in_addr mapped_v4;
            memcpy(&mapped_v4.s_addr, &v6.s6_addr[12], sizeof(mapped_v4.s_addr));
            char v4_str[MAX_IP_STR_LEN];
            if (inet_ntop(AF_INET, &mapped_v4, v4_str, sizeof(v4_str)) != NULL) {
                str_safe_copy(ev->src_ip, sizeof(ev->src_ip), v4_str);
                ev->has_src_ip = true;
                ev->is_ipv6 = false;
                return;
            }
        }

        char norm6[MAX_IP_STR_LEN];
        if (inet_ntop(AF_INET6, &v6, norm6, sizeof(norm6)) != NULL) {
            str_to_lower_ascii(norm6);
            str_safe_copy(ev->src_ip, sizeof(ev->src_ip), norm6);
        }
        ev->has_src_ip = true;
        ev->is_ipv6 = true;
        return;
    }

    ev->src_ip[0] = '\0';
    ev->has_src_ip = false;
    ev->is_ipv6 = false;
}

static void normalize_user_field(NormalizedEvent *ev) {
    if (ev == NULL) {
        return;
    }
    str_trim_whitespace(ev->user);
    str_to_lower_ascii(ev->user);

    if (str_is_empty(ev->user) || strcmp(ev->user, "-") == 0 ||
        strcmp(ev->user, "(null)") == 0 || strcmp(ev->user, "unknown") == 0) {
        ev->user[0] = '\0';
        ev->has_user = false;
    } else {
        ev->has_user = true;
    }
}

EngineStatus normalizer_finalize_event(const EngineConfig *cfg,
                                       uint64_t assigned_event_id,
                                       NormalizedEvent *ev) {
    UNUSED_PARAM(cfg);
    if (ev == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    ev->event_id = assigned_event_id;
    normalize_user_field(ev);
    validate_and_set_ip(ev);

    if (str_is_empty(ev->raw_excerpt)) {
        str_safe_copy(ev->raw_excerpt, sizeof(ev->raw_excerpt), "<no-excerpt>");
    } else {
        char clean[MAX_EXCERPT_LEN];
        str_sanitize_excerpt(clean, sizeof(clean), ev->raw_excerpt);
        str_safe_copy(ev->raw_excerpt, sizeof(ev->raw_excerpt), clean);
    }

    return STATUS_OK;
}

EngineStatus normalizer_process_raw(const RawLogRecord *raw, const EngineConfig *cfg,
                                    uint64_t assigned_event_id, NormalizedEvent *out_ev) {
    if (raw == NULL || out_ev == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    EngineStatus st = STATUS_ERR_PARSE;
    switch (raw->source) {
        case SRC_WEB_ACCESS:
            st = parser_web_parse_line(raw, cfg, out_ev);
            break;
        case SRC_CLOUD_API:
            st = parser_cloud_parse_line(raw, cfg, out_ev);
            break;
        case SRC_WIN_AUTH:
            if (raw->hint_timestamp_utc > 0) {
                st = parser_auth_build_event(raw->hint_timestamp_utc, 0, 0,
                                             NULL, NULL, NULL, NULL,
                                             raw->raw_text, cfg, out_ev);
            } else {
                st = STATUS_ERR_PARSE;
            }
            break;
        default:
            return STATUS_ERR_INVALID_ARG;
    }

    if (st != STATUS_OK) {
        return st;
    }

    return normalizer_finalize_event(cfg, assigned_event_id, out_ev);
}