#include "parsers.h"

static bool is_empty_or_dash(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return true;
    }
    return (strcmp(s, "-") == 0);
}

bool parser_auth_variant_to_utf8(const EVT_VARIANT *var, char *dst, size_t dst_size) {
    if (dst == NULL || dst_size == 0) {
        return false;
    }
    dst[0] = '\0';

    if (var == NULL) {
        return false;
    }

    uint32_t vtype = var->Type & EVT_VARIANT_TYPE_MASK;
    switch (vtype) {
        case EvtVarTypeNull:
            return true;

        case EvtVarTypeString: {
            if (var->StringVal == NULL || var->StringVal[0] == L'\0') {
                return true;
            }
            int needed = WideCharToMultiByte(CP_UTF8, 0, var->StringVal, -1,
                                           NULL, 0, NULL, NULL);
            if (needed <= 0) {
                return false;
            }
            if ((size_t)needed > dst_size) {
                /* 切り詰めつつ必ずNUL終端を保証して false を返す */
                WideCharToMultiByte(CP_UTF8, 0, var->StringVal, -1,
                                    dst, (int)dst_size, NULL, NULL);
                dst[dst_size - 1U] = '\0';
                return false;
            }
            int written = WideCharToMultiByte(CP_UTF8, 0, var->StringVal, -1,
                                            dst, (int)dst_size, NULL, NULL);
            if (written <= 0) {
                dst[0] = '\0';
                return false;
            }
            dst[dst_size - 1U] = '\0';
            return true;
        }

        case EvtVarTypeAnsiString: {
            if (var->AnsiStringVal == NULL) {
                return true;
            }
            return str_safe_copy(dst, dst_size, var->AnsiStringVal);
        }

        case EvtVarTypeUInt32: {
            int n = snprintf(dst, dst_size, "%u", (unsigned int)var->UInt32Val);
            return (n > 0 && (size_t)n < dst_size);
        }

        case EvtVarTypeInt32: {
            int n = snprintf(dst, dst_size, "%d", (int)var->Int32Val);
            return (n > 0 && (size_t)n < dst_size);
        }

        case EvtVarTypeUInt64: {
            int n = snprintf(dst, dst_size, "%llu", (unsigned long long)var->UInt64Val);
            return (n > 0 && (size_t)n < dst_size);
        }

        default:
            return false;
    }
}

static int parse_status_code_value(const char *status_str) {
    if (str_is_empty(status_str)) {
        return 0;
    }
    char buf[32];
    if (!str_safe_copy(buf, sizeof(buf), status_str)) {
        return 0;
    }
    str_trim_whitespace(buf);

    char *endptr = NULL;
    long val = 0;
    if (strncmp(buf, "0x", 2) == 0 || strncmp(buf, "0X", 2) == 0) {
        val = strtol(buf + 2, &endptr, 16);
    } else {
        val = strtol(buf, &endptr, 10);
    }
    if (endptr == buf || *endptr != '\0') {
        return 0;
    }
    return (int)val;
}

EngineStatus parser_auth_build_event(int64_t timestamp_utc,
                                     uint32_t event_id_code,
                                     uint32_t logon_type,
                                     const char *username,
                                     const char *domain_name,
                                     const char *src_ip,
                                     const char *status_hex_or_str,
                                     const char *raw_excerpt,
                                     const EngineConfig *cfg,
                                     NormalizedEvent *out_ev) {
    UNUSED_PARAM(cfg);
    if (out_ev == NULL || timestamp_utc <= 0) {
        return STATUS_ERR_INVALID_ARG;
    }

    memset(out_ev, 0, sizeof(*out_ev));
    out_ev->source = SRC_WIN_AUTH;
    out_ev->timestamp_utc = timestamp_utc;
    out_ev->status_code = parse_status_code_value(status_hex_or_str);

    if (!str_is_empty(raw_excerpt)) {
        str_sanitize_excerpt(out_ev->raw_excerpt, sizeof(out_ev->raw_excerpt), raw_excerpt);
    } else {
        snprintf(out_ev->raw_excerpt, sizeof(out_ev->raw_excerpt),
                 "WinEvt EventID=%u LogonType=%u User=%s IP=%s",
                 (unsigned int)event_id_code,
                 (unsigned int)logon_type,
                 !str_is_empty(username) ? username : "-",
                 !str_is_empty(src_ip) ? src_ip : "-");
    }

    if (!is_empty_or_dash(username)) {
        str_safe_copy(out_ev->user, sizeof(out_ev->user), username);
        str_trim_whitespace(out_ev->user);
        str_to_lower_ascii(out_ev->user);
        out_ev->has_user = !str_is_empty(out_ev->user);
    } else {
        out_ev->user[0] = '\0';
        out_ev->has_user = false;
    }

    if (!is_empty_or_dash(src_ip)) {
        str_safe_copy(out_ev->src_ip, sizeof(out_ev->src_ip), src_ip);
        str_trim_whitespace(out_ev->src_ip);
    }

    if (!str_is_empty(domain_name) && strcmp(domain_name, "-") != 0) {
        snprintf(out_ev->target_resource, sizeof(out_ev->target_resource),
                 "EventID:%u/LogonType:%u/Domain:%s",
                 (unsigned int)event_id_code,
                 (unsigned int)logon_type,
                 domain_name);
    } else {
        snprintf(out_ev->target_resource, sizeof(out_ev->target_resource),
                 "EventID:%u/LogonType:%u",
                 (unsigned int)event_id_code,
                 (unsigned int)logon_type);
    }

    switch (event_id_code) {
        case 4624:
            out_ev->action = ACT_LOGIN_SUCCESS;
            out_ev->is_high_value = true;
            break;
        case 4625:
            out_ev->action = ACT_LOGIN_FAILURE;
            out_ev->is_high_value = true;
            break;
        case 4672:
            out_ev->action = ACT_PRIV_ASSIGNED;
            out_ev->is_high_value = true;
            break;
        default:
            out_ev->action = ACT_UNKNOWN;
            out_ev->is_high_value = false;
            break;
    }

    return STATUS_OK;
}