#include "json_extract.h"

#include <ctype.h>
#include <errno.h>

static const char *skip_ws(const char *p) {
    while (p != NULL && *p != '\0' && isspace((unsigned char)*p)) {
        ++p;
    }
    return p;
}

/* JSON文字列リテラル ("...") を読み進め、閉鎖引用符の直後ポインタを返す */
static const char *skip_json_string(const char *p) {
    if (p == NULL || *p != '\"') {
        return NULL;
    }
    ++p;
    while (*p != '\0') {
        if (*p == '\\') {
            ++p;
            if (*p == '\0') {
                return NULL;
            }
            ++p;
        } else if (*p == '\"') {
            return p + 1;
        } else {
            ++p;
        }
    }
    return NULL;
}

/* バックスラッシュ直後のエスケープ1文字（\uXXXX 含む）をデコードする共通ヘルパー */
static bool decode_escaped_char(const char **p_io, char *ch_out) {
    if (p_io == NULL || *p_io == NULL || ch_out == NULL || **p_io == '\0') {
        return false;
    }

    const char *p = *p_io;
    char esc = *p++;
    switch (esc) {
        case '\"': *ch_out = '\"'; break;
        case '\\': *ch_out = '\\'; break;
        case '/':  *ch_out = '/';  break;
        case 'b':  *ch_out = '\b'; break;
        case 'f':  *ch_out = '\f'; break;
        case 'n':  *ch_out = '\n'; break;
        case 'r':  *ch_out = '\r'; break;
        case 't':  *ch_out = '\t'; break;
        case 'u': {
            unsigned int code = 0;
            for (int k = 0; k < 4; ++k) {
                unsigned char h = (unsigned char)p[k];
                unsigned int digit = 0;
                if (h >= '0' && h <= '9')      digit = (unsigned int)(h - '0');
                else if (h >= 'a' && h <= 'f') digit = 10U + (unsigned int)(h - 'a');
                else if (h >= 'A' && h <= 'F') digit = 10U + (unsigned int)(h - 'A');
                else {
                    return false;
                }
                code = (code << 4) | digit;
            }
            p += 4;
            *ch_out = (code <= 0x7FU) ? (char)code : '?';
            break;
        }
        default:
            *ch_out = esc;
            break;
    }

    *p_io = p;
    return true;
}

/* JSON文字列リテラル ("...") の中身をアンエスケープして dst へコピーする */
static EngineStatus unescape_json_string_token(const char *start_quote,
                                               char *dst, size_t dst_size,
                                               const char **next_pos_out) {
    if (start_quote == NULL || *start_quote != '\"' || dst == NULL || dst_size == 0) {
        return STATUS_ERR_INVALID_ARG;
    }

    const char *p = start_quote + 1;
    size_t out_idx = 0;
    bool truncated = false;

    while (*p != '\0') {
        if (*p == '\"') {
            if (next_pos_out != NULL) {
                *next_pos_out = p + 1;
            }
            dst[out_idx] = '\0';
            return truncated ? STATUS_ERR_TRUNCATED : STATUS_OK;
        }

        char ch = *p++;
        if (ch == '\\') {
            if (!decode_escaped_char(&p, &ch)) {
                dst[out_idx] = '\0';
                return STATUS_ERR_PARSE;
            }
        }

        if (out_idx + 1 < dst_size) {
            dst[out_idx++] = ch;
        } else {
            truncated = true;
        }
    }

    dst[out_idx] = '\0';
    return STATUS_ERR_PARSE;
}

/* JSON文字列リテラル ("...") が指定キー名と一致するか比較する（\uXXXX 対応） */
static bool json_string_equals(const char *start_quote, const char *target_key,
                               size_t target_len, const char **after_quote_out) {
    if (start_quote == NULL || *start_quote != '\"' || target_key == NULL) {
        return false;
    }

    const char *p = start_quote + 1;
    size_t match_idx = 0;

    while (*p != '\0') {
        if (*p == '\"') {
            if (after_quote_out != NULL) {
                *after_quote_out = p + 1;
            }
            return (match_idx == target_len);
        }

        char ch = *p++;
        if (ch == '\\') {
            if (!decode_escaped_char(&p, &ch)) {
                return false;
            }
        }

        if (match_idx >= target_len || ch != target_key[match_idx]) {
            const char *end_q = skip_json_string(start_quote);
            if (after_quote_out != NULL && end_q != NULL) {
                *after_quote_out = end_q;
            }
            return false;
        }
        ++match_idx;
    }

    return false;
}

/* 任意のJSON値（文字列・配列・オブジェクト・プリミティブ）をスキップし、直後のポインタを返す */
static const char *skip_json_value(const char *p) {
    p = skip_ws(p);
    if (p == NULL || *p == '\0') {
        return NULL;
    }

    if (*p == '\"') {
        return skip_json_string(p);
    }

    if (*p == '{' || *p == '[') {
        char open_ch = *p;
        char close_ch = (open_ch == '{') ? '}' : ']';
        int depth = 1;
        ++p;
        while (*p != '\0' && depth > 0) {
            if (*p == '\"') {
                p = skip_json_string(p);
                if (p == NULL) {
                    return NULL;
                }
                continue;
            }
            if (*p == open_ch) {
                ++depth;
            } else if (*p == close_ch) {
                --depth;
            }
            ++p;
        }
        return (depth == 0) ? p : NULL;
    }

    /* 数値・true・false・null */
    while (*p != '\0' && *p != ',' && *p != '}' && *p != ']' && !isspace((unsigned char)*p)) {
        ++p;
    }
    return p;
}

/* JSONオブジェクト（{ ... }）内から、現在のドットパスセグメントに一致する値の開始位置を探す */
static EngineStatus find_key_value_in_object(const char *obj_start,
                                           const char *seg_name, size_t seg_len,
                                           const char **val_start_out) {
    const char *p = skip_ws(obj_start);
    if (p == NULL || *p != '{') {
        return STATUS_ERR_PARSE;
    }
    ++p;

    p = skip_ws(p);
    if (p != NULL && *p == '}') {
        return STATUS_ERR_NOT_FOUND;
    }

    while (p != NULL && *p != '\0') {
        p = skip_ws(p);
        if (p == NULL || *p != '\"') {
            return STATUS_ERR_PARSE;
        }

        const char *after_key = NULL;
        bool matched = json_string_equals(p, seg_name, seg_len, &after_key);
        if (after_key == NULL) {
            return STATUS_ERR_PARSE;
        }

        p = skip_ws(after_key);
        if (p == NULL || *p != ':') {
            return STATUS_ERR_PARSE;
        }
        ++p;
        p = skip_ws(p);
        if (p == NULL || *p == '\0') {
            return STATUS_ERR_PARSE;
        }

        if (matched) {
            *val_start_out = p;
            return STATUS_OK;
        }

        p = skip_json_value(p);
        if (p == NULL) {
            return STATUS_ERR_PARSE;
        }

        p = skip_ws(p);
        if (p == NULL) {
            return STATUS_ERR_PARSE;
        }
        if (*p == ',') {
            ++p;
            continue;
        }
        if (*p == '}') {
            return STATUS_ERR_NOT_FOUND;
        }
        return STATUS_ERR_PARSE;
    }

    return STATUS_ERR_PARSE;
}

static EngineStatus resolve_path_value(const char *json_line, const char *key_path,
                                       const char **val_start_out) {
    if (str_is_empty(json_line) || str_is_empty(key_path) || val_start_out == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    const char *cur_obj = skip_ws(json_line);
    if (cur_obj == NULL || *cur_obj != '{') {
        return STATUS_ERR_PARSE;
    }

    const char *path_p = key_path;
    while (*path_p != '\0') {
        const char *dot = strchr(path_p, '.');
        size_t seg_len = (dot != NULL) ? (size_t)(dot - path_p) : strlen(path_p);
        if (seg_len == 0) {
            return STATUS_ERR_INVALID_ARG;
        }

        const char *val_pos = NULL;
        EngineStatus st = find_key_value_in_object(cur_obj, path_p, seg_len, &val_pos);
        if (st != STATUS_OK) {
            return st;
        }

        if (dot == NULL) {
            *val_start_out = val_pos;
            return STATUS_OK;
        }

        val_pos = skip_ws(val_pos);
        if (val_pos == NULL || *val_pos != '{') {
            return STATUS_ERR_NOT_FOUND;
        }
        cur_obj = val_pos;
        path_p = dot + 1;
    }

    return STATUS_ERR_NOT_FOUND;
}

EngineStatus json_extract_string(const char *json_line, const char *key_path,
                                 char *dst, size_t dst_size) {
    if (dst == NULL || dst_size == 0) {
        return STATUS_ERR_INVALID_ARG;
    }
    dst[0] = '\0';

    const char *val = NULL;
    EngineStatus st = resolve_path_value(json_line, key_path, &val);
    if (st != STATUS_OK) {
        return st;
    }

    val = skip_ws(val);
    if (val == NULL || *val == '\0') {
        return STATUS_ERR_PARSE;
    }

    if (*val == '\"') {
        return unescape_json_string_token(val, dst, dst_size, NULL);
    }

    if (strncmp(val, "null", 4) == 0 &&
        !isalnum((unsigned char)val[4]) && val[4] != '_') {
        return STATUS_ERR_NOT_FOUND;
    }

    /* 数値や真偽値などのプリミティブ値を文字列としてコピー */
    const char *end = val;
    while (*end != '\0' && *end != ',' && *end != '}' && *end != ']' &&
           !isspace((unsigned char)*end)) {
        ++end;
    }
    size_t tok_len = (size_t)(end - val);
    if (tok_len == 0) {
        return STATUS_ERR_PARSE;
    }

    size_t copy_len = (tok_len < dst_size - 1U) ? tok_len : (dst_size - 1U);
    memcpy(dst, val, copy_len);
    dst[copy_len] = '\0';
    return (tok_len >= dst_size) ? STATUS_ERR_TRUNCATED : STATUS_OK;
}

EngineStatus json_extract_int64(const char *json_line, const char *key_path,
                                int64_t *out_val) {
    if (out_val == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    char raw_tok[64];
    EngineStatus st = json_extract_string(json_line, key_path, raw_tok, sizeof(raw_tok));
    if (st != STATUS_OK && st != STATUS_ERR_TRUNCATED) {
        return st;
    }
    if (raw_tok[0] == '\0') {
        return STATUS_ERR_NOT_FOUND;
    }

    errno = 0;
    char *endptr = NULL;
    long long parsed = strtoll(raw_tok, &endptr, 10);
    if (errno == ERANGE || endptr == raw_tok || *endptr != '\0') {
        return STATUS_ERR_PARSE;
    }

    *out_val = (int64_t)parsed;
    return STATUS_OK;
}

bool json_buf_append_key_str(char *dst, size_t dst_size, bool need_comma,
                             const char *key, const char *val) {
    if (dst == NULL || dst_size == 0 || str_is_empty(key)) {
        return false;
    }

    char esc_key[256];
    char esc_val[MAX_EXCERPT_LEN * 6U];
    if (!str_escape_json(esc_key, sizeof(esc_key), key)) {
        return false;
    }
    if (!str_escape_json(esc_val, sizeof(esc_val), val != NULL ? val : "")) {
        return false;
    }

    if (need_comma && !str_safe_append(dst, dst_size, ",")) {
        return false;
    }
    if (!str_safe_append(dst, dst_size, "\"")) return false;
    if (!str_safe_append(dst, dst_size, esc_key)) return false;
    if (!str_safe_append(dst, dst_size, "\":\"")) return false;
    if (!str_safe_append(dst, dst_size, esc_val)) return false;
    if (!str_safe_append(dst, dst_size, "\"")) return false;
    return true;
}

bool json_buf_append_key_int64(char *dst, size_t dst_size, bool need_comma,
                               const char *key, int64_t val) {
    if (dst == NULL || dst_size == 0 || str_is_empty(key)) {
        return false;
    }

    char esc_key[256];
    char num_buf[32];
    if (!str_escape_json(esc_key, sizeof(esc_key), key)) {
        return false;
    }
    int n = snprintf(num_buf, sizeof(num_buf), "%lld", (long long)val);
    if (n < 0 || (size_t)n >= sizeof(num_buf)) {
        return false;
    }

    if (need_comma && !str_safe_append(dst, dst_size, ",")) {
        return false;
    }
    if (!str_safe_append(dst, dst_size, "\"")) return false;
    if (!str_safe_append(dst, dst_size, esc_key)) return false;
    if (!str_safe_append(dst, dst_size, "\":")) return false;
    if (!str_safe_append(dst, dst_size, num_buf)) return false;
    return true;
}

bool json_buf_append_key_bool(char *dst, size_t dst_size, bool need_comma,
                              const char *key, bool val) {
    if (dst == NULL || dst_size == 0 || str_is_empty(key)) {
        return false;
    }

    char esc_key[256];
    if (!str_escape_json(esc_key, sizeof(esc_key), key)) {
        return false;
    }

    if (need_comma && !str_safe_append(dst, dst_size, ",")) {
        return false;
    }
    if (!str_safe_append(dst, dst_size, "\"")) return false;
    if (!str_safe_append(dst, dst_size, esc_key)) return false;
    if (!str_safe_append(dst, dst_size, "\":")) return false;
    if (!str_safe_append(dst, dst_size, val ? "true" : "false")) return false;
    return true;
}