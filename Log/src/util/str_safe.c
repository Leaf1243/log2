#include "common.h"

#include <ctype.h>

#define FNV1A_64_OFFSET_BASIS 0xcbf29ce484222325ULL
#define FNV1A_64_PRIME        0x100000001b3ULL

static bool is_unsafe_control_char(unsigned char ch) {
    return (ch < 0x20U) || (ch == 0x7FU);
}

bool str_safe_copy(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return false;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return false;
    }

    int written = snprintf(dst, dst_size, "%s", src);
    if (written < 0) {
        dst[0] = '\0';
        return false;
    }
    if ((size_t)written >= dst_size) {
        dst[dst_size - 1] = '\0';
        return false;
    }
    return true;
}

bool str_safe_append(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return false;
    }
    if (src == NULL) {
        return false;
    }

    size_t cur_len = strnlen(dst, dst_size);
    if (cur_len >= dst_size) {
        dst[dst_size - 1] = '\0';
        return false;
    }

    size_t rem = dst_size - cur_len;
    int written = snprintf(dst + cur_len, rem, "%s", src);
    if (written < 0) {
        dst[cur_len] = '\0';
        return false;
    }
    if ((size_t)written >= rem) {
        dst[dst_size - 1] = '\0';
        return false;
    }
    return true;
}

void str_sanitize_excerpt(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }

    size_t out_idx = 0;
    for (size_t i = 0; src[i] != '\0' && out_idx + 1 < dst_size; ++i) {
        unsigned char ch = (unsigned char)src[i];
        if (is_unsafe_control_char(ch)) {
            dst[out_idx++] = ' ';
        } else {
            dst[out_idx++] = (char)ch;
        }
    }
    dst[out_idx] = '\0';
}

bool str_escape_json(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return false;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return false;
    }

    size_t out_idx = 0;
    for (size_t i = 0; src[i] != '\0'; ++i) {
        unsigned char ch = (unsigned char)src[i];
        const char *esc = NULL;
        char u_buf[7];

        switch (ch) {
            case '\"': esc = "\\\""; break;
            case '\\': esc = "\\\\"; break;
            case '\b': esc = "\\b";  break;
            case '\f': esc = "\\f";  break;
            case '\n': esc = "\\n";  break;
            case '\r': esc = "\\r";  break;
            case '\t': esc = "\\t";  break;
            default:
                if (is_unsafe_control_char(ch)) {
                    int n = snprintf(u_buf, sizeof(u_buf), "\\u%04x", (unsigned int)ch);
                    if (n < 0 || (size_t)n >= sizeof(u_buf)) {
                        dst[out_idx] = '\0';
                        return false;
                    }
                    esc = u_buf;
                }
                break;
        }

        if (esc != NULL) {
            size_t esc_len = strlen(esc);
            if (out_idx + esc_len + 1 > dst_size) {
                dst[out_idx] = '\0';
                return false;
            }
            memcpy(dst + out_idx, esc, esc_len);
            out_idx += esc_len;
        } else {
            if (out_idx + 2 > dst_size) {
                dst[out_idx] = '\0';
                return false;
            }
            dst[out_idx++] = (char)ch;
        }
    }

    dst[out_idx] = '\0';
    return true;
}

void str_to_lower_ascii(char *str) {
    if (str == NULL) {
        return;
    }
    for (size_t i = 0; str[i] != '\0'; ++i) {
        unsigned char ch = (unsigned char)str[i];
        if (ch >= 'A' && ch <= 'Z') {
            str[i] = (char)(ch + ('a' - 'A'));
        }
    }
}

void str_trim_whitespace(char *str) {
    if (str == NULL || str[0] == '\0') {
        return;
    }

    size_t len = strlen(str);
    while (len > 0 && isspace((unsigned char)str[len - 1])) {
        str[--len] = '\0';
    }

    size_t start = 0;
    while (start < len && isspace((unsigned char)str[start])) {
        ++start;
    }

    if (start > 0) {
        memmove(str, str + start, len - start + 1);
    }
}

uint64_t hash_fnv1a_64(const void *data, size_t len) {
    uint64_t hash = FNV1A_64_OFFSET_BASIS;
    if (data == NULL || len == 0) {
        return hash;
    }

    const uint8_t *bytes = (const uint8_t *)data;
    for (size_t i = 0; i < len; ++i) {
        hash ^= (uint64_t)bytes[i];
        hash *= FNV1A_64_PRIME;
    }
    return hash;
}

uint64_t hash_fnv1a_str(const char *str) {
    uint64_t hash = FNV1A_64_OFFSET_BASIS;
    if (str == NULL) {
        return hash;
    }

    for (size_t i = 0; str[i] != '\0'; ++i) {
        hash ^= (uint8_t)str[i];
        hash *= FNV1A_64_PRIME;
    }
    return hash;
}

const char *engine_status_str(EngineStatus status) {
    switch (status) {
        case STATUS_OK:                  return "OK";
        case STATUS_ERR_INVALID_ARG:     return "ERR_INVALID_ARG";
        case STATUS_ERR_NOMEM:           return "ERR_NOMEM";
        case STATUS_ERR_IO:              return "ERR_IO";
        case STATUS_ERR_WIN32:           return "ERR_WIN32";
        case STATUS_ERR_PARSE:           return "ERR_PARSE";
        case STATUS_ERR_TRUNCATED:       return "ERR_TRUNCATED";
        case STATUS_ERR_NOT_FOUND:       return "ERR_NOT_FOUND";
        case STATUS_ERR_FULL:            return "ERR_FULL";
        case STATUS_INFO_INCOMPLETE_LINE:return "INFO_INCOMPLETE_LINE";
        case STATUS_INFO_ROTATED:        return "INFO_ROTATED";
        case STATUS_INFO_SUPPRESSED:     return "INFO_SUPPRESSED";
        case STATUS_INFO_EOF:            return "INFO_EOF";
        default:                         return "ERR_UNKNOWN";
    }
}