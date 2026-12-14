#include "time_util.h"

#include <ctype.h>

#define WINDOWS_TICK_PER_SEC        10000000LL
#define SEC_TO_UNIX_EPOCH_FROM_1601 11644473600LL

static RunMode g_clock_mode = RUN_MODE_LIVE;
static int64_t g_virtual_now_utc = 0;

void clock_set_mode(RunMode mode) {
    g_clock_mode = mode;
}

void clock_advance_to(int64_t utc_epoch) {
    if (utc_epoch > g_virtual_now_utc) {
        g_virtual_now_utc = utc_epoch;
    }
}

int64_t clock_now_utc(void) {
    if (g_clock_mode == RUN_MODE_REPLAY && g_virtual_now_utc > 0) {
        return g_virtual_now_utc;
    }

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t raw = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    return time_filetime_to_epoch(raw);
}

static bool is_leap_year(int year) {
    return (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0));
}

static int days_in_month(int year, int month) {
    static const int k_days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month < 1 || month > 12) {
        return 0;
    }
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    return k_days[month - 1];
}

static bool validate_date_time(int year, int month, int day, int hour, int min, int sec) {
    if (year < 1970 || year > 2999) return false;
    if (month < 1 || month > 12) return false;
    int max_d = days_in_month(year, month);
    if (day < 1 || day > max_d) return false;
    if (hour < 0 || hour > 23) return false;
    if (min < 0 || min > 59) return false;
    if (sec < 0 || sec > 60) return false;
    return true;
}

int64_t time_utc_parts_to_epoch(int year, int month, int day, int hour, int min, int sec) {
    int64_t y = (int64_t)year - (month <= 2 ? 1 : 0);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint64_t yoe = (uint64_t)(y - era * 400);
    uint64_t doy = (153U * (uint64_t)(month + (month > 2 ? -3 : 9)) + 2U) / 5U + (uint64_t)day - 1U;
    uint64_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    int64_t days = era * 146097LL + (int64_t)doe - 719468LL;

    return days * 86400LL + (int64_t)hour * 3600LL + (int64_t)min * 60LL + (int64_t)sec;
}

void time_epoch_to_local_parts(int64_t utc_epoch, int tz_offset_min,
                               int *year_out, int *month_out, int *day_out,
                               int *hour_out, int *min_out, int *sec_out,
                               int *weekday_out) {
    int64_t local_sec = utc_epoch + (int64_t)tz_offset_min * 60LL;
    int64_t days = local_sec / 86400LL;
    int64_t rem = local_sec % 86400LL;
    if (rem < 0) {
        rem += 86400LL;
        days -= 1;
    }

    if (weekday_out != NULL) {
        int wd = (int)((days + 4) % 7);
        if (wd < 0) wd += 7;
        *weekday_out = wd;
    }

    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint64_t doe = (uint64_t)(z - era * 146097LL);
    uint64_t yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    int64_t y = (int64_t)yoe + era * 400LL;
    uint64_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    uint64_t mp = (5U * doy + 2U) / 153U;
    uint64_t d = doy - (153U * mp + 2U) / 5U + 1U;
    uint64_t m = mp + (mp < 10U ? 3U : (uint64_t)-9);
    y += (m <= 2U ? 1 : 0);

    if (year_out)  *year_out  = (int)y;
    if (month_out) *month_out = (int)m;
    if (day_out)   *day_out   = (int)d;
    if (hour_out)  *hour_out  = (int)(rem / 3600LL);
    if (min_out)   *min_out   = (int)((rem % 3600LL) / 60LL);
    if (sec_out)   *sec_out   = (int)(rem % 60LL);
}

int64_t time_filetime_to_epoch(uint64_t filetime_100ns) {
    uint64_t sec_since_1601 = filetime_100ns / (uint64_t)WINDOWS_TICK_PER_SEC;
    if (sec_since_1601 < (uint64_t)SEC_TO_UNIX_EPOCH_FROM_1601) {
        return 0;
    }
    return (int64_t)(sec_since_1601 - (uint64_t)SEC_TO_UNIX_EPOCH_FROM_1601);
}

static int parse_month_abbr(const char *m) {
    static const char *k_months[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    for (int i = 0; i < 12; ++i) {
        if (m[0] == k_months[i][0] && m[1] == k_months[i][1] && m[2] == k_months[i][2]) {
            return i + 1;
        }
    }
    return 0;
}

static bool parse_2digits(const char *p, int *out) {
    if (!isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1])) {
        return false;
    }
    *out = (p[0] - '0') * 10 + (p[1] - '0');
    return true;
}

static bool parse_4digits(const char *p, int *out) {
    int hi = 0, lo = 0;
    if (!parse_2digits(p, &hi) || !parse_2digits(p + 2, &lo)) {
        return false;
    }
    *out = hi * 100 + lo;
    return true;
}

EngineStatus time_parse_clf(const char *str, int64_t *utc_epoch_out) {
    if (str == NULL || utc_epoch_out == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    const char *p = str;
    while (*p == ' ' || *p == '[') {
        ++p;
    }

    if (strlen(p) < 26) {
        return STATUS_ERR_PARSE;
    }

    int day = 0, year = 0, hour = 0, min = 0, sec = 0;
    if (!parse_2digits(p, &day) || p[2] != '/') return STATUS_ERR_PARSE;
    int month = parse_month_abbr(p + 3);
    if (month == 0 || p[6] != '/') return STATUS_ERR_PARSE;
    if (!parse_4digits(p + 7, &year) || p[11] != ':') return STATUS_ERR_PARSE;
    if (!parse_2digits(p + 12, &hour) || p[14] != ':') return STATUS_ERR_PARSE;
    if (!parse_2digits(p + 15, &min) || p[17] != ':') return STATUS_ERR_PARSE;
    if (!parse_2digits(p + 18, &sec) || p[20] != ' ') return STATUS_ERR_PARSE;

    char sign = p[21];
    if (sign != '+' && sign != '-') return STATUS_ERR_PARSE;
    int tz_h = 0, tz_m = 0;
    if (!parse_2digits(p + 22, &tz_h) || !parse_2digits(p + 24, &tz_m)) {
        return STATUS_ERR_PARSE;
    }
    if (tz_h > 23 || tz_m > 59) {
        return STATUS_ERR_PARSE;
    }

    /* オフセット直後は終端・閉じ括弧・空白のみ許容 */
    char tail = p[26];
    if (tail != '\0' && tail != ']' && !isspace((unsigned char)tail)) {
        return STATUS_ERR_PARSE;
    }

    if (!validate_date_time(year, month, day, hour, min, sec)) {
        return STATUS_ERR_PARSE;
    }

    int64_t epoch = time_utc_parts_to_epoch(year, month, day, hour, min, sec);
    int64_t offset_sec = ((int64_t)tz_h * 3600LL + (int64_t)tz_m * 60LL) * (sign == '+' ? 1LL : -1LL);
    *utc_epoch_out = epoch - offset_sec;
    return STATUS_OK;
}

EngineStatus time_parse_iso8601(const char *str, int64_t *utc_epoch_out) {
    if (str == NULL || utc_epoch_out == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    if (strlen(str) < 20) {
        return STATUS_ERR_PARSE;
    }

    int year = 0, month = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (!parse_4digits(str, &year) || str[4] != '-') return STATUS_ERR_PARSE;
    if (!parse_2digits(str + 5, &month) || str[7] != '-') return STATUS_ERR_PARSE;
    if (!parse_2digits(str + 8, &day)) return STATUS_ERR_PARSE;
    if (str[10] != 'T' && str[10] != 't' && str[10] != ' ') return STATUS_ERR_PARSE;
    if (!parse_2digits(str + 11, &hour) || str[13] != ':') return STATUS_ERR_PARSE;
    if (!parse_2digits(str + 14, &min) || str[16] != ':') return STATUS_ERR_PARSE;
    if (!parse_2digits(str + 17, &sec)) return STATUS_ERR_PARSE;

    if (!validate_date_time(year, month, day, hour, min, sec)) {
        return STATUS_ERR_PARSE;
    }

    const char *p = str + 19;
    /* 小数秒（ミリ秒・ナノ秒）は秒精度へ切り捨て */
    if (*p == '.') {
        ++p;
        if (!isdigit((unsigned char)*p)) {
            return STATUS_ERR_PARSE;
        }
        while (isdigit((unsigned char)*p)) {
            ++p;
        }
    }

    int64_t offset_sec = 0;
    if (*p == 'Z' || *p == 'z') {
        offset_sec = 0;
        ++p;
    } else if (*p == '+' || *p == '-') {
        char sign = *p++;
        int tz_h = 0, tz_m = 0;
        if (!parse_2digits(p, &tz_h)) return STATUS_ERR_PARSE;
        p += 2;
        if (*p == ':') ++p;
        if (!parse_2digits(p, &tz_m)) return STATUS_ERR_PARSE;
        p += 2;
        if (tz_h > 23 || tz_m > 59) return STATUS_ERR_PARSE;
        offset_sec = ((int64_t)tz_h * 3600LL + (int64_t)tz_m * 60LL) * (sign == '+' ? 1LL : -1LL);
    } else {
        return STATUS_ERR_PARSE;
    }

    /* タイムゾーン直後に不正な文字列が続いていないか検証 */
    if (*p != '\0' && !isspace((unsigned char)*p)) {
        return STATUS_ERR_PARSE;
    }

    int64_t epoch = time_utc_parts_to_epoch(year, month, day, hour, min, sec);
    *utc_epoch_out = epoch - offset_sec;
    return STATUS_OK;
}

bool time_format_iso8601_utc(int64_t utc_epoch, char *dst, size_t dst_size) {
    if (dst == NULL || dst_size < 21) {
        return false;
    }
    int y = 0, m = 0, d = 0, h = 0, min = 0, s = 0;
    time_epoch_to_local_parts(utc_epoch, 0, &y, &m, &d, &h, &min, &s, NULL);
    int n = snprintf(dst, dst_size, "%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, h, min, s);
    return (n > 0 && (size_t)n < dst_size);
}

bool time_format_compact_utc(int64_t utc_epoch, char *dst, size_t dst_size) {
    if (dst == NULL || dst_size < 16) {
        return false;
    }
    int y = 0, m = 0, d = 0, h = 0, min = 0, s = 0;
    time_epoch_to_local_parts(utc_epoch, 0, &y, &m, &d, &h, &min, &s, NULL);
    int n = snprintf(dst, dst_size, "%04d%02d%02d-%02d%02d%02d", y, m, d, h, min, s);
    return (n > 0 && (size_t)n < dst_size);
}

bool time_is_off_hours(int64_t utc_epoch, int tz_offset_min, const RuleConfig *rules) {
    if (rules == NULL) {
        return false;
    }

    int hour = 0, min = 0, weekday = 0;
    time_epoch_to_local_parts(utc_epoch, tz_offset_min, NULL, NULL, NULL, &hour, &min, NULL, &weekday);

    /* 土日判定 (0 = 日曜, 6 = 土曜) */
    if (!rules->r004_allow_weekends && (weekday == 0 || weekday == 6)) {
        return true;
    }

    int cur_min_of_day = hour * 60 + min;
    int start_min = rules->r004_business_start_min;
    int end_min   = rules->r004_business_end_min;

    if (start_min <= end_min) {
        /* 営業時間が日中に収まる設定 (例: start=06:00, end=22:00 -> 22:00〜翌06:00が時間外) */
        return (cur_min_of_day < start_min) || (cur_min_of_day >= end_min);
    } else {
        /* 営業時間が日を跨ぐ夜勤シフト等の設定 (例: start=22:00, end=06:00 -> 06:00〜22:00が時間外) */
        return (cur_min_of_day >= end_min) && (cur_min_of_day < start_min);
    }
}