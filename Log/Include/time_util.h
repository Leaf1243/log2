#ifndef LOGCORR_TIME_UTIL_H
#define LOGCORR_TIME_UTIL_H

#include "common.h"
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 仮想クロックの初期化・制御（ライブ時はシステム時刻、再生時はログ時刻）
 */
void    clock_set_mode(RunMode mode);
void    clock_advance_to(int64_t utc_epoch);
int64_t clock_now_utc(void);

/**
 * @brief 年月日時分秒（UTC）から Unix Epoch 秒を算出する（strptime非依存）
 */
int64_t time_utc_parts_to_epoch(int year, int month, int day, int hour, int min, int sec);

/**
 * @brief Unix Epoch 秒を指定タイムゾーンオフセット（分）のローカル年月日時分秒・曜日へ分解する
 * @param weekday_out 0=日曜, 1=月曜, ..., 6=土曜（NULL可）
 */
void time_epoch_to_local_parts(int64_t utc_epoch, int tz_offset_min,
                               int *year_out, int *month_out, int *day_out,
                               int *hour_out, int *min_out, int *sec_out,
                               int *weekday_out);

/**
 * @brief Windows FILETIME (100ns単位, 1601-01-01基準) を UTC Epoch 秒へ変換する
 */
int64_t time_filetime_to_epoch(uint64_t filetime_100ns);

/**
 * @brief Webアクセスログ CLF形式（例: "29/Nov/2026:12:00:00 +0900" または "[...]"）をパース
 */
EngineStatus time_parse_clf(const char *str, int64_t *utc_epoch_out);

/**
 * @brief クラウド/APIログ ISO8601形式（例: "2026-11-29T03:00:00Z" / "+09:00"）をパース
 */
EngineStatus time_parse_iso8601(const char *str, int64_t *utc_epoch_out);

/**
 * @brief UTC Epoch 秒を ISO8601 UTC文字列 ("YYYY-MM-DDTHH:MM:SSZ") へ整形する
 */
bool time_format_iso8601_utc(int64_t utc_epoch, char *dst, size_t dst_size);

/**
 * @brief UTC Epoch 秒を alert_id 用コンパクト形式 ("YYYYMMDD-HHMMSS") へ整形する
 */
bool time_format_compact_utc(int64_t utc_epoch, char *dst, size_t dst_size);

/**
 * @brief 指定設定（タイムゾーン・営業時間・土日許可）に基づき「業務時間外」か判定する
 */
bool time_is_off_hours(int64_t utc_epoch, int tz_offset_min, const RuleConfig *rules);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_TIME_UTIL_H */