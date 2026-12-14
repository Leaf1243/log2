#ifndef LOGCORR_PARSERS_H
#define LOGCORR_PARSERS_H

#include "common.h"
#include <winevt.h>
#include "event.h"
#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Webアクセスログ（Combined形式想定）1行をパースして NormalizedEvent へ変換する
 */
EngineStatus parser_web_parse_line(const RawLogRecord *raw, const EngineConfig *cfg,
                                   NormalizedEvent *out_ev);

/**
 * @brief クラウド/API監査ログ（JSONL形式想定）1行をパースして NormalizedEvent へ変換する
 */
EngineStatus parser_cloud_parse_line(const RawLogRecord *raw, const EngineConfig *cfg,
                                     NormalizedEvent *out_ev);

/**
 * @brief EVT_VARIANT（EvtVarTypeString / EvtVarTypeAnsiString 等）を UTF-8 文字列へ即時コピーする
 *        レンダーバッファ再利用・解放によるダングリングポインタを防ぐため呼び出し側で即時変換する
 */
bool parser_auth_variant_to_utf8(const EVT_VARIANT *var, char *dst, size_t dst_size);

/**
 * @brief 抽出済み認証フィールド群から NormalizedEvent を構築する
 *        Event ID 4624 / 4625 / 4672 等に対応
 */
EngineStatus parser_auth_build_event(int64_t timestamp_utc,
                                     uint32_t event_id_code,
                                     uint32_t logon_type,
                                     const char *username,
                                     const char *domain_name,
                                     const char *src_ip,
                                     const char *status_hex_or_str,
                                     const char *raw_excerpt,
                                     const EngineConfig *cfg,
                                     NormalizedEvent *out_ev);

/**
 * @brief RawLogRecord（テキスト行またはヒント付きレコード）を正規化ディスパッチする
 *        - 空ユーザ（"-" や空文字、空白のみ）は has_user = false, user = "" に正規化
 *        - IPv4 / IPv6 は inet_pton で妥当性検証し has_src_ip / is_ipv6 を設定
 */
EngineStatus normalizer_process_raw(const RawLogRecord *raw, const EngineConfig *cfg,
                                    uint64_t assigned_event_id, NormalizedEvent *out_ev);

/**
 * @brief 既存 NormalizedEvent に対して共通の空ユーザ・IPv4/IPv6検証・高価値フラグ最終確認を行う
 */
EngineStatus normalizer_finalize_event(const EngineConfig *cfg,
                                       uint64_t assigned_event_id,
                                       NormalizedEvent *ev);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_PARSERS_H */