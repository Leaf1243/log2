#ifndef LOGCORR_JSON_EXTRACT_H
#define LOGCORR_JSON_EXTRACT_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief JSONオブジェクト（1行JSONL想定）から指定キーの文字列値・スカラー値を抽出する
 * @param json_line NUL終端されたJSON文字列
 * @param key_path 対象キー（例: "eventName", "sourceIPAddress", "userIdentity.userName"）
 * @param dst 抽出結果の格納バッファ
 * @param dst_size バッファサイズ（バイト）
 * @return 抽出成功時 STATUS_OK、未検出時 STATUS_ERR_NOT_FOUND、構文不正時 STATUS_ERR_PARSE、
 *         切り詰め発生時 STATUS_ERR_TRUNCATED
 */
EngineStatus json_extract_string(const char *json_line, const char *key_path,
                                 char *dst, size_t dst_size);

/**
 * @brief JSONオブジェクトから指定キーの64ビット整数値を抽出する
 *        JSON数値（123, -1）のほか、数字文字列（"401", "500"）にも対応する
 */
EngineStatus json_extract_int64(const char *json_line, const char *key_path,
                                int64_t *out_val);

/**
 * @brief JSONビルダーバッファへ `"key": "escaped_val"` 形式で追記する
 * @param need_comma 直前に要素がある場合は true
 */
bool json_buf_append_key_str(char *dst, size_t dst_size, bool need_comma,
                             const char *key, const char *val);

/**
 * @brief JSONビルダーバッファへ `"key": 123` 形式で追記する
 */
bool json_buf_append_key_int64(char *dst, size_t dst_size, bool need_comma,
                               const char *key, int64_t val);

/**
 * @brief JSONビルダーバッファへ `"key": true/false` 形式で追記する
 */
bool json_buf_append_key_bool(char *dst, size_t dst_size, bool need_comma,
                              const char *key, bool val);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_JSON_EXTRACT_H */