#ifndef LOGCORR_COMMON_H
#define LOGCORR_COMMON_H

/* Windowsヘッダの肥大化・マクロ衝突防止（Winsock2はwindows.hより先に定義） */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. 共通定数・バッファサイズ定義
 * ========================================================================= */
#define ENGINE_NAME             "WinLogCorrEngine"
#define ENGINE_VERSION          "1.0.0"

/* 共通スキーマ・エンティティ用固定長サイズ */
#define MAX_USER_LEN            64
#define MAX_IP_STR_LEN          46   /* INET6_ADDRSTRLEN (46 bytes) 準拠 */
#define MAX_RESOURCE_LEN        128
#define MAX_EXCERPT_LEN         256
#define MAX_ENTITY_KEY_LEN      80   /* "IP:" + 46 または "USR:" + 64 */
#define MAX_RULE_ID_LEN         16
#define MAX_ALERT_ID_LEN        32
#define MAX_PATH_LEN            MAX_PATH

/* I/O・バッチ処理用定数 */
#define TAIL_READ_BUF_SIZE      16384
#define TAIL_HEAD_HASH_BYTES    256  /* ローテーション検知用先頭ハッシュ対象長 */
#define INGEST_BATCH_MAX        256  /* 1ポーリングサイクルあたりの最大バッチ件数 */

/* 時系列リングバッファ・状態管理定数 */
#define MAX_SEC_EVENTS          32   /* 認証・特権・重要API専用リングバッファ */
#define MAX_GEN_EVENTS          32   /* 一般HTTP/APIイベント用リングバッファ */
#define MAX_EVIDENCE_ITEMS      5    /* アラートJSONに含める最大エビデンス件数 */

/* =========================================================================
 * 2. 共通ステータス / エラーコード
 * ========================================================================= */
typedef enum {
    STATUS_OK = 0,               /* 正常終了 */
    STATUS_ERR_INVALID_ARG,      /* 不正な引数・NULLポインタ */
    STATUS_ERR_NOMEM,            /* メモリ確保失敗 */
    STATUS_ERR_IO,               /* ファイルI/Oエラー */
    STATUS_ERR_WIN32,            /* Win32 API (EvtQuery等) エラー */
    STATUS_ERR_PARSE,            /* ログフォーマット解析エラー */
    STATUS_ERR_TRUNCATED,        /* バッファサイズ超過による文字列切り詰め */
    STATUS_ERR_NOT_FOUND,        /* 対象エントリ未検出 */
    STATUS_ERR_FULL,             /* テーブル・バッファ上限到達 */
    STATUS_INFO_INCOMPLETE_LINE, /* 改行未到達の半端行（オフセット巻き戻し対象） */
    STATUS_INFO_ROTATED,         /* ファイルローテーション・切り詰め検知 */
    STATUS_INFO_SUPPRESSED,      /* ホワイトリストまたはクールダウンによる抑制 */
    STATUS_INFO_EOF              /* 入力終端到達（再生モード完了時など） */
} EngineStatus;

/* =========================================================================
 * 3. 安全なユーティリティマクロ
 * ========================================================================= */
#define ARRAY_LEN(arr) (sizeof(arr) / sizeof((arr)[0]))
#define UNUSED_PARAM(x) ((void)(x))

static inline bool str_is_empty(const char *s) {
    return (s == NULL || s[0] == '\0');
}

/* =========================================================================
 * 4. 安全な文字列操作・エスケープ・ハッシュ関数宣言 (src/util/str_safe.c)
 * ========================================================================= */

/**
 * @brief 切り詰めを検知しつつ安全な文字列コピーを行う（常にNUL終端を保証）
 * @return 切り詰めが発生せず完全にコピーできた場合 true、切り詰めまたは不正引数時 false
 */
bool str_safe_copy(char *dst, size_t dst_size, const char *src);

/**
 * @brief 切り詰めを検知しつつ安全な文字列連結を行う（常にNUL終端を保証）
 * @return 切り詰めが発生せず完全に連結できた場合 true、切り詰めまたは不正引数時 false
 */
bool str_safe_append(char *dst, size_t dst_size, const char *src);

/**
 * @brief 制御文字(0x00-0x1F, 0x7F)をスペースへ置換する（JSONエスケープは行わない）。
 *        NormalizedEvent.raw_excerpt 格納用。JSON出力時は別途 str_escape_json を1回適用する。
 */
void str_sanitize_excerpt(char *dst, size_t dst_size, const char *src);

/**
 * @brief JSON文字列値として安全に出力できるよう '"' や '\\'、制御文字をエスケープする。
 *        ※ 二重エスケープ防止のため、JSONシリアライズ直前の出力バッファに対してのみ使用すること。
 */
bool str_escape_json(char *dst, size_t dst_size, const char *src);

/**
 * @brief ASCII大文字を小文字へ正規化する（ユーザ名・ホスト名比較用）
 */
void str_to_lower_ascii(char *str);

/**
 * @brief 前後の空白文字（スペース・タブ・CR・LF）をインプレースで除去する
 */
void str_trim_whitespace(char *str);

/**
 * @brief 64-bit FNV-1a ハッシュ算出（任意バイト列用）
 */
uint64_t hash_fnv1a_64(const void *data, size_t len);

/**
 * @brief 64-bit FNV-1a ハッシュ算出（NUL終端文字列用）
 */
uint64_t hash_fnv1a_str(const char *str);

/**
 * @brief ステータスコードを人間可読な短いラベル文字列へ変換する
 */
const char *engine_status_str(EngineStatus status);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_COMMON_H */