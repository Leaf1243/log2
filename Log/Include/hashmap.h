#ifndef LOGCORR_HASHMAP_H
#define LOGCORR_HASHMAP_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct HashMap HashMap;

/**
 * @brief ハッシュマップ走査用コールバック
 *        ※ 走査コールバック内で hashmap_put / hashmap_remove を呼ばないこと
 * @param key 格納されているキー文字列
 * @param value 格納されている値バッファへのポインタ（変更可）
 * @param user_ctx 呼び出し元コンテキスト
 * @return true で走査継続、false で早期中断
 */
typedef bool (*HashMapIterFn)(const char *key, void *value, void *user_ctx);

/**
 * @brief 条件一致削除用述語コールバック（hashmap_remove_if 用）
 * @param key 格納されているキー文字列
 * @param value 格納されている値バッファへのポインタ（読み取り専用）
 * @param user_ctx 呼び出し元コンテキスト
 * @return true なら該当エントリを削除する、false なら保持する
 */
typedef bool (*HashMapPredFn)(const char *key, const void *value, void *user_ctx);

/**
 * @brief ハッシュマップを生成する
 * @param initial_capacity 初期スロット数（0以下ならデフォルト64に補正、2のべき乗へ切り上げ）
 * @param value_size 格納する値1件あたりのバイト数（1以上）
 * @return 生成した HashMap ポインタ、失敗時 NULL
 */
HashMap *hashmap_create(size_t initial_capacity, size_t value_size);

/**
 * @brief ハッシュマップを破棄しメモリを解放する
 */
void hashmap_destroy(HashMap *map);

/**
 * @brief キーに対応する値を挿入または上書きする
 * @param key NULL不可・空文字不可のキー文字列
 * @param value value_size バイト以上のバッファへのポインタ
 * @param inserted_out 新規挿入された場合 true、既存上書きの場合 false（NULL可）
 */
EngineStatus hashmap_put(HashMap *map, const char *key, const void *value, bool *inserted_out);

/**
 * @brief キーに対応する値へのポインタを取得する（マップ内部領域を直接指すため注意）
 * @param value_out 見つかった場合に値ポインタを格納（NULL可）
 * @return 見つかった場合 STATUS_OK、未登録の場合 STATUS_ERR_NOT_FOUND
 */
EngineStatus hashmap_get(const HashMap *map, const char *key, void **value_out);

/**
 * @brief キーに対応する値を固定サイズバッファへコピーして取得する
 */
EngineStatus hashmap_get_copy(const HashMap *map, const char *key, void *dst_value, size_t dst_size);

/**
 * @brief キーを削除する（トゥームストーン化）
 * @return 削除成功時 STATUS_OK、未登録時 STATUS_ERR_NOT_FOUND
 */
EngineStatus hashmap_remove(HashMap *map, const char *key);

/**
 * @brief 述語条件を満たすエントリを安全に削除する（GC用途）
 * @param removed_count_out 削除した件数を格納（NULL可）
 */
size_t hashmap_remove_if(HashMap *map, HashMapPredFn pred_fn, void *user_ctx);

/**
 * @brief 現在有効なエントリ数を返す
 */
size_t hashmap_size(const HashMap *map);

/**
 * @brief 現在の全スロット数（キャパシティ）を返す
 */
size_t hashmap_capacity(const HashMap *map);

/**
 * @brief 全アクティブエントリを順次走査する
 */
void hashmap_foreach(HashMap *map, HashMapIterFn iter_fn, void *user_ctx);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_HASHMAP_H */