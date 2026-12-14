#include "hashmap.h"

#define HASHMAP_DEFAULT_CAP    64U
#define HASHMAP_MAX_CAP        (16U * 1024U * 1024U)
#define HASHMAP_LOAD_NUM       7U
#define HASHMAP_LOAD_DEN       10U /* 負荷率 70% でリサイズ */

typedef enum {
    SLOT_EMPTY = 0,
    SLOT_OCCUPIED,
    SLOT_TOMBSTONE
} SlotState;

typedef struct {
    SlotState state;
    uint64_t  hash;
    char     *key;
    void     *value;
} HashSlot;

struct HashMap {
    HashSlot *slots;
    size_t    capacity;
    size_t    count;      /* SLOT_OCCUPIED 数 */
    size_t    tombstones; /* SLOT_TOMBSTONE 数 */
    size_t    value_size;
};

static size_t next_power_of_two(size_t n) {
    if (n <= HASHMAP_DEFAULT_CAP) {
        return HASHMAP_DEFAULT_CAP;
    }
    size_t cap = 1U;
    while (cap < n && cap < HASHMAP_MAX_CAP) {
        cap <<= 1U;
    }
    return cap;
}

static char *dup_cstr(const char *s) {
    if (s == NULL) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, len + 1U);
    return copy;
}

static void free_slots_array(HashSlot *slots, size_t capacity) {
    if (slots == NULL) {
        return;
    }
    for (size_t i = 0; i < capacity; ++i) {
        if (slots[i].state == SLOT_OCCUPIED) {
            free(slots[i].key);
            free(slots[i].value);
        }
        slots[i].key = NULL;
        slots[i].value = NULL;
        slots[i].state = SLOT_EMPTY;
    }
    free(slots);
}

static size_t find_slot_index(const HashMap *map, const char *key, uint64_t hash,
                              bool *found_out, size_t *first_tombstone_out) {
    size_t mask = map->capacity - 1U;
    size_t idx = (size_t)hash & mask;
    bool has_tombstone = false;
    size_t first_tomb = 0;

    if (found_out != NULL) {
        *found_out = false;
    }

    for (size_t step = 0; step < map->capacity; ++step) {
        size_t pos = (idx + step) & mask;
        const HashSlot *slot = &map->slots[pos];

        if (slot->state == SLOT_EMPTY) {
            if (first_tombstone_out != NULL) {
                *first_tombstone_out = has_tombstone ? first_tomb : pos;
            }
            return pos;
        }
        if (slot->state == SLOT_TOMBSTONE) {
            if (!has_tombstone) {
                has_tombstone = true;
                first_tomb = pos;
            }
        } else if (slot->state == SLOT_OCCUPIED) {
            if (slot->hash == hash && strcmp(slot->key, key) == 0) {
                if (found_out != NULL) {
                    *found_out = true;
                }
                return pos;
            }
        }
    }

    if (first_tombstone_out != NULL) {
        *first_tombstone_out = has_tombstone ? first_tomb : idx;
    }
    return idx;
}

static EngineStatus hashmap_rehash(HashMap *map, size_t new_capacity) {
    if (map == NULL || new_capacity == 0 || (new_capacity & (new_capacity - 1U)) != 0) {
        return STATUS_ERR_INVALID_ARG;
    }

    HashSlot *new_slots = (HashSlot *)calloc(new_capacity, sizeof(HashSlot));
    if (new_slots == NULL) {
        return STATUS_ERR_NOMEM;
    }

    size_t mask = new_capacity - 1U;
    size_t moved_count = 0;

    for (size_t i = 0; i < map->capacity; ++i) {
        HashSlot *old = &map->slots[i];
        if (old->state != SLOT_OCCUPIED) {
            continue;
        }

        size_t pos = (size_t)old->hash & mask;
        while (new_slots[pos].state == SLOT_OCCUPIED) {
            pos = (pos + 1U) & mask;
        }

        new_slots[pos].state = SLOT_OCCUPIED;
        new_slots[pos].hash  = old->hash;
        new_slots[pos].key   = old->key;
        new_slots[pos].value = old->value;
        old->key = NULL;
        old->value = NULL;
        old->state = SLOT_EMPTY;
        moved_count++;
    }

    free(map->slots);
    map->slots      = new_slots;
    map->capacity   = new_capacity;
    map->count      = moved_count;
    map->tombstones = 0;
    return STATUS_OK;
}

static EngineStatus ensure_capacity_for_insert(HashMap *map) {
    size_t used = map->count + map->tombstones + 1U;
    if (used * HASHMAP_LOAD_DEN < map->capacity * HASHMAP_LOAD_NUM) {
        return STATUS_OK;
    }

    /* 有効要素が少ないのに墓石が多い場合は同サイズでクリーンアップ */
    if (map->count * 2U < map->capacity) {
        return hashmap_rehash(map, map->capacity);
    }

    if (map->capacity >= HASHMAP_MAX_CAP) {
        return STATUS_ERR_FULL;
    }

    size_t grown = map->capacity << 1U;
    if (grown < map->capacity) {
        return STATUS_ERR_FULL;
    }
    return hashmap_rehash(map, grown);
}

HashMap *hashmap_create(size_t initial_capacity, size_t value_size) {
    if (value_size == 0) {
        return NULL;
    }

    HashMap *map = (HashMap *)calloc(1U, sizeof(HashMap));
    if (map == NULL) {
        return NULL;
    }

    size_t cap = next_power_of_two(initial_capacity);
    map->slots = (HashSlot *)calloc(cap, sizeof(HashSlot));
    if (map->slots == NULL) {
        free(map);
        return NULL;
    }

    map->capacity   = cap;
    map->count      = 0;
    map->tombstones = 0;
    map->value_size = value_size;
    return map;
}

void hashmap_destroy(HashMap *map) {
    if (map == NULL) {
        return;
    }
    free_slots_array(map->slots, map->capacity);
    free(map);
}

EngineStatus hashmap_put(HashMap *map, const char *key, const void *value, bool *inserted_out) {
    if (map == NULL || str_is_empty(key) || value == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    uint64_t h = hash_fnv1a_str(key);
    bool found = false;
    size_t pos = find_slot_index(map, key, h, &found, NULL);

    if (found) {
        memcpy(map->slots[pos].value, value, map->value_size);
        if (inserted_out != NULL) {
            *inserted_out = false;
        }
        return STATUS_OK;
    }

    EngineStatus cap_st = ensure_capacity_for_insert(map);
    if (cap_st != STATUS_OK) {
        return cap_st;
    }

    size_t insert_pos = 0;
    (void)find_slot_index(map, key, h, &found, &insert_pos);
    if (found) {
        memcpy(map->slots[insert_pos].value, value, map->value_size);
        if (inserted_out != NULL) {
            *inserted_out = false;
        }
        return STATUS_OK;
    }

    char *key_dup = dup_cstr(key);
    if (key_dup == NULL) {
        return STATUS_ERR_NOMEM;
    }

    void *val_copy = malloc(map->value_size);
    if (val_copy == NULL) {
        free(key_dup);
        return STATUS_ERR_NOMEM;
    }
    memcpy(val_copy, value, map->value_size);

    if (map->slots[insert_pos].state == SLOT_TOMBSTONE && map->tombstones > 0) {
        map->tombstones--;
    }

    map->slots[insert_pos].state = SLOT_OCCUPIED;
    map->slots[insert_pos].hash  = h;
    map->slots[insert_pos].key   = key_dup;
    map->slots[insert_pos].value = val_copy;
    map->count++;

    if (inserted_out != NULL) {
        *inserted_out = true;
    }
    return STATUS_OK;
}

EngineStatus hashmap_get(const HashMap *map, const char *key, void **value_out) {
    if (map == NULL || str_is_empty(key)) {
        return STATUS_ERR_INVALID_ARG;
    }

    uint64_t h = hash_fnv1a_str(key);
    bool found = false;
    size_t pos = find_slot_index(map, key, h, &found, NULL);
    if (!found) {
        return STATUS_ERR_NOT_FOUND;
    }

    if (value_out != NULL) {
        *value_out = map->slots[pos].value;
    }
    return STATUS_OK;
}

EngineStatus hashmap_get_copy(const HashMap *map, const char *key, void *dst_value, size_t dst_size) {
    if (map == NULL || str_is_empty(key) || dst_value == NULL || dst_size < map->value_size) {
        return STATUS_ERR_INVALID_ARG;
    }

    void *src = NULL;
    EngineStatus st = hashmap_get(map, key, &src);
    if (st != STATUS_OK) {
        return st;
    }

    memcpy(dst_value, src, map->value_size);
    return STATUS_OK;
}

EngineStatus hashmap_remove(HashMap *map, const char *key) {
    if (map == NULL || str_is_empty(key)) {
        return STATUS_ERR_INVALID_ARG;
    }

    uint64_t h = hash_fnv1a_str(key);
    bool found = false;
    size_t pos = find_slot_index(map, key, h, &found, NULL);
    if (!found) {
        return STATUS_ERR_NOT_FOUND;
    }

    free(map->slots[pos].key);
    free(map->slots[pos].value);
    map->slots[pos].key   = NULL;
    map->slots[pos].value = NULL;
    map->slots[pos].state = SLOT_TOMBSTONE;
    map->count--;
    map->tombstones++;
    return STATUS_OK;
}

size_t hashmap_remove_if(HashMap *map, HashMapPredFn pred_fn, void *user_ctx) {
    if (map == NULL || pred_fn == NULL) {
        return 0U;
    }

    size_t removed = 0U;
    for (size_t i = 0; i < map->capacity; ++i) {
        HashSlot *slot = &map->slots[i];
        if (slot->state == SLOT_OCCUPIED) {
            if (pred_fn(slot->key, slot->value, user_ctx)) {
                free(slot->key);
                free(slot->value);
                slot->key   = NULL;
                slot->value = NULL;
                slot->state = SLOT_TOMBSTONE;
                map->count--;
                map->tombstones++;
                removed++;
            }
        }
    }
    return removed;
}

size_t hashmap_size(const HashMap *map) {
    return (map != NULL) ? map->count : 0U;
}

size_t hashmap_capacity(const HashMap *map) {
    return (map != NULL) ? map->capacity : 0U;
}

void hashmap_foreach(HashMap *map, HashMapIterFn iter_fn, void *user_ctx) {
    if (map == NULL || iter_fn == NULL) {
        return;
    }
    for (size_t i = 0; i < map->capacity; ++i) {
        if (map->slots[i].state == SLOT_OCCUPIED) {
            if (!iter_fn(map->slots[i].key, map->slots[i].value, user_ctx)) {
                break;
            }
        }
    }
}