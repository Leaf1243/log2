#include "io_pipeline.h"
#include "json_extract.h"
#include "time_util.h"

#define ALERT_JSON_LINE_MAX 8192U

struct AlertReporter {
    char     alert_path[MAX_PATH_LEN];
    uint64_t max_bytes;
    int      max_rotated_files;
    int      tz_offset_minutes;
};

static void ensure_parent_dir_exists(const char *filepath) {
    if (str_is_empty(filepath)) {
        return;
    }
    char dir_buf[MAX_PATH_LEN];
    str_safe_copy(dir_buf, sizeof(dir_buf), filepath);

    for (size_t i = 0; dir_buf[i] != '\0'; ++i) {
        if (dir_buf[i] == '/' || dir_buf[i] == '\\') {
            char saved = dir_buf[i];
            dir_buf[i] = '\0';
            if (dir_buf[0] != '\0') {
                CreateDirectoryA(dir_buf, NULL);
            }
            dir_buf[i] = saved;
        }
    }
}

static uint64_t get_path_file_size(const char *filepath) {
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(filepath, GetFileExInfoStandard, &fad)) {
        return 0ULL;
    }
    ULARGE_INTEGER sz;
    sz.LowPart  = fad.nFileSizeLow;
    sz.HighPart = fad.nFileSizeHigh;
    return sz.QuadPart;
}

static void rotate_alert_files_if_needed(const AlertReporter *rep) {
    if (rep == NULL || rep->max_bytes == 0ULL) {
        return;
    }
    uint64_t cur_size = get_path_file_size(rep->alert_path);
    if (cur_size < rep->max_bytes) {
        return;
    }

    int backups = (rep->max_rotated_files > 0) ? rep->max_rotated_files : 3;
    if (backups > 99) {
        backups = 99;
    }
    char old_path[MAX_PATH_LEN + 32];
    char new_path[MAX_PATH_LEN + 32];

    for (int idx = backups; idx >= 1; --idx) {
        snprintf(new_path, sizeof(new_path), "%.255s.%d", rep->alert_path, idx);
        DeleteFileA(new_path);

        if (idx == 1) {
            str_safe_copy(old_path, sizeof(old_path), rep->alert_path);
        } else {
            snprintf(old_path, sizeof(old_path), "%.255s.%d", rep->alert_path, idx - 1);
        }
        MoveFileA(old_path, new_path);
    }
}

AlertReporter *reporter_create(const EngineConfig *cfg) {
    if (cfg == NULL || str_is_empty(cfg->alert_output_path)) {
        return NULL;
    }

    AlertReporter *rep = (AlertReporter *)calloc(1U, sizeof(AlertReporter));
    if (rep == NULL) {
        return NULL;
    }
    str_safe_copy(rep->alert_path, sizeof(rep->alert_path), cfg->alert_output_path);
    rep->max_bytes = cfg->alert_max_bytes;
    rep->max_rotated_files = cfg->alert_max_rotated_files;
    rep->tz_offset_minutes = cfg->tz_offset_minutes;
    ensure_parent_dir_exists(rep->alert_path);
    return rep;
}

void reporter_destroy(AlertReporter *reporter) {
    free(reporter);
}

static bool serialize_alert_json(const AlertRecord *al, char *buf, size_t buf_size) {
    buf[0] = '\0';
    if (!str_safe_append(buf, buf_size, "{")) return false;

    char iso_ts[40];
    if (!time_format_iso8601_utc(al->detected_at_utc, iso_ts, sizeof(iso_ts))) {
        str_safe_copy(iso_ts, sizeof(iso_ts), "1970-01-01T00:00:00Z");
    }

    if (!json_buf_append_key_str(buf, buf_size, false, "alert_id", al->alert_id)) return false;
    if (!json_buf_append_key_str(buf, buf_size, true,  "detected_at_utc", iso_ts)) return false;
    if (!json_buf_append_key_int64(buf, buf_size, true, "detected_at_epoch", al->detected_at_utc)) return false;
    if (!json_buf_append_key_str(buf, buf_size, true,  "rule_id", al->rule_id)) return false;
    if (!json_buf_append_key_str(buf, buf_size, true,  "rule_name", al->rule_name)) return false;
    if (!json_buf_append_key_str(buf, buf_size, true,  "severity", alert_severity_str(al->severity))) return false;
    if (!json_buf_append_key_int64(buf, buf_size, true, "risk_delta", (int64_t)al->risk_delta)) return false;
    if (!json_buf_append_key_str(buf, buf_size, true,  "entity_key", al->entity_key)) return false;

    if (al->has_src_ip) {
        if (!json_buf_append_key_str(buf, buf_size, true, "src_ip", al->src_ip)) return false;
    }
    if (al->has_user) {
        if (!json_buf_append_key_str(buf, buf_size, true, "user", al->user)) return false;
    }

    if (!json_buf_append_key_str(buf, buf_size, true, "summary", al->correlation_summary)) return false;
    if (!json_buf_append_key_int64(buf, buf_size, true, "suppressed_duplicates",
                                   (int64_t)al->suppressed_duplicates)) return false;

    if (!str_safe_append(buf, buf_size, ",\"evidence\":[")) return false;
    for (size_t i = 0; i < al->evidence_count; ++i) {
        const EvidenceItem *ev = &al->evidence[i];
        if (i > 0U && !str_safe_append(buf, buf_size, ",")) return false;
        if (!str_safe_append(buf, buf_size, "{")) return false;

        char ev_ts[40];
        if (!time_format_iso8601_utc(ev->timestamp_utc, ev_ts, sizeof(ev_ts))) {
            str_safe_copy(ev_ts, sizeof(ev_ts), "1970-01-01T00:00:00Z");
        }

        if (!json_buf_append_key_str(buf, buf_size, false, "timestamp_utc", ev_ts)) return false;
        if (!json_buf_append_key_str(buf, buf_size, true,  "source", source_type_str(ev->source))) return false;
        if (!json_buf_append_key_str(buf, buf_size, true,  "action", event_action_str(ev->action))) return false;
        if (!json_buf_append_key_int64(buf, buf_size, true, "status_code", (int64_t)ev->status_code)) return false;
        if (!json_buf_append_key_str(buf, buf_size, true,  "detail", ev->detail)) return false;
        if (!str_safe_append(buf, buf_size, "}")) return false;
    }
    if (!str_safe_append(buf, buf_size, "]}\n")) return false;
    return true;
}

EngineStatus reporter_write_alert(AlertReporter *reporter,
                                  const AlertRecord *alert,
                                  bool echo_stdout) {
    if (reporter == NULL || alert == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    char line_buf[ALERT_JSON_LINE_MAX];
    if (!serialize_alert_json(alert, line_buf, sizeof(line_buf))) {
        return STATUS_ERR_TRUNCATED;
    }

    rotate_alert_files_if_needed(reporter);

    FILE *fp = fopen(reporter->alert_path, "ab");
    if (fp == NULL) {
        return STATUS_ERR_IO;
    }
    size_t len = strlen(line_buf);
    size_t written = fwrite(line_buf, 1U, len, fp);
    fflush(fp);
    fclose(fp);

    if (written != len) {
        return STATUS_ERR_IO;
    }

    if (echo_stdout) {
        printf("[ALERT][%s][%s] %s | %s (suppressed=%u)\n",
               alert_severity_str(alert->severity),
               alert->rule_id,
               alert->entity_key,
               alert->correlation_summary,
               alert->suppressed_duplicates);
        fflush(stdout);
    }

    return STATUS_OK;
}