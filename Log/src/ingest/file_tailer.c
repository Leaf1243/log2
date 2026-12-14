#include "io_pipeline.h"
#include "time_util.h"

#define TAILER_LINE_BUF_SIZE TAIL_READ_BUF_SIZE

struct FileTailer {
    char          filepath[MAX_PATH_LEN];
    LogSourceType source_type;
    bool          start_at_end;
    uint64_t      offset;
    uint64_t      record_seq;
    bool          initialized;
    char          partial_line[TAILER_LINE_BUF_SIZE];
    size_t        partial_len;
};

static FILE *open_utf8_read_binary(const char *path_utf8) {
    if (str_is_empty(path_utf8)) {
        return NULL;
    }
    wchar_t wpath[MAX_PATH_LEN];
    int n = MultiByteToWideChar(CP_UTF8, 0, path_utf8, -1, wpath, (int)ARRAY_LEN(wpath));
    if (n <= 0) {
        return fopen(path_utf8, "rb");
    }
    return _wfopen(wpath, L"rb");
}

static bool get_file_size_u64(FILE *fp, uint64_t *size_out) {
    if (fp == NULL || size_out == NULL) {
        return false;
    }
    if (_fseeki64(fp, 0LL, SEEK_END) != 0) {
        return false;
    }
    long long pos = _ftelli64(fp);
    if (pos < 0) {
        return false;
    }
    *size_out = (uint64_t)pos;
    return true;
}

FileTailer *file_tailer_create(const char *filepath_utf8,
                               LogSourceType source_type,
                               bool start_at_end) {
    if (str_is_empty(filepath_utf8)) {
        return NULL;
    }

    FileTailer *t = (FileTailer *)calloc(1U, sizeof(FileTailer));
    if (t == NULL) {
        return NULL;
    }
    str_safe_copy(t->filepath, sizeof(t->filepath), filepath_utf8);
    t->source_type = source_type;
    t->start_at_end = start_at_end;
    t->offset = 0ULL;
    t->record_seq = 0ULL;
    t->initialized = false;
    t->partial_len = 0U;
    return t;
}

void file_tailer_destroy(FileTailer *tailer) {
    free(tailer);
}

static void emit_completed_line(FileTailer *t, const char *line,
                                IngestRecordCallback cb, void *user_ctx) {
    if (str_is_empty(line) || cb == NULL) {
        return;
    }

    RawLogRecord raw;
    memset(&raw, 0, sizeof(raw));
    raw.source = t->source_type;
    raw.ingested_utc = clock_now_utc();
    raw.record_id = ++t->record_seq;
    str_safe_copy(raw.raw_text, sizeof(raw.raw_text), line);
    raw.raw_len = strlen(raw.raw_text);
    cb(&raw, NULL, user_ctx);
}

EngineStatus file_tailer_poll(FileTailer *tailer,
                              size_t max_lines,
                              IngestRecordCallback cb,
                              void *user_ctx,
                              size_t *lines_read_out) {
    if (lines_read_out != NULL) {
        *lines_read_out = 0U;
    }
    if (tailer == NULL || cb == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }

    FILE *fp = open_utf8_read_binary(tailer->filepath);
    if (fp == NULL) {
        return STATUS_ERR_NOT_FOUND;
    }

    uint64_t file_size = 0ULL;
    if (!get_file_size_u64(fp, &file_size)) {
        fclose(fp);
        return STATUS_ERR_IO;
    }

    if (!tailer->initialized) {
        tailer->offset = tailer->start_at_end ? file_size : 0ULL;
        tailer->initialized = true;
    } else if (file_size < tailer->offset) {
        tailer->offset = 0ULL;
        tailer->partial_len = 0U;
        tailer->partial_line[0] = '\0';
    }

    if (file_size == tailer->offset) {
        fclose(fp);
        return STATUS_OK;
    }

    if (_fseeki64(fp, (long long)tailer->offset, SEEK_SET) != 0) {
        fclose(fp);
        return STATUS_ERR_IO;
    }

    size_t lines_emitted = 0U;
    size_t limit = (max_lines > 0U) ? max_lines : 1000U;
    char chunk[4096];

    while (lines_emitted < limit) {
        size_t nread = fread(chunk, 1U, sizeof(chunk), fp);
        if (nread == 0U) {
            break;
        }

        size_t consumed_in_chunk = 0U;
        for (size_t i = 0U; i < nread; ++i) {
            char ch = chunk[i];
            consumed_in_chunk = i + 1U;

            if (ch == '\r') {
                continue;
            }
            if (ch == '\n') {
                tailer->partial_line[tailer->partial_len] = '\0';
                emit_completed_line(tailer, tailer->partial_line, cb, user_ctx);
                tailer->partial_len = 0U;
                tailer->partial_line[0] = '\0';
                lines_emitted++;
                if (lines_emitted >= limit) {
                    break;
                }
            } else {
                if (tailer->partial_len + 1U < TAILER_LINE_BUF_SIZE) {
                    tailer->partial_line[tailer->partial_len++] = ch;
                }
            }
        }

        tailer->offset += (uint64_t)consumed_in_chunk;
        if (lines_emitted >= limit) {
            break;
        }
    }

    fclose(fp);
    if (lines_read_out != NULL) {
        *lines_read_out = lines_emitted;
    }
    return STATUS_OK;
}