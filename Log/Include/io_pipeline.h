#ifndef LOGCORR_IO_PIPELINE_H
#define LOGCORR_IO_PIPELINE_H

#include "common.h"
#include "event.h"
#include "config.h"
#include <winevt.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 1件の生のログまたは構築済みイベントを処理するコールバック
 */
typedef void (*IngestRecordCallback)(const RawLogRecord *raw_opt,
                                     const NormalizedEvent *prebuilt_ev_opt,
                                     void *user_ctx);

/* =========================================================================
 * ファイル追尾コレクタ (src/ingest/file_tailer.c)
 * ========================================================================= */
typedef struct FileTailer FileTailer;

FileTailer *file_tailer_create(const char *filepath_utf8,
                               LogSourceType source_type,
                               bool start_at_end);
void        file_tailer_destroy(FileTailer *tailer);

EngineStatus file_tailer_poll(FileTailer *tailer,
                              size_t max_lines,
                              IngestRecordCallback cb,
                              void *user_ctx,
                              size_t *lines_read_out);

/* =========================================================================
 * Windows Event Log コレクタ (src/ingest/win_evtx.c)
 * ========================================================================= */
typedef struct WinEvtxCollector WinEvtxCollector;

WinEvtxCollector *win_evtx_create(const char *channel_utf8,
                                  const char *query_xpath_utf8,
                                  bool start_at_end);
void              win_evtx_destroy(WinEvtxCollector *collector);

EngineStatus win_evtx_poll(WinEvtxCollector *collector,
                           const EngineConfig *cfg,
                           size_t max_events,
                           IngestRecordCallback cb,
                           void *user_ctx,
                           size_t *events_read_out);

/* =========================================================================
 * JSONL アラートレポータ (src/output/reporter.c)
 * ========================================================================= */
typedef struct AlertReporter AlertReporter;

AlertReporter *reporter_create(const EngineConfig *cfg);
void           reporter_destroy(AlertReporter *reporter);

EngineStatus reporter_write_alert(AlertReporter *reporter,
                                  const AlertRecord *alert,
                                  bool echo_stdout);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_IO_PIPELINE_H */