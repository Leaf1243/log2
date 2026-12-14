#include "common.h"
#include "config.h"
#include "time_util.h"
#include "parsers.h"
#include "engine.h"
#include "io_pipeline.h"

static volatile LONG g_stop_requested = 0L;

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
            InterlockedExchange(&g_stop_requested, 1L);
            return TRUE;
        default:
            return FALSE;
    }
}

typedef struct {
    const EngineConfig *cfg;
    StateStore         *store;
    Suppressor         *sup;
    AlertReporter      *reporter;
    bool                echo_stdout;
    uint64_t            event_seq;
    uint64_t            alert_seq;
    uint64_t            total_events_processed;
    uint64_t            total_parse_errors;
} PipelineContext;

static void on_ingested_record(const RawLogRecord *raw_opt,
                               const NormalizedEvent *prebuilt_ev_opt,
                               void *user_ctx) {
    PipelineContext *ctx = (PipelineContext *)user_ctx;
    if (ctx == NULL) {
        return;
    }

    NormalizedEvent nev;
    EngineStatus st = STATUS_ERR_INVALID_ARG;

    if (prebuilt_ev_opt != NULL) {
        nev = *prebuilt_ev_opt;
        st = normalizer_finalize_event(ctx->cfg, ++ctx->event_seq, &nev);
    } else if (raw_opt != NULL) {
        st = normalizer_process_raw(raw_opt, ctx->cfg, ++ctx->event_seq, &nev);
    }

    if (st != STATUS_OK) {
        ctx->total_parse_errors++;
        return;
    }

    ctx->total_events_processed++;

    if (ctx->cfg->run_mode == RUN_MODE_REPLAY && nev.timestamp_utc > 0) {
        clock_advance_to(nev.timestamp_utc);
    }

    if (suppressor_is_event_whitelisted(ctx->cfg, &nev)) {
        return;
    }

    AlertRecord alerts[MAX_EVAL_ALERTS];
    size_t n_alerts = rules_evaluate(ctx->store, ctx->cfg, &nev, &ctx->alert_seq, alerts);

    for (size_t i = 0; i < n_alerts; ++i) {
        if (suppressor_check_and_update(ctx->sup, ctx->cfg, &alerts[i]) == STATUS_OK) {
            (void)reporter_write_alert(ctx->reporter, &alerts[i], ctx->echo_stdout);
        }
    }
}

static void print_usage(const char *prog) {
    printf("Usage: %s [--web <path>] [--cloud <path>] [--out <path>] [--once] [--quiet]\n", prog);
    printf("  --web <path>    Web access log path\n");
    printf("  --cloud <path>  Cloud JSONL audit log path\n");
    printf("  --out <path>    Output alert JSONL path\n");
    printf("  --once          Poll all sources once and exit\n");
    printf("  --quiet         Do not echo alerts to stdout\n");
}

int main(int argc, char **argv) {
    EngineConfig cfg;
    config_set_defaults(&cfg);

    const char *web_override = NULL;
    const char *cloud_override = NULL;
    const char *out_override = NULL;
    bool run_once = false;
    bool echo_stdout = true;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--web") == 0 && (i + 1) < argc) {
            web_override = argv[++i];
        } else if (strcmp(argv[i], "--cloud") == 0 && (i + 1) < argc) {
            cloud_override = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && (i + 1) < argc) {
            out_override = argv[++i];
        } else if (strcmp(argv[i], "--once") == 0) {
            run_once = true;
        } else if (strcmp(argv[i], "--quiet") == 0) {
            echo_stdout = false;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (!str_is_empty(web_override)) {
        str_safe_copy(cfg.web_log_path, sizeof(cfg.web_log_path), web_override);
    }
    if (!str_is_empty(cloud_override)) {
        str_safe_copy(cfg.cloud_log_path, sizeof(cfg.cloud_log_path), cloud_override);
    }
    if (!str_is_empty(out_override)) {
        str_safe_copy(cfg.alert_output_path, sizeof(cfg.alert_output_path), out_override);
    }

    clock_set_mode(cfg.run_mode);

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }

    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    PipelineContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg         = &cfg;
    ctx.store       = state_store_create(256U);
    ctx.sup         = suppressor_create(128U);
    ctx.reporter    = reporter_create(&cfg);
    ctx.echo_stdout = echo_stdout;

    if (ctx.store == NULL || ctx.sup == NULL || ctx.reporter == NULL) {
        fprintf(stderr, "Failed to initialize core engine components.\n");
        reporter_destroy(ctx.reporter);
        suppressor_destroy(ctx.sup);
        state_store_destroy(ctx.store);
        WSACleanup();
        return 1;
    }

    bool start_at_end = !run_once;
    FileTailer *web_tailer = !str_is_empty(cfg.web_log_path)
                           ? file_tailer_create(cfg.web_log_path, SRC_WEB_ACCESS, start_at_end)
                           : NULL;
    FileTailer *cloud_tailer = !str_is_empty(cfg.cloud_log_path)
                             ? file_tailer_create(cfg.cloud_log_path, SRC_CLOUD_API, start_at_end)
                             : NULL;

    WinEvtxCollector *evtx_collector = NULL;
    if (cfg.enable_win_evtx) {
        evtx_collector = win_evtx_create(cfg.win_evtx_channel, NULL, start_at_end);
    }

    printf("[logcorr] Started. win_evtx=%s alerts=%s\n",
           cfg.enable_win_evtx ? "enabled" : "disabled",
           cfg.alert_output_path);
    fflush(stdout);

    DWORD poll_ms = (cfg.poll_interval_ms > 0U) ? cfg.poll_interval_ms : 500U;

    while (InterlockedCompareExchange(&g_stop_requested, 0L, 0L) == 0L) {
        size_t total_batch = 0U;

        if (web_tailer != NULL) {
            size_t read_n = 0U;
            (void)file_tailer_poll(web_tailer, 500U, on_ingested_record, &ctx, &read_n);
            total_batch += read_n;
        }

        if (cloud_tailer != NULL) {
            size_t read_n = 0U;
            (void)file_tailer_poll(cloud_tailer, 500U, on_ingested_record, &ctx, &read_n);
            total_batch += read_n;
        }

        if (evtx_collector != NULL) {
            size_t ev_n = 0U;
            (void)win_evtx_poll(evtx_collector, &cfg, 256U, on_ingested_record, &ctx, &ev_n);
            total_batch += ev_n;
        }

        if (run_once) {
            break;
        }

        if (total_batch == 0U) {
            Sleep(poll_ms);
        }
    }

    printf("[logcorr] Stopping. events=%llu parse_errors=%llu emitted=%llu suppressed=%llu\n",
           (unsigned long long)ctx.total_events_processed,
           (unsigned long long)ctx.total_parse_errors,
           (unsigned long long)ctx.sup->total_emitted,
           (unsigned long long)(ctx.sup->total_whitelisted + ctx.sup->total_cooldown_suppressed));

    win_evtx_destroy(evtx_collector);
    file_tailer_destroy(cloud_tailer);
    file_tailer_destroy(web_tailer);
    reporter_destroy(ctx.reporter);
    suppressor_destroy(ctx.sup);
    state_store_destroy(ctx.store);
    WSACleanup();
    return 0;
}