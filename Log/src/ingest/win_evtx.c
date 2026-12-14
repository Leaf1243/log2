#include "io_pipeline.h"
#include "parsers.h"
#include "time_util.h"

#define EVTX_BATCH_SIZE 32U

enum {
    EV_PROP_EVENT_ID = 0,
    EV_PROP_TIME_CREATED,
    EV_PROP_TARGET_USER,
    EV_PROP_TARGET_DOMAIN,
    EV_PROP_LOGON_TYPE,
    EV_PROP_IP_ADDRESS,
    EV_PROP_STATUS_CODE,
    EV_PROP_COUNT
};

struct WinEvtxCollector {
    EVT_HANDLE h_query;
    EVT_HANDLE h_render_ctx;
    EVT_HANDLE h_bookmark;
    bool       available;
};

static bool utf8_to_wide_buf(const char *src, wchar_t *dst, size_t dst_elems) {
    if (str_is_empty(src) || dst == NULL || dst_elems == 0U) {
        return false;
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_elems);
    return (n > 0);
}

WinEvtxCollector *win_evtx_create(const char *channel_utf8,
                                  const char *query_xpath_utf8,
                                  bool start_at_end) {
    WinEvtxCollector *c = (WinEvtxCollector *)calloc(1U, sizeof(WinEvtxCollector));
    if (c == NULL) {
        return NULL;
    }

    wchar_t wchannel[128];
    wchar_t wquery[512];
    const char *ch_str = !str_is_empty(channel_utf8) ? channel_utf8 : "Security";
    const char *q_str  = !str_is_empty(query_xpath_utf8)
                       ? query_xpath_utf8
                       : "*[System[(EventID=4624 or EventID=4625 or EventID=4672)]]";

    if (!utf8_to_wide_buf(ch_str, wchannel, ARRAY_LEN(wchannel)) ||
        !utf8_to_wide_buf(q_str, wquery, ARRAY_LEN(wquery))) {
        free(c);
        return NULL;
    }

    static LPCWSTR k_value_paths[EV_PROP_COUNT] = {
        L"Event/System/EventID",
        L"Event/System/TimeCreated/@SystemTime",
        L"Event/EventData/Data[@Name='TargetUserName']",
        L"Event/EventData/Data[@Name='TargetDomainName']",
        L"Event/EventData/Data[@Name='LogonType']",
        L"Event/EventData/Data[@Name='IpAddress']",
        L"Event/EventData/Data[@Name='Status']"
    };

    c->h_render_ctx = EvtCreateRenderContext(EV_PROP_COUNT, k_value_paths, EvtRenderContextValues);
    if (c->h_render_ctx == NULL) {
        free(c);
        return NULL;
    }

    DWORD flags = EvtQueryChannelPath | EvtQueryForwardDirection;
    c->h_query = EvtQuery(NULL, wchannel, wquery, flags);
    if (c->h_query == NULL) {
        EvtClose(c->h_render_ctx);
        c->h_render_ctx = NULL;
        c->available = false;
        return c;
    }

    if (start_at_end) {
        EvtSeek(c->h_query, 0, NULL, 0, EvtSeekRelativeToLast);
    }

    c->h_bookmark = EvtCreateBookmark(NULL);
    c->available = true;
    return c;
}

void win_evtx_destroy(WinEvtxCollector *collector) {
    if (collector == NULL) {
        return;
    }
    if (collector->h_bookmark != NULL) {
        EvtClose(collector->h_bookmark);
    }
    if (collector->h_query != NULL) {
        EvtClose(collector->h_query);
    }
    if (collector->h_render_ctx != NULL) {
        EvtClose(collector->h_render_ctx);
    }
    free(collector);
}

static bool extract_single_event(WinEvtxCollector *c,
                                 EVT_HANDLE h_event,
                                 const EngineConfig *cfg,
                                 NormalizedEvent *out_ev) {
    DWORD buf_used = 0;
    DWORD prop_count = 0;

    EvtRender(c->h_render_ctx, h_event, EvtRenderEventValues, 0, NULL, &buf_used, &prop_count);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || buf_used == 0) {
        return false;
    }

    BYTE stack_buf[4096];
    BYTE *render_buf = stack_buf;
    BYTE *heap_buf = NULL;
    if (buf_used > sizeof(stack_buf)) {
        heap_buf = (BYTE *)malloc(buf_used);
        if (heap_buf == NULL) {
            return false;
        }
        render_buf = heap_buf;
    }

    bool ok = false;
    if (EvtRender(c->h_render_ctx, h_event, EvtRenderEventValues,
                  buf_used, render_buf, &buf_used, &prop_count) &&
        prop_count >= EV_PROP_COUNT) {

        const EVT_VARIANT *vals = (const EVT_VARIANT *)render_buf;

        uint32_t ev_id_code = 0;
        uint32_t vtype_id = vals[EV_PROP_EVENT_ID].Type & EVT_VARIANT_TYPE_MASK;
        if (vtype_id == EvtVarTypeUInt16) {
            ev_id_code = (uint32_t)vals[EV_PROP_EVENT_ID].UInt16Val;
        } else if (vtype_id == EvtVarTypeUInt32) {
            ev_id_code = vals[EV_PROP_EVENT_ID].UInt32Val;
        }

        int64_t ts_utc = 0;
        uint32_t vtype_ts = vals[EV_PROP_TIME_CREATED].Type & EVT_VARIANT_TYPE_MASK;
        if (vtype_ts == EvtVarTypeFileTime) {
            ts_utc = time_filetime_to_epoch(vals[EV_PROP_TIME_CREATED].FileTimeVal);
        } else if (vtype_ts == EvtVarTypeString) {
            char ts_str[64];
            if (parser_auth_variant_to_utf8(&vals[EV_PROP_TIME_CREATED], ts_str, sizeof(ts_str))) {
                (void)time_parse_iso8601(ts_str, &ts_utc);
            }
        }
        if (ts_utc <= 0) {
            ts_utc = clock_now_utc();
        }

        char user_buf[MAX_USER_LEN];
        char domain_buf[128];
        char logon_str[32];
        char ip_buf[MAX_IP_STR_LEN];
        char status_buf[32];

        (void)parser_auth_variant_to_utf8(&vals[EV_PROP_TARGET_USER], user_buf, sizeof(user_buf));
        (void)parser_auth_variant_to_utf8(&vals[EV_PROP_TARGET_DOMAIN], domain_buf, sizeof(domain_buf));
        (void)parser_auth_variant_to_utf8(&vals[EV_PROP_LOGON_TYPE], logon_str, sizeof(logon_str));
        (void)parser_auth_variant_to_utf8(&vals[EV_PROP_IP_ADDRESS], ip_buf, sizeof(ip_buf));
        (void)parser_auth_variant_to_utf8(&vals[EV_PROP_STATUS_CODE], status_buf, sizeof(status_buf));

        uint32_t logon_type = (uint32_t)strtoul(logon_str, NULL, 10);

        if (parser_auth_build_event(ts_utc, ev_id_code, logon_type,
                                    user_buf, domain_buf, ip_buf, status_buf,
                                    NULL, cfg, out_ev) == STATUS_OK) {
            ok = true;
        }
    }

    free(heap_buf);
    return ok;
}

EngineStatus win_evtx_poll(WinEvtxCollector *collector,
                           const EngineConfig *cfg,
                           size_t max_events,
                           IngestRecordCallback cb,
                           void *user_ctx,
                           size_t *events_read_out) {
    if (events_read_out != NULL) {
        *events_read_out = 0U;
    }
    if (collector == NULL || cb == NULL) {
        return STATUS_ERR_INVALID_ARG;
    }
    if (!collector->available || collector->h_query == NULL) {
        return STATUS_OK;
    }

    size_t processed = 0U;
    size_t limit = (max_events > 0U) ? max_events : 256U;

    while (processed < limit) {
        EVT_HANDLE events[EVTX_BATCH_SIZE];
        DWORD returned = 0;
        DWORD want = (DWORD)((limit - processed < EVTX_BATCH_SIZE) ? (limit - processed) : EVTX_BATCH_SIZE);

        if (!EvtNext(collector->h_query, want, events, 0, 0, &returned)) {
            DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) {
                break;
            }
            return STATUS_ERR_IO;
        }

        for (DWORD i = 0; i < returned; ++i) {
            NormalizedEvent nev;
            if (extract_single_event(collector, events[i], cfg, &nev)) {
                cb(NULL, &nev, user_ctx);
                processed++;
            }
            if (collector->h_bookmark != NULL) {
                EvtUpdateBookmark(collector->h_bookmark, events[i]);
            }
            EvtClose(events[i]);
        }
    }

    if (events_read_out != NULL) {
        *events_read_out = processed;
    }
    return STATUS_OK;
}