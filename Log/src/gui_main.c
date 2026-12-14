#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <commctrl.h>
#include <process.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "common.h"
#include "config.h"
#include "event.h"
#include "parsers.h"
#include "engine.h"
#include "io_pipeline.h"
#include "time_util.h"

#define WM_TRAYICON          (WM_APP + 1)
#define WM_GUI_ALERT         (WM_APP + 2)

#define ID_TRAY_OPEN         1001
#define ID_TRAY_TOGGLE       1002
#define ID_TRAY_EXIT         1003
#define ID_TRAY_SETTINGS     1004

#define IDC_ALERT_LIST       2001
#define IDC_BTN_SETTINGS     2002
#define IDC_BTN_OPEN_JSONL   2003
#define IDC_BTN_OPEN_DIR     2004
#define IDC_BTN_CLEAR_LIST   2005

/* 設定ダイアログ用コントロールID */
#define IDC_CFG_WEB_PATH     3001
#define IDC_CFG_CLOUD_PATH   3002
#define IDC_CFG_EVTX_CHK     3003
#define IDC_CFG_EVTX_CHAN    3004
#define IDC_CFG_TZ_MIN       3005
#define IDC_CFG_R001_THRESH  3006
#define IDC_CFG_R001_WIN     3007
#define IDC_CFG_SAVE_BTN     3008
#define IDC_CFG_CANCEL_BTN   3009

#define TOOLBAR_HEIGHT       38
#define MAX_GUI_LIST_ROWS    500

typedef struct {
    int64_t detected_at_utc;
    char    severity[16];
    char    rule_id[MAX_RULE_ID_LEN];
    char    summary[256];
} GuiAlertMsg;

typedef struct {
    HWND              hwnd_main;
    HWND              hwnd_list;
    HWND              btn_settings;
    HWND              btn_open_jsonl;
    HWND              btn_open_dir;
    HWND              btn_clear;
    UINT              msg_taskbar_created;
    NOTIFYICONDATAW   nid;
    CRITICAL_SECTION  cs;
    HANDLE            h_thread;
    volatile LONG     running;
    volatile LONG     paused;
    EngineConfig      cfg;
    char              app_dir[MAX_PATH_LEN];
    char              ini_path[MAX_PATH_LEN + 32];
    StateStore       *store;
    Suppressor       *sup;
    AlertReporter    *reporter;
    FileTailer       *web_tailer;
    FileTailer       *cloud_tailer;
    WinEvtxCollector *evtx_collector;
    uint64_t          event_seq;
    uint64_t          alert_seq;
} AppContext;

typedef struct {
    AppContext *app;
} IngestBridgeCtx;

typedef struct {
    AppContext *app;
    EngineConfig draft_cfg;
    bool saved;
    HWND h_web;
    HWND h_cloud;
    HWND h_evtx_chk;
    HWND h_evtx_chan;
    HWND h_tz;
    HWND h_r001_th;
    HWND h_r001_win;
} SettingsDlgState;

static AppContext g_app;

static const char *severity_label(AlertSeverity sev) {
    switch (sev) {
        case SEV_CRITICAL: return "CRITICAL";
        case SEV_HIGH:     return "HIGH";
        case SEV_MEDIUM:   return "MEDIUM";
        case SEV_LOW:      return "LOW";
        default:           return "INFO";
    }
}

static bool utf8_to_wide(const char *src, wchar_t *dst, size_t dst_elems) {
    if (src == NULL || dst == NULL || dst_elems == 0) {
        return false;
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_elems);
    return (n > 0);
}

static bool wide_to_utf8(const wchar_t *src, char *dst, size_t dst_bytes) {
    if (src == NULL || dst == NULL || dst_bytes == 0) {
        return false;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dst_bytes, NULL, NULL);
    return (n > 0);
}

/* UTC Epoch 秒 + tz_offset_minutes を "YYYY-MM-DD HH:MM:SS (+HH:MM)" 形式へ変換 */
static void format_local_datetime(int64_t epoch_utc, int tz_offset_min,
                                  wchar_t *out_wstr, size_t out_elems) {
    if (out_wstr == NULL || out_elems == 0) {
        return;
    }

    int64_t local_sec = epoch_utc + ((int64_t)tz_offset_min * 60LL);
    /* Unix Epoch (1970-01-01) から FILETIME (1601-01-01, 100ns単位) へ変換 */
    uint64_t ft_ticks = ((uint64_t)local_sec + 11644473600ULL) * 10000000ULL;

    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(ft_ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(ft_ticks >> 32);

    SYSTEMTIME st;
    if (!FileTimeToSystemTime(&ft, &st)) {
        _snwprintf(out_wstr, out_elems, L"%lld", (long long)epoch_utc);
        return;
    }

    int abs_min = (tz_offset_min >= 0) ? tz_offset_min : -tz_offset_min;
    int off_h = abs_min / 60;
    int off_m = abs_min % 60;
    wchar_t sign = (tz_offset_min >= 0) ? L'+' : L'-';

    _snwprintf(out_wstr, out_elems,
               L"%04u-%02u-%02u %02u:%02u:%02u (%lc%02d:%02d)",
               st.wYear, st.wMonth, st.wDay,
               st.wHour, st.wMinute, st.wSecond,
               sign, off_h, off_m);
}

/* %LOCALAPPDATA%\LogCorr ディレクトリを確保し、パスを UTF-8 で返す */
static bool prepare_local_appdata_dir(char *out_dir, size_t out_dir_size) {
    if (out_dir == NULL || out_dir_size == 0) {
        return false;
    }

    wchar_t w_local[MAX_PATH] = {0};
    DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", w_local, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return false;
    }

    wchar_t w_app_dir[MAX_PATH] = {0};
    int wret = _snwprintf(w_app_dir, MAX_PATH, L"%ls\\LogCorr", w_local);
    if (wret <= 0 || wret >= MAX_PATH) {
        return false;
    }

    CreateDirectoryW(w_app_dir, NULL);
    return wide_to_utf8(w_app_dir, out_dir, out_dir_size);
}

static bool save_config_ini(const char *ini_path_utf8, const EngineConfig *cfg) {
    if (str_is_empty(ini_path_utf8) || cfg == NULL) {
        return false;
    }

    wchar_t w_ini[MAX_PATH_LEN + 32] = {0};
    if (!utf8_to_wide(ini_path_utf8, w_ini, _countof(w_ini))) {
        return false;
    }

    wchar_t w_web[MAX_PATH_LEN] = {0};
    wchar_t w_cloud[MAX_PATH_LEN] = {0};
    wchar_t w_chan[128] = {0};
    wchar_t w_num[32] = {0};

    utf8_to_wide(cfg->web_log_path, w_web, _countof(w_web));
    utf8_to_wide(cfg->cloud_log_path, w_cloud, _countof(w_cloud));
    utf8_to_wide(cfg->win_evtx_channel, w_chan, _countof(w_chan));

    WritePrivateProfileStringW(L"ingest", L"web_log_path", w_web, w_ini);
    WritePrivateProfileStringW(L"ingest", L"cloud_log_path", w_cloud, w_ini);
    WritePrivateProfileStringW(L"ingest", L"enable_win_evtx",
                               cfg->enable_win_evtx ? L"1" : L"0", w_ini);
    WritePrivateProfileStringW(L"ingest", L"win_evtx_channel", w_chan, w_ini);

    _snwprintf(w_num, _countof(w_num), L"%d", cfg->tz_offset_minutes);
    WritePrivateProfileStringW(L"general", L"tz_offset_minutes", w_num, w_ini);

    _snwprintf(w_num, _countof(w_num), L"%d", cfg->rules.r001_fail_threshold);
    WritePrivateProfileStringW(L"rules", L"r001_fail_threshold", w_num, w_ini);

    _snwprintf(w_num, _countof(w_num), L"%d", cfg->rules.r001_window_sec);
    WritePrivateProfileStringW(L"rules", L"r001_window_sec", w_num, w_ini);

    return true;
}

static void load_or_create_config_ini(const char *ini_path_utf8, EngineConfig *cfg) {
    if (str_is_empty(ini_path_utf8) || cfg == NULL) {
        return;
    }

    wchar_t w_ini[MAX_PATH_LEN + 32] = {0};
    if (!utf8_to_wide(ini_path_utf8, w_ini, _countof(w_ini))) {
        return;
    }

    DWORD attrs = GetFileAttributesW(w_ini);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        save_config_ini(ini_path_utf8, cfg);
        return;
    }

    wchar_t w_buf[MAX_PATH_LEN] = {0};
    char u8_buf[MAX_PATH_LEN] = {0};

    GetPrivateProfileStringW(L"ingest", L"web_log_path", L"", w_buf, _countof(w_buf), w_ini);
    if (wide_to_utf8(w_buf, u8_buf, sizeof(u8_buf))) {
        str_safe_copy(cfg->web_log_path, sizeof(cfg->web_log_path), u8_buf);
    }

    GetPrivateProfileStringW(L"ingest", L"cloud_log_path", L"", w_buf, _countof(w_buf), w_ini);
    if (wide_to_utf8(w_buf, u8_buf, sizeof(u8_buf))) {
        str_safe_copy(cfg->cloud_log_path, sizeof(cfg->cloud_log_path), u8_buf);
    }

    UINT evtx_en = GetPrivateProfileIntW(L"ingest", L"enable_win_evtx",
                                        cfg->enable_win_evtx ? 1U : 0U, w_ini);
    cfg->enable_win_evtx = (evtx_en != 0U);

    GetPrivateProfileStringW(L"ingest", L"win_evtx_channel", L"Security",
                             w_buf, _countof(w_buf), w_ini);
    if (wide_to_utf8(w_buf, u8_buf, sizeof(u8_buf)) && !str_is_empty(u8_buf)) {
        str_safe_copy(cfg->win_evtx_channel, sizeof(cfg->win_evtx_channel), u8_buf);
    }

    cfg->tz_offset_minutes = (int)GetPrivateProfileIntW(
        L"general", L"tz_offset_minutes", cfg->tz_offset_minutes, w_ini);

    int r001_th = (int)GetPrivateProfileIntW(
        L"rules", L"r001_fail_threshold", cfg->rules.r001_fail_threshold, w_ini);
    if (r001_th > 0) {
        cfg->rules.r001_fail_threshold = r001_th;
    }

    int r001_win = (int)GetPrivateProfileIntW(
        L"rules", L"r001_window_sec", cfg->rules.r001_window_sec, w_ini);
    if (r001_win > 0) {
        cfg->rules.r001_window_sec = r001_win;
    }
}

static void register_tray_icon(AppContext *app) {
    if (app == NULL || app->hwnd_main == NULL) {
        return;
    }

    memset(&app->nid, 0, sizeof(app->nid));
    app->nid.cbSize = sizeof(app->nid);
    app->nid.hWnd = app->hwnd_main;
    app->nid.uID = 1;
    app->nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    app->nid.uCallbackMessage = WM_TRAYICON;
    app->nid.hIcon = LoadIconW(NULL, IDI_SHIELD);
    wcsncpy(app->nid.szTip, L"LogCorr 監視エージェント",
            _countof(app->nid.szTip) - 1);
    app->nid.szTip[_countof(app->nid.szTip) - 1] = L'\0';
    Shell_NotifyIconW(NIM_ADD, &app->nid);
}

static void post_alert_to_ui(AppContext *app, const AlertRecord *al) {
    if (app == NULL || al == NULL || app->hwnd_main == NULL) {
        return;
    }

    GuiAlertMsg *msg = (GuiAlertMsg *)calloc(1U, sizeof(GuiAlertMsg));
    if (msg == NULL) {
        return;
    }

    msg->detected_at_utc = al->detected_at_utc;
    str_safe_copy(msg->severity, sizeof(msg->severity), severity_label(al->severity));
    str_safe_copy(msg->rule_id, sizeof(msg->rule_id), al->rule_id);
    str_safe_copy(msg->summary, sizeof(msg->summary), al->correlation_summary);

    if (!PostMessageW(app->hwnd_main, WM_GUI_ALERT, 0, (LPARAM)msg)) {
        free(msg);
    }
}

static void process_normalized_event(AppContext *app, const NormalizedEvent *ev) {
    if (app == NULL || ev == NULL) {
        return;
    }
    if (suppressor_is_event_whitelisted(&app->cfg, ev)) {
        return;
    }

    AlertRecord alerts[MAX_EVAL_ALERTS];
    size_t n = rules_evaluate(app->store, &app->cfg, ev, &app->alert_seq, alerts);
    for (size_t i = 0; i < n; ++i) {
        if (suppressor_check_and_update(app->sup, &app->cfg, &alerts[i]) == STATUS_OK) {
            reporter_write_alert(app->reporter, &alerts[i], false);
            post_alert_to_ui(app, &alerts[i]);
        }
    }
}

static void on_ingest_record(const RawLogRecord *raw_opt,
                             const NormalizedEvent *prebuilt_ev_opt,
                             void *user_ctx) {
    IngestBridgeCtx *bctx = (IngestBridgeCtx *)user_ctx;
    if (bctx == NULL || bctx->app == NULL) {
        return;
    }
    AppContext *app = bctx->app;

    NormalizedEvent nev;
    memset(&nev, 0, sizeof(nev));
    uint64_t next_id = app->event_seq + 1U;

    if (prebuilt_ev_opt != NULL) {
        nev = *prebuilt_ev_opt;
        if (normalizer_finalize_event(&app->cfg, next_id, &nev) == STATUS_OK) {
            app->event_seq = next_id;
            process_normalized_event(app, &nev);
        }
    } else if (raw_opt != NULL) {
        if (normalizer_process_raw(raw_opt, &app->cfg, next_id, &nev) == STATUS_OK) {
            app->event_seq = next_id;
            process_normalized_event(app, &nev);
        }
    }
}

static void init_collectors(AppContext *app) {
    if (!str_is_empty(app->cfg.web_log_path)) {
        app->web_tailer = file_tailer_create(app->cfg.web_log_path, SRC_WEB_ACCESS, true);
    }
    if (!str_is_empty(app->cfg.cloud_log_path)) {
        app->cloud_tailer = file_tailer_create(app->cfg.cloud_log_path, SRC_CLOUD_API, true);
    }
    if (app->cfg.enable_win_evtx) {
        const char *ch = !str_is_empty(app->cfg.win_evtx_channel)
                             ? app->cfg.win_evtx_channel
                             : "Security";
        app->evtx_collector = win_evtx_create(ch, NULL, true);
    }
}

static void destroy_collectors(AppContext *app) {
    if (app->web_tailer != NULL) {
        file_tailer_destroy(app->web_tailer);
        app->web_tailer = NULL;
    }
    if (app->cloud_tailer != NULL) {
        file_tailer_destroy(app->cloud_tailer);
        app->cloud_tailer = NULL;
    }
    if (app->evtx_collector != NULL) {
        win_evtx_destroy(app->evtx_collector);
        app->evtx_collector = NULL;
    }
}

static void apply_updated_config(AppContext *app, const EngineConfig *new_cfg) {
    if (app == NULL || new_cfg == NULL) {
        return;
    }

    EnterCriticalSection(&app->cs);
    destroy_collectors(app);
    if (app->reporter != NULL) {
        reporter_destroy(app->reporter);
        app->reporter = NULL;
    }

    app->cfg = *new_cfg;
    app->reporter = reporter_create(&app->cfg);
    init_collectors(app);
    LeaveCriticalSection(&app->cs);
}

static unsigned __stdcall engine_worker_thread(void *arg) {
    AppContext *app = (AppContext *)arg;
    IngestBridgeCtx bctx;
    bctx.app = app;

    clock_set_mode(RUN_MODE_LIVE);

    EnterCriticalSection(&app->cs);
    init_collectors(app);
    LeaveCriticalSection(&app->cs);

    while (InterlockedCompareExchange(&app->running, 1, 1) == 1) {
        uint32_t sleep_ms = 250U;
        if (InterlockedCompareExchange(&app->paused, 1, 1) == 0) {
            EnterCriticalSection(&app->cs);
            sleep_ms = (app->cfg.poll_interval_ms > 0) ? app->cfg.poll_interval_ms : 250U;
            size_t read_cnt = 0;

            if (app->web_tailer != NULL) {
                file_tailer_poll(app->web_tailer, INGEST_BATCH_MAX,
                                 on_ingest_record, &bctx, &read_cnt);
            }
            if (app->cloud_tailer != NULL) {
                file_tailer_poll(app->cloud_tailer, INGEST_BATCH_MAX,
                                 on_ingest_record, &bctx, &read_cnt);
            }
            if (app->evtx_collector != NULL) {
                win_evtx_poll(app->evtx_collector, &app->cfg, INGEST_BATCH_MAX,
                              on_ingest_record, &bctx, &read_cnt);
            }

            int64_t now_utc = clock_now_utc();
            state_store_maybe_gc(app->store, now_utc, &app->cfg.rules);
            LeaveCriticalSection(&app->cs);
        }
        Sleep(sleep_ms);
    }

    EnterCriticalSection(&app->cs);
    destroy_collectors(app);
    LeaveCriticalSection(&app->cs);
    return 0;
}

static void read_edit_utf8(HWND h_edit, char *dst, size_t dst_size) {
    wchar_t wbuf[MAX_PATH_LEN] = {0};
    char u8buf[MAX_PATH_LEN] = {0};
    GetWindowTextW(h_edit, wbuf, _countof(wbuf));
    if (wide_to_utf8(wbuf, u8buf, sizeof(u8buf))) {
        str_trim_whitespace(u8buf);
        str_safe_copy(dst, dst_size, u8buf);
    }
}

static int read_edit_int(HWND h_edit, int fallback_val) {
    wchar_t wbuf[32] = {0};
    GetWindowTextW(h_edit, wbuf, _countof(wbuf));
    if (wbuf[0] == L'\0') {
        return fallback_val;
    }
    return _wtoi(wbuf);
}

static LRESULT CALLBACK settings_dlg_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    SettingsDlgState *st = (SettingsDlgState *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
        case WM_CREATE: {
            CREATESTRUCTW *cs = (CREATESTRUCTW *)lparam;
            st = (SettingsDlgState *)cs->lpCreateParams;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)st);

            HFONT h_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
            HINSTANCE h_inst = cs->hInstance;

            const wchar_t *labels[] = {
                L"Web ログパス:",
                L"Cloud ログパス:",
                L"EVTX チャネル:",
                L"TZ オフセット(分):",
                L"R001 失敗しきい値:",
                L"R001 検知窓(秒):"
            };
            int y_pos[] = { 16, 48, 112, 144, 176, 208 };

            for (int i = 0; i < 6; ++i) {
                HWND h_lbl = CreateWindowExW(
                    0, L"STATIC", labels[i],
                    WS_CHILD | WS_VISIBLE,
                    14, y_pos[i] + 3, 145, 20,
                    hwnd, NULL, h_inst, NULL);
                SendMessageW(h_lbl, WM_SETFONT, (WPARAM)h_font, TRUE);
            }

            wchar_t w_tmp[MAX_PATH_LEN] = {0};
            wchar_t w_num[32] = {0};

            utf8_to_wide(st->draft_cfg.web_log_path, w_tmp, _countof(w_tmp));
            st->h_web = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_tmp,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 16, 330, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_WEB_PATH, h_inst, NULL);
            SendMessageW(st->h_web, WM_SETFONT, (WPARAM)h_font, TRUE);

            utf8_to_wide(st->draft_cfg.cloud_log_path, w_tmp, _countof(w_tmp));
            st->h_cloud = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_tmp,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 48, 330, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_CLOUD_PATH, h_inst, NULL);
            SendMessageW(st->h_cloud, WM_SETFONT, (WPARAM)h_font, TRUE);

            st->h_evtx_chk = CreateWindowExW(
                0, L"BUTTON", L"Windows イベントログ監視を有効にする",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                165, 80, 330, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_EVTX_CHK, h_inst, NULL);
            SendMessageW(st->h_evtx_chk, WM_SETFONT, (WPARAM)h_font, TRUE);
            SendMessageW(st->h_evtx_chk, BM_SETCHECK,
                         st->draft_cfg.enable_win_evtx ? BST_CHECKED : BST_UNCHECKED, 0);

            utf8_to_wide(st->draft_cfg.win_evtx_channel, w_tmp, _countof(w_tmp));
            st->h_evtx_chan = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_tmp,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 112, 180, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_EVTX_CHAN, h_inst, NULL);
            SendMessageW(st->h_evtx_chan, WM_SETFONT, (WPARAM)h_font, TRUE);

            _snwprintf(w_num, _countof(w_num), L"%d", st->draft_cfg.tz_offset_minutes);
            st->h_tz = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_num,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 144, 100, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_TZ_MIN, h_inst, NULL);
            SendMessageW(st->h_tz, WM_SETFONT, (WPARAM)h_font, TRUE);

            _snwprintf(w_num, _countof(w_num), L"%d", st->draft_cfg.rules.r001_fail_threshold);
            st->h_r001_th = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_num,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 176, 100, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_R001_THRESH, h_inst, NULL);
            SendMessageW(st->h_r001_th, WM_SETFONT, (WPARAM)h_font, TRUE);

            _snwprintf(w_num, _countof(w_num), L"%d", st->draft_cfg.rules.r001_window_sec);
            st->h_r001_win = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", w_num,
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                165, 208, 100, 22,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_R001_WIN, h_inst, NULL);
            SendMessageW(st->h_r001_win, WM_SETFONT, (WPARAM)h_font, TRUE);

            HWND h_save = CreateWindowExW(
                0, L"BUTTON", L"保存して反映",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                295, 250, 100, 28,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_SAVE_BTN, h_inst, NULL);
            SendMessageW(h_save, WM_SETFONT, (WPARAM)h_font, TRUE);

            HWND h_cancel = CreateWindowExW(
                0, L"BUTTON", L"キャンセル",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                405, 250, 90, 28,
                hwnd, (HMENU)(INT_PTR)IDC_CFG_CANCEL_BTN, h_inst, NULL);
            SendMessageW(h_cancel, WM_SETFONT, (WPARAM)h_font, TRUE);

            return 0;
        }

        case WM_COMMAND: {
            if (st == NULL) {
                break;
            }
            WORD id = LOWORD(wparam);
            if (id == IDC_CFG_SAVE_BTN) {
                read_edit_utf8(st->h_web, st->draft_cfg.web_log_path,
                               sizeof(st->draft_cfg.web_log_path));
                read_edit_utf8(st->h_cloud, st->draft_cfg.cloud_log_path,
                               sizeof(st->draft_cfg.cloud_log_path));
                st->draft_cfg.enable_win_evtx =
                    (SendMessageW(st->h_evtx_chk, BM_GETCHECK, 0, 0) == BST_CHECKED);

                char chan_tmp[sizeof(st->draft_cfg.win_evtx_channel)] = {0};
                read_edit_utf8(st->h_evtx_chan, chan_tmp, sizeof(chan_tmp));
                str_safe_copy(st->draft_cfg.win_evtx_channel,
                              sizeof(st->draft_cfg.win_evtx_channel),
                              !str_is_empty(chan_tmp) ? chan_tmp : "Security");

                st->draft_cfg.tz_offset_minutes =
                    read_edit_int(st->h_tz, st->draft_cfg.tz_offset_minutes);

                int th = read_edit_int(st->h_r001_th, st->draft_cfg.rules.r001_fail_threshold);
                if (th > 0) {
                    st->draft_cfg.rules.r001_fail_threshold = th;
                }

                int win = read_edit_int(st->h_r001_win, st->draft_cfg.rules.r001_window_sec);
                if (win > 0) {
                    st->draft_cfg.rules.r001_window_sec = win;
                }

                st->saved = true;
                DestroyWindow(hwnd);
                return 0;
            } else if (id == IDC_CFG_CANCEL_BTN) {
                st->saved = false;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }

        case WM_CLOSE:
            if (st != NULL) {
                st->saved = false;
            }
            DestroyWindow(hwnd);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static void open_settings_dialog(AppContext *app) {
    if (app == NULL || app->hwnd_main == NULL) {
        return;
    }

    SettingsDlgState st;
    memset(&st, 0, sizeof(st));
    st.app = app;

    EnterCriticalSection(&app->cs);
    st.draft_cfg = app->cfg;
    LeaveCriticalSection(&app->cs);

    static bool dlg_class_registered = false;
    HINSTANCE h_inst = GetModuleHandleW(NULL);
    const wchar_t *cls_name = L"LogCorrSettingsDlgClass";

    if (!dlg_class_registered) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = settings_dlg_proc;
        wc.hInstance = h_inst;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        wc.lpszClassName = cls_name;
        if (!RegisterClassExW(&wc)) {
            return;
        }
        dlg_class_registered = true;
    }

    EnableWindow(app->hwnd_main, FALSE);

    HWND h_dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME | WS_EX_TOPMOST,
        cls_name,
        L"LogCorr 設定",
        WS_POPUP | WS_CAPTION | WS_SYSMENU,
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 325,
        app->hwnd_main, NULL, h_inst, &st);

    if (h_dlg != NULL) {
        ShowWindow(h_dlg, SW_SHOW);
        UpdateWindow(h_dlg);

        MSG dmsg;
        while (IsWindow(h_dlg) && GetMessageW(&dmsg, NULL, 0, 0) > 0) {
            if (!IsDialogMessageW(h_dlg, &dmsg)) {
                TranslateMessage(&dmsg);
                DispatchMessageW(&dmsg);
            }
        }
    }

    EnableWindow(app->hwnd_main, TRUE);
    SetForegroundWindow(app->hwnd_main);

    if (st.saved) {
        if (!str_is_empty(app->ini_path)) {
            save_config_ini(app->ini_path, &st.draft_cfg);
        }
        apply_updated_config(app, &st.draft_cfg);
    }
}

static void open_path_with_shell(const char *path_utf8, const wchar_t *fallback_verb) {
    if (str_is_empty(path_utf8)) {
        return;
    }
    wchar_t wpath[MAX_PATH_LEN + 32] = {0};
    if (!utf8_to_wide(path_utf8, wpath, _countof(wpath))) {
        return;
    }
    ShellExecuteW(g_app.hwnd_main, fallback_verb, wpath, NULL, NULL, SW_SHOWNORMAL);
}

static void add_alert_row_to_listview(AppContext *app, const GuiAlertMsg *msg) {
    if (app == NULL || app->hwnd_list == NULL || msg == NULL) {
        return;
    }

    HWND hwnd_list = app->hwnd_list;
    int cur_count = (int)SendMessageW(hwnd_list, LVM_GETITEMCOUNT, 0, 0);
    while (cur_count >= MAX_GUI_LIST_ROWS) {
        SendMessageW(hwnd_list, LVM_DELETEITEM, (WPARAM)(cur_count - 1), 0);
        cur_count--;
    }

    int tz_min = 0;
    EnterCriticalSection(&app->cs);
    tz_min = app->cfg.tz_offset_minutes;
    LeaveCriticalSection(&app->cs);

    wchar_t w_ts[64] = {0};
    wchar_t w_sev[32] = {0};
    wchar_t w_rule[64] = {0};
    wchar_t w_sum[512] = {0};

    format_local_datetime(msg->detected_at_utc, tz_min, w_ts, _countof(w_ts));
    utf8_to_wide(msg->severity, w_sev, _countof(w_sev));
    utf8_to_wide(msg->rule_id, w_rule, _countof(w_rule));
    utf8_to_wide(msg->summary, w_sum, _countof(w_sum));

    LVITEMW item;
    memset(&item, 0, sizeof(item));
    item.mask = LVIF_TEXT;
    item.iItem = 0;
    item.pszText = w_ts;
    int idx = (int)SendMessageW(hwnd_list, LVM_INSERTITEMW, 0, (LPARAM)&item);
    if (idx >= 0) {
        LVITEMW sub;
        memset(&sub, 0, sizeof(sub));
        sub.iItem = idx;

        sub.iSubItem = 1;
        sub.pszText = w_sev;
        SendMessageW(hwnd_list, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);

        sub.iSubItem = 2;
        sub.pszText = w_rule;
        SendMessageW(hwnd_list, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);

        sub.iSubItem = 3;
        sub.pszText = w_sum;
        SendMessageW(hwnd_list, LVM_SETITEMTEXTW, (WPARAM)idx, (LPARAM)&sub);
    }
}

static void show_balloon_notification(AppContext *app, const GuiAlertMsg *msg) {
    if (app == NULL || msg == NULL) {
        return;
    }

    wchar_t w_title[128] = {0};
    wchar_t w_body[256] = {0};
    char title_mb[96];
    snprintf(title_mb, sizeof(title_mb), "[%s] %s", msg->severity, msg->rule_id);

    utf8_to_wide(title_mb, w_title, _countof(w_title));
    utf8_to_wide(msg->summary, w_body, _countof(w_body));

    app->nid.uFlags |= NIF_INFO;
    wcsncpy(app->nid.szInfoTitle, w_title, _countof(app->nid.szInfoTitle) - 1);
    app->nid.szInfoTitle[_countof(app->nid.szInfoTitle) - 1] = L'\0';
    wcsncpy(app->nid.szInfo, w_body, _countof(app->nid.szInfo) - 1);
    app->nid.szInfo[_countof(app->nid.szInfo) - 1] = L'\0';
    app->nid.dwInfoFlags = NIIF_WARNING;
    Shell_NotifyIconW(NIM_MODIFY, &app->nid);

    app->nid.uFlags &= ~NIF_INFO;
    app->nid.szInfoTitle[0] = L'\0';
    app->nid.szInfo[0] = L'\0';
}

static void init_listview_columns(HWND hwnd_list) {
    LVCOLUMNW col;
    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;

    col.iSubItem = 0;
    col.pszText = L"検知日時 (ローカル)";
    col.cx = 205;
    SendMessageW(hwnd_list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);

    col.iSubItem = 1;
    col.pszText = L"重大度";
    col.cx = 85;
    SendMessageW(hwnd_list, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

    col.iSubItem = 2;
    col.pszText = L"ルール";
    col.cx = 75;
    SendMessageW(hwnd_list, LVM_INSERTCOLUMNW, 2, (LPARAM)&col);

    col.iSubItem = 3;
    col.pszText = L"検知概要";
    col.cx = 435;
    SendMessageW(hwnd_list, LVM_INSERTCOLUMNW, 3, (LPARAM)&col);
}

static void show_tray_menu(HWND hwnd) {
    POINT pt;
    GetCursorPos(&pt);

    HMENU h_menu = CreatePopupMenu();
    if (h_menu == NULL) {
        return;
    }

    bool is_paused = (InterlockedCompareExchange(&g_app.paused, 1, 1) == 1);
    AppendMenuW(h_menu, MF_STRING, ID_TRAY_OPEN, L"アラートビューアを開く");
    AppendMenuW(h_menu, MF_STRING, ID_TRAY_SETTINGS, L"設定...");
    AppendMenuW(h_menu, MF_STRING, ID_TRAY_TOGGLE,
                is_paused ? L"監視を再開する" : L"監視を一時停止する");
    AppendMenuW(h_menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(h_menu, MF_STRING, ID_TRAY_EXIT, L"終了");

    SetForegroundWindow(hwnd);
    TrackPopupMenu(h_menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                   pt.x, pt.y, 0, hwnd, NULL);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(h_menu);
}

static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    if (g_app.msg_taskbar_created != 0 && msg == g_app.msg_taskbar_created) {
        register_tray_icon(&g_app);
        return 0;
    }

    switch (msg) {
        case WM_CREATE: {
            INITCOMMONCONTROLSEX icc;
            memset(&icc, 0, sizeof(icc));
            icc.dwSize = sizeof(icc);
            icc.dwICC = ICC_LISTVIEW_CLASSES;
            InitCommonControlsEx(&icc);

            HINSTANCE h_inst = GetModuleHandleW(NULL);
            HFONT h_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

            g_app.btn_settings = CreateWindowExW(
                0, L"BUTTON", L"設定...",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                8, 6, 85, 26,
                hwnd, (HMENU)(INT_PTR)IDC_BTN_SETTINGS, h_inst, NULL);
            SendMessageW(g_app.btn_settings, WM_SETFONT, (WPARAM)h_font, TRUE);

            g_app.btn_open_jsonl = CreateWindowExW(
                0, L"BUTTON", L"alerts.jsonl を開く",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                100, 6, 130, 26,
                hwnd, (HMENU)(INT_PTR)IDC_BTN_OPEN_JSONL, h_inst, NULL);
            SendMessageW(g_app.btn_open_jsonl, WM_SETFONT, (WPARAM)h_font, TRUE);

            g_app.btn_open_dir = CreateWindowExW(
                0, L"BUTTON", L"データフォルダを開く",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                237, 6, 140, 26,
                hwnd, (HMENU)(INT_PTR)IDC_BTN_OPEN_DIR, h_inst, NULL);
            SendMessageW(g_app.btn_open_dir, WM_SETFONT, (WPARAM)h_font, TRUE);

            g_app.btn_clear = CreateWindowExW(
                0, L"BUTTON", L"一覧クリア",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                384, 6, 90, 26,
                hwnd, (HMENU)(INT_PTR)IDC_BTN_CLEAR_LIST, h_inst, NULL);
            SendMessageW(g_app.btn_clear, WM_SETFONT, (WPARAM)h_font, TRUE);

            RECT rc;
            GetClientRect(hwnd, &rc);
            int list_h = (rc.bottom > TOOLBAR_HEIGHT) ? (rc.bottom - TOOLBAR_HEIGHT) : 0;

            g_app.hwnd_list = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_LISTVIEWW,
                L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL,
                0, TOOLBAR_HEIGHT, rc.right, list_h,
                hwnd,
                (HMENU)(INT_PTR)IDC_ALERT_LIST,
                h_inst,
                NULL);

            SendMessageW(g_app.hwnd_list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                         LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            init_listview_columns(g_app.hwnd_list);

            g_app.hwnd_main = hwnd;
            register_tray_icon(&g_app);
            return 0;
        }

        case WM_SIZE: {
            if (g_app.hwnd_list != NULL && wparam != SIZE_MINIMIZED) {
                int w = LOWORD(lparam);
                int h = HIWORD(lparam);
                int list_h = (h > TOOLBAR_HEIGHT) ? (h - TOOLBAR_HEIGHT) : 0;
                MoveWindow(g_app.hwnd_list, 0, TOOLBAR_HEIGHT, w, list_h, TRUE);
            }
            return 0;
        }

        case WM_TRAYICON: {
            if (lparam == WM_LBUTTONDBLCLK) {
                ShowWindow(hwnd, SW_SHOW);
                SetForegroundWindow(hwnd);
            } else if (lparam == WM_RBUTTONUP) {
                show_tray_menu(hwnd);
            }
            return 0;
        }

        case WM_COMMAND: {
            switch (LOWORD(wparam)) {
                case ID_TRAY_OPEN:
                    ShowWindow(hwnd, SW_SHOW);
                    SetForegroundWindow(hwnd);
                    break;
                case ID_TRAY_SETTINGS:
                case IDC_BTN_SETTINGS:
                    open_settings_dialog(&g_app);
                    break;
                case IDC_BTN_OPEN_JSONL: {
                    char out_path[MAX_PATH_LEN] = {0};
                    EnterCriticalSection(&g_app.cs);
                    str_safe_copy(out_path, sizeof(out_path), g_app.cfg.alert_output_path);
                    LeaveCriticalSection(&g_app.cs);
                    open_path_with_shell(out_path, L"open");
                    break;
                }
                case IDC_BTN_OPEN_DIR:
                    open_path_with_shell(g_app.app_dir, L"explore");
                    break;
                case IDC_BTN_CLEAR_LIST:
                    if (g_app.hwnd_list != NULL) {
                        SendMessageW(g_app.hwnd_list, LVM_DELETEALLITEMS, 0, 0);
                    }
                    break;
                case ID_TRAY_TOGGLE: {
                    LONG cur = InterlockedCompareExchange(&g_app.paused, 1, 1);
                    InterlockedExchange(&g_app.paused, cur ? 0 : 1);
                    break;
                }
                case ID_TRAY_EXIT:
                    InterlockedExchange(&g_app.running, 0);
                    DestroyWindow(hwnd);
                    break;
            }
            return 0;
        }

        case WM_GUI_ALERT: {
            GuiAlertMsg *amsg = (GuiAlertMsg *)lparam;
            if (amsg != NULL) {
                add_alert_row_to_listview(&g_app, amsg);
                show_balloon_notification(&g_app, amsg);
                free(amsg);
            }
            return 0;
        }

        case WM_CLOSE:
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_DESTROY:
            Shell_NotifyIconW(NIM_DELETE, &g_app.nid);
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

int WINAPI wWinMain(HINSTANCE h_inst, HINSTANCE h_prev, PWSTR cmd_line, int show_cmd) {
    (void)h_prev;
    (void)cmd_line;
    (void)show_cmd;

    HANDLE h_mutex = CreateMutexA(NULL, TRUE, "Local\\LogCorrNativeAppMutex");
    if (h_mutex == NULL || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (h_mutex != NULL) {
            CloseHandle(h_mutex);
        }
        return 0;
    }

    memset(&g_app, 0, sizeof(g_app));
    g_app.msg_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    InitializeCriticalSection(&g_app.cs);
    InterlockedExchange(&g_app.running, 1);
    InterlockedExchange(&g_app.paused, 0);

    config_set_defaults(&g_app.cfg);
    g_app.cfg.tz_offset_minutes = 540; /* JST +09:00 */

    char alert_path[MAX_PATH_LEN + 32] = {0};
    if (prepare_local_appdata_dir(g_app.app_dir, sizeof(g_app.app_dir))) {
        snprintf(alert_path, sizeof(alert_path), "%s\\alerts.jsonl", g_app.app_dir);
        str_safe_copy(g_app.cfg.alert_output_path, sizeof(g_app.cfg.alert_output_path),
                      alert_path);

        snprintf(g_app.ini_path, sizeof(g_app.ini_path), "%s\\config.ini", g_app.app_dir);
        load_or_create_config_ini(g_app.ini_path, &g_app.cfg);
    }

    g_app.store    = state_store_create(256U);
    g_app.sup      = suppressor_create(256U);
    g_app.reporter = reporter_create(&g_app.cfg);
    if (g_app.store == NULL || g_app.sup == NULL || g_app.reporter == NULL) {
        DeleteCriticalSection(&g_app.cs);
        CloseHandle(h_mutex);
        return 1;
    }

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = main_wnd_proc;
    wc.hInstance = h_inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"LogCorrTrayViewerClass";

    if (!RegisterClassExW(&wc)) {
        reporter_destroy(g_app.reporter);
        suppressor_destroy(g_app.sup);
        state_store_destroy(g_app.store);
        DeleteCriticalSection(&g_app.cs);
        CloseHandle(h_mutex);
        return 1;
    }

    g_app.hwnd_main = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"LogCorr アラートビューア",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 840, 500,
        NULL, NULL, h_inst, NULL);

    g_app.h_thread = (HANDLE)_beginthreadex(
        NULL, 0, engine_worker_thread, &g_app, 0, NULL);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    InterlockedExchange(&g_app.running, 0);
    if (g_app.h_thread != NULL) {
        WaitForSingleObject(g_app.h_thread, 5000);
        CloseHandle(g_app.h_thread);
    }

    reporter_destroy(g_app.reporter);
    suppressor_destroy(g_app.sup);
    state_store_destroy(g_app.store);
    DeleteCriticalSection(&g_app.cs);
    CloseHandle(h_mutex);

    return (int)msg.wParam;
}