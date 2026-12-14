#ifndef LOGCORR_EVENT_H
#define LOGCORR_EVENT_H

#include "common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SRC_UNKNOWN = 0,
    SRC_WIN_AUTH,
    SRC_WEB_ACCESS,
    SRC_CLOUD_API
} LogSourceType;

typedef enum {
    ACT_UNKNOWN = 0,
    ACT_LOGIN_SUCCESS,
    ACT_LOGIN_FAILURE,
    ACT_PRIV_ASSIGNED,
    ACT_HTTP_REQUEST,
    ACT_API_CALL
} EventAction;

typedef enum {
    SEV_LOW = 0,
    SEV_MEDIUM,
    SEV_HIGH,
    SEV_CRITICAL
} AlertSeverity;

typedef enum {
    RUN_MODE_LIVE = 0,
    RUN_MODE_REPLAY
} RunMode;

typedef struct {
    LogSourceType source;
    int64_t       ingested_utc;
    int64_t       hint_timestamp_utc;
    uint64_t      record_id;
    bool          is_final_eof_line;
    size_t        raw_len;
    char          raw_text[TAIL_READ_BUF_SIZE];
} RawLogRecord;

typedef struct {
    uint64_t      event_id;
    int64_t       timestamp_utc;
    LogSourceType source;
    EventAction   action;
    char          user[MAX_USER_LEN];
    bool          has_user;
    char          src_ip[MAX_IP_STR_LEN];
    bool          has_src_ip;
    bool          is_ipv6;
    char          target_resource[MAX_RESOURCE_LEN];
    int           status_code;
    bool          is_high_value;
    char          raw_excerpt[MAX_EXCERPT_LEN];
} NormalizedEvent;

typedef struct {
    int64_t       timestamp_utc;
    LogSourceType source;
    EventAction   action;
    int           status_code;
    char          detail[MAX_RESOURCE_LEN];
} EvidenceItem;

typedef struct {
    char          alert_id[MAX_ALERT_ID_LEN];
    int64_t       detected_at_utc;
    char          rule_id[MAX_RULE_ID_LEN];
    char          rule_name[MAX_RESOURCE_LEN];
    AlertSeverity severity;
    char          src_ip[MAX_IP_STR_LEN];
    bool          has_src_ip;
    char          user[MAX_USER_LEN];
    bool          has_user;
    char          entity_key[MAX_ENTITY_KEY_LEN];
    char          correlation_summary[MAX_EXCERPT_LEN];
    EvidenceItem  evidence[MAX_EVIDENCE_ITEMS];
    size_t        evidence_count;
    uint32_t      suppressed_duplicates;
    int           risk_delta;
} AlertRecord;

const char *source_type_str(LogSourceType source);
const char *event_action_str(EventAction action);
const char *alert_severity_str(AlertSeverity severity);

#ifdef __cplusplus
}
#endif

#endif /* LOGCORR_EVENT_H */