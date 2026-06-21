/*
 * Fully promiscuous 802.11 management-frame scanner for ESP32 (ESP-IDF 6.0.1)
 *
 * Captures EVERY management-frame subtype passively, classifies it by the
 * Frame Control field, and prints per-subtype counts plus a one-line decode
 * of each frame (subtype, channel, RSSI, addr1/addr2/BSSID, SSID when present).
 *
 * Passive receive only: it never transmits, associates, or injects.
 * Intended for authorized monitoring, RF debugging, and education.
 *
 * --- Throughput architecture ------------------------------------------------
 * The promiscuous RX callback runs in the WiFi driver's task context. Any heavy
 * work there (string formatting, ESP_LOGI, IE parsing) stalls the driver and
 * causes the radio to drop frames. So the callback does the bare minimum:
 *   1. validate type/subtype, bump the per-subtype counters,
 *   2. copy a compact fixed-size record (MAC header + a small slice of the body
 *      that is enough to hold an SSID IE) into a FreeRTOS queue,
 *   3. if the queue is full, drop the frame and bump a drop counter -- never
 *      block the driver.
 * A separate consumer task (pinned to a core) does all SSID parsing and
 * printing. This keeps the callback ~O(memcpy of <=128 bytes).
 */

#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_heap_caps.h"
#include "nvs_flash.h"

static const char *TAG = "mgmt-scan";

/* ---- Channel hopping configuration ---------------------------------------- */
/* 1..13 covers 2.4 GHz in most regions; trim to 1..11 for US (FCC). The ESP32
 * classic radio is 2.4 GHz only. For 5 GHz you need an ESP32-C5/C6-class part.
 *
 * Channels 1/6/11 are the non-overlapping channels where the vast majority of
 * real traffic lives, so the hop schedule visits them more often. A faster
 * dwell catches transient frames (deauth bursts, probe req/resp exchanges)
 * that a slow 300 ms dwell would miss. */
#define DWELL_MS         120      /* time spent listening on each hop slot */
#define STATS_PERIOD_MS  5000     /* how often to dump the running totals  */

/* Hop schedule. Region-safe: every entry is within 1..13. Trim the 12/13
 * entries (and keep 1/6/11 weighting) for US/FCC. The popular non-overlapping
 * channels appear multiple times so we spend more airtime where traffic is. */
static const uint8_t hop_plan[] = {
    1, 6, 11,        /* primary sweep, non-overlapping */
    2, 3, 4, 5,
    1, 6, 11,        /* revisit busy channels */
    7, 8, 9, 10,
    1, 6, 11,        /* revisit busy channels */
    12, 13,
};
#define HOP_PLAN_LEN (sizeof(hop_plan) / sizeof(hop_plan[0]))

/* ---- Producer/consumer queue tuning --------------------------------------- */
/* Each queued record is fixed size (~124 bytes). This board (stemmons-draftsman)
 * has 8 MB of octal PSRAM, so the capture queue lives there and is sized huge:
 * 8192 records ~= 1 MB of burst buffer, enough to ride out very large beacon/
 * probe storms without the producer ever dropping. If PSRAM is unavailable at
 * runtime we fall back to a small internal-RAM queue. */
#define QUEUE_DEPTH_PSRAM    8192     /* used when PSRAM is present (~1 MB)      */
#define QUEUE_DEPTH_INTERNAL 256      /* fallback if no PSRAM (~32 KB int. RAM) */
#define CAP_BODY_LEN     96       /* bytes of frame body we keep for IE parsing */

/* ---- Core affinity / priorities ------------------------------------------- */
/* WiFi driver + the RX callback run on PRO_CPU (core 0) by default. Pin the
 * consumer + housekeeping tasks to APP_CPU (core 1) so heavy printing never
 * competes with the WiFi task for core 0. */
#define CORE_APP         1
#define PRIO_CONSUMER    6
#define PRIO_HOPPER      4
#define PRIO_STATS       3

/* ---- 802.11 management subtypes (Frame Control subtype field, type=00) ---- */
enum {
    MGMT_ASSOC_REQ      = 0x0,
    MGMT_ASSOC_RESP     = 0x1,
    MGMT_REASSOC_REQ    = 0x2,
    MGMT_REASSOC_RESP   = 0x3,
    MGMT_PROBE_REQ      = 0x4,
    MGMT_PROBE_RESP     = 0x5,
    MGMT_TIMING_ADV     = 0x6,   /* a.k.a. Timing Advertisement */
    MGMT_RESERVED_7     = 0x7,
    MGMT_BEACON         = 0x8,
    MGMT_ATIM           = 0x9,
    MGMT_DISASSOC       = 0xA,
    MGMT_AUTH           = 0xB,
    MGMT_DEAUTH         = 0xC,
    MGMT_ACTION         = 0xD,
    MGMT_ACTION_NO_ACK  = 0xE,
    MGMT_RESERVED_F     = 0xF,
    MGMT_SUBTYPE_COUNT  = 16
};

static const char *subtype_name[MGMT_SUBTYPE_COUNT] = {
    "ASSOC_REQ",   "ASSOC_RESP",  "REASSOC_REQ", "REASSOC_RESP",
    "PROBE_REQ",   "PROBE_RESP",  "TIMING_ADV",  "RSVD_7",
    "BEACON",      "ATIM",        "DISASSOC",    "AUTH",
    "DEAUTH",      "ACTION",      "ACTION_NOACK","RSVD_F",
};

/* Running per-subtype counters (incremented in the RX callback). */
static volatile uint32_t subtype_count[MGMT_SUBTYPE_COUNT];
static volatile uint32_t total_mgmt;     /* frames classified in the callback */
static volatile uint32_t total_enqueued; /* frames handed to the consumer     */
static volatile uint32_t total_dropped;  /* frames lost because queue was full */

/* ---- 802.11 MAC header (management frames) -------------------------------- */
typedef struct __attribute__((packed)) {
    uint16_t frame_ctrl;   /* little-endian on the wire */
    uint16_t duration_id;
    uint8_t  addr1[6];     /* RA / destination          */
    uint8_t  addr2[6];     /* TA / source               */
    uint8_t  addr3[6];     /* BSSID                     */
    uint16_t seq_ctrl;
    uint8_t  body[];       /* frame body / IEs          */
} mgmt_hdr_t;

#define MGMT_HDR_LEN     24  /* sizeof a management MAC header w/o body */

#define FC_PROTOCOL(fc)  ((fc) & 0x0003)
#define FC_TYPE(fc)      (((fc) >> 2) & 0x0003)
#define FC_SUBTYPE(fc)   (((fc) >> 4) & 0x000F)
#define TYPE_MGMT        0x0

/* Compact record handed from the RX callback to the consumer task. Fixed size
 * so the queue can be statically sized and the callback only does one memcpy. */
typedef struct {
    int8_t   rssi;
    uint8_t  channel;
    uint8_t  subtype;
    uint8_t  body_len;                  /* valid bytes in body[] (<= CAP_BODY_LEN) */
    uint8_t  addr1[6];
    uint8_t  addr2[6];
    uint8_t  addr3[6];                  /* BSSID */
    uint8_t  body[CAP_BODY_LEN];        /* leading slice of the frame body  */
} cap_rec_t;

static QueueHandle_t cap_queue;
static UBaseType_t    cap_queue_depth;   /* actual depth chosen at init */

/* Pull the SSID IE (element id 0) out of a frame body when one is present.
 * Returns bytes written to out (0 if none / hidden). Runs in the consumer. */
static size_t extract_ssid(const uint8_t *body, int body_len,
                           int fixed_offset, char *out, size_t out_sz)
{
    int i = fixed_offset;
    while (i + 2 <= body_len) {
        uint8_t id  = body[i];
        uint8_t len = body[i + 1];
        if (i + 2 + len > body_len) break;
        if (id == 0) { /* SSID element */
            size_t n = len < (out_sz - 1) ? len : (out_sz - 1);
            memcpy(out, &body[i + 2], n);
            out[n] = '\0';
            return n;
        }
        i += 2 + len;
    }
    out[0] = '\0';
    return 0;
}

/* Beacon/ProbeResp have a 12-byte fixed field (timestamp+interval+caps)
 * before the IEs; ProbeReq starts IEs immediately. */
static int fixed_field_len(uint8_t subtype)
{
    switch (subtype) {
        case MGMT_BEACON:
        case MGMT_PROBE_RESP:
        case MGMT_ASSOC_RESP:
        case MGMT_REASSOC_RESP: return 12;
        case MGMT_ASSOC_REQ:    return 4;   /* caps + listen interval */
        case MGMT_REASSOC_REQ:  return 10;  /* caps + listen + current AP */
        case MGMT_PROBE_REQ:    return 0;
        default:                return -1;  /* no SSID expected */
    }
}

/* ---- Promiscuous RX callback (runs in WiFi driver context) ---------------- *
 * Keep this as short as possible. No printing, no IE walking -- just classify,
 * count, and enqueue a compact copy. Drop (and count) when the queue is full
 * instead of blocking the driver. */
static void promisc_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (type != WIFI_PKT_MGMT) return;   /* filter already limits this, belt + suspenders */

    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
    const mgmt_hdr_t *hdr = (const mgmt_hdr_t *)pkt->payload;

    uint16_t fc = hdr->frame_ctrl;       /* already host-order little-endian on ESP32 */
    if (FC_TYPE(fc) != TYPE_MGMT) return;

    uint8_t subtype = FC_SUBTYPE(fc);
    subtype_count[subtype]++;
    total_mgmt++;

    /* Build the compact record on the stack (it is fixed and small). */
    cap_rec_t rec;
    rec.rssi    = pkt->rx_ctrl.rssi;
    rec.channel = pkt->rx_ctrl.channel;
    rec.subtype = subtype;
    memcpy(rec.addr1, hdr->addr1, 6);
    memcpy(rec.addr2, hdr->addr2, 6);
    memcpy(rec.addr3, hdr->addr3, 6);

    /* Copy only the leading slice of the body -- enough for the SSID IE, which
     * (when present) sits at the very front of the IE list. sig_len includes
     * the 4-byte FCS on the ESP32 promiscuous path, but we only ever read up to
     * the SSID so a small over/under estimate here is harmless. */
    int body_len = pkt->rx_ctrl.sig_len - MGMT_HDR_LEN;
    if (body_len < 0) body_len = 0;
    if (body_len > CAP_BODY_LEN) body_len = CAP_BODY_LEN;
    rec.body_len = (uint8_t)body_len;
    if (body_len) memcpy(rec.body, hdr->body, body_len);

    /* Non-blocking enqueue. From a WiFi task (not an ISR) the plain
     * xQueueSend with zero timeout is correct and never blocks the driver. */
    if (xQueueSend(cap_queue, &rec, 0) == pdTRUE) {
        total_enqueued++;
    } else {
        total_dropped++;             /* consumer/UART can't keep up -- drop */
    }
}

/* ---- Consumer task: parse + print off the WiFi core ----------------------- */
static void consumer_task(void *arg)
{
    cap_rec_t rec;
    char ssid[33];

    for (;;) {
        if (xQueueReceive(cap_queue, &rec, portMAX_DELAY) != pdTRUE) continue;

        ssid[0] = '\0';
        int ff = fixed_field_len(rec.subtype);
        if (ff >= 0 && rec.body_len > ff) {
            extract_ssid(rec.body, rec.body_len, ff, ssid, sizeof(ssid));
        }

        printf("ch=%2u rssi=%4d %-12s "
               "a1=%02x:%02x:%02x:%02x:%02x:%02x "
               "a2=%02x:%02x:%02x:%02x:%02x:%02x "
               "bssid=%02x:%02x:%02x:%02x:%02x:%02x%s%s\n",
            rec.channel, rec.rssi, subtype_name[rec.subtype],
            rec.addr1[0],rec.addr1[1],rec.addr1[2],rec.addr1[3],rec.addr1[4],rec.addr1[5],
            rec.addr2[0],rec.addr2[1],rec.addr2[2],rec.addr2[3],rec.addr2[4],rec.addr2[5],
            rec.addr3[0],rec.addr3[1],rec.addr3[2],rec.addr3[3],rec.addr3[4],rec.addr3[5],
            ssid[0] ? " ssid=" : "", ssid);
    }
}

/* ---- Background tasks ----------------------------------------------------- */
static void channel_hopper(void *arg)
{
    size_t idx = 0;
    for (;;) {
        esp_err_t err = esp_wifi_set_channel(hop_plan[idx], WIFI_SECOND_CHAN_NONE);
        if (err != ESP_OK) {
            /* e.g. a channel outside the active region -- skip, don't abort. */
            ESP_LOGW(TAG, "set_channel %u failed: %s", hop_plan[idx], esp_err_to_name(err));
        }
        vTaskDelay(pdMS_TO_TICKS(DWELL_MS));
        if (++idx >= HOP_PLAN_LEN) idx = 0;
    }
}

static void stats_printer(void *arg)
{
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(STATS_PERIOD_MS));
        printf("\n===== management-frame totals (%" PRIu32 " classified, "
               "%" PRIu32 " printed, %" PRIu32 " dropped) =====\n",
               total_mgmt, total_enqueued, total_dropped);
        for (int i = 0; i < MGMT_SUBTYPE_COUNT; i++) {
            if (subtype_count[i]) {
                printf("  %-13s : %" PRIu32 "\n", subtype_name[i], subtype_count[i]);
            }
        }
        UBaseType_t free_slots = uxQueueSpacesAvailable(cap_queue);
        printf("  [queue free: %u / %u]\n", (unsigned)free_slots, (unsigned)cap_queue_depth);
        printf("==================================================\n\n");
    }
}

/* ---- WiFi bring-up in promiscuous/sniffer mode ---------------------------- */
static void wifi_sniffer_start(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    /* No netif/station is needed for pure sniffing. NULL mode keeps the
     * radio up without joining or beaconing. */
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    ESP_ERROR_CHECK(esp_wifi_start());

    /* Capture ALL management subtypes (and nothing else). */
    wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT,
    };
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filter));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(&promisc_rx_cb));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));

    ESP_ERROR_CHECK(esp_wifi_set_channel(hop_plan[0], WIFI_SECOND_CHAN_NONE));
    ESP_LOGI(TAG, "promiscuous mode active, sniffing all management subtypes");
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* Capture queue. Prefer a large PSRAM-backed static queue (this board has
     * 8 MB octal PSRAM). The storage buffer goes in PSRAM; the small StaticQueue_t
     * control block stays in internal RAM. The RX callback runs in WiFi *task*
     * context (not an ISR), so PSRAM-backed queue storage is safe to access.
     * If PSRAM isn't available, fall back to a smaller internal-RAM queue. */
    static StaticQueue_t cap_queue_ctrl;   /* internal RAM (BSS) */
    uint8_t *cap_storage = heap_caps_malloc(
        (size_t)QUEUE_DEPTH_PSRAM * sizeof(cap_rec_t), MALLOC_CAP_SPIRAM);
    if (cap_storage) {
        cap_queue_depth = QUEUE_DEPTH_PSRAM;
        cap_queue = xQueueCreateStatic(QUEUE_DEPTH_PSRAM, sizeof(cap_rec_t),
                                       cap_storage, &cap_queue_ctrl);
        ESP_LOGI(TAG, "capture queue in PSRAM: %u recs x %u B = %u KB",
                 (unsigned)QUEUE_DEPTH_PSRAM, (unsigned)sizeof(cap_rec_t),
                 (unsigned)((QUEUE_DEPTH_PSRAM * sizeof(cap_rec_t)) / 1024));
    } else {
        cap_queue_depth = QUEUE_DEPTH_INTERNAL;
        cap_queue = xQueueCreate(QUEUE_DEPTH_INTERNAL, sizeof(cap_rec_t));
        ESP_LOGW(TAG, "no PSRAM; capture queue in internal RAM: %u recs",
                 (unsigned)QUEUE_DEPTH_INTERNAL);
    }
    if (cap_queue == NULL) {
        ESP_LOGE(TAG, "failed to allocate capture queue");
        abort();
    }

    wifi_sniffer_start();

    /* Consumer first so it is draining before frames start flowing. Pinned to
     * the app core to keep printing off the WiFi (core 0) path. */
    xTaskCreatePinnedToCore(consumer_task,  "consumer", 4096, NULL, PRIO_CONSUMER, NULL, CORE_APP);
    xTaskCreatePinnedToCore(channel_hopper, "chan_hop", 2560, NULL, PRIO_HOPPER,   NULL, CORE_APP);
    xTaskCreatePinnedToCore(stats_printer,  "stats",    3072, NULL, PRIO_STATS,    NULL, CORE_APP);
}
