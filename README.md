# ESP32-S3 Promiscuous 802.11 Management-Frame Scanner

High-throughput passive 802.11 sniffer for ESP-IDF **6.0.1**. Puts the radio in
promiscuous mode, filters for management frames only, hops channels, and
classifies **every management subtype** by the Frame Control field — beacons,
probe req/resp, (re)assoc req/resp, auth, deauth, disassoc, ATIM, action /
action-no-ack, and the timing-advertisement / reserved slots.

Receive-only: it never transmits, associates, or injects. Use it only on
networks you own or are authorized to monitor.

## Target hardware

Tuned for the **[jc3248-display-driver](https://github.com/GlomarGadaffi/jc3248-display-driver)**
board: ESP32-S3, 16 MB QIO flash, 8 MB octal PSRAM @ 80 MHz, native USB.

- 2.4 GHz only (the S3 radio has no 5 GHz). For 5 GHz management frames you'd
  need an ESP32-C5.
- Console is routed over the **native USB-Serial-JTAG** (GPIO19/20), so flashing
  and monitoring share the one USB-C cable. If your unit routes USB through a
  UART bridge instead, set `CONFIG_ESP_CONSOLE_UART_DEFAULT=y` in
  `sdkconfig.defaults`.
- Region: the hop plan visits channels 1–13. For US/FCC, drop the `12, 13`
  entries from `hop_plan[]` in `main/mgmt_scanner.c`.

Portable to other ESP32 variants — just `idf.py set-target <chip>` and, on parts
without PSRAM, the capture queue automatically falls back to internal RAM.

## Build, flash, monitor

Requires the ESP-IDF 6.0.1 toolchain (here installed at `C:\esp\v6.0.1\esp-idf`).
Source the environment first, then:

```powershell
. 'C:\esp\v6.0.1\esp-idf\export.ps1'
cd C:\Users\Glomar\esp32-mgmt-scanner
idf.py set-target esp32s3
idf.py build
idf.py -p COMx flash monitor      # swap COMx for your port
```

## Throughput architecture

The promiscuous RX callback runs in the WiFi driver's task context, so any heavy
work there stalls the radio and drops frames. The design splits producer from
consumer:

- **RX callback (producer):** validate type, bump per-subtype counters, copy a
  fixed ~124-byte record (MAC header + a 96-byte slice of the body, enough to
  hold the SSID IE) into a queue with a **zero-timeout** send. Full queue → drop
  and count, never block the driver.
- **Capture queue:** lives in **PSRAM**, sized to 8192 records (~1 MB) to absorb
  large beacon/probe bursts. Falls back to a 256-record internal-RAM queue if no
  PSRAM is present.
- **Consumer task:** does all SSID parsing and printing, **pinned to core 1**.
  The WiFi driver task is pinned to core 0, so RX and printing never share a core.

## What you'll see

Per-frame lines:

```
ch= 6 rssi= -47 BEACON       a1=ff:ff:ff:ff:ff:ff a2=.. bssid=.. ssid=MyNet
ch= 6 rssi= -61 PROBE_REQ    a1=ff:ff:ff:ff:ff:ff a2=.. bssid=ff:ff:ff:ff:ff:ff
```

Totals every 5 s, including capture-health counters:

```
===== management-frame totals (1423 classified, 1423 printed, 0 dropped) =====
  PROBE_REQ     : 612
  BEACON        : 740
  PROBE_RESP    : 58
  DEAUTH        : 13
  [queue free: 8190 / 8192]
==================================================
```

`dropped` and `queue free` tell you where any loss is: sustained drops with the
queue near-full means the consumer/console can't keep up (raise the monitor
baud, drop log level, or speed the consumer); drops with the queue *not* full
means the loss is in the WiFi driver itself (raise `CONFIG_ESP_WIFI_MGMT_SBUF_NUM`
and the RX buffer counts).

## Tuning knobs (top of `main/mgmt_scanner.c`)

| Macro                  | Meaning                                                  |
|------------------------|----------------------------------------------------------|
| `hop_plan[]`           | channel hop schedule (1/6/11 weighted; trim 12/13 for US)|
| `DWELL_MS`             | listen time per hop slot (lower = faster hop)            |
| `STATS_PERIOD_MS`      | totals print interval                                    |
| `QUEUE_DEPTH_PSRAM`    | capture queue depth when PSRAM is present                 |
| `QUEUE_DEPTH_INTERNAL` | fallback depth when no PSRAM                              |
| `CAP_BODY_LEN`         | bytes of frame body retained (raise to decode more IEs)  |

To lock to one channel, replace `hop_plan[]` with a single entry.

## How it classifies

The RX callback reads `frame_ctrl` and extracts the subtype with
`(fc >> 4) & 0xF`, indexing the 16-entry `subtype_name[]` table — so all 16
management subtypes are counted, including reserved/rarely-seen ones. SSID is
decoded from element ID 0 for the frame types that carry it.
