#pragma once

/* Enumerate scheduled tasks (cron, anacron, at, systemd timers); print a
 * summary and merge the "cron_scan" block into output.json. */
void run_cron_scan(void);

/* JSON only (no terminal output). path == NULL/"" -> OUTPUT_PATH. 0 on success. */
int run_cron_scan_json(const char *path);