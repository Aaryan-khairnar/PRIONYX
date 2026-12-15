#pragma once

/* Collect incident-relevant log evidence (auth/system/audit/kernel logs,
 * login records, failed logins, shell history, log-tampering indicators);
 * print a summary and merge the "log_collector" block into output.json. */
/* JSON only (no terminal output). path == NULL/"" -> OUTPUT_PATH. 0 on success. */
int run_log_collector_json(const char *path);
