#pragma once

/* Analyse Linux capabilities (file capabilities + per-process sets) for
 * abusable delegation; print a summary and merge the "capability_scan"
 * block into output.json. */
/* JSON only (no terminal output). path == NULL/"" -> OUTPUT_PATH. 0 on success. */
int run_capability_scan_json(const char *path);
