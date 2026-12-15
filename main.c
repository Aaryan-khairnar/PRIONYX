#include <stdio.h>
#include "modules/system_info.h"
#include "modules/env_scan.h"
#include "modules/file_perm_enum.h"
#include "modules/process_scan.h"
#include "modules/network_scan.h"
#include "modules/cron_scan.h"
#include "modules/capability_scan.h"
#include "modules/log_collector.h"

int main(void) {
    /* system_info1.c creates ../output.json from scratch (fopen "w"), so it
     * must run first; every other module merges its block into that file. */
    run_system_info_json(NULL);

    run_env_scan_json(NULL);

    run_file_perm_enum_json(NULL);

    run_process_scan_json(NULL);

    run_network_scan_json(NULL);

    run_cron_scan_json(NULL);

    run_capability_scan_json(NULL);

    run_log_collector_json(NULL);

    return 0;
}

/*
gcc -Wall -Wextra -O2 main.c modules/*.c -o prionyx
*/