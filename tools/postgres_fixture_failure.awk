# Closed counts only. Fixture statements and any embedded values stay in the runner.
/server process .* was terminated by signal 9/ { signal9++ }
/all server processes terminated; reinitializing/ { reinitialize++ }
/database system is in recovery mode|database system was interrupted/ { recovery++ }
/could not (resize|create) shared memory segment.*No space left on device/ { shared_memory++ }
/remaining connection slots are reserved|too many clients already/ { connection_limit++ }
/could not (write|extend).*No space left on device/ { disk_full++ }
END {
    printf "PostgreSQL fixture events: signal9=%d reinitialize=%d recovery=%d shared_memory=%d connection_limit=%d disk_full=%d\n", signal9, reinitialize, recovery, shared_memory, connection_limit, disk_full
}
