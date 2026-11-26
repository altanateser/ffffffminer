package com.ffffff.miner.core;

import com.ffffff.miner.config.SettingsSnapshot;
import com.ffffff.miner.task.TaskHandle;

import java.util.List;

/**
 * Everything a scan run needs.
 *
 * <p>The {@link SettingsSnapshot} is taken once when the scan is launched and never
 * re-read, so editing settings in the UI cannot change the behaviour of a run already in
 * flight. Upstream param-miner had the same property and it is easy to lose in a rewrite.
 *
 * @param descriptorId which scan this is
 * @param targets      what to scan; already expanded and de-duplicated
 * @param settings     immutable configuration for this run
 * @param handle       progress reporting and cancellation
 */
public record ScanRequest(String descriptorId,
                          List<ScanTarget> targets,
                          SettingsSnapshot settings,
                          TaskHandle handle) {

    public ScanRequest {
        targets = List.copyOf(targets);
    }

    public ScanTarget first() {
        return targets.get(0);
    }

    public int size() {
        return targets.size();
    }
}
