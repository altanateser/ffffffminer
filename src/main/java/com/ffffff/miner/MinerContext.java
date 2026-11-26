package com.ffffff.miner;

import burp.api.montoya.MontoyaApi;
import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.Capabilities;
import com.ffffff.miner.core.MinerPaths;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRegistry;
import com.ffffff.miner.js.AnalyzerRunner;
import com.ffffff.miner.js.JsSettings;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.js.deps.DependencyConfusionAnalyzer;
import com.ffffff.miner.js.deps.RegistryClient;
import com.ffffff.miner.js.domains.CloudUrlAnalyzer;
import com.ffffff.miner.js.domains.PublicSuffixList;
import com.ffffff.miner.js.domains.SubdomainsAnalyzer;
import com.ffffff.miner.js.endpoints.DiscoveredEndpointSink;
import com.ffffff.miner.js.endpoints.EndpointsAnalyzer;
import com.ffffff.miner.js.framework.FrameworkArtifactsAnalyzer;
import com.ffffff.miner.js.secrets.SecretsAnalyzer;
import com.ffffff.miner.js.sourcemap.SourceMapAnalyzer;
import com.ffffff.miner.js.sourcemap.SourceMapWriter;
import com.ffffff.miner.oast.OastService;
import com.ffffff.miner.param.AutoMineQueue;
import com.ffffff.miner.param.ParamGuessScan;
import com.ffffff.miner.param.cache.CacheDeceptionScan;
import com.ffffff.miner.param.cache.CachePoisonScan;
import com.ffffff.miner.param.graphql.GraphQlMiningScan;
import com.ffffff.miner.param.mutate.PrototypePollutionScan;
import com.ffffff.miner.param.ParamSettings;
import com.ffffff.miner.param.insertion.ParamType;
import com.ffffff.miner.param.wordlist.Wordlists;
import com.ffffff.miner.passive.PassiveEngine;
import com.ffffff.miner.passive.PassiveSettings;
import com.ffffff.miner.logging.LogLevel;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.menu.MinerContextMenuProvider;
import com.ffffff.miner.scan.ContentInventoryScan;
import com.ffffff.miner.store.FindingsRepository;
import com.ffffff.miner.store.FindingsStore;
import com.ffffff.miner.store.MessageStore;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.miner.ui.findings.FindingsPanel;
import com.ffffff.miner.ui.MinerTab;
import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.ui.SpideyTab;
import com.ffffff.miner.ui.log.LogPanel;
import com.ffffff.miner.ui.tasks.TasksPanel;
import com.ffffff.miner.ui.settings.SettingsPanelUi;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/**
 * Composition root. Owns every long-lived object and is the only thing engines receive.
 *
 * <p>Bootstrap order matters and is enforced by the sequence in {@link #bootstrap}:
 * logging first so later failures are reportable, then capability detection, then
 * storage, then settings, then the UI, then registrations, then the banner. Nothing that
 * can throw is allowed to abort the load - a partially working extension beats an
 * extension that never appears.
 */
public final class MinerContext {

    private final MontoyaApi api;
    private final Capabilities capabilities;
    private final Optional<MinerPaths> paths;
    private final MinerLog log;
    private final SettingsRegistry settings;
    private final CoreSettings coreSettings;
    private final FindingsStore findings;
    private final TaskManager taskManager;

    /**
     * Teardown for components wired after construction, run first on unload.
     *
     * <p>First, because they may still need the task pool and the store - spidEy's final
     * checklist save happens here, before either is closed.
     */
    private final java.util.List<Runnable> shutdownHooks = new java.util.concurrent.CopyOnWriteArrayList<>();
    private final ScanRegistry scans;
    private final PassiveEngine passive;
    private final OastService oast;
    private final AtomicBoolean shutdown = new AtomicBoolean(false);

    /** Cap on the request+response bytes retained per finding. */
    private static final int MAX_STORED_MESSAGE_BYTES = 512 * 1024;

    private MinerContext(MontoyaApi api, Capabilities capabilities, Optional<MinerPaths> paths,
                         MinerLog log, SettingsRegistry settings, CoreSettings coreSettings,
                         FindingsStore findings, TaskManager taskManager, ScanRegistry scans,
                         PassiveEngine passive, OastService oast) {
        this.api = api;
        this.capabilities = capabilities;
        this.paths = paths;
        this.log = log;
        this.settings = settings;
        this.coreSettings = coreSettings;
        this.findings = findings;
        this.taskManager = taskManager;
        this.scans = scans;
        this.passive = passive;
        this.oast = oast;
    }

    public static MinerContext bootstrap(MontoyaApi api) {
        // 1. Identify ourselves before anything can fail.
        api.extension().setName(Branding.NAME);

        // 2. Logging, so every later step has somewhere to complain to. The buffer is
        //    sized from settings, which do not exist yet, so start at the default and
        //    resize on the next load - growing a ring buffer mid-session would lose
        //    ordering guarantees for no real benefit.
        MinerLog log = new MinerLog(api.logging(), 20_000);
        MinerLog.Tagged core = log.tagged("core");

        // 3. Edition and capability detection.
        Capabilities capabilities = Capabilities.detect(api);

        // 4. Durable storage. On Community this is the only record that survives a
        //    restart, but failing to create it must not prevent the extension loading.
        Optional<MinerPaths> paths;
        try {
            paths = Optional.of(MinerPaths.create());
        } catch (IOException | RuntimeException e) {
            // Route through MinerLog so it also lands in the Log tab, not just Burp's
            // Errors tab where it is easy to miss.
            core.error("could not create the data directory; "
                    + "findings and settings will not persist across restarts", e);
            paths = Optional.empty();
        }

        // 5. Settings.
        Optional<Path> settingsFile = paths.map(MinerPaths::settingsFile);
        SettingsStore store = new SettingsStore(settingsFile, api.persistence().preferences(),
                log.tagged("config"));
        SettingsRegistry settings = new SettingsRegistry(store, log.tagged("config"));
        settings.loadPersisted();
        CoreSettings coreSettings = new CoreSettings(settings);

        // Logging is configured by settings, and re-configures itself when they change.
        applyLogSettings(log, settings, coreSettings);
        settings.addListener("fm.core.", (key, oldValue, newValue) ->
                applyLogSettings(log, settings, coreSettings));

        // 6. Findings store. Without a data directory it still works, just in memory.
        Optional<FindingsRepository> repository = paths.map(p ->
                new FindingsRepository(p.findings(), log.tagged("store")));
        Optional<MessageStore> messages = paths.map(p ->
                new MessageStore(p.findings().resolve("messages"), MAX_STORED_MESSAGE_BYTES));
        FindingsStore findings = new FindingsStore(repository, messages, log.tagged("store"));
        findings.loadPersisted();

        // 7. Scan scheduling.
        TaskManager taskManager = new TaskManager(settings, coreSettings, log.tagged("task"));

        // 8. Scan registry. Engines register here; the menu and UI read from it, so
        //    neither side imports the other.
        ScanRegistry scans = new ScanRegistry();
        scans.register(new ContentInventoryScan(findings, log.tagged("scan")).descriptor());

        RegexEngine regex = new DefaultRegexEngine(log.tagged("regex"));
        JsSettings jsSettings = new JsSettings(settings);
        // Endpoints found in JavaScript become parameter-mining targets. The launcher
        // is set below, once the scan registry exists.
        java.util.concurrent.atomic.AtomicReference<AutoMineQueue> autoMineRef =
                new java.util.concurrent.atomic.AtomicReference<>();
        DiscoveredEndpointSink endpointSink = (source, endpoints) -> {
            AutoMineQueue queue = autoMineRef.get();
            if (queue != null) {
                queue.discovered(source, endpoints);
            }
        };

        var secretsAnalyzer = new SecretsAnalyzer(regex, jsSettings);
        var endpointsAnalyzer = new EndpointsAnalyzer(regex, jsSettings, endpointSink);
        var frameworkAnalyzer = new FrameworkArtifactsAnalyzer(regex, jsSettings, endpointSink);

        MinerHttpClient http = new MinerHttpClient(
                api, taskManager.limiter(), log.tagged("http"));
        var dependencyAnalyzer = new DependencyConfusionAnalyzer(
                regex, new RegistryClient(http, log.tagged("registry")), jsSettings);

        SourceMapWriter sourceMapWriter = new SourceMapWriter(log.tagged("sourcemap"));
        var inlineSourceMaps = new SourceMapAnalyzer(
                regex, sourceMapWriter, http, jsSettings, paths, false);
        var remoteSourceMaps = new SourceMapAnalyzer(
                regex, sourceMapWriter, http, jsSettings, paths, true);

        PublicSuffixList publicSuffixList = PublicSuffixList.load(log.tagged("psl"));
        var subdomainsAnalyzer = new SubdomainsAnalyzer(regex, publicSuffixList, jsSettings);
        var cloudAnalyzer = new CloudUrlAnalyzer(regex, jsSettings);

        AnalyzerRunner jsRunner = new AnalyzerRunner(
                java.util.List.of(secretsAnalyzer, endpointsAnalyzer, frameworkAnalyzer,
                        subdomainsAnalyzer, cloudAnalyzer, inlineSourceMaps,
                        remoteSourceMaps, dependencyAnalyzer),
                jsSettings, findings, log.tagged("js"));

        scans.register(ScanDescriptor.builder("js.all", "Analyse all static files")
                .group(FindingType.Group.JS_ANALYSIS)
                .order(5)
                .requires(ScanDescriptor.Requirement.RESPONSE)
                .expandsSiteMap(true)
                .settingsPrefix("fm.js.")
                .description("Runs every static-file analyser over this host: secrets, "
                        + "endpoints and framework build artifacts.")
                .launcher(jsRunner::run)
                .build());

        registerAnalyzer(scans, jsRunner, secretsAnalyzer, 10,
                "Scans scripts and JSON for hardcoded credentials, using provider "
                        + "credential formats plus a keyword tier.");
        registerAnalyzer(scans, jsRunner, endpointsAnalyzer, 20,
                "Extracts API endpoints from call sites, router tables and OpenAPI "
                        + "documents.");
        registerAnalyzer(scans, jsRunner, frameworkAnalyzer, 30,
                "Reads Next.js route manifests, RSC payloads, inlined build-time "
                        + "environment variables and source map declarations.");
        registerAnalyzer(scans, jsRunner, subdomainsAnalyzer, 35,
                "Finds hostnames under the target's own registrable domain, resolved with "
                        + "the Public Suffix List so multi-label suffixes like .co.uk work.");
        registerAnalyzer(scans, jsRunner, cloudAnalyzer, 38,
                "Finds S3, Azure, GCS and other managed-service hosts referenced by the site.");
        registerAnalyzer(scans, jsRunner, inlineSourceMaps, 42,
                "Recovers original source from maps inlined into bundles as base64. "
                        + "Sends no requests.");
        registerAnalyzer(scans, jsRunner, remoteSourceMaps, 44,
                "Looks for each script's source map - starting with the location the "
                        + "bundler declared in the file - and reconstructs the original "
                        + "source tree to disk.");
        registerAnalyzer(scans, jsRunner, dependencyAnalyzer, 40,
                "Finds dependencies whose names are unclaimed on npm, PyPI, RubyGems, "
                        + "Packagist, crates.io or the Go proxy. Sends requests to those "
                        + "registries through Burp's HTTP stack.");

        // Parameter mining: one scan per insertion point.
        ParamSettings paramSettings = new ParamSettings(settings);
        Wordlists wordlists = new Wordlists(log.tagged("wordlist"));
        for (ParamType paramType : ParamType.values()) {
            scans.register(new ParamGuessScan(paramType, http, wordlists, paramSettings,
                    findings, log.tagged("param")).descriptor());
        }
        scans.register(new CachePoisonScan(http, paramSettings, findings,
                log.tagged("cache")).descriptor());
        scans.register(new CacheDeceptionScan(http, paramSettings, findings,
                log.tagged("cache")).descriptor());
        scans.register(new PrototypePollutionScan(http, paramSettings, findings,
                log.tagged("proto")).descriptor());
        scans.register(new GraphQlMiningScan(http, wordlists, paramSettings, findings,
                log.tagged("graphql")).descriptor());

        // Out-of-band detection, for the blind checks.
        OastService oast = new OastService(api, settings, findings, log.tagged("oast"));

        // Now the registry exists, wire discovered endpoints to query-parameter mining.
        var queryMiner = new ParamGuessScan(ParamType.QUERY, http, wordlists, paramSettings,
                findings, log.tagged("param.auto"));
        autoMineRef.set(new AutoMineQueue(
                (url, source) -> taskManager.submit("Auto-mine " + url, url, task -> {
                    var target = com.ffffff.miner.core.ScanTarget.of(source.message());
                    queryMiner.descriptor().launcher().launch(
                            new com.ffffff.miner.core.ScanRequest(
                                    "param.guess.query", java.util.List.of(target),
                                    settings.snapshot(), task));
                }),
                api.scope()::isInScope,
                500,
                log.tagged("automine")));

        // The passive engine: Community has no passive scanner, so this is it.
        PassiveSettings passiveSettings = new PassiveSettings(settings);
        PassiveEngine passive = new PassiveEngine(api, jsRunner, jsSettings, passiveSettings,
                settings, findings, log.tagged("passive"));

        MinerContext context = new MinerContext(
                api, capabilities, paths, log, settings, coreSettings, findings, taskManager,
                scans, passive, oast);

        try {
            oast.start();
        } catch (RuntimeException e) {
            core.error("could not start out-of-band detection", e);
        }

        try {
            passive.install();
        } catch (RuntimeException e) {
            core.error("could not install the passive analysis engine", e);
        }

        // 9. UI, built on the EDT.
        try {
            MinerTab tab = onEdt(() -> new MinerTab(
                    capabilities,
                    new FindingsPanel(api, findings, log.tagged("ui")).component(),
                    new TasksPanel(taskManager).component(),
                    new LogPanel(log, settings, coreSettings).component(),
                    new SettingsPanelUi(settings, store.describe()).component()));

            api.userInterface().applyThemeToComponent(tab.component());
            api.userInterface().registerSuiteTab(Branding.TAB_CAPTION, tab.component());
        } catch (Exception e) {
            core.error("could not build the " + Branding.NAME + " tab", e);
        }

        // 9b. spidEy: attack-surface mapping and the checklist, in its own suite tab.
        //
        // A separate tab rather than another sub-tab of this one, because it answers a
        // different question. ffffffminer asks "what did you miss on this request"; spidEy
        // asks "what should you be testing at all". They share the infrastructure below and
        // nothing else - spidEy never launches a Miner scan, and Miner never reads a
        // checklist.
        try {
            Path spideySkills = paths
                    .map(p -> p.home().resolve("spidey").resolve("skills"))
                    .orElse(Path.of(System.getProperty("user.home"), ".ffffffminer", "spidey", "skills"));

            SpideyContext spidey = new SpideyContext(
                    api, log.tagged("spidey"), taskManager, regex, spideySkills, http);

            // The skill pack is deliberately NOT loaded here. Compiling it extracts the
            // built-ins to disk and reads the user's skills directory, and neither belongs in
            // initialize(): Burp blocks on extension load, and an extension that writes files
            // before the user has opened its tab is one that leaves debris behind on a load
            // that is immediately unloaded. SpideyTab loads it the first time it is shown.
            context.addShutdownHook(spidey::shutdown);

            SpideyTab spideyTab = onEdt(() -> new SpideyTab(spidey));
            api.userInterface().applyThemeToComponent(spideyTab.component());
            api.userInterface().registerSuiteTab("spidEy", spideyTab.component());
        } catch (Exception e) {
            core.error("could not build the spidEy tab", e);
        }

        // 10. Context menu, generated from the registry.
        try {
            api.userInterface().registerContextMenuItemsProvider(new MinerContextMenuProvider(
                    api, scans, taskManager, settings, log.tagged("menu")));
        } catch (RuntimeException e) {
            core.error("could not register the context menu", e);
        }

        // 11. Clean teardown.
        api.extension().registerUnloadingHandler(context::shutdown);

        // 12. Banner.
        core.info(context.banner());

        return context;
    }

    /** Registers one analyser as its own menu entry, alongside the run-everything one. */
    private static void registerAnalyzer(ScanRegistry scans, AnalyzerRunner runner,
                                         com.ffffff.miner.js.Analyzer analyzer,
                                         int order, String description) {
        scans.register(ScanDescriptor.builder(analyzer.id(), analyzer.displayName())
                .group(FindingType.Group.JS_ANALYSIS)
                .order(order)
                .requires(ScanDescriptor.Requirement.RESPONSE)
                .expandsSiteMap(true)
                .settingsPrefix("fm.js.")
                .description(description)
                .launcher(request -> runner.run(request, java.util.List.of(analyzer)))
                .build());
    }

    private static void applyLogSettings(MinerLog log, SettingsRegistry settings, CoreSettings keys) {
        LogLevel level;
        try {
            level = LogLevel.valueOf(settings.get(keys.logLevel));
        } catch (IllegalArgumentException e) {
            level = LogLevel.INFO;
        }
        log.setThreshold(level);
        log.setMirrorToBurpOutput(settings.get(keys.mirrorToBurpOutput));
    }

    private static <T> T onEdt(Supplier<T> factory) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            return factory.get();
        }
        Object[] holder = new Object[1];
        try {
            SwingUtilities.invokeAndWait(() -> holder[0] = factory.get());
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            throw (cause instanceof Exception ex) ? ex : new IllegalStateException(cause);
        }
        @SuppressWarnings("unchecked")
        T result = (T) holder[0];
        return result;
    }

    /**
     * Releases everything we own. Idempotent, because Burp can call an unloading handler
     * more than once in edge cases.
     *
     * <p>Must return promptly: Burp blocks its UI thread here, so anything slow presents
     * as Burp hanging on unload.
     */
    /** Registers teardown for something wired after construction. */
    public void addShutdownHook(Runnable hook) {
        shutdownHooks.add(hook);
    }

    public void shutdown() {
        if (!shutdown.compareAndSet(false, true)) {
            return;
        }
        for (Runnable hook : shutdownHooks) {
            try {
                hook.run();
            } catch (RuntimeException e) {
                log.tagged("core").warn("error in a shutdown hook", e);
            }
        }
        // Stop intake first, then scans, then the store - in that order, so nothing is
        // still producing findings when the store is being flushed.
        try {
            oast.close();
        } catch (RuntimeException e) {
            log.tagged("core").warn("error while stopping out-of-band detection", e);
        }
        try {
            passive.close();
        } catch (RuntimeException e) {
            log.tagged("core").warn("error while stopping the passive engine", e);
        }
        try {
            taskManager.close();
        } catch (RuntimeException e) {
            log.tagged("core").warn("error while shutting down the task pool", e);
        }
        try {
            findings.close();
        } catch (RuntimeException e) {
            log.tagged("core").warn("error while flushing the findings store", e);
        }
        log.tagged("core").info(Branding.NAME + " unloaded cleanly.");
    }

    private String banner() {
        return Branding.NAME + " " + Branding.version()
                + " | " + capabilities.versionText()
                + " | " + capabilities.summary()
                + " | scans=" + scans.size()
                + " | findings restored=" + findings.size()
                + " | home=" + paths.map(p -> p.home().toString()).orElse("<unavailable>");
    }

    public MontoyaApi api() {
        return api;
    }

    public Capabilities capabilities() {
        return capabilities;
    }

    public Optional<MinerPaths> paths() {
        return paths;
    }

    public MinerLog log() {
        return log;
    }

    public SettingsRegistry settings() {
        return settings;
    }

    public CoreSettings coreSettings() {
        return coreSettings;
    }

    public FindingsStore findings() {
        return findings;
    }

    public TaskManager tasks() {
        return taskManager;
    }

    public ScanRegistry scans() {
        return scans;
    }

    public PassiveEngine passive() {
        return passive;
    }

    public OastService oast() {
        return oast;
    }
}
