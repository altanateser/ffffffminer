package com.ffffff.spidey;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.TaskHandle;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.spidey.adapter.ExchangeMapper;
import com.ffffff.spidey.adapter.LiveFeed;
import com.ffffff.spidey.live.LiveCorpus;
import com.ffffff.spidey.live.LiveSession;
import com.ffffff.spidey.live.LiveUpdate;
import com.ffffff.spidey.probe.ProbeInterpreter;
import com.ffffff.spidey.llm.AiAnalyzer;
import com.ffffff.spidey.llm.LlmClient;
import com.ffffff.spidey.llm.LlmException;
import com.ffffff.spidey.llm.LlmModel;
import com.ffffff.spidey.llm.LmStudioClient;
import com.ffffff.spidey.llm.LocalHttp;
import com.ffffff.spidey.llm.OllamaClient;
import com.ffffff.spidey.llm.Redactor;
import com.ffffff.spidey.llm.SurfacePacker;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.PayloadResult;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.probe.SafeProbeCatalog;
import com.ffffff.spidey.runner.AttackRunner;
import com.ffffff.spidey.runner.ProbeRunner;
import com.ffffff.spidey.runner.SpideyAuditLog;
import com.ffffff.spidey.skill.Skill;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.persist.SidecarStore;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Owns spidEy's state and the operations that change it.
 *
 * <p>Sits between Burp and the pure engine. Everything that touches Montoya, the filesystem
 * or a background thread lives here; the UI reads {@link #result()} and calls the methods
 * below, and the engine underneath knows about none of it.
 *
 * <p>Analysis never runs on the event dispatch thread. Reading Burp's proxy history alone can
 * take seconds on a real engagement, and doing that on the EDT freezes the whole of Burp,
 * not just this tab.
 */
public final class SpideyContext {

    private final MontoyaApi api;
    private final MinerLog.Tagged log;
    private final TaskManager tasks;
    private final RegexEngine regex;
    private final Path skillsDir;

    private final AtomicReference<RuleEngine> engine = new AtomicReference<>();
    private final AtomicReference<AnalysisResult> result = new AtomicReference<>(AnalysisResult.empty());
    /**
     * The tester's own status and notes, by item id.
     *
     * <p>Concurrent because it is written on the EDT as the tester edits and read on a worker
     * thread when an analysis merges its result. A plain map here is a race the first time
     * somebody marks an item while a re-analysis is finishing.
     */
    private final Map<String, SidecarStore.UserState> userState =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Items the skills cannot regenerate - model findings, manual entries - by id.
     *
     * <p>A re-analysis rebuilds the checklist from the skills, so anything else has to be
     * remembered separately or it is silently dropped.
     */
    private final Map<String, ChecklistItem> carried = new java.util.concurrent.ConcurrentHashMap<>();

    /** Tasks spidEy itself started, so its Stop button cancels these and only these. */
    private final java.util.Set<TaskHandle> ownTasks =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private final java.util.concurrent.atomic.AtomicBoolean shutDown =
            new java.util.concurrent.atomic.AtomicBoolean();

    /**
     * Every exchange currently known, filled by "Analyze history" and by live mode alike.
     *
     * <p>Replaces the old exemplar-only map: live mode needs the whole corpus resident to
     * re-analyse it, and {@code BodyRetention} keeps that affordable. Exemplars - for Repeater,
     * the attack runner and the AI pass - are looked up here by id.
     */
    private final AtomicReference<LiveCorpus> corpus = new AtomicReference<>(new LiveCorpus());

    /**
     * Probe responses that back probe findings, by id.
     *
     * <p>Kept separately because they exist nowhere else: probes go through Burp's HTTP client,
     * not the proxy, so proxy history never contains them. Every rebuilt corpus gets them back.
     */
    private final Map<String, HttpExchange> probeEvidence = new java.util.concurrent.ConcurrentHashMap<>();

    private volatile LiveSession live;
    private volatile burp.api.montoya.core.Registration liveRegistration;

    /** Surfaces live mode has announced this session, shown as NEW until cleared. */
    private final java.util.Set<String> newSurfaceIds = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private volatile String liveStatus = "";
    /** The live status without the out-of-scope note, so the note can be re-attached. */
    private volatile String liveBaseStatus = "";
    /** Requests live mode dropped because "In-scope only" is on and they were outside scope. */
    private volatile long outOfScope;
    private volatile String lastOutOfScopeHost = "";

    private volatile Path sidecar;
    private volatile Runnable onChange = () -> {
    };

    private static final int SAVE_DEBOUNCE_MS = 2000;
    private final javax.swing.Timer saveTimer;

    private final LocalHttp localHttp = new LocalHttp();
    private final OllamaClient ollama;
    private final LmStudioClient lmStudio;
    private final AiAnalyzer ollamaAnalyzer;
    private final AiAnalyzer lmStudioAnalyzer;
    private volatile LlmModel selectedModel;

    private final SpideyAuditLog audit = new SpideyAuditLog();
    private final ProbeRunner probeRunner;
    private final AttackRunner attackRunner;

    /**
     * Passive until the tester says otherwise.
     *
     * <p>The safe default is the one where the tool cannot surprise anybody. Safe-active is
     * the recommended working mode, but it should be a choice somebody made, not one they
     * inherited by installing an extension.
     */
    private volatile Mode mode = Mode.PASSIVE;

    /** The same gate the runners use, so "is it in scope" here is the answer they will act on. */
    private final com.ffffff.spidey.runner.ScopeGate scopeGate;

    public SpideyContext(MontoyaApi api, MinerLog.Tagged log, TaskManager tasks,
                         RegexEngine regex, Path skillsDir,
                         com.ffffff.miner.core.MinerHttpClient http) {
        this.api = api;
        this.log = log;
        this.tasks = tasks;
        this.regex = regex;
        this.skillsDir = skillsDir;
        this.saveTimer = new javax.swing.Timer(SAVE_DEBOUNCE_MS, e -> autosave());
        this.saveTimer.setRepeats(false);

        this.ollama = new OllamaClient(localHttp, OllamaClient.DEFAULT_BASE_URL);
        this.lmStudio = new LmStudioClient(localHttp, LmStudioClient.DEFAULT_BASE_URL);
        SurfacePacker packer = new SurfacePacker(new Redactor(regex));
        this.ollamaAnalyzer = new AiAnalyzer(ollama, packer);
        this.lmStudioAnalyzer = new AiAnalyzer(lmStudio, packer);

        com.ffffff.spidey.runner.ScopeGate scope = new com.ffffff.spidey.runner.BurpScope(api);
        this.scopeGate = scope;
        this.probeRunner = new ProbeRunner(
                new com.ffffff.spidey.runner.BurpTransport(http, 10_000), scope, audit, log);
        this.attackRunner = new AttackRunner(
                new com.ffffff.spidey.runner.BurpTransport(http, 20_000), scope, audit, log);
    }

    // ------------------------------------------------------------------ mode and audit

    public Mode mode() {
        return mode;
    }

    public void setMode(Mode mode) {
        this.mode = mode == null ? Mode.PASSIVE : mode;
        log.info("mode set to " + this.mode.displayName() + " - " + this.mode.description());
        onChange.run();
    }

    public SpideyAuditLog audit() {
        return audit;
    }

    /**
     * The kill switch.
     *
     * <p>Cancels every spidEy task at once. Deliberately blunt and deliberately always
     * available: when a tester wants a tool to stop touching a target, the tool stops, and it
     * does not first ask which of its activities they meant.
     */
    public void cancelEverything() {
        // Only spidEy's own tasks. The pool is shared with ffffffminer, and cancelAll() on it
        // would also kill a parameter-mining scan the tester started separately - the two tools
        // share infrastructure, not each other's off switch.
        int cancelled = 0;
        for (TaskHandle handle : ownTasks) {
            if (!handle.state().isTerminal()) {
                handle.cancel();
                cancelled++;
            }
        }
        ownTasks.removeIf(h -> h.state().isTerminal());
        log.info(cancelled + " spidEy task(s) cancelled by the kill switch");
    }

    /** Submits through the shared pool and remembers the task as spidEy's. */
    private TaskHandle submit(String name, String target, TaskManager.Work work) {
        ownTasks.removeIf(h -> h.state().isTerminal());
        TaskHandle handle = tasks.submit(name, target, work);
        ownTasks.add(handle);
        return handle;
    }

    /**
     * Called when the extension unloads.
     *
     * <p>Stops spidEy's tasks, stops the save debounce, and writes the sidecar one last time -
     * otherwise the last couple of seconds of a tester's notes, still waiting on the debounce,
     * are lost when Burp unloads the extension.
     */
    public void shutdown() {
        if (!shutDown.compareAndSet(false, true)) {
            return;
        }
        stopLive();
        cancelEverything();
        saveTimer.stop();
        autosave();
        log.info("spidEy shut down; checklist saved" + (sidecar == null ? " (no sidecar chosen)" : ""));
    }

    /**
     * The probes that would run, as text, without sending anything.
     *
     * <p>Offered before the run rather than after, because a preview a tester can only see
     * afterwards is a report, not a preview.
     */
    public String previewProbes() {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(result.get().templates());
        return SafeProbeCatalog.describe(plan);
    }

    /** Runs the safe-active probe plan. Refuses outright in passive mode. */
    public TaskHandle runProbes(Consumer<String> status) {
        if (!mode.allowsProbes()) {
            status.accept("Mode is " + mode.displayName() + " - spidEy will not send anything.");
            return null;
        }
        AnalysisResult current = result.get();
        if (current.templates().isEmpty()) {
            status.accept("Run an analysis first so there is something to probe.");
            return null;
        }
        List<ProbeRequest> plan = SafeProbeCatalog.plan(current.templates());
        return submit("spidEy probes", plan.size() + " requests", handle -> {
            handle.setTotal(plan.size());
            ProbeRunner.Result outcome = probeRunner.run(plan, mode, handle.cancellation(),
                    message -> {
                        handle.setMessage(message);
                        handle.advance();
                        status.accept(message);
                    });

            // Positive answers rejoin the corpus as traffic, so the skills can see them...
            List<HttpExchange> evidence = ProbeInterpreter.evidence(outcome.observations());
            for (HttpExchange e : evidence) {
                probeEvidence.put(e.id(), e);
                corpus.get().offer(e);
            }
            AnalysisResult analysed = engineOrLoad().analyze(corpus.get().snapshot());

            // ...and the interpreter reads what the answers prove back into the checklist.
            ProbeInterpreter.Interpretation interpretation =
                    ProbeInterpreter.interpret(outcome.observations(), analysed);
            interpretation.leads().forEach(lead -> carried.putIfAbsent(lead.id(), lead));
            List<ChecklistItem> withLeads = SidecarStore.fold(analysed.checklist(), carried.values(),
                    userState, analysed.templatesByKey(), 0);
            userState.putAll(SidecarStore.applyVerdicts(withLeads, interpretation.verdicts(),
                    userState, Instant.now()));
            publishAnalysis(analysed);
            LiveSession session = live;
            if (session != null) {
                session.resetBaseline(analysed);
            }

            long confirmed = interpretation.verdicts().stream()
                    .filter(v -> v.status() == ItemStatus.CONFIRMED).count();
            long refuted = interpretation.verdicts().stream()
                    .filter(v -> v.status() == ItemStatus.NOT_APPLICABLE).count();
            String summary = "Probes: " + outcome.sent() + " sent, " + outcome.refused() + " refused, "
                    + outcome.failed() + " failed  |  " + confirmed + " confirmed, " + refuted
                    + " ruled out, " + interpretation.leads().size() + " new lead(s)";
            interpretation.log().forEach(line -> log.info("probe: " + line));
            status.accept(summary);
            log.info(summary);
            autosave();
        });
    }

    // ------------------------------------------------------------------ per-item attack

    /** The exact requests one item would send, for the confirmation dialog. */
    public AttackPlanner.Plan planAttack(ChecklistItem item) {
        EndpointTemplate endpoint = result.get().templatesByKey().get(item.endpointKey());
        if (endpoint == null) {
            return new AttackPlanner.Plan(List.of(), null, "That endpoint is no longer present.");
        }
        // The observed request, so every payload is that request with one value changed -
        // session, other parameters and the real object id included.
        // The inputs the skill matched on, for payloads aimed at "the matched parameter".
        Set<String> matched = result.get().surfaces().stream()
                .filter(s -> s.id().equals(item.surfaceId()))
                .findFirst()
                .map(s -> AttackPlanner.matchedInputs(endpoint, s.evidence()))
                .orElse(Set.of());
        return AttackPlanner.plan(item, endpoint, exemplarFor(item.endpointKey()).orElse(null), matched);
    }

    /** The origin an item's requests go to, such as {@code http://127.0.0.1:8088}, or null. */
    public String targetOf(ChecklistItem item) {
        return exemplarFor(item.endpointKey()).map(HttpExchange::origin).orElse(null);
    }

    /**
     * Whether a run of this item would be allowed out at all.
     *
     * <p>Asked before the confirmation, so a tester is told "not in scope" before agreeing to
     * send requests - not by a result that says nothing was sent.
     */
    public boolean inScope(ChecklistItem item) {
        return exemplarFor(item.endpointKey())
                .map(e -> scopeGate.inScope(e.origin() + e.pathAndQuery()))
                .orElse(false);
    }

    /** The distinct origins these endpoints live on, sorted - what "add to scope" would add. */
    public List<String> originsOf(Set<String> endpointKeys) {
        var byKey = result.get().templatesByKey();
        return endpointKeys.stream().map(byKey::get).filter(java.util.Objects::nonNull)
                .map(EndpointTemplate::origin).distinct().sorted().toList();
    }

    /** Whether Burp's target scope covers this whole origin. */
    public boolean originInScope(String origin) {
        return scopeGate.inScope(origin + "/");
    }

    /**
     * Adds an origin to Burp's target scope. Only ever called from a button the tester pressed
     * with the origin written on it.
     */
    public boolean addToScope(String origin) {
        try {
            api.scope().includeInScope(origin + "/");
            log.info("added " + origin + " to Burp's target scope at the tester's request");
            return scopeGate.inScope(origin + "/");
        } catch (RuntimeException e) {
            log.error("could not add " + origin + " to scope", e);
            return false;
        }
    }

    /**
     * Where one payload would go, as the requests the planner would build for it alone.
     *
     * <p>For explaining a payload rather than sending it: the detail panel shows the first of
     * these as the before-and-after of the request, so "what do I change" has a literal answer.
     */
    public AttackPlanner.Plan planPayload(ChecklistItem item, Payload payload) {
        ChecklistItem single = new ChecklistItem(item.id(), item.surfaceId(), item.endpointKey(), item.skillId(),
                item.testId(), item.title(), item.rationale(), item.impact(), item.likelihood(), item.effort(),
                item.score(), item.status(), item.origin(), List.of(payload), item.references(),
                item.owaspTags(), item.notes(), item.updated());
        return planAttack(single);
    }

    /**
     * Opens a planned request - the observed one with a payload in place - in Repeater.
     *
     * <p>Nothing is sent: Repeater is where the tester decides that. This is the hand-off for
     * payloads a tester wants to try one at a time, or adjust before sending.
     */
    public void sendToRepeater(ChecklistItem item, com.ffffff.spidey.probe.ProbeRequest request, String label) {
        exemplarFor(item.endpointKey()).ifPresentOrElse(exchange -> {
            try {
                var service = burp.api.montoya.http.HttpService.httpService(
                        exchange.host(), exchange.port(), exchange.tls());
                byte[] wire = com.ffffff.spidey.runner.BurpTransport.raw(request,
                        java.net.URI.create((exchange.tls() ? "https://" : "http://") + exchange.host()),
                        exchange.port(), exchange.tls());
                var http = burp.api.montoya.http.message.requests.HttpRequest.httpRequest(
                        service, burp.api.montoya.core.ByteArray.byteArray(wire));
                api.repeater().sendToRepeater(http, "spidEy: " + label);
                log.info("opened " + request.method() + " " + request.path() + " in Repeater with a payload");
            } catch (RuntimeException e) {
                log.error("could not send to Repeater", e);
            }
        }, () -> log.warn("no example request retained for this endpoint; run an analysis first"));
    }

    /**
     * Fires one item's payloads.
     *
     * <p>Never called without the tester having seen {@link #planAttack} and confirmed it. The
     * mode check here is the backstop, not the gate.
     */
    public TaskHandle runAttack(ChecklistItem item, AttackPlanner.Plan plan,
                                Consumer<String> status,
                                Consumer<AttackRunner.Result> onDone) {
        if (!mode.allowsAttacks()) {
            status.accept("Switch to " + Mode.ATTACK.displayName() + " mode first.");
            return null;
        }
        return submit("spidEy attack", item.title(), handle -> {
            handle.setTotal(plan.size() + 1);
            AttackRunner.Result outcome = attackRunner.run(plan, mode, handle.cancellation(),
                    message -> {
                        handle.setMessage(message);
                        handle.advance();
                        status.accept(message);
                    });
            recordRun(item, plan, outcome);
            status.accept("Attack run: " + outcome.sent() + " sent, "
                    + outcome.interesting().size() + " differed from baseline");
            onDone.accept(outcome);
        });
    }

    /** Per item, per payload value: what the last run saw and what the tester decided. */
    private final Map<String, Map<String, PayloadResult>> payloadResults =
            new java.util.concurrent.ConcurrentHashMap<>();

    public Map<String, PayloadResult> payloadResults(String itemId) {
        return Map.copyOf(payloadResults.getOrDefault(itemId, Map.of()));
    }

    /**
     * Turns a run into a result per payload, and moves an untouched item to In progress.
     *
     * <p>Each payload is planned on its own to learn which of the run's requests were its own;
     * the planner is deterministic, so the same payload yields the same requests.
     */
    private void recordRun(ChecklistItem item, AttackPlanner.Plan plan, AttackRunner.Result outcome) {
        if (outcome.rows().isEmpty() && outcome.sent() == 0) {
            return;
        }
        Map<Payload, List<com.ffffff.spidey.probe.ProbeRequest>> planned = new LinkedHashMap<>();
        for (Payload payload : item.payloads()) {
            List<com.ffffff.spidey.probe.ProbeRequest> mine = planPayload(item, payload).requests().stream()
                    .filter(plan.requests()::contains)
                    .toList();
            planned.put(payload, mine);
        }
        payloadResults.put(item.id(), com.ffffff.spidey.runner.PayloadResults.merge(planned, outcome,
                payloadResults.getOrDefault(item.id(), Map.of()), Instant.now()));
        if (item.status() == ItemStatus.TODO) {
            setStatus(item.id(), ItemStatus.IN_PROGRESS);
        } else {
            publish(result.get());
            autosave();
        }
    }

    /**
     * Records the tester's call on one payload; null clears it.
     *
     * <p>"Confirmed" confirms the item, which puts it in Findings. The other calls leave the item's
     * status alone: one payload failing says nothing about the next.
     */
    public void markPayload(String itemId, Payload payload, PayloadResult.Verdict verdict) {
        Map<String, PayloadResult> forItem = new LinkedHashMap<>(payloadResults.getOrDefault(itemId, Map.of()));
        PayloadResult prior = PayloadResult.lookup(forItem, payload);
        if (prior != null) {
            forItem.remove(prior.key());
        }
        PayloadResult base = prior == null
                ? new PayloadResult(payload.name(), payload.value(), null, List.of(), null, null, null)
                : new PayloadResult(payload.name(), payload.value(), prior.run(), prior.positions(), prior.runAt(),
                prior.verdict(), prior.verdictAt());
        forItem.put(PayloadResult.keyOf(payload), base.withVerdict(verdict, Instant.now()));
        payloadResults.put(itemId, forItem);
        ChecklistItem item = result.get().checklist().stream().filter(i -> i.id().equals(itemId))
                .findFirst().orElse(null);
        if (verdict == PayloadResult.Verdict.WORKS && item != null && item.status() != ItemStatus.CONFIRMED) {
            setStatus(itemId, ItemStatus.CONFIRMED);
        } else {
            publish(result.get());
            autosave();
        }
    }

    // ------------------------------------------------------------------ local models

    /**
     * Every model both backends are offering.
     *
     * <p>Ollama first: it is the backend that does not write your prompts to a log file, so it
     * should be what a user picks by default without having to think about it.
     */
    public List<LlmModel> availableModels() {
        List<LlmModel> out = new ArrayList<>(ollama.models());
        out.addAll(lmStudio.models());
        return out;
    }

    public LlmModel selectedModel() {
        return selectedModel;
    }

    public void selectModel(LlmModel model) {
        this.selectedModel = model;
    }

    public String backendStatus() {
        StringBuilder out = new StringBuilder();
        out.append("Ollama ").append(ollama.isReachable() ? "up" : "down")
                .append(" at ").append(ollama.baseUrl());
        out.append("   |   LM Studio ").append(lmStudio.isReachable() ? "up" : "down")
                .append(" at ").append(lmStudio.baseUrl());
        return out.toString();
    }

    private LlmClient clientFor(LlmModel model) {
        return model.backend() == LlmModel.Backend.OLLAMA ? ollama : lmStudio;
    }

    private AiAnalyzer analyzerFor(LlmModel model) {
        return model.backend() == LlmModel.Backend.OLLAMA ? ollamaAnalyzer : lmStudioAnalyzer;
    }

    /**
     * Runs the AI pass over the current analysis and folds its findings into the checklist.
     *
     * <p>Findings arrive tagged {@code Origin.LLM} and scored below rule findings, and every
     * one has already been checked against the text the model was shown.
     */
    /**
     * Which endpoints the AI pass leaves out, remembered between passes.
     *
     * <p>Hosts and endpoints are remembered separately on purpose. Unticking a whole host -
     * the analytics and font CDNs a browser drags into any history - keeps endpoints that host
     * gains later out too; unticking single endpoints on a host you are testing does not
     * shut out what is discovered there next.
     */
    public record AiScope(Set<String> excludedHosts, Set<String> excludedKeys) {

        public static final AiScope EVERYTHING = new AiScope(Set.of(), Set.of());

        public AiScope {
            excludedHosts = excludedHosts == null ? Set.of() : Set.copyOf(excludedHosts);
            excludedKeys = excludedKeys == null ? Set.of() : Set.copyOf(excludedKeys);
        }

        public boolean includes(EndpointTemplate template) {
            return !excludedHosts.contains(template.host()) && !excludedKeys.contains(template.key());
        }
    }

    private volatile AiScope aiScope = AiScope.EVERYTHING;

    public AiScope aiScope() {
        return aiScope;
    }

    public void setAiScope(AiScope scope) {
        this.aiScope = scope == null ? AiScope.EVERYTHING : scope;
    }

    /** Endpoints the AI pass can review at all: everything mapped except static files. */
    public List<EndpointTemplate> aiCandidates() {
        return result.get().templates().stream().filter(t -> !t.isStatic()).toList();
    }

    /** Reviews every candidate endpoint. */
    public TaskHandle runAiPass(Consumer<String> status) {
        return runAiPass(aiCandidates().stream().map(EndpointTemplate::key)
                .collect(java.util.stream.Collectors.toSet()), status);
    }

    /**
     * Reviews only the chosen endpoints.
     *
     * <p>A history is mostly other people's hosts; a pass over all of it spends most of its
     * time - and its context window - on traffic nobody is testing.
     */
    public TaskHandle runAiPass(Set<String> endpointKeys, Consumer<String> status) {
        LlmModel model = selectedModel;
        if (model == null) {
            status.accept("Pick a local model first.");
            return null;
        }
        AnalysisResult current = result.get();
        if (current.templates().isEmpty()) {
            status.accept("Run an analysis before asking the model to review it.");
            return null;
        }
        Set<String> chosen = endpointKeys == null ? Set.of() : Set.copyOf(endpointKeys);
        if (current.templates().stream().noneMatch(t -> !t.isStatic() && chosen.contains(t.key()))) {
            status.accept("Nothing chosen for the AI pass, so it did not run.");
            return null;
        }
        if (!LocalHttp.isLoopback(clientFor(model).baseUrl())) {
            // The whole premise is that this traffic never leaves the machine. If the base URL
            // has been repointed, that claim is false and the user has to be told, not warned.
            status.accept("Refusing: " + clientFor(model).baseUrl() + " is not a loopback address.");
            log.error("AI pass refused: backend is not local", null);
            return null;
        }

        return submit("spidEy AI", model.id(), handle -> {
            List<EndpointTemplate> scope = current.templates().stream()
                    .filter(t -> !t.isStatic() && chosen.contains(t.key()))
                    .toList();
            handle.setTotal(scope.size());
            // Not "AI pass:" - that prefix is the tab's signal that the pass has finished.
            status.accept("Reviewing " + plural(scope.size(), "endpoint") + " with " + model.id() + "…");

            List<Skill> skills = engine.get() == null
                    ? List.of()
                    : engine.get().skills().stream().map(cs -> cs.skill()).toList();

            // Keyed by endpoint, which is what the packer looks up. The field is keyed by
            // exchange id; passing it straight through compiled, ran, and found nothing.
            Map<String, HttpExchange> byEndpoint = com.ffffff.spidey.rules.Exemplars.byEndpoint(
                    current.templates(), corpus.get().byId());

            AiAnalyzer.Outcome outcome = analyzerFor(model).analyze(
                    current, scope, byEndpoint, skills, model,
                    () -> handle.cancellation().isCancelled(),
                    p -> {
                        handle.setMessage(p.phase() + " (" + p.accepted() + " kept)");
                        status.accept("AI batch " + p.batch() + "/" + p.totalBatches()
                                + " - " + p.phase() + ", " + p.accepted() + " kept, "
                                + p.rejected() + " rejected");
                    });

            // Recorded before the merge publishes, so the refresh it triggers already sees it.
            lastAiPass = new AiPassReport(model.id(), Instant.now(), outcome.millis(),
                    outcome.items().size(), outcome.rejected());
            mergeAiFindings(outcome);
            String summary = "AI pass: " + plural(outcome.items().size(), "finding") + " kept, "
                    + outcome.rejected().size() + " rejected, "
                    + Math.round(outcome.millis() / 1000.0) + " s on " + model.id()
                    + (outcome.items().isEmpty() && outcome.rejected().isEmpty() ? "" : "  -  see the Findings tab");
            status.accept(summary);
            log.info(summary);
            for (var rejection : outcome.rejected()) {
                log.info("  rejected: " + rejection.title() + " - " + rejection.reason());
            }
        });
    }

    /**
     * Folds model findings in, dropping any that duplicate an id already present.
     *
     * <p>Re-running the pass must not grow the checklist without bound, and item ids are
     * deterministic, so this is the same merge the sidecar uses.
     */
    /**
     * What the last AI pass did, including what it threw away and why.
     *
     * <p>Kept so the Findings tab can show the rejections next to the findings: a model's
     * discarded claims are where a tester sees how much to trust the ones that survived.
     */
    public record AiPassReport(String model, Instant when, long millis, int kept,
                               List<com.ffffff.spidey.llm.FindingValidator.Rejection> rejected) {

        public AiPassReport {
            rejected = rejected == null ? List.of() : List.copyOf(rejected);
        }
    }

    private volatile AiPassReport lastAiPass;

    /** The last AI pass this session, or null if none has run. */
    public AiPassReport lastAiPass() {
        return lastAiPass;
    }

    private void mergeAiFindings(AiAnalyzer.Outcome outcome) {
        for (ChecklistItem item : outcome.items()) {
            carried.putIfAbsent(item.id(), item);
        }
        refold();
        autosave();
    }

    /** Re-merges carried items and the tester's state onto the current result, and re-ranks. */
    private void refold() {
        AnalysisResult current = result.get();
        List<ChecklistItem> merged = SidecarStore.fold(current.checklist(), carried.values(),
                userState, current.templatesByKey(),
                com.ffffff.spidey.score.Ranker.coreFunctionalityThreshold(current.templates()));
        publish(new AnalysisResult(current.templates(), current.surfaces(), merged,
                current.skippedSkills()));
    }

    /** How an AI payloads request ended, so the panel can show it at the right volume. */
    public record AiOutcome(Kind kind, String message) {

        public enum Kind {
            /** New payloads were appended to the item. */
            ADDED,
            /** The model answered, but nothing new came of it. */
            NOTHING,
            /** The request could not be made, or the model's reply was unusable. */
            PROBLEM,
            /** The tester stopped it. */
            CANCELLED
        }
    }

    /** Asks the model for payloads shaped to one endpoint, and appends them to the item. */
    public TaskHandle suggestPayloads(ChecklistItem item, Consumer<AiOutcome> done) {
        LlmModel model = selectedModel;
        if (model == null) {
            done.accept(new AiOutcome(AiOutcome.Kind.PROBLEM, "Pick a local model first."));
            return null;
        }
        EndpointTemplate endpoint = result.get().templatesByKey().get(item.endpointKey());
        if (endpoint == null) {
            done.accept(new AiOutcome(AiOutcome.Kind.PROBLEM,
                    "That item has no endpoint any more; re-run the analysis."));
            return null;
        }
        return submit("spidEy payloads", endpoint.label(), handle -> {
            // Reported from finally so the button that started this always hears back - on
            // success, on a model failure, and on a cancel from the panel or the Activity tab.
            AiOutcome outcome = new AiOutcome(AiOutcome.Kind.CANCELLED,
                    "Stopped before " + model.id() + " answered.");
            try {
                handle.setMessage("asking " + model.id());
                Skill skill = engine.get() == null ? null : engine.get().skills().stream()
                        .map(cs -> cs.skill())
                        .filter(sk -> sk.id().equals(item.skillId()))
                        .findFirst().orElse(null);

                HttpExchange exemplar = exemplarFor(item.endpointKey()).orElse(null);
                List<Payload> answered = analyzerFor(model).suggestPayloads(endpoint, item, exemplar, skill, model);

                // A value the request already carries is not a payload: sending it changes nothing.
                Set<String> observed = AttackPlanner.observedValues(endpoint, exemplar);
                List<Payload> suggested = answered.stream()
                        .filter(p -> !observed.contains(p.value().strip()))
                        .toList();

                int added = suggested.isEmpty() ? 0 : appendPayloads(item.id(), suggested);
                if (suggested.isEmpty() && !answered.isEmpty()) {
                    outcome = new AiOutcome(AiOutcome.Kind.NOTHING, model.id() + " only repeated values already"
                            + " in the request (" + answered.getFirst().value() + "), so nothing was added."
                            + " This test may be a manual one - see How to try it.");
                } else if (suggested.isEmpty()) {
                    outcome = new AiOutcome(AiOutcome.Kind.NOTHING,
                            model.id() + " had nothing to add for this endpoint.");
                } else if (added < 0) {
                    outcome = new AiOutcome(AiOutcome.Kind.PROBLEM,
                            "That item left the checklist while " + model.id() + " was working.");
                } else if (added == 0) {
                    outcome = new AiOutcome(AiOutcome.Kind.NOTHING,
                            model.id() + " only suggested payloads already in the list.");
                } else {
                    outcome = new AiOutcome(AiOutcome.Kind.ADDED, "Added " + plural(added, "AI payload")
                            + " from " + model.id() + ". Marked AI: and never fired without confirmation.");
                }
            } catch (LlmException e) {
                if (!handle.cancellation().isCancelled()) {
                    String hint = model.thinking()
                            ? " Reasoning models like " + model.id() + " are slow at short answers like these;"
                            + " a coder model such as qwen2.5-coder answers in seconds."
                            : "";
                    outcome = new AiOutcome(AiOutcome.Kind.PROBLEM, "AI payloads failed: " + e.getMessage() + "." + hint);
                    log.warn("AI payloads for " + endpoint.label() + " failed: " + e.getMessage());
                }
            } finally {
                handle.setMessage(outcome.message());
                done.accept(outcome);
            }
        });
    }

    /**
     * Adds model payloads to an item, skipping values it already has.
     *
     * @return how many were new, or -1 if the item is no longer in the checklist
     */
    private int appendPayloads(String itemId, List<Payload> extra) {
        boolean present = result.get().checklist().stream().anyMatch(i -> i.id().equals(itemId));
        if (!present) {
            return -1;
        }
        int[] added = {0};
        update(itemId, item -> {
            List<Payload> combined = new ArrayList<>(item.payloads());
            for (Payload payload : extra) {
                if (combined.stream().noneMatch(p -> p.value().equals(payload.value()))) {
                    combined.add(payload);
                    added[0]++;
                }
            }
            return new ChecklistItem(item.id(), item.surfaceId(), item.endpointKey(), item.skillId(),
                    item.testId(), item.title(), item.rationale(), item.impact(), item.likelihood(),
                    item.effort(), item.score(), item.status(), item.origin(), combined,
                    item.references(), item.owaspTags(), item.notes(), Instant.now());
        });
        return added[0];
    }

    // ------------------------------------------------------------------ accessors

    public AnalysisResult result() {
        return result.get();
    }

    public RuleEngine engine() {
        return engine.get();
    }

    public Path skillsDir() {
        return skillsDir;
    }

    public Path sidecar() {
        return sidecar;
    }

    public void setSidecar(Path path) {
        this.sidecar = path;
        if (path != null) {
            userState.clear();
            userState.putAll(SidecarStore.loadUserState(path));
            for (ChecklistItem item : SidecarStore.loadCarried(path)) {
                carried.putIfAbsent(item.id(), item);
            }
            SidecarStore.loadPayloadResults(path).forEach(payloadResults::putIfAbsent);
            for (HttpExchange e : SidecarStore.loadProbeEvidence(path)) {
                probeEvidence.putIfAbsent(e.id(), e);
                corpus.get().offer(e);
            }
            // Re-fold the loaded state onto whatever is already on screen, so choosing a
            // sidecar mid-session restores the tester's marks immediately.
            if (!result.get().checklist().isEmpty()) {
                refold();
            }
        }
    }

    public void setOnChange(Runnable listener) {
        this.onChange = listener == null ? () -> {
        } : listener;
    }

    // ------------------------------------------------------------------ operations

    /**
     * Loads the skill pack: built-ins first, then anything the user has put in their skills
     * directory, which overrides by id.
     */
    public void reloadSkills() {
        try {
            SkillLoader.SyncReport sync = SkillLoader.syncBuiltIns(skillsDir);
            if (!sync.updated().isEmpty()) {
                log.info("updated untouched built-in skill copies: " + String.join(", ", sync.updated()));
            }
            for (String name : sync.keptEdited()) {
                log.warn("kept your edited " + name + "; the built-in version has changed since - compare them");
            }
            if (!sync.removed().isEmpty()) {
                log.info("removed retired built-in skill copies: " + String.join(", ", sync.removed()));
            }
        } catch (RuntimeException e) {
            log.error("could not write built-in skills to " + skillsDir, e);
        }
        SkillLoader.Loaded loaded = SkillLoader.load(skillsDir);
        RuleEngine compiled = RuleEngine.compile(loaded.skills(), regex);
        engine.set(compiled);

        loaded.failures().forEach((file, reason) -> log.warn("skill " + file + ": " + reason));
        compiled.skipped().forEach((id, reason) -> log.warn("skill " + id + " disabled: " + reason));
        log.info("loaded " + compiled.skills().size() + " skills from " + skillsDir);
        onChange.run();
    }

    /** Compiles the skill pack on the shared task pool, reporting how many were usable. */
    public TaskHandle loadSkillsAsync(java.util.function.IntConsumer done) {
        return submit("spidEy skills", skillsDir.toString(), handle -> {
            handle.setMessage("compiling skill pack");
            reloadSkills();
            RuleEngine compiled = engine.get();
            done.accept(compiled == null ? 0 : compiled.skills().size());
        });
    }

    /**
     * Analyses Burp's proxy history and sitemap in the background.
     *
     * @param inScopeOnly restrict to Burp's target scope, which is almost always what a
     *                    tester wants and is the difference between eight hundred endpoints
     *                    and eighty thousand
     */
    public TaskHandle analyzeHistory(boolean inScopeOnly, Consumer<String> status) {
        return submit("spidEy analysis", inScopeOnly ? "in-scope traffic" : "all traffic", handle -> {
            handle.setMessage("reading proxy history");
            // By id: history and the sitemap overlap, and one request must count once.
            java.util.Set<String> skipped = new java.util.HashSet<>();
            LiveCorpus fresh = collect(inScopeOnly, handle, skipped);
            analyzeCorpus(fresh, handle, status);
            if (!skipped.isEmpty()) {
                String note = plural(skipped.size(), "out-of-scope exchange")
                        + " skipped because In-scope only is on";
                status.accept(fresh.size() == 0
                        ? "Nothing in scope: " + note + ". Untick it, or add the target to Burp's scope."
                        : summary(result.get(), fresh.size()) + "  |  " + note);
            }
        });
    }

    /**
     * Analyses exchanges that did not come from Burp's history - an import, or a test - on
     * exactly the path history takes, so the two cannot drift apart.
     */
    public TaskHandle analyzeExchanges(List<HttpExchange> exchanges, Consumer<String> status) {
        List<HttpExchange> copy = List.copyOf(exchanges);
        return submit("spidEy analysis", copy.size() + " exchanges", handle -> {
            LiveCorpus fresh = new LiveCorpus();
            copy.forEach(fresh::offer);
            analyzeCorpus(fresh, handle, status);
        });
    }

    private void analyzeCorpus(LiveCorpus fresh, TaskHandle handle, Consumer<String> status) {
        probeEvidence.values().forEach(fresh::offer);
        handle.setTotal(fresh.size());
        status.accept("analysing " + fresh.size() + " exchanges");

        handle.setMessage("matching skills");
        AnalysisResult analysed = engineOrLoad().analyze(fresh.snapshot(),
                () -> handle.cancellation().isCancelled());

        // History is ground truth: it replaces the live corpus wholesale, so live captures
        // and history entries can never accumulate as duplicates of each other.
        corpus.set(fresh);
        newSurfaceIds.clear();
        AnalysisResult finished = publishAnalysis(analysed);
        LiveSession session = live;
        if (session != null) {
            session.resetBaseline(analysed);
        }
        status.accept(summary(finished, fresh.size()));
        log.info(summary(finished, fresh.size()));
        autosave();
    }

    /** Folds carried items and the tester's state onto a fresh analysis, ranks, publishes. */
    private AnalysisResult publishAnalysis(AnalysisResult analysed) {
        List<ChecklistItem> merged = SidecarStore.fold(analysed.checklist(), carried.values(),
                userState, analysed.templatesByKey(),
                com.ffffff.spidey.score.Ranker.coreFunctionalityThreshold(analysed.templates()));
        AnalysisResult finished = new AnalysisResult(
                analysed.templates(), analysed.surfaces(), merged, analysed.skippedSkills());
        publish(finished);
        return finished;
    }

    private RuleEngine engineOrLoad() {
        RuleEngine ruleEngine = engine.get();
        if (ruleEngine == null) {
            reloadSkills();
            ruleEngine = engine.get();
        }
        return ruleEngine;
    }

    // ------------------------------------------------------------------ live mode

    public boolean isLive() {
        return live != null;
    }

    public String liveStatus() {
        return liveStatus;
    }

    /** Marks a surface seen, clearing its NEW marker. True if it was marked NEW. */
    public boolean markSeen(String surfaceId) {
        return surfaceId != null && newSurfaceIds.remove(surfaceId);
    }

    /** Surface ids live mode announced since the last full analysis. */
    public java.util.Set<String> newSurfaceIds() {
        return java.util.Set.copyOf(newSurfaceIds);
    }

    /**
     * Starts following the proxy.
     *
     * <p>Registers a response handler that only enqueues, and a worker that re-analyses once
     * traffic goes quiet. Off by default and off again on unload, because a proxy hook nobody
     * remembers turning on is a hook nobody suspects when the proxy feels slow.
     */
    public synchronized void startLive(boolean inScopeOnly, Consumer<String> status) {
        if (live != null) {
            return;
        }
        outOfScope = 0;
        lastOutOfScopeHost = "";
        LiveSession session = new LiveSession(corpus::get,
                exchanges -> engineOrLoad().analyze(exchanges),
                exchange -> {
                    if (!inScopeOnly || exchange.inScope()) {
                        return true;
                    }
                    lastOutOfScopeHost = exchange.host() + ":" + exchange.port();
                    return false;
                },
                update -> onLiveUpdate(update, status),
                t -> log.error("live analysis failed", t),
                result.get(), LiveSession.DEFAULT_QUIET, LiveSession.DEFAULT_MAX_DELAY);
        // Without this, "In-scope only" with an empty Burp scope - the state of every fresh
        // project - looked exactly like spidEy not working.
        session.onIgnored(count -> {
            outOfScope = count;
            liveStatus = liveBaseStatus + scopeNote();
            status.accept(liveStatus);
        });
        session.start();
        try {
            liveRegistration = api.proxy().registerResponseHandler(
                    new LiveFeed(session, t -> log.error("live feed failed", t)));
        } catch (RuntimeException e) {
            session.close();
            status.accept("Could not attach to the proxy: " + e.getMessage());
            return;
        }
        live = session;
        liveBaseStatus = "live: following the proxy" + (inScopeOnly ? " (in scope only)" : "");
        liveStatus = liveBaseStatus;
        status.accept(liveStatus);
        log.info("live mode on" + (inScopeOnly ? ", in scope only" : ""));
    }

    public synchronized void stopLive() {
        burp.api.montoya.core.Registration registration = liveRegistration;
        LiveSession session = live;
        liveRegistration = null;
        live = null;
        if (registration != null) {
            try {
                registration.deregister();
            } catch (RuntimeException e) {
                log.warn("could not detach the live proxy handler", e);
            }
        }
        if (session != null) {
            session.close();
            log.info("live mode off after " + session.accepted() + " exchange(s), "
                    + session.updates() + " update(s)");
        }
        liveStatus = "";
        liveBaseStatus = "";
    }

    private String scopeNote() {
        long count = outOfScope;
        if (count == 0) {
            return "";
        }
        return "  |  " + plural((int) Math.min(count, Integer.MAX_VALUE), "out-of-scope request")
                + " ignored (last: " + lastOutOfScopeHost + "). Untick In-scope only, or add the"
                + " host to Burp's scope.";
    }

    private void onLiveUpdate(LiveUpdate update, Consumer<String> status) {
        update.newSurfaces().forEach(surface -> newSurfaceIds.add(surface.id()));
        AnalysisResult finished = publishAnalysis(update.result());
        StringBuilder message = new StringBuilder("live: ").append(update.corpusSize())
                .append(" exchanges, ").append(finished.checklist().size()).append(" items");
        if (!update.newSurfaces().isEmpty()) {
            var byKey = update.result().templatesByKey();
            List<String> labels = update.newSurfaces().stream()
                    .map(s -> s.skillId() + " on " + (byKey.get(s.endpointKey()) == null
                            ? "?" : byKey.get(s.endpointKey()).label()))
                    .distinct().limit(4).toList();
            message.append("  |  NEW: ").append(String.join(", ", labels));
            if (update.newSurfaces().size() > 4) {
                message.append(" and ").append(update.newSurfaces().size() - 4).append(" more");
            }
            labels.forEach(l -> log.info("live: new surface " + l));
        }
        long refused = corpus.get().refused();
        if (refused > 0) {
            message.append("  |  corpus full, ").append(refused).append(" exchange(s) not added");
        }
        liveBaseStatus = message.toString();
        liveStatus = liveBaseStatus + scopeNote();
        status.accept(liveStatus);
        scheduleSave();
    }

    /**
     * Pulls the corpus out of Burp.
     *
     * <p>Proxy history is the ground truth - it is what the application actually did. The
     * sitemap is folded in afterwards because it carries endpoints that were seen once during
     * a crawl and have since scrolled out of anyone's attention, and duplicates are cheap to
     * drop by id.
     */
    private LiveCorpus collect(boolean inScopeOnly, TaskHandle handle,
                               java.util.Set<String> skipped) {
        // The corpus deduplicates by id and applies BodyRetention as entries arrive, so bodies
        // are kept only where a detector can read them - see BodyRetention for why no exemplar
        // ever loses one.
        LiveCorpus fresh = new LiveCorpus();
        try {
            for (ProxyHttpRequestResponse entry : api.proxy().history()) {
                handle.cancellation().check();
                HttpExchange exchange = ExchangeMapper.fromProxy(entry);
                if (!inScopeOnly || exchange.inScope()) {
                    fresh.offer(exchange);
                } else {
                    skipped.add(exchange.id());
                }
            }
        } catch (RuntimeException e) {
            log.error("could not read proxy history", e);
        }

        handle.setMessage("reading sitemap");
        try {
            for (var entry : api.siteMap().requestResponses()) {
                handle.cancellation().check();
                HttpExchange exchange = ExchangeMapper.fromSiteMap(entry);
                if (!inScopeOnly || exchange.inScope()) {
                    fresh.offer(exchange);
                } else {
                    skipped.add(exchange.id());
                }
            }
        } catch (RuntimeException e) {
            log.error("could not read the sitemap", e);
        }
        log.info("collected " + fresh.size() + " exchanges; response bodies kept "
                + fresh.retainedBodyBytes() / 1024 + " KB");
        return fresh;
    }

    public void setStatus(String itemId, ItemStatus status) {
        update(itemId, item -> item.withStatus(status));
    }

    public void setNotes(String itemId, String notes) {
        update(itemId, item -> item.withNotes(notes));
    }

    /**
     * Updates notes without republishing the result.
     *
     * <p>Called on every keystroke, so it must not fire the change listener: rebuilding the
     * checklist table under a text field the tester is typing into resets the caret and the
     * selection. The edit still reaches {@code userState} immediately and the file is written
     * by the debounce below, so nothing is lost if Burp is closed mid-sentence.
     */
    public void setNotesQuietly(String itemId, String notes) {
        AnalysisResult current = result.get();
        List<ChecklistItem> updated = new ArrayList<>(current.checklist().size());
        for (ChecklistItem item : current.checklist()) {
            if (item.id().equals(itemId)) {
                ChecklistItem next = item.withNotes(notes);
                userState.put(next.id(), SidecarStore.UserState.of(next));
                updated.add(next);
            } else {
                updated.add(item);
            }
        }
        result.set(new AnalysisResult(current.templates(), current.surfaces(), updated,
                current.skippedSkills()));
        scheduleSave();
    }

    /**
     * Hands the endpoint's real request to Repeater, so the tester lands in Burp's own editor
     * with the application's actual headers and body rather than a reconstruction.
     */
    public void sendToRepeater(ChecklistItem item) {
        exemplarFor(item.endpointKey()).ifPresentOrElse(exchange -> {
            try {
                var service = burp.api.montoya.http.HttpService.httpService(
                        exchange.host(), exchange.port(), exchange.tls());
                var request = burp.api.montoya.http.message.requests.HttpRequest.httpRequest(
                        service, rawRequest(exchange));
                api.repeater().sendToRepeater(request, "spidEy: " + item.testId());
                log.info("sent " + exchange.method() + " " + exchange.path() + " to Repeater");
            } catch (RuntimeException e) {
                log.error("could not send to Repeater", e);
            }
        }, () -> log.warn("no example request retained for this endpoint; run an analysis first"));
    }

    /**
     * Rebuilds the wire form of a captured exchange.
     *
     * <p>Bodies were decoded ISO-8859-1 precisely so this round-trips: every byte became one
     * character and becomes that byte again. A body longer than the retained head comes back
     * truncated, which Repeater will show honestly rather than corrupting.
     */
    private static String rawRequest(HttpExchange exchange) {
        StringBuilder out = new StringBuilder(512);
        out.append(exchange.method()).append(' ').append(exchange.pathAndQuery())
                .append(" HTTP/1.1\r\n");
        boolean hasHost = false;
        for (var header : exchange.requestHeaders()) {
            if (header.is("Host")) {
                hasHost = true;
            }
            out.append(header.name()).append(": ").append(header.value()).append("\r\n");
        }
        if (!hasHost) {
            out.append("Host: ").append(exchange.host()).append("\r\n");
        }
        out.append("\r\n").append(exchange.requestBody());
        return out.toString();
    }

    private void update(String itemId, java.util.function.UnaryOperator<ChecklistItem> change) {
        AnalysisResult current = result.get();
        List<ChecklistItem> updated = new ArrayList<>(current.checklist().size());
        for (ChecklistItem item : current.checklist()) {
            if (item.id().equals(itemId)) {
                ChecklistItem next = change.apply(item);
                userState.put(next.id(), SidecarStore.UserState.of(next));
                updated.add(next);
            } else {
                updated.add(item);
            }
        }
        publish(new AnalysisResult(current.templates(), current.surfaces(), updated,
                current.skippedSkills()));
        autosave();
    }

    /**
     * Writes the sidecar a couple of seconds after the last edit.
     *
     * <p>Debounced because notes fire a change per keystroke and the sidecar on a large
     * engagement is not a small file. A Swing timer is the right clock here: it coalesces on
     * the EDT, which is where every edit originates.
     */
    public void scheduleSave() {
        if (sidecar == null) {
            return;
        }
        SwingUtilities.invokeLater(() -> {
            saveTimer.setInitialDelay(SAVE_DEBOUNCE_MS);
            saveTimer.restart();
        });
    }

    /** Writes the sidecar if one has been chosen. Failure is logged, never thrown at the UI. */
    public void autosave() {
        Path target = sidecar;
        if (target == null) {
            return;
        }
        AnalysisResult current = result.get();
        try {
            SidecarStore.save(target, current.templates(), current.checklist(),
                    List.copyOf(probeEvidence.values()), Map.copyOf(payloadResults), Instant.now());
        } catch (IOException e) {
            log.error("could not write " + target, e);
        }
    }

    /** A captured exchange by id - history, live capture or probe evidence. */
    public java.util.Optional<HttpExchange> exchange(String id) {
        if (id == null || id.isEmpty()) {
            return java.util.Optional.empty();
        }
        java.util.Optional<HttpExchange> found = corpus.get().get(id);
        return found.isPresent() ? found : java.util.Optional.ofNullable(probeEvidence.get(id));
    }

    /** An exemplar request for an endpoint, if one was retained. */
    public java.util.Optional<HttpExchange> exemplarFor(String endpointKey) {
        return result.get().templates().stream()
                .filter(t -> t.key().equals(endpointKey))
                .flatMap(t -> t.exampleExchangeIds().stream())
                .map(id -> corpus.get().get(id).orElse(null))
                .filter(java.util.Objects::nonNull)
                .findFirst();
    }

    public String summary(AnalysisResult r, int exchanges) {
        long done = r.checklist().stream().filter(i -> i.status().isClosed()).count();
        return exchanges + " exchanges  ->  " + r.templates().size() + " endpoints  ->  "
                + r.surfaces().size() + " surfaces  ->  " + r.checklist().size()
                + " items (" + done + " done)";
    }

    private static String plural(int count, String noun) {
        return count + " " + noun + (count == 1 ? "" : "s");
    }

    /**
     * Publishes a new result and notifies the UI on the EDT, never off it.
     *
     * <p>At most one notification is queued at a time: the UI reads the latest result when it
     * runs, so a burst of live updates while the EDT is busy costs one refresh, not one each.
     */
    private void publish(AnalysisResult next) {
        result.set(next);
        if (changeQueued.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(() -> {
                changeQueued.set(false);
                onChange.run();
            });
        }
    }

    private final java.util.concurrent.atomic.AtomicBoolean changeQueued =
            new java.util.concurrent.atomic.AtomicBoolean();
}
