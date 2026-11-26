package com.ffffff.spidey.llm;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Ids;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.skill.Skill;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * The optional second pass: what the rules missed, according to a local model.
 *
 * <p>Deliberately second, and deliberately optional. The deterministic engine is the product;
 * this augments it. Everything here is arranged so a model's output cannot be mistaken for a
 * detection - findings arrive tagged {@link Origin#LLM}, they are scored below rule findings,
 * and every one of them has been checked against the text the model was shown.
 *
 * <p>Batches are grouped by the surface the rules already recognised, so each call can be
 * given that skill's own markdown body as its system prompt. That is the payoff of putting the
 * detector and the prompt in one file: the model analysing an upload endpoint is briefed by
 * the same document that knows how to spot one.
 */
public final class AiAnalyzer {

    /** Generation budget for a normal model. Comfortably above a full batch of findings. */
    private static final int OUTPUT_TOKENS = 1600;

    /**
     * Output budget for a reasoning model's answer.
     *
     * <p>Every call here sends {@code think: false}, so the budget is for the answer, not for
     * reasoning. It still has to be finite: a reasoning model left unbounded once ran past its
     * context window, and Ollama, shifting the context to make room, let it generate for over
     * eleven minutes with no end in sight. A cut-off answer fails cleanly as "not JSON".
     */
    private static final int THINKING_OUTPUT_TOKENS = 3000;

    /** Payload suggestions are a few lines of JSON: enough room for those, and no more. */
    private static final int PAYLOAD_OUTPUT_TOKENS = 1500;

    /** How long a tester waits for payloads before the call is stopped. */
    static final java.time.Duration PAYLOAD_TIMEOUT = java.time.Duration.ofMinutes(5);

    /** How long one AI-pass batch may run - a background job, but not an endless one. */
    static final java.time.Duration BATCH_TIMEOUT = java.time.Duration.ofMinutes(10);

    /**
     * Endpoints a skill needs before it earns a dedicated call with its own briefing.
     *
     * <p>Below this the tailored prompt is not worth a separate round trip and its prefill.
     */
    private static final int MIN_GROUP_FOR_OWN_CALL = 3;

    /** Prompt for endpoints the rule engine recognised nothing on. */
    private static final String GENERAL_PROMPT = """
            You are a senior web application penetration tester reviewing normalised HTTP
            endpoints captured by a proxy.

            A deterministic rule engine has already run and emitted the generic tests for each
            surface it recognised. Your job is what a rule cannot do: reason about the specific
            parameters, field names and flows in front of you.

            Look for:
            - A parameter or JSON field whose NAME implies server-side behaviour worth attacking
              on this particular endpoint.
            - A relationship BETWEEN two endpoints in the list - a value produced by one and
              consumed by another, a read model that mirrors a write model, a step that could be
              reached without the step before it.
            - A combination that is only interesting together: authenticated plus mutating plus
              an object reference, or a value the client sends that the server should own.

            Ground every finding in text you can copy from the endpoint block. Do not restate a
            generic test that already applies to every endpoint of this kind. If an endpoint is
            genuinely unremarkable, skip it rather than inventing something.
            """;

    private final LlmClient client;
    private final SurfacePacker packer;

    /**
     * Separates an AI finding's rationale from the evidence the model quoted, inside the one
     * rationale field a checklist item has. The detail panel splits on it to show the quote
     * as evidence.
     */
    public static final String EVIDENCE_MARKER = "\n\nEvidence quoted by the model: ";

    public AiAnalyzer(LlmClient client, SurfacePacker packer) {
        this.client = client;
        this.packer = packer;
    }

    /** Progress, so a run that takes minutes can say which minute it is on. */
    public record Progress(int batch, int totalBatches, String phase, int accepted, int rejected) {
    }

    /** Everything one AI pass produced. */
    public record Outcome(List<ChecklistItem> items,
                          List<FindingValidator.Rejection> rejected,
                          int batchesRun,
                          long millis,
                          int promptTokens,
                          int outputTokens) {

        public Outcome {
            items = items == null ? List.of() : List.copyOf(items);
            rejected = rejected == null ? List.of() : List.copyOf(rejected);
        }

        public static Outcome empty() {
            return new Outcome(List.of(), List.of(), 0, 0L, 0, 0);
        }
    }

    /**
     * Runs the pass.
     *
     * @param scope     endpoints to analyse - normally the non-static, in-scope ones
     * @param cancelled polled between batches; partial results are kept, never discarded
     */
    public Outcome analyze(AnalysisResult analysis,
                           List<EndpointTemplate> scope,
                           Map<String, HttpExchange> exemplars,
                           List<Skill> skills,
                           LlmModel model,
                           BooleanSupplier cancelled,
                           Consumer<Progress> progress) {

        Map<String, List<Surface>> surfacesByEndpoint = new LinkedHashMap<>();
        for (Surface surface : analysis.surfaces()) {
            surfacesByEndpoint.computeIfAbsent(surface.endpointKey(), k -> new ArrayList<>()).add(surface);
        }

        Map<String, Skill> skillsById = new LinkedHashMap<>();
        for (Skill skill : skills) {
            skillsById.put(skill.id(), skill);
        }
        Set<String> knownSkills = skillsById.keySet();

        // Group by the surface that was recognised, so each call gets the right briefing.
        Map<String, List<EndpointTemplate>> byPrimarySkill = new LinkedHashMap<>();
        for (EndpointTemplate template : scope) {
            List<Surface> found = surfacesByEndpoint.get(template.key());
            String group = (found == null || found.isEmpty()) ? "" : found.get(0).skillId();
            byPrimarySkill.computeIfAbsent(group, k -> new ArrayList<>()).add(template);
        }

        List<Batch> plan = planBatches(byPrimarySkill);

        String schema = SurfacePacker.findingsSchema(List.copyOf(knownSkills));
        List<ChecklistItem> items = new ArrayList<>();
        List<FindingValidator.Rejection> rejections = new ArrayList<>();
        int accepted = 0;
        int promptTokens = 0;
        int outputTokens = 0;
        int run = 0;
        long started = System.currentTimeMillis();

        for (Batch batch : plan) {
            if (cancelled.getAsBoolean()) {
                break;
            }
            run++;
            Skill skill = skillsById.get(batch.skillId());
            String system = (skill == null || skill.instructions().isBlank())
                    ? GENERAL_PROMPT
                    : skill.instructions();

            progress.accept(new Progress(run, plan.size(),
                    "analysing " + batch.endpoints().size() + " endpoints"
                            + (skill == null ? "" : " (" + skill.id() + ")"),
                    accepted, rejections.size()));

            int contextTokens = chooseContext(model);
            int systemTokens = TokenBudget.estimate(system, TokenBudget.Kind.PROSE);
            int budget = TokenBudget.contentAllowance(contextTokens, systemTokens, OUTPUT_TOKENS);

            SurfacePacker.Packed packed = packer.pack(
                    batch.endpoints(), exemplars, surfacesByEndpoint, budget);
            if (packed.endpoints().isEmpty()) {
                continue;
            }

            String userPrompt = packed.prompt() + SurfacePacker.outputContract();

            LlmResponse response;
            try {
                int output = model.thinking() ? THINKING_OUTPUT_TOKENS : OUTPUT_TOKENS;
                // Room for the prompt and the whole answer, so Ollama never shifts the context.
                response = client.complete(new LlmRequest(
                        model.id(), system, userPrompt, schema, Math.max(contextTokens, budget + output + 1024),
                        output, false, BATCH_TIMEOUT));
            } catch (LlmException e) {
                rejections.add(new FindingValidator.Rejection(
                        "batch " + run, "backend error: " + e.getMessage()));
                continue;
            }

            promptTokens += response.promptTokens();
            outputTokens += response.outputTokens();

            if (response.content().isBlank()) {
                rejections.add(new FindingValidator.Rejection("batch " + run,
                        response.truncated()
                                ? "model hit its generation limit before answering"
                                : "model returned no content"));
                continue;
            }

            FindingValidator.Result validated = FindingValidator.validate(
                    response.content(), packed.endpoints(), userPrompt, knownSkills);
            rejections.addAll(validated.rejected());

            for (AiFinding finding : validated.accepted()) {
                items.add(toChecklistItem(finding));
                accepted++;
            }
            progress.accept(new Progress(run, plan.size(), "done", accepted, rejections.size()));
        }

        return new Outcome(items, rejections, run,
                System.currentTimeMillis() - started, promptTokens, outputTokens);
    }

    /**
     * Asks the model for payloads shaped to one specific endpoint.
     *
     * <p>The complement to the skill packs, which necessarily carry generic values. A skill
     * knows {@code shell.php.png} is worth trying on any upload; only the traffic knows this
     * upload posts a base64 field called {@code avatar_b64} inside a JSON body, which is a
     * different request to build. This is on-demand and per item, because it is worth waiting
     * for on the one endpoint being worked and worthless as a batch job across four hundred.
     *
     * @return payloads that survived validation; empty only when the model answered and had
     *         nothing to add
     * @throws LlmException when the model could not be reached or its reply was unusable, so
     *         the tester is not told "nothing to add" about a call that never worked
     */
    public List<Payload> suggestPayloads(EndpointTemplate endpoint,
                                         ChecklistItem item,
                                         HttpExchange exemplar,
                                         Skill skill,
                                         LlmModel model) {
        String schema = """
                {
                  "type": "object",
                  "additionalProperties": false,
                  "required": ["payloads"],
                  "properties": {
                    "payloads": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name", "value", "where", "why", "expect"],
                        "properties": {
                          "name": {"type": "string"},
                          "value": {"type": "string"},
                          "where": {"type": "string"},
                          "why": {"type": "string"},
                          "expect": {"type": "string"}
                        }
                      }
                    }
                  }
                }
                """;

        Map<String, HttpExchange> exemplars = exemplar == null
                ? Map.of() : Map.of(endpoint.key(), exemplar);
        SurfacePacker.Packed packed = packer.pack(List.of(endpoint), exemplars, Map.of(), 3000);

        StringBuilder user = new StringBuilder(packed.prompt());
        user.append("\nTest to perform on endpoint [1]: ").append(item.title()).append('\n');
        if (!item.payloads().isEmpty()) {
            user.append("Generic payloads the skill already provides (do not repeat them):\n");
            for (Payload existing : item.payloads()) {
                user.append("  - ").append(existing.value()).append('\n');
            }
        }
        user.append("""

                ---
                Give payloads adapted to THIS endpoint: its real parameter names, its observed
                encoding, and the stack its headers suggest. Answer with JSON only.

                Fields:
                - "name": a short label.
                - "value": the raw value, NOT URL-encoded or escaped; it is encoded for its
                  position when sent. It must be something that can go straight into the request.
                - "where": exactly where it goes, using the real names from the request above:
                  "query parameter q", "JSON body field user.role", "header X-Forwarded-For",
                  "path segment after /users/".
                - "why": one sentence on what weakness it probes.
                - "expect": what in the response would show it worked, compared with the
                  original response (status, a field, an error message, a length change).

                Rules:
                - Do not repeat the generic payloads listed above.
                - Never return a value the request above already contains - sending it back
                  tests nothing.
                - If the test is a procedure (log out and replay, compare two sessions) rather
                  than a value to insert, return an empty list.
                - Prefer a few precise payloads to many variations of one idea.
                - If the endpoint gives you nothing to adapt to, return an empty list.
                """);

        String system = (skill == null || skill.instructions().isBlank())
                ? GENERAL_PROMPT : skill.instructions();

        LlmResponse response = client.complete(new LlmRequest(model.id(), system, user.toString(),
                schema, 8192, PAYLOAD_OUTPUT_TOKENS, false, PAYLOAD_TIMEOUT));
        if (response.content().isBlank()) {
            throw new LlmException(model.id() + " returned an empty reply");
        }

        Object parsed;
        try {
            parsed = com.ffffff.miner.core.Json.read(response.content());
        } catch (RuntimeException e) {
            if ("length".equalsIgnoreCase(response.finishReason())) {
                throw new LlmException(model.id() + " ran out of room before finishing its answer", e);
            }
            throw new LlmException(model.id() + " replied with something that is not JSON", e);
        }
        if (!(parsed instanceof Map<?, ?> root) || !(root.get("payloads") instanceof List<?> list)) {
            throw new LlmException(model.id() + " replied without a payloads list");
        }

        List<Payload> out = new ArrayList<>();
        for (Object entry : list) {
            if (!(entry instanceof Map<?, ?> payload)) {
                continue;
            }
            String value = text(payload.get("value"));
            if (value.isBlank()) {
                continue;
            }
            String name = text(payload.get("name"));
            String why = text(payload.get("why"));
            String where = text(payload.get("where"));
            String expect = text(payload.get("expect"));
            if (name.isBlank()) {
                name = "suggested";
            }
            // Marked destructive so the attack runner will never fire a
            // model-authored payload without an explicit confirmation.
            out.add(new Payload(Payload.MODEL_PREFIX + name, value, why, true, where, expect));
        }
        return out;
    }

    /**
     * Turns skill groups into calls.
     *
     * <p>Grouping by skill is what lets each call be briefed with that skill's own markdown
     * body, and on a real engagement it batches well - two hundred IDOR candidates become
     * twenty full batches. On a small target it does the opposite: a dozen skills each
     * matching one endpoint would mean a dozen round trips, each re-sending a system prompt
     * and each paying prefill, to analyse twelve endpoints.
     *
     * <p>So groups too small to be worth their own call are merged into a combined batch that
     * uses the general prompt. Losing the tailored briefing on a handful of endpoints costs
     * far less than eleven extra model round trips.
     */
    private static List<Batch> planBatches(Map<String, List<EndpointTemplate>> byPrimarySkill) {
        List<Batch> plan = new ArrayList<>();
        List<EndpointTemplate> leftovers = new ArrayList<>();

        for (var entry : byPrimarySkill.entrySet()) {
            List<EndpointTemplate> endpoints = entry.getValue();
            if (entry.getKey().isEmpty() || endpoints.size() < MIN_GROUP_FOR_OWN_CALL) {
                leftovers.addAll(endpoints);
                continue;
            }
            for (List<EndpointTemplate> batch
                    : SurfacePacker.batches(endpoints, SurfacePacker.DEFAULT_BATCH_SIZE)) {
                plan.add(new Batch(entry.getKey(), batch));
            }
        }
        for (List<EndpointTemplate> batch
                : SurfacePacker.batches(leftovers, SurfacePacker.DEFAULT_BATCH_SIZE)) {
            plan.add(new Batch("", batch));
        }
        return plan;
    }

    /**
     * Context window for a call.
     *
     * <p>Sized to the work, never left to the backend. Ollama 0.32 defaults to the model's full
     * trained context, which for a 262k model means allocating tens of gigabytes of KV cache
     * for a prompt of a few thousand tokens.
     */
    private static int chooseContext(LlmModel model) {
        int wanted = 16384;
        if (model.contextLength() > 0) {
            wanted = (int) Math.min(wanted, model.contextLength());
        }
        return Math.max(4096, wanted);
    }

    /**
     * Converts an accepted finding into a checklist row.
     *
     * <p>Scored deliberately low. Impact 3 and a likelihood derived from the model's own
     * confidence keep model suggestions below corroborated rule findings in the ranking, which
     * is where they belong: they are leads, not detections.
     */
    private static ChecklistItem toChecklistItem(AiFinding finding) {
        String testId = "ai-" + Ids.of(finding.category(), finding.title()).substring(0, 8);
        List<Payload> payloads = finding.payload().isBlank()
                ? List.of()
                // Named and flagged like every other model-authored payload: kept across a
                // re-analysis, and never fired without an explicit confirmation.
                : List.of(new Payload(Payload.MODEL_PREFIX + "suggested", finding.payload(),
                        "generated for this endpoint", true));

        String rationale = finding.rationale().isBlank()
                ? "Proposed by the local model."
                : finding.rationale();

        return new ChecklistItem(
                ChecklistItem.idFor(finding.endpointKey(), finding.category(), testId),
                "",
                finding.endpointKey(),
                finding.category(),
                testId,
                finding.title(),
                rationale + EVIDENCE_MARKER + finding.evidence(),
                3,
                finding.likelihood(),
                2,
                0.0,
                ItemStatus.TODO,
                Origin.LLM,
                payloads,
                List.of(),
                List.of(),
                "",
                Instant.now());
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private record Batch(String skillId, List<EndpointTemplate> endpoints) {
    }
}
