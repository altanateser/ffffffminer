package com.ffffff.miner.js.endpoints;

import com.ffffff.miner.core.Json;
import com.ffffff.miner.core.MarkerRange;
import com.ffffff.miner.core.ScanBody;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reads endpoints straight out of an OpenAPI or Swagger document.
 *
 * <p>Neither upstream tool looked at these, which is a strange gap: a served
 * {@code openapi.json} is a machine-readable list of every endpoint and method the API
 * has, including ones no client-side code ever calls. Structural parsing beats any regex
 * here.
 */
public final class OpenApiExtractor {

    private OpenApiExtractor() {
    }

    /** Cheap check before committing to a parse. */
    public static boolean looksLikeOpenApi(ScanBody body) {
        String head = body.prefix(4096);
        return (head.contains("\"openapi\"") || head.contains("\"swagger\""))
                && head.contains("\"paths\"");
    }

    /**
     * Extracts {@code paths} entries, one endpoint per path plus method.
     *
     * @return endpoints, or empty if the document does not parse
     */
    public static List<EndpointExtractor.Endpoint> extract(ScanBody body, int maxResults) {
        List<EndpointExtractor.Endpoint> out = new ArrayList<>();
        Map<String, Object> document;
        try {
            document = Json.readObject(body.text());
        } catch (RuntimeException e) {
            return out;
        }

        Object basePathRaw = document.get("basePath");
        String basePath = (basePathRaw instanceof String s) ? s : "";

        if (!(document.get("paths") instanceof Map<?, ?> paths)) {
            return out;
        }

        for (Map.Entry<?, ?> entry : paths.entrySet()) {
            if (out.size() >= maxResults) {
                break;
            }
            String path = String.valueOf(entry.getKey());
            if (path.isBlank()) {
                continue;
            }
            String full = basePath.isEmpty() ? path : basePath + path;

            if (entry.getValue() instanceof Map<?, ?> operations) {
                boolean added = false;
                for (Map.Entry<?, ?> operation : operations.entrySet()) {
                    String method = String.valueOf(operation.getKey()).toUpperCase(Locale.ROOT);
                    if (!isHttpMethod(method)) {
                        continue;
                    }
                    out.add(new EndpointExtractor.Endpoint(
                            full, EndpointExtractor.Origin.OPENAPI, method, new MarkerRange(0, 0)));
                    added = true;
                    if (out.size() >= maxResults) {
                        break;
                    }
                }
                if (!added) {
                    out.add(new EndpointExtractor.Endpoint(
                            full, EndpointExtractor.Origin.OPENAPI, "", new MarkerRange(0, 0)));
                }
            } else {
                out.add(new EndpointExtractor.Endpoint(
                        full, EndpointExtractor.Origin.OPENAPI, "", new MarkerRange(0, 0)));
            }
        }
        return out;
    }

    private static boolean isHttpMethod(String value) {
        return switch (value) {
            case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE" -> true;
            default -> false;
        };
    }
}
