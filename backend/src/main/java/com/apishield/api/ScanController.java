package com.apishield.api;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
@CrossOrigin(origins = {"https://chandanlabs.github.io", "http://localhost:5173"})
public class ScanController {
    private final HttpClient client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();

    @PostMapping("/scans")
    public ResponseEntity<?> scan(@RequestBody ScanRequest request) {
        try {
            URI uri = validate(request.url());
            HttpRequest httpRequest = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(8))
                .method("HEAD", HttpRequest.BodyPublishers.noBody())
                .header("User-Agent", "APIShield/0.1 (authorised security assessment)")
                .build();
            HttpResponse<Void> response = client.send(httpRequest, HttpResponse.BodyHandlers.discarding());
            List<Map<String,String>> findings = new ArrayList<>();
            HttpHeaders headers = response.headers().map().entrySet().stream()
                .collect(HttpHeaders::new, (h,e) -> h.put(e.getKey(), e.getValue()), HttpHeaders::putAll);
            addHeaderFinding(findings, headers, "Strict-Transport-Security", "Missing HSTS response header", "MEDIUM");
            addHeaderFinding(findings, headers, "X-Content-Type-Options", "Missing X-Content-Type-Options response header", "LOW");
            addHeaderFinding(findings, headers, "Content-Security-Policy", "No Content-Security-Policy response header observed", "LOW");
            String cors = headers.getFirst("Access-Control-Allow-Origin");
            if ("*".equals(cors)) findings.add(finding("Wildcard CORS origin observed", "MEDIUM", "The response allows any origin. Confirm whether credentials or sensitive data are exposed before classifying this as exploitable."));
            String server = headers.getFirst("Server");
            if (server != null && !server.isBlank()) findings.add(finding("Server banner disclosed", "LOW", "The response includes a Server header: " + server));
            Map<String,Object> result = new LinkedHashMap<>();
            result.put("id", UUID.randomUUID().toString());
            result.put("target", uri.toString());
            result.put("statusCode", response.statusCode());
            result.put("checkedAt", Instant.now().toString());
            result.put("findings", findings);
            result.put("note", "HEAD-only baseline assessment. Absence of a header is an observation, not proof of exploitability.");
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.badRequest().body(Map.of("error", ex.getMessage()));
        } catch (Exception ex) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of("error", "Target could not be assessed safely. Check that it is reachable and accepts HEAD requests."));
        }
    }

    private URI validate(String raw) {
        if (raw == null || raw.isBlank()) throw new IllegalArgumentException("A target URL is required.");
        try {
            URI uri = URI.create(raw.trim()).normalize();
            if (!"https".equalsIgnoreCase(uri.getScheme())) throw new IllegalArgumentException("Only HTTPS targets are accepted for remote assessments.");
            if (uri.getHost() == null || uri.getUserInfo() != null) throw new IllegalArgumentException("Enter a valid HTTPS URL without embedded credentials.");
            if (uri.getPort() != -1 && uri.getPort() != 443) throw new IllegalArgumentException("Only the standard HTTPS port (443) is allowed.");
            if (uri.getRawPath() != null && uri.getRawPath().length() > 512) throw new IllegalArgumentException("Target path is too long.");
            InetAddress[] addresses = InetAddress.getAllByName(uri.getHost());
            if (addresses.length == 0) throw new IllegalArgumentException("Target host did not resolve.");
            for (InetAddress address : addresses) {
                if (address.isAnyLocalAddress() || address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isSiteLocalAddress() || address.isMulticastAddress())
                    throw new IllegalArgumentException("Private, local, link-local and multicast targets are blocked.");
                byte[] b = address.getAddress();
                if (b.length == 16 && (b[0] & 0xfe) == 0xfc) throw new IllegalArgumentException("IPv6 unique-local targets are blocked.");
            }
            return uri;
        } catch (UnknownHostException | IllegalArgumentException ex) {
            if (ex instanceof IllegalArgumentException iae) throw iae;
            throw new IllegalArgumentException("Target host could not be resolved.");
        }
    }
    private void addHeaderFinding(List<Map<String,String>> out, HttpHeaders h, String header, String title, String severity) {
        if (h.getFirst(header) == null) out.add(finding(title, severity, "This baseline check did not observe the header. Review the API's deployment context and client requirements."));
    }
    private Map<String,String> finding(String title, String severity, String evidence) {
        return Map.of("title", title, "severity", severity, "evidence", evidence, "status", "OPEN");
    }
    public record ScanRequest(String url) {}
}
