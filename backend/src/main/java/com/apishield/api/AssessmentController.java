package com.apishield.api;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.*;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
@CrossOrigin(origins = "${API_CORS_ORIGIN:http://localhost:5173}")
public class AssessmentController {
  private final JdbcTemplate db;
  public AssessmentController(JdbcTemplate db) { this.db = db; }

  public record TargetRequest(@NotBlank String name, @NotBlank String url) {}
  @GetMapping("/targets")
  public List<Map<String,Object>> targets() {
    return db.queryForList("SELECT id,name,base_url AS url,created_at FROM targets ORDER BY id DESC");
  }
  @PostMapping("/targets")
  public ResponseEntity<?> addTarget(@Valid @RequestBody TargetRequest req) {
    try {
      URI uri = validateTarget(req.url());
      Long id = db.queryForObject("INSERT INTO targets(name,base_url) VALUES (?,?) RETURNING id", Long.class, req.name().trim(), uri.toString());
      return ResponseEntity.status(201).body(Map.of("id",id,"name",req.name().trim(),"url",uri.toString()));
    } catch (IllegalArgumentException e) { return ResponseEntity.badRequest().body(Map.of("error",e.getMessage())); }
      catch (Exception e) { return ResponseEntity.status(409).body(Map.of("error","Target could not be registered. Check that it is not already registered.")); }
  }
  @GetMapping("/scans")
  public List<Map<String,Object>> scans() {
    return db.queryForList("SELECT s.id,s.status,s.started_at,s.completed_at,s.http_status,s.response_ms,t.name AS target_name,t.base_url AS target_url,(SELECT COUNT(*) FROM findings f WHERE f.scan_id=s.id) AS findings_count FROM scans s JOIN targets t ON t.id=s.target_id ORDER BY s.id DESC LIMIT 50");
  }
  @GetMapping("/scans/{id}/findings")
  public List<Map<String,Object>> findings(@PathVariable long id) {
    return db.queryForList("SELECT id,code,title,severity,evidence,remediation FROM findings WHERE scan_id=? ORDER BY id", id);
  }
  @PostMapping("/targets/{id}/scans")
  public ResponseEntity<?> scan(@PathVariable long id) {
    var rows = db.queryForList("SELECT id,name,base_url FROM targets WHERE id=?",id);
    if(rows.isEmpty()) return ResponseEntity.notFound().build();
    Map<String,Object> target=rows.get(0);
    Long scanId=db.queryForObject("INSERT INTO scans(target_id,status) VALUES (?,'RUNNING') RETURNING id",Long.class,id);
    long started=System.nanoTime();
    try {
      URI uri=validateTarget(String.valueOf(target.get("base_url")));
      HttpRequest request=HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(8)).method("HEAD",HttpRequest.BodyPublishers.noBody()).header("User-Agent","APIShield/1.0 (authorised security assessment)").build();
      HttpResponse<Void> response=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build().send(request,HttpResponse.BodyHandlers.discarding());
      long elapsed=Duration.ofNanos(System.nanoTime()-started).toMillis();
      List<String> missing=new ArrayList<>();
      Map<String,List<String>> headers=response.headers().map();
      check(headers,missing,"strict-transport-security","Strict-Transport-Security","Add HSTS when the API is served exclusively over HTTPS.");
      check(headers,missing,"x-content-type-options","X-Content-Type-Options","Set X-Content-Type-Options: nosniff.");
      check(headers,missing,"content-security-policy","Content-Security-Policy","Define a restrictive Content-Security-Policy where browser clients consume this API.");
      check(headers,missing,"referrer-policy","Referrer-Policy","Set a Referrer-Policy appropriate to the application.");
      check(headers,missing,"x-frame-options","X-Frame-Options","Set frame-ancestors in CSP or X-Frame-Options for browser-facing resources.");
      for(String code:missing) {
        String[] meta=metadata(code);
        db.update("INSERT INTO findings(scan_id,code,title,severity,evidence,remediation) VALUES (?,?,?,?,?,?)",scanId,code,meta[0],"LOW","Response did not include "+meta[1]+". This is an observation, not proof of exploitability.",meta[2]);
      }
      db.update("UPDATE scans SET status='COMPLETED',completed_at=NOW(),http_status=?,response_ms=?,summary=? WHERE id=?",response.statusCode(),elapsed,"Completed passive response-header checks. No exploit payloads were sent.",scanId);
      return ResponseEntity.ok(Map.of("scanId",scanId,"status","COMPLETED","httpStatus",response.statusCode(),"responseMs",elapsed,"findings",missing.size(),"note","Non-invasive HEAD request; findings require manual validation."));
    } catch(Exception e) {
      db.update("UPDATE scans SET status='FAILED',completed_at=NOW(),summary=? WHERE id=?","Assessment failed: target did not return a usable response.",scanId);
      return ResponseEntity.status(422).body(Map.of("scanId",scanId,"status","FAILED","error","The target could not be assessed. Verify it is reachable and permits HEAD requests."));
    }
  }
  private static void check(Map<String,List<String>> h,List<String> out,String key,String display,String fix){ if(!h.containsKey(key)) out.add(key); }
  private static String[] metadata(String code) {
    return switch(code) {
      case "strict-transport-security" -> new String[]{"HSTS header missing","Strict-Transport-Security","Enable HSTS after confirming HTTPS is enforced across the domain."};
      case "x-content-type-options" -> new String[]{"MIME-sniffing protection not observed","X-Content-Type-Options","Set X-Content-Type-Options: nosniff."};
      case "content-security-policy" -> new String[]{"Content Security Policy not observed","Content-Security-Policy","Define a restrictive CSP for browser-consumed resources."};
      case "referrer-policy" -> new String[]{"Referrer policy not observed","Referrer-Policy","Set an appropriate Referrer-Policy."};
      default -> new String[]{"Clickjacking protection not observed","X-Frame-Options","Set CSP frame-ancestors or X-Frame-Options."};
    };
  }
  private static URI validateTarget(String raw) {
    try {
      URI u=URI.create(raw.trim()).normalize();
      if(!"https".equalsIgnoreCase(u.getScheme())) throw new IllegalArgumentException("Only HTTPS targets are accepted.");
      if(u.getHost()==null || u.getUserInfo()!=null || u.getFragment()!=null) throw new IllegalArgumentException("Enter a valid HTTPS URL without credentials or fragments.");
      String host=u.getHost();
      if(host.equalsIgnoreCase("localhost") || host.endsWith(".localhost") || isIpLiteral(host)) throw new IllegalArgumentException("Local and IP-literal targets are blocked. Use a public DNS hostname.");
      for(InetAddress a:InetAddress.getAllByName(host)) if(!isPublic(a)) throw new IllegalArgumentException("Target resolves to a private, local, or reserved address and is blocked.");
      int port=u.getPort(); if(port!=-1 && port!=443) throw new IllegalArgumentException("Only the standard HTTPS port 443 is accepted.");
      String path = u.getRawPath();
      return new URI("https",null,host,-1,(path == null || path.isEmpty())?"/":path,u.getRawQuery(),null);
    } catch(IllegalArgumentException e) { throw e; }
      catch(Exception e) { throw new IllegalArgumentException("Target URL or DNS could not be validated."); }
  }
  private static boolean isIpLiteral(String h) { return h.matches("[0-9.]+") || h.contains(":"); }
  private static boolean isPublic(InetAddress a) {
    return !a.isAnyLocalAddress()&&!a.isLoopbackAddress()&&!a.isLinkLocalAddress()&&!a.isSiteLocalAddress()&&!a.isMulticastAddress();
  }
}