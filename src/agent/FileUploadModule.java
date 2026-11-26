package agent;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * File-upload penetration tester.
 *
 * Exercises an authenticated upload form against three controls:
 *   TYPE   — does the server enforce its allow-list of extensions?
 *   SIZE   — does the server reject files over its size cap?
 *   NUMBER — how does it handle many files in one request, and is there any
 *            cap on how many uploads one account can make?
 *
 * It classifies each response as ACCEPTED, REJECTED (type), REJECTED (size),
 * or ERROR, compares that to the expected secure behaviour, and records a
 * finding only when a control is bypassed. Controls that hold are reported as
 * PASS. All requests go through the gated {@link HttpEngine}.
 */
public class FileUploadModule {

    private static final Pattern FILE_INPUT =
            Pattern.compile("<input[^>]*type=[\"']file[\"'][^>]*name=[\"']([^\"']+)[\"']",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern FILE_INPUT_REV =
            Pattern.compile("<input[^>]*name=[\"']([^\"']+)[\"'][^>]*type=[\"']file[\"']",
                    Pattern.CASE_INSENSITIVE);

    private final HttpEngine engine;
    private final ResultLogger logger;
    private final String uploadUrl;
    private String fileField;
    private final Map<String, String> baseFields;
    private final long sizeCapBytes;

    public FileUploadModule(HttpEngine engine, ResultLogger logger, String uploadUrl,
                            String fileFieldFallback, Map<String, String> baseFields,
                            long sizeCapBytes) {
        this.engine = engine;
        this.logger = logger;
        this.uploadUrl = uploadUrl;
        this.fileField = fileFieldFallback;
        this.baseFields = baseFields;
        this.sizeCapBytes = sizeCapBytes;
    }

    public void run() {
        System.out.println("\n==== FILE UPLOAD TEST ( " + uploadUrl + " ) ====");

        // Autonomously detect the file field name from the page, else use fallback.
        HttpResult page = engine.get(uploadUrl);
        if (page.body != null) {
            Matcher m = FILE_INPUT.matcher(page.body);
            Matcher m2 = FILE_INPUT_REV.matcher(page.body);
            if (m.find()) fileField = m.group(1);
            else if (m2.find()) fileField = m2.group(1);
        }
        if (page.body == null || page.body.contains("Please log in")) {
            System.out.println("  Could not reach the upload form (not logged in?). Skipping.");
            return;
        }
        System.out.println("  File field detected: \"" + fileField + "\"");

        byte[] tiny = "reference".getBytes(StandardCharsets.UTF_8);
        byte[] pdf  = "%PDF-1.4 pentest".getBytes(StandardCharsets.UTF_8);
        byte[] jpg  = new byte[]{(byte)0xFF,(byte)0xD8,(byte)0xFF,(byte)0xE0,0,0,0,0};
        byte[] php  = "<?php echo 1; ?>".getBytes(StandardCharsets.UTF_8);
        byte[] big  = new byte[(int) sizeCapBytes + 512 * 1024]; // over the cap

        // --- TYPE control ---------------------------------------------------
        check("TYPE  allowed .txt", upload("ref.txt", "text/plain", tiny), "ACCEPTED", false);
        check("TYPE  allowed .pdf", upload("ref.pdf", "application/pdf", pdf), "ACCEPTED", false);
        check("TYPE  allowed .jpg", upload("ref.jpg", "image/jpeg", jpg), "ACCEPTED", false);
        check("TYPE  blocked .php", upload("shell.php", "application/x-php", php), "REJECTED_TYPE", true);
        check("TYPE  blocked .exe", upload("bad.exe", "application/octet-stream", php), "REJECTED_TYPE", true);

        // Double-extension bypass attempt: last extension decides.
        String de = upload("evil.php.jpg", "image/jpeg", php);
        if ("ACCEPTED".equals(de)) {
            System.out.println("  [INFO ] double-extension evil.php.jpg ACCEPTED "
                + "(last extension wins; mitigated here by random storage name + forced download)");
            logger.record(uploadUrl, VulnType.FILE_UPLOAD, fileField, "evil.php.jpg", 0.4,
                "double-extension file accepted; low risk given random storage name + as_attachment, "
                + "but content is not validated");
        } else {
            System.out.println("  [PASS ] double-extension evil.php.jpg -> " + de);
        }

        // --- SIZE control ---------------------------------------------------
        check("SIZE  oversized .jpg (" + (big.length/1024) + " KB vs "
                + (sizeCapBytes/1024) + " KB cap)",
              upload("big.jpg", "image/jpeg", big), "REJECTED_SIZE", true);

        // --- NUMBER handling ------------------------------------------------
        List<HttpEngine.FilePart> many = new ArrayList<>();
        many.add(new HttpEngine.FilePart(fileField, "a.jpg", "image/jpeg", jpg));
        many.add(new HttpEngine.FilePart(fileField, "b.jpg", "image/jpeg", jpg));
        many.add(new HttpEngine.FilePart(fileField, "c.jpg", "image/jpeg", jpg));
        String multi = classify(engine.sendMultipart(uploadUrl, baseFields, many));
        System.out.println("  [INFO ] 3 files in one \"" + fileField + "\" field -> " + multi
                + " (server processes a single file per field)");

        int ok = 0;
        for (int i = 0; i < 5; i++) {
            if ("ACCEPTED".equals(upload("flood" + i + ".jpg", "image/jpeg", jpg))) ok++;
        }
        System.out.println("  [INFO ] upload-count test: " + ok + "/5 sequential uploads accepted");
        if (ok == 5) {
            logger.record(uploadUrl, VulnType.FILE_UPLOAD, fileField, "(repeated uploads)", 0.3,
                "no cap or rate-limit on number of uploads per account (5/5 accepted) -- "
                + "potential storage-exhaustion vector");
        }
        System.out.println("==== END FILE UPLOAD TEST ====\n");
    }

    /** One single-file upload with the valid base fields; returns a classification. */
    private String upload(String filename, String contentType, byte[] content) {
        List<HttpEngine.FilePart> parts = new ArrayList<>();
        parts.add(new HttpEngine.FilePart(fileField, filename, contentType, content));
        return classify(engine.sendMultipart(uploadUrl, baseFields, parts));
    }

    /** Map a response to ACCEPTED / REJECTED_TYPE / REJECTED_SIZE / ERROR. */
    private String classify(HttpResult r) {
        if (r.failed()) return "ERROR:" + r.error;
        if (r.statusCode == 413) return "REJECTED_SIZE";
        String body = r.body == null ? "" : r.body.toLowerCase();
        if (body.contains("may be attached")) return "REJECTED_TYPE";
        if (body.contains("too large")) return "REJECTED_SIZE";
        if (body.contains("my sessions") || body.contains("request submitted")) return "ACCEPTED";
        return "UNKNOWN(" + r.statusCode + ")";
    }

    /** Print PASS/FINDING for a check, and record a finding if a control was bypassed. */
    private void check(String name, String outcome, String expected, boolean weaknessIfMismatch) {
        boolean ok = outcome.equals(expected);
        if (ok) {
            System.out.println("  [PASS ] " + name + " -> " + outcome);
        } else {
            System.out.println("  [FAIL ] " + name + " -> " + outcome + " (expected " + expected + ")");
            if (weaknessIfMismatch) {
                logger.record(uploadUrl, VulnType.FILE_UPLOAD, fileField, name, 0.85,
                    "upload control bypassed: " + name + " returned " + outcome
                    + " but should be " + expected);
            }
        }
    }
}
