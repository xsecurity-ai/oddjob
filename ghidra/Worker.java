import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.ValueLayout;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Takes one file from Oddjob, has Ghidra read it, sends back what it found, and
 * exits. The container restarts with an empty disk for the next one.
 *
 * Ghidra runs as a separate process, because the file may exploit it. That
 * process has no copy of the secret and cannot read it here: this one is not
 * dumpable (so /proc and ptrace are closed to it) and takes no JVM attach. It is
 * killed, with whatever it started, before its answer is opened.
 */
public final class Worker {
    private static final Path WORK = Path.of("/work");
    private static final Path INPUT = WORK.resolve("in/program");
    private static final Path OUTPUT = WORK.resolve("out/result.jsonl");
    private static final Duration PAUSE = Duration.ofSeconds(10);
    private static final long MAX_RESULT = 64L << 20;
    private static final int PR_SET_DUMPABLE = 4;

    private static final HttpClient HTTP = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(10))
        .followRedirects(HttpClient.Redirect.NEVER).build();

    private Worker() {
    }

    public static void main(String[] args) throws Exception {
        closeToOthers();
        if (args.length > 0 && args[0].equals("analyze")) {
            // For tests: the file on standard input, the answer on standard output.
            Files.createDirectories(INPUT.getParent());
            Files.copy(System.in, INPUT);
            String why = analyze(args.length > 1 ? Long.parseLong(args[1]) : 600);
            if (why != null) {
                System.err.println(why);
                System.exit(1);
            }
            try (InputStream in = Files.newInputStream(OUTPUT, LinkOption.NOFOLLOW_LINKS)) {
                in.transferTo(System.out);
            }
            System.out.flush();
            return;
        }
        serve();
    }

    private static void closeToOthers() throws Exception {
        Linker linker = Linker.nativeLinker();
        try (Arena arena = Arena.ofConfined()) {
            Object rc;
            try {
                rc = linker.downcallHandle(linker.defaultLookup().find("prctl").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
                        ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG),
                    Linker.Option.firstVariadicArg(1))
                    .invokeWithArguments(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);
            } catch (Throwable e) {
                throw new IllegalStateException("prctl", e);
            }
            if (!Integer.valueOf(0).equals(rc)) {
                throw new IllegalStateException("prctl refused");
            }
        }
    }

    // ------------------------------------------------------------------ Oddjob
    private static void serve() throws Exception {
        String url = System.getenv().getOrDefault("ODDJOB_URL", "http://app:8000").replaceAll("/+$", "");
        String secret = System.getenv().getOrDefault("ODDJOB_GHIDRA_SECRET", "").strip();
        if (secret.length() < 32) {
            say("ODDJOB_GHIDRA_SECRET is not set, or is shorter than 32 characters. Nothing to do.");
            Thread.sleep(Duration.ofMinutes(5));
            return;
        }
        String last = "";
        while (true) {
            String now;
            try {
                HttpResponse<String> r = HTTP.send(request(url, "next", secret)
                    .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 200) {
                    job(url, secret, r.body());
                    return;
                }
                now = r.statusCode() == 204 ? "Connected to Oddjob. Waiting for a file."
                    : r.statusCode() == 401 ? "Oddjob does not accept this secret."
                    : "Oddjob answered " + r.statusCode() + ".";
            } catch (IOException e) {
                now = "Cannot reach Oddjob at " + url + ".";
            }
            if (!now.equals(last)) {
                say(now);
                last = now;
            }
            Thread.sleep(PAUSE);
        }
    }

    private static HttpRequest.Builder request(String url, String what, String secret) {
        return HttpRequest.newBuilder(URI.create(url + "/api/ghidra/" + what))
            .timeout(Duration.ofMinutes(10)).header("Authorization", "Bearer " + secret);
    }

    private static void job(String url, String secret, String body) throws Exception {
        String ticket = field(body, "\"job\"\\s*:\\s*\"([A-Za-z0-9_-]{20,100})\"");
        String sha256 = field(body, "\"sha256\"\\s*:\\s*\"([0-9a-f]{64})\"");
        long seconds = Long.parseLong(field(body, "\"seconds\"\\s*:\\s*(\\d{1,6})"));
        long size = Long.parseLong(field(body, "\"size\"\\s*:\\s*(\\d{1,12})"));
        say("Reading a file of " + size + " bytes, for up to " + seconds / 60 + " minutes.");
        String why;
        try {
            fetch(url, secret, ticket, sha256, size);
            why = analyze(seconds);
        } catch (IOException e) {
            why = "the worker could not store or read the file";
        }
        HttpRequest.BodyPublisher answer = why == null ? HttpRequest.BodyPublishers.ofInputStream(Worker::output)
            : HttpRequest.BodyPublishers.ofString("{\"k\":\"failed\",\"why\":\"" + why + "\"}\n");
        for (int i = 0; i < 5; i++) {
            try {
                int code = HTTP.send(request(url, "result", secret).header("X-Ghidra-Job", ticket)
                    .header("Content-Type", "application/x-ndjson").POST(answer).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode();
                say(why == null ? "Sent the result: " + code + "." : "Failed: " + why + ".");
                if (code < 500) {
                    return;
                }
            } catch (IOException e) {
                say("Cannot send the result.");
            }
            Thread.sleep(PAUSE);
        }
    }

    private static InputStream output() {
        try {
            return Files.newInputStream(OUTPUT, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void fetch(String url, String secret, String ticket, String sha256, long size) throws Exception {
        HttpResponse<InputStream> r = HTTP.send(request(url, "file", secret).header("X-Ghidra-Job", ticket).GET()
            .build(), HttpResponse.BodyHandlers.ofInputStream());
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        Files.createDirectories(INPUT.getParent());
        long got = 0;
        try (InputStream in = new DigestInputStream(r.body(), digest);
             OutputStream to = Files.newOutputStream(INPUT, StandardOpenOption.CREATE_NEW)) {
            byte[] buf = new byte[1 << 16];
            for (int n; got <= size && (n = in.read(buf)) > 0; got += n) {
                to.write(buf, 0, n);
            }
        }
        if (r.statusCode() != 200 || got != size || !HexFormat.of().formatHex(digest.digest()).equals(sha256)) {
            throw new IOException("the file did not arrive whole");
        }
    }

    private static String field(String body, String pattern) throws IOException {
        Matcher m = Pattern.compile(pattern).matcher(body);
        if (!m.find()) {
            throw new IOException("Oddjob's answer has no job");
        }
        return m.group(1);
    }

    // ------------------------------------------------------------------ Ghidra
    /** Null when OUTPUT holds an answer, or why there is none. */
    private static String analyze(long seconds) throws Exception {
        for (String d : List.of("home", "tmp", "project", "out")) {
            Files.createDirectories(WORK.resolve(d));
        }
        long start = System.currentTimeMillis() / 1000;
        ProcessBuilder pb = new ProcessBuilder("/opt/ghidra/support/analyzeHeadless",
            WORK.resolve("project").toString(), "p", "-import", INPUT.toString(),
            "-readOnly", "-scriptPath", "/opt/oddjob/scripts",
            "-analysisTimeoutPerFile", Long.toString(seconds / 2),
            "-postScript", "OddjobExport.java", OUTPUT.toString(), Long.toString(start + seconds * 9 / 10));
        Map<String, String> env = pb.environment();
        String java = env.get("JAVA_HOME");
        String heap = env.getOrDefault("GHIDRA_HEAP", "2G");
        env.clear();
        env.putAll(Map.of("PATH", java + "/bin:/usr/bin:/bin", "JAVA_HOME", java, "LANG", "C.UTF-8",
            "HOME", WORK.resolve("home").toString(), "TMPDIR", WORK.resolve("tmp").toString(),
            "GHIDRA_MAXMEM", heap, "GHIDRA_HEADLESS_JAVA_OPTIONS",
            "-Djava.io.tmpdir=/work/tmp -Duser.home=/work/home -XX:+ExitOnOutOfMemoryError"));
        pb.directory(WORK.toFile()).redirectErrorStream(true);
        Process p = pb.start();
        p.getOutputStream().close();
        StringBuffer tail = new StringBuffer();
        Thread reader = Thread.ofPlatform().daemon().start(() -> listen(p.getInputStream(), tail));
        boolean finished = p.waitFor(seconds, TimeUnit.SECONDS);
        killAll();
        reader.join(2000);
        if (System.getenv("GHIDRA_DEBUG") != null) {
            System.err.println(tail);
        }
        wipe(WORK.resolve("in"));
        wipe(WORK.resolve("project"));
        BasicFileAttributes at = Files.exists(OUTPUT, LinkOption.NOFOLLOW_LINKS)
            ? Files.readAttributes(OUTPUT, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS) : null;
        if (at != null && at.isRegularFile() && at.size() > MAX_RESULT) {
            return "the result is larger than " + (MAX_RESULT >> 20) + " MB";
        }
        if (!finished) {
            return "it took longer than " + seconds / 60 + " minutes";
        }
        if (at == null || !at.isRegularFile() || at.size() == 0) {
            return tail.indexOf("No load spec found") >= 0 ? "Ghidra does not recognize this file format"
                : tail.indexOf("OutOfMemoryError") >= 0 ? "Ghidra ran out of memory"
                : "Ghidra stopped before it finished";
        }
        return null;
    }

    private static void listen(InputStream in, StringBuffer tail) {
        byte[] buf = new byte[8192];
        try (in) {
            for (int n; (n = in.read(buf)) > 0;) {
                tail.append(new String(buf, 0, n, StandardCharsets.ISO_8859_1));
                if (tail.length() > 1 << 18) {
                    tail.delete(0, tail.length() - (1 << 17));
                }
            }
        } catch (IOException e) {
            // Its end was closed with it.
        }
    }

    /** Everything else in this container: Ghidra, and whatever it may have become. */
    private static void killAll() throws InterruptedException {
        long self = ProcessHandle.current().pid();
        for (int i = 0; i < 50; i++) {
            List<ProcessHandle> others = ProcessHandle.allProcesses()
                .filter(h -> h.pid() != self && h.pid() != 1 && !zombie(h.pid())).toList();
            if (others.isEmpty()) {
                return;
            }
            others.forEach(ProcessHandle::destroyForcibly);
            Thread.sleep(100);
        }
        // Reading the answer beside a live process is what this is here to avoid.
        throw new IllegalStateException("a process could not be stopped");
    }

    private static boolean zombie(long pid) {
        try {
            String s = Files.readString(Path.of("/proc/" + pid + "/stat"), StandardCharsets.ISO_8859_1);
            return s.startsWith("Z", s.lastIndexOf(')') + 2);
        } catch (IOException e) {
            return true;
        }
    }

    private static void wipe(Path dir) throws IOException {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) throws IOException {
                Files.delete(f);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path d, IOException e) throws IOException {
                Files.delete(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static void say(String s) {
        System.out.println(s);
    }
}
