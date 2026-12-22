// The stress test's Java implementation: a server or a client of the service in
// ../stress.proto, with grpc-java. It speaks the driver's line protocol
// (../../common.h).
//
//   impl.StressMain server --port P [--book FILE]
//   impl.StressMain client --port P --method M --pending N --requests N
//                          --duration-ms D --echo-count C [--book FILE]
package impl;

import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import stress.StressGrpc;
import stress.StressOuterClass.Address;
import stress.StressOuterClass.Query;
import stress.StressOuterClass.Req;
import stress.StressOuterClass.Rsp;

public final class StressMain {
    static final List<String[]> book = new ArrayList<>();

    static boolean rowMatches(String[] r, String first, String last) {
        return (first.isEmpty() || first.equalsIgnoreCase(r[0]))
            && (last.isEmpty() || last.equalsIgnoreCase(r[1]));
    }

    static String[] queryFor(long id) {
        String[] r = book.get((int) (id % book.size()));
        if (id % 7 == 0) return new String[] {"Zzyzx", "Nobody"};
        if (id % 3 == 0) return new String[] {"", r[1]};
        return new String[] {r[0], r[1]};
    }

    static Rsp reply(Req r) {
        return Rsp.newBuilder().setId(r.getId()).setSentNs(r.getSentNs()).build();
    }

    static final class Service extends StressGrpc.StressImplBase {
        private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor();

        private static void answer(Req r, StreamObserver<Rsp> out) {
            out.onNext(reply(r));
            out.onCompleted();
        }

        @Override public void noop(Req r, StreamObserver<Rsp> out) {
            answer(r, out);
        }

        @Override public void spin(Req r, StreamObserver<Rsp> out) {
            long end = System.nanoTime() + r.getDurationMs() * 1_000_000L;
            while (System.nanoTime() < end) { }
            answer(r, out);
        }

        @Override public void delay(Req r, StreamObserver<Rsp> out) {
            timer.schedule(() -> answer(r, out), r.getDurationMs(), TimeUnit.MILLISECONDS);
        }

        @Override public StreamObserver<Req> echo(StreamObserver<Rsp> out) {
            return new StreamObserver<Req>() {
                @Override public void onNext(Req r) { out.onNext(reply(r)); }
                @Override public void onError(Throwable t) { }
                @Override public void onCompleted() { out.onCompleted(); }
            };
        }

        /** One answer: the first message's call, and how many came. */
        @Override public StreamObserver<Req> collect(StreamObserver<Rsp> out) {
            return new StreamObserver<Req>() {
                private final Rsp.Builder rsp = Rsp.newBuilder();
                private long n;
                @Override public void onNext(Req r) {
                    if (n++ == 0) rsp.setId(r.getId()).setSentNs(r.getSentNs());
                }
                @Override public void onError(Throwable t) { }
                @Override public void onCompleted() {
                    out.onNext(rsp.setCount(n).build());
                    out.onCompleted();
                }
            };
        }

        @Override public void lookup(Query q, StreamObserver<Address> out) {
            for (String[] r : book) {
                if (!rowMatches(r, q.getFirstName(), q.getLastName())) continue;
                out.onNext(Address.newBuilder().setId(q.getId()).setSentNs(q.getSentNs())
                    .setFirstName(r[0]).setLastName(r[1]).setStreet(r[2]).setCity(r[3])
                    .setState(r[4]).setZip(r[5]).setPhone(r[6]).build());
            }
            out.onCompleted();
        }
    }

    static final class Totals {
        long errors, wrong, expected;
        int[] latencies = new int[1024];
        int n;

        synchronized void reply(boolean ok, long sentNs) {
            if (!ok) wrong++;
            if (n == latencies.length) latencies = Arrays.copyOf(latencies, n * 2);
            latencies[n++] = (int) Math.max((System.nanoTime() - sentNs) / 1000, 0);
        }

        synchronized void expect(int k) { expected += k; }

        synchronized void failed(Throwable t) {
            if (errors++ == 0) System.err.println("client: a call failed: " + t);
        }
    }

    /** Checks each reply of one call and releases its slot at the end. */
    static final class Replies<T> implements StreamObserver<T> {
        interface Check<T> { void accept(T value); }
        private final Check<T> check;
        private final Totals totals;
        private final Semaphore slots;

        Replies(Check<T> check, Totals totals, Semaphore slots) {
            this.check = check;
            this.totals = totals;
            this.slots = slots;
        }
        @Override public void onNext(T value) { check.accept(value); }
        @Override public void onError(Throwable t) { totals.failed(t); slots.release(); }
        @Override public void onCompleted() { slots.release(); }
    }

    static void oneCall(StressGrpc.StressStub stub, Totals t, Semaphore slots, String method,
                        long id, int durationMs, int echoCount) {
        if (method.equals("mixed"))
            method = new String[] {"noop", "spin", "delay", "echo", "lookup", "collect"}[(int) (id % 6)];
        Replies<Rsp> rsp = new Replies<>(r -> t.reply(r.getId() == id, r.getSentNs()), t, slots);
        Req.Builder req = Req.newBuilder().setId(id).setDurationMs(durationMs);
        switch (method) {
            case "noop" -> { t.expect(1); stub.noop(req.setSentNs(System.nanoTime()).build(), rsp); }
            case "spin" -> { t.expect(1); stub.spin(req.setSentNs(System.nanoTime()).build(), rsp); }
            case "delay" -> { t.expect(1); stub.delay(req.setSentNs(System.nanoTime()).build(), rsp); }
            case "echo" -> {
                t.expect(echoCount);
                StreamObserver<Req> out = stub.echo(rsp);
                for (int i = 0; i < echoCount; i++) out.onNext(req.setSentNs(System.nanoTime()).build());
                out.onCompleted();
            }
            case "collect" -> {
                final int n = Math.max(echoCount, 1);
                t.expect(1);
                StreamObserver<Req> out = stub.collect(new Replies<Rsp>(
                    r -> t.reply(r.getId() == id && r.getCount() == n, r.getSentNs()), t, slots));
                for (int i = 0; i < n; i++) out.onNext(req.setSentNs(System.nanoTime()).build());
                out.onCompleted();
            }
            default -> {
                String[] q = queryFor(id);
                List<List<String>> matches = new ArrayList<>();
                for (String[] r : book)
                    if (rowMatches(r, q[0], q[1])) matches.add(Arrays.asList(r));
                t.expect(matches.size());
                stub.lookup(Query.newBuilder().setId(id).setSentNs(System.nanoTime())
                        .setFirstName(q[0]).setLastName(q[1]).build(),
                    new Replies<Address>(a -> t.reply(a.getId() == id && matches.contains(Arrays.asList(
                        a.getFirstName(), a.getLastName(), a.getStreet(), a.getCity(),
                        a.getState(), a.getZip(), a.getPhone())), a.getSentNs()), t, slots));
            }
        }
    }

    static int client(int port, String method, int pending, long requests, int durationMs,
                      int echoCount) throws Exception {
        ManagedChannel channel = ManagedChannelBuilder.forAddress("127.0.0.1", port)
            .usePlaintext().build();
        StressGrpc.newBlockingStub(channel).withWaitForReady()
            .withDeadlineAfter(30, TimeUnit.SECONDS).noop(Req.getDefaultInstance());
        System.out.println("ready");
        String line = new BufferedReader(new InputStreamReader(System.in)).readLine();
        if (line == null || !line.trim().equals("go")) return 1;

        StressGrpc.StressStub stub = StressGrpc.newStub(channel);
        Totals t = new Totals();
        Semaphore slots = new Semaphore(pending);
        long start = System.nanoTime();
        for (long id = 1; id <= requests; id++) {
            slots.acquire();
            oneCall(stub, t, slots, method, id, durationMs, echoCount);
        }
        slots.acquire(pending);
        double elapsed = (System.nanoTime() - start) / 1e9;
        channel.shutdownNow();

        synchronized (t) {
            int n = t.n;
            int[] lat = Arrays.copyOf(t.latencies, n);
            Arrays.sort(lat);
            double mean = 0, sq = 0;
            for (int x : lat) mean += x;
            mean = n > 0 ? mean / n : 0;
            for (int x : lat) sq += (x - mean) * (x - mean);
            System.out.printf("result completed=%d errors=%d replies=%d elapsed_s=%.6f mean_us=%.1f "
                + "stddev_us=%.1f min_us=%d p50_us=%d p99_us=%d max_us=%d%n",
                requests, t.errors, n, elapsed, mean, n > 0 ? Math.sqrt(sq / n) : 0.0,
                n > 0 ? lat[0] : 0, n > 0 ? lat[n / 2] : 0,
                n > 0 ? lat[(int) Math.min(n * 99L / 100, n - 1)] : 0, n > 0 ? lat[n - 1] : 0);
            return t.errors != 0 || t.wrong != 0 || n != t.expected ? 1 : 0;
        }
    }

    public static void main(String[] args) throws Exception {
        int port = 50099, pending = 10, durationMs = 1, echoCount = 4;
        long requests = 1000;
        String method = "noop", bookPath = null;
        for (int i = 1; i + 1 < args.length; i += 2) {
            String v = args[i + 1];
            switch (args[i]) {
                case "--port" -> port = Integer.parseInt(v);
                case "--method" -> method = v;
                case "--pending" -> pending = Integer.parseInt(v);
                case "--requests" -> requests = Long.parseLong(v);
                case "--duration-ms" -> durationMs = Integer.parseInt(v);
                case "--echo-count" -> echoCount = Integer.parseInt(v);
                case "--book" -> bookPath = v;
                default -> throw new IOException("unknown option " + args[i]);
            }
        }
        if (bookPath != null)
            for (String line : Files.readAllLines(Path.of(bookPath)))
                if (!line.isEmpty() && line.charAt(0) != '#') book.add(line.split("\t"));
        if (args.length > 0 && args[0].equals("server")) {
            var server = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", port))
                .addService(new Service()).build().start();
            System.out.println("ready");
            server.awaitTermination();
        } else {
            System.exit(client(port, method, pending, requests, durationMs, echoCount));
        }
    }
}
