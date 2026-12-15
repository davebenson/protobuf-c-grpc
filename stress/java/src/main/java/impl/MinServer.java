// A minimal server of Stress.Lookup: grpc-java.
package impl;

import io.grpc.ServerBuilder;
import io.grpc.stub.StreamObserver;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import stress.StressGrpc;
import stress.StressOuterClass.Address;
import stress.StressOuterClass.Query;

public final class MinServer extends StressGrpc.StressImplBase {
    private final List<String[]> rows;

    private MinServer(List<String[]> rows) {
        this.rows = rows;
    }

    @Override
    public void lookup(Query q, StreamObserver<Address> out) {
        for (String[] r : rows) {
            if ((!q.getFirstName().isEmpty() && !q.getFirstName().equalsIgnoreCase(r[0]))
                    || (!q.getLastName().isEmpty() && !q.getLastName().equalsIgnoreCase(r[1])))
                continue;
            out.onNext(Address.newBuilder().setFirstName(r[0]).setLastName(r[1])
                .setStreet(r[2]).setCity(r[3]).setState(r[4]).setZip(r[5])
                .setPhone(r[6]).build());
        }
        out.onCompleted();
    }

    public static void main(String[] args) throws Exception {
        List<String[]> rows = Files.readAllLines(Path.of(args[1])).stream()
            .filter(line -> !line.isEmpty() && line.charAt(0) != '#')
            .map(line -> line.split("\t"))
            .toList();
        ServerBuilder.forPort(Integer.parseInt(args[0]))
            .addService(new MinServer(rows))
            .build()
            .start()
            .awaitTermination();
    }
}
