// A minimal client of Stress.Lookup: one lookup, its records printed.
package impl;

import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import stress.StressGrpc;
import stress.StressOuterClass.Address;
import stress.StressOuterClass.Query;

public final class MinClient {
    public static void main(String[] args) {
        ManagedChannel channel = ManagedChannelBuilder
            .forAddress("127.0.0.1", Integer.parseInt(args[0]))
            .usePlaintext()
            .build();
        Query query = Query.newBuilder().setFirstName(args[1]).setLastName(args[2]).build();
        var records = StressGrpc.newBlockingStub(channel).lookup(query);
        while (records.hasNext()) {
            Address a = records.next();
            System.out.printf("%s %s, %s, %s %s %s, %s%n", a.getFirstName(), a.getLastName(),
                a.getStreet(), a.getCity(), a.getState(), a.getZip(), a.getPhone());
        }
        channel.shutdownNow();
    }
}
