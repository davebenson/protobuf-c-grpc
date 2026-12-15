// A minimal client of Stress.Lookup: one lookup, its records printed.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"stress-go/pb"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatalf("usage: %s PORT FIRST LAST", os.Args[0])
	}
	conn, err := grpc.NewClient("127.0.0.1:"+os.Args[1],
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	st, err := pb.NewStressClient(conn).Lookup(context.Background(),
		&pb.Query{FirstName: os.Args[2], LastName: os.Args[3]})
	if err != nil {
		log.Fatal(err)
	}
	for {
		a, err := st.Recv()
		if err == io.EOF {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s %s, %s, %s %s %s, %s\n", a.FirstName, a.LastName,
			a.Street, a.City, a.State, a.Zip, a.Phone)
	}
}
