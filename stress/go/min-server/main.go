// A minimal server of Stress.Lookup: grpc-go.
package main

import (
	"log"
	"net"
	"os"
	"strings"

	"google.golang.org/grpc"

	"stress-go/pb"
)

type server struct {
	pb.UnimplementedStressServer
	rows [][]string
}

func (s *server) Lookup(q *pb.Query, st grpc.ServerStreamingServer[pb.Address]) error {
	for _, r := range s.rows {
		if (q.FirstName != "" && !strings.EqualFold(q.FirstName, r[0])) ||
			(q.LastName != "" && !strings.EqualFold(q.LastName, r[1])) {
			continue
		}
		err := st.Send(&pb.Address{FirstName: r[0], LastName: r[1], Street: r[2],
			City: r[3], State: r[4], Zip: r[5], Phone: r[6]})
		if err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) != 3 {
		log.Fatalf("usage: %s PORT BOOK", os.Args[0])
	}
	data, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	s := &server{}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(line, "\t"); len(f) == 7 && line[0] != '#' {
			s.rows = append(s.rows, f)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	g := grpc.NewServer()
	pb.RegisterStressServer(g, s)
	log.Fatal(g.Serve(l))
}
