// The stress test's Go implementation: a server or a client of the service in
// ../stress.proto, with grpc-go. It is started by the driver (../driver.cc)
// and speaks its line protocol (../common.h): it prints "ready" when it can
// (a server: listening; a client: connected), a client then waits for a line
// "go" on its standard input, and prints one line of results at the end.
//
//	stress-go server --port P [--book FILE]
//	stress-go client --port P --method M --pending N --requests N
//	                 --duration-ms D --echo-count C [--book FILE]
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"stress-go/pb"
)

// ---------------------------------------------------------------------------
// the address book, and the checks on it (the same as common.c)

type row struct{ first, last, street, city, state, zip, phone string }

var book []row

func loadBook(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		p := strings.Split(line, "\t")
		if len(p) != 7 {
			return fmt.Errorf("%s: bad line: %s", path, line)
		}
		book = append(book, row{p[0], p[1], p[2], p[3], p[4], p[5], p[6]})
	}
	if len(book) == 0 {
		return fmt.Errorf("%s: no records", path)
	}
	return sc.Err()
}

// An empty query field matches anything; names are compared ignoring case.
func rowMatches(r *row, first, last string) bool {
	return (first == "" || strings.EqualFold(first, r.first)) &&
		(last == "" || strings.EqualFold(last, r.last))
}

func countMatches(first, last string) uint64 {
	var n uint64
	for i := range book {
		if rowMatches(&book[i], first, last) {
			n++
		}
	}
	return n
}

// The query of call id: a person, or only a last name, or (every 7th)
// somebody who is not there.
func queryFor(id int64) (string, string) {
	r := &book[int(id)%len(book)]
	switch {
	case id%7 == 0:
		return "Zzyzx", "Nobody"
	case id%3 == 0:
		return "", r.last
	}
	return r.first, r.last
}

func addressValid(id int64, a *pb.Address) bool {
	first, last := queryFor(id)
	for i := range book {
		r := &book[i]
		if rowMatches(r, first, last) && a.FirstName == r.first &&
			a.LastName == r.last && a.Street == r.street && a.City == r.city &&
			a.State == r.state && a.Zip == r.zip && a.Phone == r.phone {
			return true
		}
	}
	return false
}

var base = time.Now()

func nowNs() int64 { return int64(time.Since(base)) }

func methodFor(name string, id int64) string {
	if name != "mixed" {
		return name
	}
	return [...]string{"noop", "spin", "delay", "echo", "lookup", "collect"}[id%6]
}

// ---------------------------------------------------------------------------
// the server

type service struct{ pb.UnimplementedStressServer }

func (service) Noop(_ context.Context, r *pb.Req) (*pb.Rsp, error) {
	return &pb.Rsp{Id: r.Id, SentNs: r.SentNs}, nil
}

func (s service) Spin(c context.Context, r *pb.Req) (*pb.Rsp, error) {
	end := time.Now().Add(time.Duration(r.DurationMs) * time.Millisecond)
	for time.Now().Before(end) {
	}
	return s.Noop(c, r)
}

func (s service) Delay(c context.Context, r *pb.Req) (*pb.Rsp, error) {
	time.Sleep(time.Duration(r.DurationMs) * time.Millisecond)
	return s.Noop(c, r)
}

func (service) Echo(st grpc.BidiStreamingServer[pb.Req, pb.Rsp]) error {
	for {
		r, err := st.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := st.Send(&pb.Rsp{Id: r.Id, SentNs: r.SentNs}); err != nil {
			return err
		}
	}
}

// Collect: one answer for the stream, for the first message's call, counting them.
func (service) Collect(st grpc.ClientStreamingServer[pb.Req, pb.Rsp]) error {
	rsp := &pb.Rsp{}
	for {
		r, err := st.Recv()
		if err == io.EOF {
			return st.SendAndClose(rsp)
		}
		if err != nil {
			return err
		}
		if rsp.Count == 0 {
			rsp.Id, rsp.SentNs = r.Id, r.SentNs
		}
		rsp.Count++
	}
}

func (service) Lookup(q *pb.Query, st grpc.ServerStreamingServer[pb.Address]) error {
	for i := range book {
		r := &book[i]
		if !rowMatches(r, q.FirstName, q.LastName) {
			continue
		}
		err := st.Send(&pb.Address{Id: q.Id, SentNs: q.SentNs, FirstName: r.first,
			LastName: r.last, Street: r.street, City: r.city, State: r.state,
			Zip: r.zip, Phone: r.phone})
		if err != nil {
			return err
		}
	}
	return nil
}

func runServer(port int) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	s := grpc.NewServer()
	pb.RegisterStressServer(s, service{})
	fmt.Println("ready")
	return s.Serve(l)
}

// ---------------------------------------------------------------------------
// a client

type options struct {
	port, pending, durationMs, echoCount int
	requests                             int64
	method                               string
}

type totals struct {
	mu                     sync.Mutex
	errors, replies, wrong uint64
	latencies              []uint32
	expected               atomic.Uint64
}

func (t *totals) reply(ok bool, sentNs int64) {
	d := (nowNs() - sentNs) / 1000
	if d < 0 {
		d = 0
	}
	t.mu.Lock()
	t.replies++
	if !ok {
		t.wrong++
	}
	t.latencies = append(t.latencies, uint32(d))
	t.mu.Unlock()
}

func (t *totals) failed(what string, err error) {
	t.mu.Lock()
	if t.errors == 0 {
		fmt.Fprintf(os.Stderr, "client %d: %s failed: %v\n", os.Getpid(), what, err)
	}
	t.errors++
	t.mu.Unlock()
}

func oneCall(c pb.StressClient, t *totals, o *options, id int64) {
	ctx := context.Background()
	switch m := methodFor(o.method, id); m {
	case "noop", "spin", "delay":
		req := &pb.Req{Id: id, SentNs: nowNs(), DurationMs: int32(o.durationMs)}
		t.expected.Add(1)
		var r *pb.Rsp
		var err error
		switch m {
		case "noop":
			r, err = c.Noop(ctx, req)
		case "spin":
			r, err = c.Spin(ctx, req)
		default:
			r, err = c.Delay(ctx, req)
		}
		if err != nil {
			t.failed(m, err)
			return
		}
		t.reply(r.Id == id, r.SentNs)
	case "echo":
		st, err := c.Echo(ctx)
		if err != nil {
			t.failed("Echo", err)
			return
		}
		t.expected.Add(uint64(o.echoCount))
		// the replies are read meanwhile, so that neither side blocks
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				r, err := st.Recv()
				if err == io.EOF {
					return
				}
				if err != nil {
					t.failed("Echo", err)
					return
				}
				t.reply(r.Id == id, r.SentNs)
			}
		}()
		for i := 0; i < o.echoCount; i++ {
			if err := st.Send(&pb.Req{Id: id, SentNs: nowNs()}); err != nil {
				break
			}
		}
		st.CloseSend()
		<-done
	case "collect":
		n := o.echoCount
		if n < 1 {
			n = 1
		}
		t.expected.Add(1)
		st, err := c.Collect(ctx)
		if err != nil {
			t.failed("Collect", err)
			return
		}
		for i := 0; i < n; i++ {
			if err := st.Send(&pb.Req{Id: id, SentNs: nowNs()}); err != nil {
				break
			}
		}
		r, err := st.CloseAndRecv()
		if err != nil {
			t.failed("Collect", err)
			return
		}
		t.reply(r.Id == id && r.Count == int64(n), r.SentNs)
	case "lookup":
		first, last := queryFor(id)
		t.expected.Add(countMatches(first, last))
		st, err := c.Lookup(ctx, &pb.Query{Id: id, SentNs: nowNs(), FirstName: first, LastName: last})
		if err != nil {
			t.failed("Lookup", err)
			return
		}
		for {
			a, err := st.Recv()
			if err == io.EOF {
				return
			}
			if err != nil {
				t.failed("Lookup", err)
				return
			}
			t.reply(a.Id == id && addressValid(id, a), a.SentNs)
		}
	}
}

func runClient(o *options) (int, error) {
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", o.port),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	c := pb.NewStressClient(conn)

	// one call that is not counted, so that the connection is up
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, err = c.Noop(ctx, &pb.Req{}, grpc.WaitForReady(true))
	cancel()
	if err != nil {
		return 1, fmt.Errorf("cannot connect: %w", err)
	}
	fmt.Println("ready")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != "go" {
		return 1, nil
	}

	var t totals
	sem := make(chan struct{}, o.pending)
	var wg sync.WaitGroup
	start := nowNs()
	for id := int64(1); id <= o.requests; id++ {
		sem <- struct{}{}
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			oneCall(c, &t, o, id)
			<-sem
		}(id)
	}
	wg.Wait()
	end := nowNs()

	expected := t.expected.Load()
	bad := t.errors != 0 || t.wrong != 0 || t.replies != expected
	if t.wrong != 0 {
		fmt.Fprintf(os.Stderr, "client %d: %d replies for the wrong call\n", os.Getpid(), t.wrong)
	}
	if t.replies != expected {
		fmt.Fprintf(os.Stderr, "client %d: %d replies, expected %d\n", os.Getpid(), t.replies, expected)
	}
	lat := t.latencies
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	var mean, stddev float64
	var min, p50, p99, max uint32
	if n := len(lat); n > 0 {
		var sum float64
		for _, x := range lat {
			sum += float64(x)
		}
		i99 := n * 99 / 100
		if i99 > n-1 {
			i99 = n - 1
		}
		mean = sum / float64(n)
		// the deviations from the mean, not sum(x^2) - mean^2: that loses digits
		var sq float64
		for _, x := range lat {
			sq += (float64(x) - mean) * (float64(x) - mean)
		}
		stddev = math.Sqrt(sq / float64(n))
		min, p50, p99, max = lat[0], lat[n/2], lat[i99], lat[n-1]
	}
	fmt.Printf("result completed=%d errors=%d replies=%d elapsed_s=%.6f mean_us=%.1f stddev_us=%.1f min_us=%d p50_us=%d p99_us=%d max_us=%d\n",
		o.requests, t.errors, t.replies, float64(end-start)/1e9, mean, stddev, min, p50, p99, max)
	if bad {
		return 1, nil
	}
	return 0, nil
}

// ---------------------------------------------------------------------------

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "server" && os.Args[1] != "client") {
		fmt.Fprintf(os.Stderr, "usage: %s server|client --port P [--method M --pending N --requests N --duration-ms D --echo-count C] [--book FILE]\n", os.Args[0])
		os.Exit(2)
	}
	role := os.Args[1]
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	o := &options{}
	var bookPath string
	fs.IntVar(&o.port, "port", 50099, "")
	fs.StringVar(&o.method, "method", "noop", "")
	fs.IntVar(&o.pending, "pending", 10, "")
	fs.Int64Var(&o.requests, "requests", 1000, "")
	fs.IntVar(&o.durationMs, "duration-ms", 1, "")
	fs.IntVar(&o.echoCount, "echo-count", 4, "")
	fs.StringVar(&bookPath, "book", "", "")
	fs.Parse(os.Args[2:])
	if bookPath != "" {
		if err := loadBook(bookPath); err != nil {
			fmt.Fprintf(os.Stderr, "stress-go: %v\n", err)
			os.Exit(2)
		}
	}
	var err error
	status := 0
	if role == "server" {
		err = runServer(o.port)
	} else {
		status, err = runClient(o)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "stress-go: %v\n", err)
		status = 1
	}
	os.Exit(status)
}
