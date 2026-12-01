package snellv6

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// firstBytes returns the first fingerprintLen bytes a default-mode client
// sends for psk.
func firstBytes(t *testing.T, psk []byte) [fingerprintLen]byte {
	t.Helper()
	client, err := NewClient(ClientOptions{PSK: psk, Mode: ModeDefault})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go client.DialConn(a, M.ParseSocksaddr("example.com:443"))
	var head [fingerprintLen]byte
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(b, head[:]); err != nil {
		t.Fatal(err)
	}
	return head
}

// Each stream matches the fingerprint of its own PSK and no other, over
// many PSKs and several streams each; random bytes match none.
func TestFingerprintIdentifiesPSK(t *testing.T) {
	const users, streams = 500, 3
	psks := make([][]byte, users)
	prints := make([]*fingerprint, users)
	minFixed := fingerprintLen
	for i := range psks {
		psks[i] = []byte(fmt.Sprintf("%08x-1111-4111-8111-%012d", i*7919, i))
		prints[i] = newFingerprint(NewProfile(psks[i]))
		minFixed = min(minFixed, len(prints[i].fixed))
	}
	if minFixed < fingerprintLen-saltLen {
		t.Fatalf("a fingerprint has %d fixed bytes, want at least %d", minFixed, fingerprintLen-saltLen)
	}
	for i := range psks {
		for range streams {
			head := firstBytes(t, psks[i])
			for j := range prints {
				if got := prints[j].match(&head); got != (i == j) {
					t.Fatalf("stream of psk %d: fingerprint %d match = %v", i, j, got)
				}
			}
		}
	}
	for range 10000 {
		var head [fingerprintLen]byte
		rand.Read(head[:])
		for j := range prints {
			if prints[j].match(&head) {
				t.Fatalf("random bytes match fingerprint %d", j)
			}
		}
	}
	t.Logf("%d psks: fixed bytes per fingerprint >= %d of %d", users, minFixed, fingerprintLen)
}

type recordingHandler struct {
	users chan int
}

func (h recordingHandler) user(ctx context.Context) {
	user, ok := auth.UserFromContext[int](ctx)
	if !ok {
		user = -1
	}
	h.users <- user
}

func (h recordingHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.user(ctx)
	go func() {
		io.Copy(conn, conn)
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()
}

func (h recordingHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.user(ctx)
	go func() {
		defer conn.Close()
		front, rear := N.CalculateFrontHeadroom(conn), N.CalculateRearHeadroom(conn)
		for {
			packet := buf.NewSize(front + 2048 + rear)
			packet.Resize(front, 0)
			from, err := conn.ReadPacket(packet)
			if err != nil {
				packet.Release()
				return
			}
			if conn.WritePacket(packet, from) != nil {
				return
			}
		}
	}()
}

func serve(t *testing.T, service *MultiService[int]) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if service.NewConnection(context.Background(), conn, M.SocksaddrFromNet(conn.RemoteAddr()), nil) != nil {
					conn.Close()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func echoTCP(server string, options ClientOptions) error {
	client, err := NewClient(options)
	if err != nil {
		return err
	}
	var conn net.Conn
	if options.Reuse {
		defer client.Close()
		conn, err = client.DialContext(context.Background(), M.ParseSocksaddr("example.com:443"))
	} else {
		var raw net.Conn
		raw, err = net.Dial("tcp", server)
		if err != nil {
			return err
		}
		conn, err = client.DialConn(raw, M.ParseSocksaddr("example.com:443"))
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("hello through snell")
	if _, err = conn.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err = io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return fmt.Errorf("echo %q", got)
	}
	return nil
}

func echoUDP(server string, psk []byte) error {
	client, err := NewClient(ClientOptions{PSK: psk, Mode: ModeDefault})
	if err != nil {
		return err
	}
	raw, err := net.Dial("tcp", server)
	if err != nil {
		return err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	packetConn, err := client.DialPacketConn(raw)
	if err != nil {
		return err
	}
	target := M.ParseSocksaddrHostPort("203.0.113.1", 443).UDPAddr()
	msg := []byte("udp through snell")
	if _, err = packetConn.WriteTo(msg, target); err != nil {
		return err
	}
	got := make([]byte, 64)
	n, _, err := packetConn.ReadFrom(got)
	if err != nil {
		return err
	}
	if !bytes.Equal(got[:n], msg) {
		return fmt.Errorf("echo %q", got[:n])
	}
	return nil
}

func TestPerUserPSK(t *testing.T) {
	const nodePSK = "node-psk-0123456789"
	pskA := []byte("aaaaaaaa-1111-4111-8111-000000000001")
	pskB := []byte("aaaaaaaa-1111-4111-8111-000000000002")
	handler := recordingHandler{users: make(chan int, 16)}
	service, err := NewMultiService[int](ServerOptions{PSK: []byte(nodePSK), Mode: ModeDefault, Handler: handler})
	if err != nil {
		t.Fatal(err)
	}
	// 1 and 2 log in with their own PSK, 3 with a user key under the node PSK.
	err = service.UpdateUserSet([]int{1, 2, 3}, [][]byte{nil, nil, []byte("key-3")}, [][]byte{pskA, pskB, nil})
	if err != nil {
		t.Fatal(err)
	}
	server := serve(t, service)
	dialer := func(o ClientOptions) ClientOptions {
		o.Mode = ModeDefault
		o.Dialer = N.SystemDialer
		o.Server = M.ParseSocksaddr(server)
		return o
	}
	expectUser := func(t *testing.T, want int) {
		t.Helper()
		select {
		case got := <-handler.users:
			if got != want {
				t.Fatalf("authenticated as %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no connection reached the handler")
		}
	}
	for _, c := range []struct {
		name    string
		options ClientOptions
		user    int
	}{
		{"own psk A", ClientOptions{PSK: pskA}, 1},
		{"own psk B", ClientOptions{PSK: pskB}, 2},
		{"own psk A, reuse", ClientOptions{PSK: pskA, Reuse: true}, 1},
		// A client ID next to an own PSK does not change who it is.
		{"own psk A with B's client id", ClientOptions{PSK: pskA, UserKey: []byte("key-3")}, 1},
		{"node psk + user key", ClientOptions{PSK: []byte(nodePSK), UserKey: []byte("key-3")}, 3},
		{"node psk + user key, reuse", ClientOptions{PSK: []byte(nodePSK), UserKey: []byte("key-3"), Reuse: true}, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := echoTCP(server, dialer(c.options)); err != nil {
				t.Fatal(err)
			}
			expectUser(t, c.user)
		})
	}
	t.Run("udp own psk B", func(t *testing.T) {
		if err := echoUDP(server, pskB); err != nil {
			t.Fatal(err)
		}
		expectUser(t, 2)
	})
	for _, c := range []struct {
		name    string
		options ClientOptions
	}{
		{"unknown psk", ClientOptions{PSK: []byte("aaaaaaaa-1111-4111-8111-000000000009")}},
		{"node psk without user key", ClientOptions{PSK: []byte(nodePSK)}},
		{"own psk, unshaped mode", ClientOptions{PSK: pskA}},
	} {
		t.Run("rejects "+c.name, func(t *testing.T) {
			o := dialer(c.options)
			if c.name == "own psk, unshaped mode" {
				o.Mode = ModeUnshaped
			}
			if err := echoTCP(server, o); err == nil {
				t.Fatal("connected")
			}
			select {
			case got := <-handler.users:
				t.Fatalf("reached the handler as %d", got)
			default:
			}
		})
	}
	t.Run("removed user", func(t *testing.T) {
		if err := service.UpdateUserSet([]int{2, 3}, [][]byte{nil, []byte("key-3")}, [][]byte{pskB, nil}); err != nil {
			t.Fatal(err)
		}
		if err := echoTCP(server, dialer(ClientOptions{PSK: pskA})); err == nil {
			t.Fatal("removed user connected")
		}
		if err := echoTCP(server, dialer(ClientOptions{PSK: pskB})); err != nil {
			t.Fatal(err)
		}
		expectUser(t, 2)
	})
}

// Own-PSK users only, no node PSK.
func TestPerUserPSKWithoutNodePSK(t *testing.T) {
	psk := []byte("aaaaaaaa-1111-4111-8111-000000000001")
	handler := recordingHandler{users: make(chan int, 4)}
	service, err := NewMultiService[int](ServerOptions{Mode: ModeDefault, Handler: handler})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateUserSet([]int{7}, [][]byte{[]byte("k")}, [][]byte{psk}); err == nil {
		t.Fatal("user key accepted without a node psk")
	}
	if err := service.UpdateUserSet([]int{7}, [][]byte{nil}, [][]byte{psk}); err != nil {
		t.Fatal(err)
	}
	server := serve(t, service)
	if err := echoTCP(server, ClientOptions{PSK: psk, Mode: ModeDefault}); err != nil {
		t.Fatal(err)
	}
	if got := <-handler.users; got != 7 {
		t.Fatalf("authenticated as %d", got)
	}
}

func TestPerUserPSKNeedsDefaultMode(t *testing.T) {
	service, err := NewMultiService[int](ServerOptions{Mode: ModeUnshaped, Handler: recordingHandler{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateUserSet([]int{1}, [][]byte{nil}, [][]byte{[]byte("aaaaaaaa-1111-4111-8111-000000000001")}); err == nil {
		t.Fatal("per-user psk accepted in unshaped mode")
	}
}

// Cost of telling 3000 users apart: one pass over their fingerprints for a
// stream of the last user, and for bytes that match nobody.
func BenchmarkIdentify3000(b *testing.B) {
	const users = 3000
	t := &testing.T{}
	psks := make([][]byte, users)
	ids := make([]int, users)
	keys := make([][]byte, users)
	for i := range psks {
		psks[i] = []byte(fmt.Sprintf("%08x-1111-4111-8111-%012d", i, i))
		ids[i] = i
	}
	service, _ := NewMultiService[int](ServerOptions{Mode: ModeDefault, Handler: recordingHandler{}})
	start := time.Now()
	if err := service.UpdateUserSet(ids, keys, psks); err != nil {
		b.Fatal(err)
	}
	b.Logf("UpdateUserSet(%d users): %v", users, time.Since(start))
	last := firstBytes(t, psks[users-1])
	var noise [fingerprintLen]byte
	rand.Read(noise[:])
	for _, c := range []struct {
		name string
		head [fingerprintLen]byte
	}{{"last-user", last}, {"no-match", noise}} {
		b.Run(c.name, func(b *testing.B) {
			for b.Loop() {
				service.identify(bytes.NewReader(c.head[:]))
			}
		})
	}
}
