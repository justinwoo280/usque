// h3capsule probes WARP's HTTP/3 request-stream data path without creating a TUN.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/internal"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	h3qlog "github.com/apernet/quic-go/http3/qlog"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
	"github.com/apernet/quic-go/quicvarint"
	"golang.org/x/net/dns/dnsmessage"
)

var output = json.NewEncoder(os.Stdout)

func emit(event string, fields map[string]any) {
	fields["event"] = event
	fields["time"] = time.Now().UTC().Format(time.RFC3339Nano)
	_ = output.Encode(fields)
}

type incoming struct {
	via    string
	packet []byte
	detail string
	err    error
}

type session struct {
	conn   *quic.Conn
	stream *http3.RequestStream
	events chan incoming
}

type phase struct {
	name, mode string
	count      int
}

type traceFile struct {
	*os.File
	done chan struct{}
}

func (f *traceFile) Close() error {
	err := f.File.Close()
	close(f.done)
	return err
}

func main() {
	if err := run(); err != nil {
		emit("fatal", map[string]any{"error": err.Error()})
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "config.pmtu-test.json", "existing Usque config")
	endpointFlag := flag.String("endpoint", "", "override outer UDP endpoint (IP:port)")
	mode := flag.String("mode", "datagram", "datagram, rfc-capsule, or warp-capsule")
	negotiation := flag.String("datagrams", "full", "full: QUIC + H3 + legacy; quic: QUIC only; off: no DATAGRAM support")
	protocol := flag.String("protocol", "cf-connect-ip", "Extended CONNECT :protocol")
	h2Headers := flag.Bool("h2-headers", false, "also send WARP's cf-connect-proto and pq-enabled headers")
	targetFlag := flag.String("target", "1.1.1.1", "inner IPv4 ICMP and DNS target")
	count := flag.Int("count", 3, "ICMP + DNS probe pairs")
	wait := flag.Duration("wait", 2*time.Second, "response deadline per probe")
	controls := flag.Bool("controls", true, "send DATAGRAM controls before and after the experiment when negotiated")
	flag.Parse()
	if *mode != "datagram" && *mode != "rfc-capsule" && *mode != "warp-capsule" {
		return fmt.Errorf("unknown mode %q", *mode)
	}
	if *negotiation != "full" && *negotiation != "quic" && *negotiation != "off" {
		return fmt.Errorf("unknown DATAGRAM negotiation %q", *negotiation)
	}
	if *mode == "datagram" && *negotiation != "full" {
		return errors.New("datagram mode requires -datagrams full")
	}
	if *count < 1 || *count > 20 || *wait <= 0 {
		return errors.New("count must be 1..20 and wait must be positive")
	}
	fc, err := config.LoadFullConfig(*configPath)
	if err != nil {
		return err
	}
	src, err := netip.ParseAddr(fc.Account.IPv4)
	if err != nil || !src.Is4() {
		return errors.New("config must contain an assigned IPv4 address")
	}
	target, err := netip.ParseAddr(*targetFlag)
	if err != nil || !target.Is4() {
		return errors.New("target must be IPv4")
	}
	endpoint := *endpointFlag
	if endpoint == "" {
		endpoint = net.JoinHostPort(fc.Account.EndpointV4, fmt.Sprint(fc.Outbound.Settings.Port))
	}
	remote, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return err
	}
	key, err := fc.Account.GetEcPrivateKey()
	if err != nil {
		return err
	}
	peerKey, err := fc.Account.GetEcEndpointPublicKey()
	if err != nil {
		return err
	}
	cert, err := internal.GenerateCert(key, &key.PublicKey)
	if err != nil {
		return err
	}
	tlsCfg, err := api.PrepareTlsConfig(key, peerKey, cert, fc.Outbound.Settings.SNIAddress, false)
	if err != nil {
		return err
	}
	emit("start", map[string]any{"endpoint": endpoint, "mode": *mode, "datagrams": *negotiation, "protocol": *protocol, "h2_headers": *h2Headers, "target": target.String(), "count": *count, "wait": wait.String(), "qlog_dir": os.Getenv("QLOGDIR")})
	network, local := "udp4", &net.UDPAddr{IP: net.IPv4zero}
	if remote.IP.To4() == nil {
		network, local = "udp6", &net.UDPAddr{IP: net.IPv6zero}
	}
	udp, err := net.ListenUDP(network, local)
	if err != nil {
		return err
	}
	defer udp.Close()
	transport := api.NewCloudflareQUICTransport(udp)
	defer transport.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	qc := internal.DefaultQuicConfig(5*time.Second, 0)
	qc.EnableDatagrams = *negotiation != "off"
	var traceDone <-chan struct{}
	if dir := os.Getenv("QLOGDIR"); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		qc.Tracer = func(_ context.Context, isClient bool, id quic.ConnectionID) qlogwriter.Trace {
			f, err := os.OpenFile(filepath.Join(dir, id.String()+"_client.sqlog"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				emit("qlog_error", map[string]any{"error": err.Error()})
				return nil
			}
			file := &traceFile{File: f, done: make(chan struct{})}
			traceDone = file.done
			trace := qlogwriter.NewConnectionFileSeq(file, isClient, id, []string{qlog.EventSchema, h3qlog.EventSchema})
			go trace.Run()
			return trace
		}
	}
	// CloseWithError runs before this defer. Wait for the HTTP/3 and QUIC
	// producers to finish so process exit cannot truncate the last qlog record.
	defer func() {
		if traceDone != nil {
			select {
			case <-traceDone:
			case <-time.After(5 * time.Second):
				emit("qlog_error", map[string]any{"error": "timed out waiting for qlog flush"})
			}
		}
	}()
	dialCtx, stopDial := context.WithTimeout(ctx, 15*time.Second)
	conn, err := transport.Dial(dialCtx, remote, tlsCfg, qc)
	stopDial()
	if err != nil {
		return fmt.Errorf("QUIC dial: %w", err)
	}
	defer conn.CloseWithError(0, "probe complete")
	state := conn.ConnectionState()
	emit("quic_connected", map[string]any{"alpn": state.TLS.NegotiatedProtocol, "datagrams": state.SupportsDatagrams})
	h3 := &http3.Transport{EnableDatagrams: *negotiation == "full", DisableCompression: true}
	if *negotiation == "full" {
		h3.AdditionalSettings = map[uint64]uint64{0x276: 1}
	}
	defer h3.Close()
	client := h3.NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
	case <-conn.Context().Done():
		return context.Cause(conn.Context())
	case <-time.After(10 * time.Second):
		return errors.New("server SETTINGS timeout")
	}
	emit("server_settings", map[string]any{"settings": client.Settings()})
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	defer stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	defer stream.Close()
	u, _ := url.Parse(internal.ConnectURI)
	headers := http.Header{"Capsule-Protocol": {"?1"}, "User-Agent": {""}}
	host := u.Host
	if *h2Headers {
		headers.Set("cf-connect-proto", "cf-connect-ip")
		headers.Set("pq-enabled", "false")
		if *protocol == "" {
			host = net.JoinHostPort(u.Hostname(), "443")
		}
	}
	err = stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect, Proto: *protocol, Host: host, URL: u,
		Header: headers,
	})
	if err != nil {
		return err
	}
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	response, err := stream.ReadResponse()
	if err != nil {
		return fmt.Errorf("CONNECT response: %w", err)
	}
	_ = stream.SetReadDeadline(time.Time{})
	emit("connect_response", map[string]any{"status": response.StatusCode, "stream_id": stream.StreamID(), "capsule_protocol": response.Header.Get("Capsule-Protocol")})
	if response.StatusCode != 200 {
		return fmt.Errorf("CONNECT status %s", response.Status)
	}
	s := &session{conn: conn, stream: stream, events: make(chan incoming, 64)}
	go s.readStream(ctx)
	if qc.EnableDatagrams {
		go s.readDatagrams(ctx)
	}
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(seed[:])
	stats := map[string]map[string]int{}
	phases := []phase{{"experiment", *mode, *count}}
	if *controls && *negotiation == "full" && *mode != "datagram" {
		phases = append([]phase{{"control-before", "datagram", 1}}, phases...)
		phases = append(phases, phase{"control-after", "datagram", 1})
	}
	for _, phase := range phases {
		counts := map[string]int{"sent": 0, "replies": 0, "send_errors": 0}
		stats[phase.name] = counts
		for i := 0; i < phase.count; i++ {
			for _, kind := range []string{"icmp", "dns"} {
				id++
				p, err := makeProbe(src, target, id, kind)
				if err != nil {
					return err
				}
				ok, sendErr := s.probe(phase.name, phase.mode, p, *wait)
				if sendErr {
					counts["send_errors"]++
				} else {
					counts["sent"]++
				}
				if ok {
					counts["replies"]++
				}
			}
		}
	}
	emit("summary", map[string]any{"mode": *mode, "datagrams": *negotiation, "stats": stats, "connection_error": errorText(context.Cause(conn.Context())), "stream_error": errorText(context.Cause(stream.Context()))})
	return nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *session) deliver(ctx context.Context, e incoming) bool {
	select {
	case s.events <- e:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *session) readDatagrams(ctx context.Context) {
	for {
		// The pinned HTTP/3 library starts its demultiplexer whenever the peer
		// advertises DATAGRAM support, even if our H3 setting is disabled.
		data, err := s.stream.ReceiveDatagram(ctx)
		if err != nil {
			s.deliver(ctx, incoming{via: "quic-datagram", err: err})
			return
		}
		contextID, n, err := quicvarint.Parse(data)
		if err != nil || contextID != 0 {
			s.deliver(ctx, incoming{via: "quic-datagram", detail: fmt.Sprintf("non-IP payload: %x", data[:min(24, len(data))])})
			continue
		}
		if !s.deliver(ctx, incoming{via: "quic-datagram", packet: data[n:]}) {
			return
		}
	}
}

func (s *session) readStream(ctx context.Context) {
	var buffered []byte
	buf := make([]byte, 4096)
	for {
		n, err := s.stream.Read(buf)
		if n > 0 {
			if !s.deliver(ctx, incoming{via: "h3-data", detail: fmt.Sprintf("bytes=%d prefix=%x", n, buf[:min(n, 24)])}) {
				return
			}
			buffered = append(buffered, buf[:n]...)
			for len(buffered) > 0 {
				typ, tn, e := quicvarint.Parse(buffered)
				if e != nil {
					break
				}
				length, ln, e := quicvarint.Parse(buffered[tn:])
				if e != nil {
					break
				}
				if length > 65536 {
					s.deliver(ctx, incoming{via: "h3-data", detail: fmt.Sprintf("unrecognized framing: type=%#x length=%d", typ, length)})
					return
				}
				h := tn + ln
				if len(buffered)-h < int(length) {
					break
				}
				value := append([]byte(nil), buffered[h:h+int(length)]...)
				buffered = buffered[h+int(length):]
				s.deliver(ctx, incoming{via: "capsule", detail: fmt.Sprintf("type=%#x length=%d", typ, length)})
				if typ != 0 {
					continue
				}
				contextID, cn, e := quicvarint.Parse(value)
				if e == nil && contextID == 0 {
					if !s.deliver(ctx, incoming{via: "rfc-capsule", packet: value[cn:]}) {
						return
					}
				} else if len(value) > 0 && value[0]>>4 == 4 {
					if !s.deliver(ctx, incoming{via: "warp-capsule", packet: value}) {
						return
					}
				}
			}
		}
		if err != nil {
			s.deliver(ctx, incoming{via: "h3-data", err: err})
			return
		}
	}
}

func (s *session) probe(phase, mode string, p probe, wait time.Duration) (replied, sendError bool) {
	payload := append([]byte{0}, p.packet...)
	start := time.Now()
	var err error
	var frame []byte
	if mode == "datagram" {
		err = s.stream.SendDatagram(payload)
	} else {
		if mode == "warp-capsule" {
			payload = p.packet
		}
		frame = quicvarint.Append(nil, 0)
		frame = quicvarint.Append(frame, uint64(len(payload)))
		frame = append(frame, payload...)
		_ = s.stream.SetWriteDeadline(start.Add(wait))
		var n int
		n, err = s.stream.Write(frame)
		if err == nil && n != len(frame) {
			err = io.ErrShortWrite
		}
	}
	emit("send", map[string]any{"phase": phase, "mode": mode, "kind": p.kind, "id": p.id, "ip_bytes": len(p.packet), "capsule_hex": hex.EncodeToString(frame), "error": errorText(err)})
	if err != nil {
		return false, true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case e := <-s.events:
			if e.err != nil || e.detail != "" {
				emit("receive_event", map[string]any{"via": e.via, "detail": e.detail, "error": errorText(e.err)})
				continue
			}
			detail, matches := p.match(e.packet)
			emit("receive_packet", map[string]any{"phase": phase, "kind": p.kind, "id": p.id, "via": e.via, "matched": matches, "ip_bytes": len(e.packet), "detail": detail, "elapsed_ms": float64(time.Since(start).Microseconds()) / 1000})
			if matches {
				return true, false
			}
		case <-timer.C:
			emit("timeout", map[string]any{"phase": phase, "kind": p.kind, "id": p.id})
			return false, false
		case <-s.conn.Context().Done():
			emit("connection_closed", map[string]any{"error": errorText(context.Cause(s.conn.Context()))})
			return false, false
		}
	}
}

type probe struct {
	kind             string
	id               uint16
	src, target      netip.Addr
	packet, echoData []byte
	port             uint16
}

func makeProbe(src, target netip.Addr, id uint16, kind string) (probe, error) {
	p := probe{kind: kind, id: id, src: src, target: target, port: 30000 + id%30000}
	var transport []byte
	proto := byte(1)
	if kind == "icmp" {
		p.echoData = []byte(fmt.Sprintf("usque-h3capsule-%04x", id))
		transport = make([]byte, 8+len(p.echoData))
		transport[0] = 8
		binary.BigEndian.PutUint16(transport[4:6], 0x5543)
		binary.BigEndian.PutUint16(transport[6:8], id)
		copy(transport[8:], p.echoData)
		binary.BigEndian.PutUint16(transport[2:4], checksum(transport))
	} else {
		proto = 17
		message := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		dns, err := message.Pack()
		if err != nil {
			return p, err
		}
		transport = make([]byte, 8+len(dns))
		binary.BigEndian.PutUint16(transport[0:2], p.port)
		binary.BigEndian.PutUint16(transport[2:4], 53)
		binary.BigEndian.PutUint16(transport[4:6], uint16(len(transport)))
		copy(transport[8:], dns)
		pseudo := append(src.AsSlice(), target.AsSlice()...)
		pseudo = append(pseudo, 0, 17, byte(len(transport)>>8), byte(len(transport)))
		sum := checksum(append(pseudo, transport...))
		if sum == 0 {
			sum = 0xffff
		}
		binary.BigEndian.PutUint16(transport[6:8], sum)
	}
	p.packet = make([]byte, 20+len(transport))
	p.packet[0], p.packet[8], p.packet[9] = 0x45, 63, proto
	binary.BigEndian.PutUint16(p.packet[2:4], uint16(len(p.packet)))
	binary.BigEndian.PutUint16(p.packet[4:6], id)
	binary.BigEndian.PutUint16(p.packet[6:8], 0x4000)
	copy(p.packet[12:16], src.AsSlice())
	copy(p.packet[16:20], target.AsSlice())
	binary.BigEndian.PutUint16(p.packet[10:12], checksum(p.packet[:20]))
	copy(p.packet[20:], transport)
	return p, nil
}

func (p probe) match(b []byte) (string, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return "not IPv4", false
	}
	h := int(b[0]&15) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if h < 20 || total < h+8 || total > len(b) {
		return "invalid IPv4 length", false
	}
	if !bytes.Equal(b[12:16], p.target.AsSlice()) || !bytes.Equal(b[16:20], p.src.AsSlice()) {
		return "different IP addresses", false
	}
	t := b[h:total]
	if p.kind == "icmp" && b[9] == 1 {
		ok := t[0] == 0 && t[1] == 0 && binary.BigEndian.Uint16(t[4:6]) == 0x5543 && binary.BigEndian.Uint16(t[6:8]) == p.id && bytes.Equal(t[8:], p.echoData)
		return fmt.Sprintf("ICMP type=%d code=%d", t[0], t[1]), ok
	}
	if p.kind == "dns" && b[9] == 17 {
		if binary.BigEndian.Uint16(t[:2]) != 53 || binary.BigEndian.Uint16(t[2:4]) != p.port {
			return "different UDP ports", false
		}
		var message dnsmessage.Message
		if err := message.Unpack(t[8:]); err != nil {
			return err.Error(), false
		}
		ok := message.ID == p.id && message.Response && len(message.Questions) == 1 && message.Questions[0].Name.String() == "example.com."
		return fmt.Sprintf("DNS rcode=%v answers=%d", message.RCode, len(message.Answers)), ok
	}
	return "different inner protocol", false
}

func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
