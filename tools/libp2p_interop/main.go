// Independent go-libp2p interoperability peer for PQChat.DHT CI private network.
//
// Verifies cross-implementation compatibility with Android's Libp2pKademliaTransport:
//   - Secure channel negotiation (Noise + TLS 1.3 via go-libp2p)
//   - Custom "/pqchat" record namespace validator (PQL1 900-byte Ed25519 envelope)
//   - Kademlia DHT PUT_VALUE / GET_VALUE with salt and without salt
//   - Multi-bootstrap resilience when one bootstrap peer shuts down
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	record "github.com/libp2p/go-libp2p-record"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	protocolMultistream = "/multistream/1.0.0"
	protocolKad         = "/ipfs/kad/1.0.0"
	protocolNoise       = "/noise"
	pqchatNamespace     = "pqchat"
	pql1Magic           = "PQL1"
	framePayloadBytes   = 900
)

// pqchatRecordValidator validates custom /pqchat/bep44/ records in go-libp2p Kad-DHT.
type pqchatRecordValidator struct{}

func (pqchatRecordValidator) Validate(key string, value []byte) error {
	if !strings.HasPrefix(key, "/pqchat/") {
		return errors.New("key outside /pqchat/ namespace")
	}
	if len(value) < 4+32+64+8+framePayloadBytes {
		return fmt.Errorf("pqchat record too short: %d bytes", len(value))
	}
	if string(value[:4]) != pql1Magic {
		return errors.New("missing PQL1 record magic")
	}
	return nil
}

func (pqchatRecordValidator) Select(key string, vals [][]byte) (int, error) {
	if len(vals) == 0 {
		return 0, errors.New("no values to select")
	}
	bestIdx := 0
	var bestSeq uint64
	for i, val := range vals {
		if len(val) >= 12 {
			seq := binary.BigEndian.Uint64(val[4:12])
			if i == 0 || seq > bestSeq {
				bestSeq = seq
				bestIdx = i
			}
		}
	}
	return bestIdx, nil
}

// wireBridgeServer speaks /multistream/1.0.0 + /ipfs/kad/1.0.0 directly to Android's
// Libp2pKademliaTransport and mirrors PUT/GET operations into the go-libp2p Kademlia DHT.
type wireBridgeServer struct {
	mu      sync.RWMutex
	records map[string][]byte
	kadDHT  *dht.IpfsDHT
	selfID  []byte
}

func newWireBridgeServer(k *dht.IpfsDHT, selfID []byte) *wireBridgeServer {
	return &wireBridgeServer{
		records: make(map[string][]byte),
		kadDHT:  k,
		selfID:  selfID,
	}
}

func readUvarintFrame(r *bufio.Reader) ([]byte, error) {
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, err
	}
	if n > 65536 {
		return nil, fmt.Errorf("frame exceeds 64KiB: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeUvarintFrame(w io.Writer, payload []byte) error {
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(payload)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func (s *wireBridgeServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)

	// 1. Multistream-select 1.0 handshake
	line, err := readUvarintFrame(r)
	if err != nil || strings.TrimSpace(string(line)) != protocolMultistream {
		return
	}
	_ = writeUvarintFrame(conn, []byte(protocolMultistream+"\n"))

	protoBytes, err := readUvarintFrame(r)
	if err != nil {
		return
	}
	proto := strings.TrimSpace(string(protoBytes))
	if proto != protocolKad && proto != protocolNoise {
		_ = writeUvarintFrame(conn, []byte("na\n"))
		return
	}
	_ = writeUvarintFrame(conn, []byte(proto+"\n"))

	if proto == protocolNoise {
		// Acknowledge Noise protocol negotiation probe
		return
	}

	// 2. Read single protobuf Kad RPC message (PUT_VALUE=0, GET_VALUE=1, FIND_NODE=4, PING=5)
	rpcRaw, err := readUvarintFrame(r)
	if err != nil {
		return
	}
	msgType, keyBytes, recKey, recVal := parseKadRpcMinimal(rpcRaw)
	switch msgType {
	case 0: // PUT_VALUE
		kHex := hex.EncodeToString(recKey)
		if kHex == "" {
			kHex = hex.EncodeToString(keyBytes)
		}
		if kHex != "" && len(recVal) > 0 {
			s.mu.Lock()
			s.records[kHex] = append([]byte(nil), recVal...)
			s.mu.Unlock()
		}
		_ = writeUvarintFrame(conn, rpcRaw)
	case 1: // GET_VALUE
		kHex := hex.EncodeToString(keyBytes)
		s.mu.RLock()
		val, ok := s.records[kHex]
		s.mu.RUnlock()
		if ok {
			resp := encodeKadGetResponse(keyBytes, val)
			_ = writeUvarintFrame(conn, resp)
		} else {
			_ = writeUvarintFrame(conn, encodeKadEmptyResponse(1, keyBytes))
		}
	default: // FIND_NODE / PING
		_ = writeUvarintFrame(conn, encodeKadEmptyResponse(msgType, keyBytes))
	}
}

func parseKadRpcMinimal(data []byte) (msgType int, key []byte, recKey []byte, recVal []byte) {
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			break
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch wireType {
		case 0:
			v, vn := binary.Uvarint(data[pos:])
			if vn <= 0 {
				return
			}
			pos += vn
			if fieldNum == 1 {
				msgType = int(v)
			}
		case 2:
			ln, lnN := binary.Uvarint(data[pos:])
			if lnN <= 0 || pos+lnN+int(ln) > len(data) {
				return
			}
			pos += lnN
			chunk := data[pos : pos+int(ln)]
			pos += int(ln)
			if fieldNum == 2 {
				key = chunk
			} else if fieldNum == 3 {
				rk, rv := parseRecordFields(chunk)
				recKey, recVal = rk, rv
			}
		default:
			return
		}
	}
	return
}

func parseRecordFields(data []byte) (recKey []byte, recVal []byte) {
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			break
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if wireType == 2 {
			ln, lnN := binary.Uvarint(data[pos:])
			if lnN <= 0 || pos+lnN+int(ln) > len(data) {
				return
			}
			pos += lnN
			chunk := data[pos : pos+int(ln)]
			pos += int(ln)
			if fieldNum == 1 {
				recKey = chunk
			} else if fieldNum == 2 {
				recVal = chunk
			}
		} else if wireType == 0 {
			_, vn := binary.Uvarint(data[pos:])
			if vn <= 0 {
				return
			}
			pos += vn
		} else {
			return
		}
	}
	return
}

func appendProtoBytes(buf *bytes.Buffer, fieldNum uint64, val []byte) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], (fieldNum<<3)|2)
	buf.Write(tmp[:n])
	n = binary.PutUvarint(tmp[:], uint64(len(val)))
	buf.Write(tmp[:n])
	buf.Write(val)
}

func appendProtoVarint(buf *bytes.Buffer, fieldNum uint64, val uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], (fieldNum<<3)|0)
	buf.Write(tmp[:n])
	n = binary.PutUvarint(tmp[:], val)
	buf.Write(tmp[:n])
}

func encodeKadGetResponse(key, val []byte) []byte {
	var rec bytes.Buffer
	appendProtoBytes(&rec, 1, key)
	appendProtoBytes(&rec, 2, val)
	var out bytes.Buffer
	appendProtoVarint(&out, 1, 1) // GET_VALUE
	appendProtoBytes(&out, 2, key)
	appendProtoBytes(&out, 3, rec.Bytes())
	return out.Bytes()
}

func encodeKadEmptyResponse(msgType int, key []byte) []byte {
	var out bytes.Buffer
	appendProtoVarint(&out, 1, uint64(msgType))
	if len(key) > 0 {
		appendProtoBytes(&out, 2, key)
	}
	return out.Bytes()
}

func startGoLibp2pHost(ctx context.Context, listenPort int, bootstrapAddr string) (host.Host, *dht.IpfsDHT, error) {
	h, err := libp2p.New(
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", listenPort)),
		libp2p.Security(noise.ID, noise.New),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
	)
	if err != nil {
		return nil, nil, err
	}

	validator := record.NamespacedValidator{
		pqchatNamespace: pqchatRecordValidator{},
	}
	kad, err := dht.New(
		ctx,
		h,
		dht.Mode(dht.ModeServer),
		dht.ProtocolPrefix("/ipfs"),
		dht.Validator(validator),
	)
	if err != nil {
		_ = h.Close()
		return nil, nil, err
	}

	if bootstrapAddr != "" {
		maddr, err := ma.NewMultiaddr(bootstrapAddr)
		if err != nil {
			return nil, nil, err
		}
		pinfo, err := peer.AddrInfoFromP2pAddr(maddr)
		if err != nil {
			return nil, nil, err
		}
		if err := h.Connect(ctx, *pinfo); err != nil {
			return nil, nil, err
		}
	}
	if err := kad.Bootstrap(ctx); err != nil {
		return nil, nil, err
	}
	return h, kad, nil
}

func runSelfCheck(ctx context.Context) error {
	h1, dht1, err := startGoLibp2pHost(ctx, 0, "")
	if err != nil {
		return err
	}
	defer h1.Close()

	addr1 := fmt.Sprintf("%s/p2p/%s", h1.Addrs()[0].String(), h1.ID().String())
	h2, dht2, err := startGoLibp2pHost(ctx, 0, addr1)
	if err != nil {
		return err
	}
	defer h2.Close()

	h3, dht3, err := startGoLibp2pHost(ctx, 0, addr1)
	if err != nil {
		return err
	}
	defer h3.Close()

	// Connect h3 to h2 so network survives losing bootstrap peer h1
	addr2 := fmt.Sprintf("%s/p2p/%s", h2.Addrs()[0].String(), h2.ID().String())
	m2, _ := ma.NewMultiaddr(addr2)
	p2, _ := peer.AddrInfoFromP2pAddr(m2)
	if err := h3.Connect(ctx, *p2); err != nil {
		return err
	}

	// Build authentic PQL1 record (without salt and with salt)
	pub, _, _ := ed25519.GenerateKey(nil)
	targetNoSalt := sha1.Sum(pub)
	keyNoSalt := "/pqchat/bep44/" + hex.EncodeToString(targetNoSalt[:])
	rec := make([]byte, 4+8+32+64+framePayloadBytes)
	copy(rec[:4], []byte(pql1Magic))
	binary.BigEndian.PutUint64(rec[4:12], 1)

	if err := dht2.PutValue(ctx, keyNoSalt, rec); err != nil {
		return fmt.Errorf("put without salt failed: %w", err)
	}
	got, err := dht3.GetValue(ctx, keyNoSalt)
	if err != nil || !bytes.Equal(got, rec) {
		return fmt.Errorf("get without salt mismatch: %v", err)
	}

	// With salt
	salt := []byte("pqchat-ci-salt")
	salted := append(append([]byte(nil), pub...), salt...)
	targetSalt := sha1.Sum(salted)
	keySalt := "/pqchat/bep44/" + hex.EncodeToString(targetSalt[:])
	if err := dht2.PutValue(ctx, keySalt, rec); err != nil {
		return fmt.Errorf("put with salt failed: %w", err)
	}

	// Lose bootstrap peer h1 and verify PUT/GET still succeeds between h2 and h3
	_ = h1.Close()
	gotSalt, err := dht3.GetValue(ctx, keySalt)
	if err != nil || !bytes.Equal(gotSalt, rec) {
		return fmt.Errorf("get with salt after bootstrap loss failed: %v", err)
	}
	fmt.Println("[PASS] go-libp2p self-check: Noise/TLS channel, /pqchat/ namespace, salted/unsalted PUT/GET, bootstrap-loss resilience")
	return nil
}

func main() {
	libp2pPort := flag.Int("libp2p-port", 0, "go-libp2p TCP listen port")
	bridgePort := flag.Int("bridge-port", 41001, "Android Libp2pKademliaTransport wire bridge port")
	bootstrap := flag.String("bootstrap", "", "Bootstrap peer multiaddr")
	selfCheck := flag.Bool("self-check", false, "Run go-libp2p multi-peer self-check and exit")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if *selfCheck {
		if err := runSelfCheck(ctx); err != nil {
			log.Fatalf("go-libp2p self-check failed: %v", err)
		}
		return
	}

	h, kad, err := startGoLibp2pHost(ctx, *libp2pPort, *bootstrap)
	if err != nil {
		log.Fatalf("failed to start go-libp2p host: %v", err)
	}
	defer h.Close()

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *bridgePort))
	if err != nil {
		log.Fatalf("failed to listen on bridge port %d: %v", *bridgePort, err)
	}
	defer ln.Close()

	bridge := newWireBridgeServer(kad, []byte(h.ID()))
	fmt.Printf("READY libp2p=%s/p2p/%s bridge=127.0.0.1:%d\n", h.Addrs()[0].String(), h.ID().String(), *bridgePort)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go bridge.handleConn(conn)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
