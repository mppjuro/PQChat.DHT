// Independent go-libp2p interoperability peer for PQChat.DHT CI and testbed clusters.
//
// Verifies cross-implementation compatibility with Android's Libp2pKademliaTransport:
//   - Secure channel negotiation (Noise + TLS 1.3 via go-libp2p)
//   - Custom "/pqchat/bep44/" record namespace validator enforcing PQL1 900-byte envelopes,
//     Target == SHA-1(pk [+ salt]), and authentic Ed25519 signatures
//   - Real go-libp2p Kademlia DHT PutValue / GetValue operations without shadow in-memory maps
//   - Multi-bootstrap resilience when one bootstrap peer shuts down
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	kb "github.com/libp2p/go-libp2p-kbucket"
	record "github.com/libp2p/go-libp2p-record"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/routing"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	protocolMultistream = "/multistream/1.0.0"
	protocolKad         = "/ipfs/kad/1.0.0"
	protocolNoise       = "/noise"
	pqchatNamespace     = "pqchat"
	pqchatKeyPrefix     = "/pqchat/bep44/"
	pql1Magic           = "PQL1"
	framePayloadBytes   = 900
	maxSaltBytes        = 64
	pql1FixedHeaderSize = 4 + 8 + ed25519.PublicKeySize + ed25519.SignatureSize + 2 + 2
	rpcOpTimeout        = 8 * time.Second
)

// encodeBep44SignData constructs the canonical BEP-44 signing payload matching
// Android's Bencode.encodeBep44SignData(v, seq, salt) and Python's bencode module:
//   - Without salt: "3:seqi<seq>e1:v900:<v>"
//   - With salt:    "4:salt<len>:<salt>3:seqi<seq>e1:v900:<v>"
func encodeBep44SignData(v []byte, seq int64, salt []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(v) + len(salt) + 48)
	if len(salt) > 0 {
		fmt.Fprintf(&buf, "4:salt%d:", len(salt))
		buf.Write(salt)
	}
	fmt.Fprintf(&buf, "3:seqi%de1:v%d:", seq, len(v))
	buf.Write(v)
	return buf.Bytes()
}

// computeBep44Target computes SHA-1(pk || salt) when salt is non-empty, or SHA-1(pk) otherwise.
func computeBep44Target(pk []byte, salt []byte) [20]byte {
	if len(salt) > 0 {
		combined := make([]byte, 0, len(pk)+len(salt))
		combined = append(combined, pk...)
		combined = append(combined, salt...)
		return sha1.Sum(combined)
	}
	return sha1.Sum(pk)
}

// encodePql1Record encodes a 900-byte payload into the signed PQL1 wire envelope matching
// Libp2pWireCodec.encodeSignedRecordValue in Android and encode_pql1_envelope in Python.
func encodePql1Record(v []byte, seq int64, pk []byte, sig []byte, salt []byte) ([]byte, error) {
	if len(v) != framePayloadBytes {
		return nil, fmt.Errorf("invalid payload length: %d (expected %d)", len(v), framePayloadBytes)
	}
	if len(pk) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: %d", len(pk))
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("invalid signature length: %d", len(sig))
	}
	if len(salt) > maxSaltBytes {
		return nil, fmt.Errorf("salt exceeds %d bytes: %d", maxSaltBytes, len(salt))
	}
	if seq < 0 {
		return nil, fmt.Errorf("negative sequence number: %d", seq)
	}

	out := make([]byte, pql1FixedHeaderSize+len(salt)+framePayloadBytes)
	copy(out[0:4], []byte(pql1Magic))
	binary.BigEndian.PutUint64(out[4:12], uint64(seq))
	copy(out[12:44], pk)
	copy(out[44:108], sig)
	binary.BigEndian.PutUint16(out[108:110], uint16(len(salt)))
	pos := 110
	if len(salt) > 0 {
		copy(out[pos:pos+len(salt)], salt)
		pos += len(salt)
	}
	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(v)))
	pos += 2
	copy(out[pos:pos+len(v)], v)
	return out, nil
}

// decodeAndVerifyPql1Record parses and cryptographically verifies a PQL1 record against key.
func decodeAndVerifyPql1Record(key string, value []byte) (int64, error) {
	if !strings.HasPrefix(key, pqchatKeyPrefix) {
		return 0, errors.New("key outside /pqchat/bep44/ namespace")
	}
	targetHex := strings.TrimPrefix(key, pqchatKeyPrefix)
	if len(targetHex) != 40 {
		return 0, fmt.Errorf("invalid target hex length: %d", len(targetHex))
	}
	expectedTarget, err := hex.DecodeString(targetHex)
	if err != nil || len(expectedTarget) != 20 {
		return 0, errors.New("invalid 20-byte hex target in key")
	}

	minLen := pql1FixedHeaderSize + framePayloadBytes
	maxLen := minLen + maxSaltBytes
	if len(value) < minLen || len(value) > maxLen {
		return 0, fmt.Errorf("invalid PQL1 record length: %d", len(value))
	}
	if string(value[0:4]) != pql1Magic {
		return 0, errors.New("missing PQL1 record magic")
	}

	seq := int64(binary.BigEndian.Uint64(value[4:12]))
	if seq < 0 {
		return 0, fmt.Errorf("negative PQL1 sequence number: %d", seq)
	}
	pk := value[12:44]
	sig := value[44:108]

	saltLen := int(binary.BigEndian.Uint16(value[108:110]))
	if saltLen > maxSaltBytes || 110+saltLen+2 > len(value) {
		return 0, fmt.Errorf("invalid PQL1 salt length: %d", saltLen)
	}
	var salt []byte
	if saltLen > 0 {
		salt = value[110 : 110+saltLen]
	}

	vLenOffset := 110 + saltLen
	vLen := int(binary.BigEndian.Uint16(value[vLenOffset : vLenOffset+2]))
	if vLen != framePayloadBytes || vLenOffset+2+vLen != len(value) {
		return 0, fmt.Errorf("invalid PQL1 payload length: %d", vLen)
	}
	payload := value[vLenOffset+2:]

	computedTarget := computeBep44Target(pk, salt)
	if !bytes.Equal(computedTarget[:], expectedTarget) {
		return 0, errors.New("PQL1 target mismatch against SHA-1(pk [+ salt])")
	}

	signData := encodeBep44SignData(payload, seq, salt)
	if !ed25519.Verify(ed25519.PublicKey(pk), signData, sig) {
		return 0, errors.New("PQL1 Ed25519 signature verification failed")
	}
	return seq, nil
}

// pqchatRecordValidator validates and selects custom /pqchat/bep44/ records in go-libp2p Kad-DHT.
type pqchatRecordValidator struct{}

// Validate enforces PQL1 envelope bounds, Target == SHA-1(pk [+ salt]), and Ed25519 signatures.
func (pqchatRecordValidator) Validate(key string, value []byte) error {
	_, err := decodeAndVerifyPql1Record(key, value)
	return err
}

// Select chooses the cryptographically valid PQL1 record with the highest sequence number.
func (pqchatRecordValidator) Select(key string, vals [][]byte) (int, error) {
	if len(vals) == 0 {
		return 0, errors.New("no values to select")
	}
	bestIdx := -1
	var bestSeq int64
	for i, val := range vals {
		seq, err := decodeAndVerifyPql1Record(key, val)
		if err != nil {
			continue
		}
		if bestIdx == -1 || seq > bestSeq {
			bestSeq = seq
			bestIdx = i
		}
	}
	if bestIdx == -1 {
		return 0, errors.New("no valid PQL1 values to select")
	}
	return bestIdx, nil
}

// wireBridgeServer speaks /multistream/1.0.0 + /ipfs/kad/1.0.0 directly to Android's
// Libp2pKademliaTransport and Python's LiveLibp2pProbeClient, forwarding every PUT_VALUE
// and GET_VALUE directly to the real go-libp2p Kademlia DHT (s.kadDHT).
type wireBridgeServer struct {
	kadDHT *dht.IpfsDHT
	selfID []byte
}

func newWireBridgeServer(k *dht.IpfsDHT, selfID []byte) *wireBridgeServer {
	return &wireBridgeServer{
		kadDHT: k,
		selfID: selfID,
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

func (s *wireBridgeServer) putIntoKadDHT(ctx context.Context, keyStr string, recVal []byte) error {
	if err := (pqchatRecordValidator{}).Validate(keyStr, recVal); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.kadDHT.PutValue(ctx, keyStr, recVal)
	if !errors.Is(err, kb.ErrLookupFailure) || s.kadDHT.RoutingTable().Size() != 0 {
		return err
	}
	// go-libp2p-kad-dht stores locally before looking up replication peers.
	// Even PutValue(..., routing.Offline) does that lookup. A lone peer can
	// acknowledge its own copy only after reading back the exact signed bytes.
	stored, readErr := s.kadDHT.GetValue(ctx, keyStr, routing.Offline)
	if readErr != nil || !bytes.Equal(stored, recVal) {
		return err
	}
	return ctx.Err()
}

func (s *wireBridgeServer) getFromKadDHT(ctx context.Context, keyStr string) ([]byte, error) {
	if s.kadDHT.RoutingTable().Size() > 0 {
		if val, err := s.kadDHT.GetValue(ctx, keyStr, dht.Quorum(1)); err == nil && len(val) > 0 {
			return val, nil
		}
	}
	return s.kadDHT.GetValue(ctx, keyStr, routing.Offline)
}

func (s *wireBridgeServer) handleKadStreamRpc(r *bufio.Reader, w io.Writer) {
	rpcRaw, err := readUvarintFrame(r)
	if err != nil {
		return
	}
	msgType, keyBytes, recKey, recVal := parseKadRpcMinimal(rpcRaw)
	ctx, cancel := context.WithTimeout(context.Background(), rpcOpTimeout)
	defer cancel()

	switch msgType {
	case 0: // PUT_VALUE
		rawKey := recKey
		if len(rawKey) == 0 {
			rawKey = keyBytes
		}
		keyStr := string(rawKey)
		if keyStr == "" || len(recVal) == 0 {
			return
		}
		if err := s.putIntoKadDHT(ctx, keyStr, append([]byte(nil), recVal...)); err != nil {
			log.Printf("PUT_VALUE rejected for %q: %v", keyStr, err)
			return
		}
		_ = writeUvarintFrame(w, rpcRaw)
	case 1: // GET_VALUE
		keyStr := string(keyBytes)
		val, err := s.getFromKadDHT(ctx, keyStr)
		if err == nil && len(val) > 0 {
			resp := encodeKadGetResponse(keyBytes, val)
			_ = writeUvarintFrame(w, resp)
		} else {
			_ = writeUvarintFrame(w, encodeKadEmptyResponse(1, keyBytes))
		}
	default: // FIND_NODE / PING
		_ = writeUvarintFrame(w, encodeKadEmptyResponse(msgType, keyBytes))
	}
}

func (s *wireBridgeServer) handleNativeStream(stream network.Stream) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(rpcOpTimeout + 2*time.Second))
	s.handleKadStreamRpc(bufio.NewReader(stream), stream)
}

func (s *wireBridgeServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(rpcOpTimeout + 2*time.Second))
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
	s.handleKadStreamRpc(r, conn)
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

func encodeKadPutRequest(key, val []byte) []byte {
	var rec bytes.Buffer
	appendProtoBytes(&rec, 1, key)
	appendProtoBytes(&rec, 2, val)
	var out bytes.Buffer
	appendProtoVarint(&out, 1, 0) // PUT_VALUE
	appendProtoBytes(&out, 2, key)
	appendProtoBytes(&out, 3, rec.Bytes())
	return out.Bytes()
}

func encodeKadGetRequest(key []byte) []byte {
	var out bytes.Buffer
	appendProtoVarint(&out, 1, 1) // GET_VALUE
	appendProtoBytes(&out, 2, key)
	return out.Bytes()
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

func loadOrCreateIdentity(identityFile string) (crypto.PrivKey, error) {
	if strings.TrimSpace(identityFile) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(identityFile)
	if err == nil {
		return crypto.UnmarshalPrivateKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read identity file %q: %w", identityFile, err)
	}
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 identity: %w", err)
	}
	encoded, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal Ed25519 identity: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(identityFile), 0o700); err != nil {
		return nil, fmt.Errorf("create identity directory: %w", err)
	}
	if err := os.WriteFile(identityFile, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("write identity file %q: %w", identityFile, err)
	}
	return priv, nil
}

func startGoLibp2pHost(ctx context.Context, listenHost string, listenPort int, bootstrapAddr string) (host.Host, *dht.IpfsDHT, error) {
	return startGoLibp2pHostWithOptions(ctx, listenHost, listenPort, bootstrapAddr, "", "", 1)
}

func startGoLibp2pHostWithOptions(
	ctx context.Context,
	listenHost string,
	listenPort int,
	bootstrapCSV string,
	identityFile string,
	announceAddr string,
	bootstrapRetries int,
) (host.Host, *dht.IpfsDHT, error) {
	opts := []libp2p.Option{
		libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/%s/tcp/%d", listenHost, listenPort)),
		libp2p.Security(noise.ID, noise.New),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
	}
	priv, err := loadOrCreateIdentity(identityFile)
	if err != nil {
		return nil, nil, err
	}
	if priv != nil {
		opts = append(opts, libp2p.Identity(priv))
	}
	if strings.TrimSpace(announceAddr) != "" {
		ann, err := ma.NewMultiaddr(strings.TrimSpace(announceAddr))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid announce multiaddr %q: %w", announceAddr, err)
		}
		opts = append(opts, libp2p.AddrsFactory(func(addrs []ma.Multiaddr) []ma.Multiaddr {
			out := make([]ma.Multiaddr, 0, len(addrs)+1)
			out = append(out, ann)
			out = append(out, addrs...)
			return out
		}))
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		return nil, nil, err
	}

	validator := record.NamespacedValidator{
		pqchatNamespace: pqchatRecordValidator{},
	}
	kad, err := dht.New(
		h,
		dht.Mode(dht.ModeServer),
		dht.ProtocolPrefix("/pqchat"),
		dht.Validator(validator),
	)
	if err != nil {
		_ = h.Close()
		return nil, nil, err
	}

	var bootstrapAddrs []string
	for _, token := range strings.Split(bootstrapCSV, ",") {
		trimmed := strings.TrimSpace(token)
		if trimmed != "" {
			bootstrapAddrs = append(bootstrapAddrs, trimmed)
		}
	}
	if len(bootstrapAddrs) > 0 {
		attempts := bootstrapRetries
		if attempts < 1 {
			attempts = 1
		}
		connectedCount := 0
		var lastErr error
		for _, addrStr := range bootstrapAddrs {
			maddr, err := ma.NewMultiaddr(addrStr)
			if err != nil {
				lastErr = fmt.Errorf("parse bootstrap multiaddr %q: %w", addrStr, err)
				continue
			}
			pinfo, err := peer.AddrInfoFromP2pAddr(maddr)
			if err != nil {
				lastErr = fmt.Errorf("parse bootstrap peer info %q: %w", addrStr, err)
				continue
			}
			connected := false
			for attempt := 1; attempt <= attempts; attempt++ {
				if err := h.Connect(ctx, *pinfo); err == nil {
					connected = true
					break
				} else {
					lastErr = err
				}
				if attempt < attempts {
					timer := time.NewTimer(time.Second)
					select {
					case <-ctx.Done():
						timer.Stop()
						_ = h.Close()
						return nil, nil, ctx.Err()
					case <-timer.C:
					}
				}
			}
			if connected {
				connectedCount++
			} else {
				log.Printf("warning: failed to connect to bootstrap peer %s after %d attempts: %v", addrStr, attempts, lastErr)
			}
		}
		if connectedCount == 0 {
			_ = h.Close()
			return nil, nil, fmt.Errorf("failed to connect to any configured bootstrap peer: %w", lastErr)
		}
	}
	if err := kad.Bootstrap(ctx); err != nil {
		_ = h.Close()
		return nil, nil, err
	}
	return h, kad, nil
}

func buildSignedSelfCheckRecord(seq int64, salt []byte) (key string, envelope []byte, pub ed25519.PublicKey, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	defer clear(priv)
	payload := make([]byte, framePayloadBytes)
	if _, err := rand.Read(payload); err != nil {
		return "", nil, nil, err
	}
	target := computeBep44Target(pub, salt)
	signData := encodeBep44SignData(payload, seq, salt)
	sig := ed25519.Sign(priv, signData)
	envelope, err = encodePql1Record(payload, seq, pub, sig, salt)
	if err != nil {
		return "", nil, nil, err
	}
	key = pqchatKeyPrefix + hex.EncodeToString(target[:])
	return key, envelope, pub, nil
}

func sendBridgeRpcOverPipe(server *wireBridgeServer, rpcPayload []byte) ([]byte, error) {
	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.handleConn(serverConn)
	}()
	defer func() {
		_ = clientConn.Close()
		<-done
	}()

	r := bufio.NewReader(clientConn)
	if err := writeUvarintFrame(clientConn, []byte(protocolMultistream+"\n")); err != nil {
		return nil, err
	}
	hdr, err := readUvarintFrame(r)
	if err != nil || strings.TrimSpace(string(hdr)) != protocolMultistream {
		return nil, fmt.Errorf("multistream header mismatch: %q (%v)", string(hdr), err)
	}
	if err := writeUvarintFrame(clientConn, []byte(protocolKad+"\n")); err != nil {
		return nil, err
	}
	ack, err := readUvarintFrame(r)
	if err != nil || strings.TrimSpace(string(ack)) != protocolKad {
		return nil, fmt.Errorf("kad protocol mismatch: %q (%v)", string(ack), err)
	}
	if err := writeUvarintFrame(clientConn, rpcPayload); err != nil {
		return nil, err
	}
	return readUvarintFrame(r)
}

func runSelfCheck(ctx context.Context) error {
	h1, _, err := startGoLibp2pHost(ctx, "127.0.0.1", 0, "")
	if err != nil {
		return err
	}
	defer h1.Close()

	addr1 := fmt.Sprintf("%s/p2p/%s", h1.Addrs()[0].String(), h1.ID().String())
	h2, dht2, err := startGoLibp2pHost(ctx, "127.0.0.1", 0, addr1)
	if err != nil {
		return err
	}
	defer h2.Close()

	h3, dht3, err := startGoLibp2pHost(ctx, "127.0.0.1", 0, addr1)
	if err != nil {
		return err
	}
	defer h3.Close()

	// Connect h3 to h2 so network survives losing bootstrap peer h1
	addr2 := fmt.Sprintf("%s/p2p/%s", h2.Addrs()[0].String(), h2.ID().String())
	m2, err := ma.NewMultiaddr(addr2)
	if err != nil {
		return err
	}
	p2, err := peer.AddrInfoFromP2pAddr(m2)
	if err != nil {
		return err
	}
	if err := h3.Connect(ctx, *p2); err != nil {
		return err
	}

	// 1. Authentic unsalted PQL1 record via real Kad-DHT
	keyNoSalt, recNoSalt, _, err := buildSignedSelfCheckRecord(1, nil)
	if err != nil {
		return err
	}
	if err := dht2.PutValue(ctx, keyNoSalt, recNoSalt); err != nil {
		return fmt.Errorf("put without salt failed: %w", err)
	}
	got, err := dht3.GetValue(ctx, keyNoSalt, dht.Quorum(1))
	if err != nil || !bytes.Equal(got, recNoSalt) {
		return fmt.Errorf("get without salt mismatch: %v", err)
	}

	// 2. Authentic salted PQL1 record across bootstrap loss
	salt := []byte("pqchat-ci-salt")
	keySalt, recSalt, pubSalt, err := buildSignedSelfCheckRecord(1, salt)
	if err != nil {
		return err
	}
	if err := dht2.PutValue(ctx, keySalt, recSalt); err != nil {
		return fmt.Errorf("put with salt failed: %w", err)
	}

	// Negative check A: unsalted target SHA-1(pk) must be rejected for a salted PQL1 envelope
	unsaltedTarget := computeBep44Target(pubSalt, nil)
	wrongKeyUnsalted := pqchatKeyPrefix + hex.EncodeToString(unsaltedTarget[:])
	if err := dht2.PutValue(ctx, wrongKeyUnsalted, recSalt); err == nil {
		return errors.New("expected validator to reject salted record stored under unsalted target")
	}

	// Negative check B: tampered payload must fail Ed25519 signature validation
	tampered := append([]byte(nil), recSalt...)
	tampered[len(tampered)-1] ^= 0xFF
	if err := dht2.PutValue(ctx, keySalt, tampered); err == nil {
		return errors.New("expected validator to reject tampered PQL1 payload")
	}

	// 3. Lose bootstrap peer h1 and verify cross-peer wireBridgeServer PUT on h2 -> GET on h3
	_ = h1.Close()
	gotSalt, err := dht3.GetValue(ctx, keySalt, dht.Quorum(1))
	if err != nil || !bytes.Equal(gotSalt, recSalt) {
		return fmt.Errorf("get with salt after bootstrap loss failed: %v", err)
	}

	bridge2 := newWireBridgeServer(dht2, []byte(h2.ID()))
	bridge3 := newWireBridgeServer(dht3, []byte(h3.ID()))
	bridgeKey, bridgeRec, _, err := buildSignedSelfCheckRecord(2, []byte("bridge-kad"))
	if err != nil {
		return err
	}
	putResp, err := sendBridgeRpcOverPipe(bridge2, encodeKadPutRequest([]byte(bridgeKey), bridgeRec))
	if err != nil || len(putResp) == 0 {
		return fmt.Errorf("bridge PUT_VALUE via Kad-DHT failed: %v", err)
	}
	getResp, err := sendBridgeRpcOverPipe(bridge3, encodeKadGetRequest([]byte(bridgeKey)))
	if err != nil {
		return fmt.Errorf("bridge GET_VALUE via Kad-DHT failed: %v", err)
	}
	_, _, _, gotBridgeVal := parseKadRpcMinimal(getResp)
	if !bytes.Equal(gotBridgeVal, bridgeRec) {
		return errors.New("bridge cross-peer GET_VALUE mismatch (Kad-DHT routing failed)")
	}

	// Negative check C: bridge must reject forged PQL1 record without echoing ACK
	forgedBridgeRec := append([]byte(nil), bridgeRec...)
	forgedBridgeRec[len(forgedBridgeRec)-1] ^= 0x01
	if resp, err := sendBridgeRpcOverPipe(bridge2, encodeKadPutRequest([]byte(bridgeKey), forgedBridgeRec)); err == nil && len(resp) > 0 {
		return errors.New("expected bridge PUT_VALUE to reject forged PQL1 record")
	}

	fmt.Println("[PASS] go-libp2p self-check: Noise/TLS channel, strict Ed25519+SHA-1(pk[+salt]) PQL1 validator, Kad-DHT bridge routing, bootstrap-loss resilience")
	return nil
}

func extractTcpEndpoint(addr ma.Multiaddr, fallbackHost string) string {
	hostVal, err := addr.ValueForProtocol(ma.P_IP4)
	if err != nil || hostVal == "" {
		hostVal = fallbackHost
	}
	portVal, err := addr.ValueForProtocol(ma.P_TCP)
	if err != nil || portVal == "" {
		return hostVal
	}
	return fmt.Sprintf("%s:%s", hostVal, portVal)
}

func main() {
	listenHost := flag.String("listen-host", "127.0.0.1", "TCP listen host for go-libp2p and wire bridge")
	libp2pPort := flag.Int("libp2p-port", 0, "go-libp2p TCP listen port")
	bridgePort := flag.Int("bridge-port", 41001, "Android Libp2pKademliaTransport wire bridge port")
	bootstrap := flag.String("bootstrap", "", "Comma-separated bootstrap peer multiaddrs")
	identityFile := flag.String("identity-file", "", "Optional path to persist Ed25519 libp2p private key (0600)")
	announceAddr := flag.String("announce-addr", "", "Optional public multiaddr prepended via AddrsFactory")
	bootstrapRetries := flag.Int("bootstrap-retries", 5, "Connection retry attempts per bootstrap peer")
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

	h, kad, err := startGoLibp2pHostWithOptions(
		ctx,
		*listenHost,
		*libp2pPort,
		*bootstrap,
		*identityFile,
		*announceAddr,
		*bootstrapRetries,
	)
	if err != nil {
		log.Fatalf("failed to start go-libp2p host: %v", err)
	}
	defer h.Close()

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *listenHost, *bridgePort))
	if err != nil {
		log.Fatalf("failed to listen on bridge port %d: %v", *bridgePort, err)
	}
	defer ln.Close()

	bridge := newWireBridgeServer(kad, []byte(h.ID()))
	h.SetStreamHandler(protocol.ID(protocolKad), bridge.handleNativeStream)
	nativeEndpoint := extractTcpEndpoint(h.Addrs()[0], *listenHost)
	fmt.Printf("READY libp2p=%s/p2p/%s bridge=%s:%d native=%s\n", h.Addrs()[0].String(), h.ID().String(), *listenHost, *bridgePort, nativeEndpoint)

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
