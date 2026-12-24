package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TLSFingerprint captures canonical 6-vector ClientHello metadata plus JA3 and JA4 hashes.
// GREASE values and ephemeral session-resumption extensions are stripped from StructuralHash
// so TLS 1.3 session tickets or SNI presence never cause false drift alerts.
type TLSFingerprint struct {
	LegacyVersion       uint16   `json:"legacyVersion"`
	SNI                 string   `json:"sni,omitempty"`
	CipherSuites        []uint16 `json:"cipherSuites"`
	SupportedGroups     []uint16 `json:"supportedGroups"`
	SupportedVersions   []uint16 `json:"supportedVersions"`
	ALPN                []string `json:"alpn"`
	SignatureAlgorithms []uint16 `json:"signatureAlgorithms"`
	StaticExtensions    []uint16 `json:"staticExtensions"`
	ECPointFormats      []uint8  `json:"ecPointFormats"`
	PSKModes            []uint8  `json:"pskModes"`
	JA3String           string   `json:"ja3String"`
	JA3Hash             string   `json:"ja3Hash"`
	JA4                 string   `json:"ja4"`
	StructuralHash      string   `json:"structuralHash"`
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func isEphemeralExtension(ext uint16) bool {
	switch ext {
	case 0, // server_name (SNI)
		21, // padding
		35, // session_ticket
		41: // pre_shared_key
		return true
	default:
		return false
	}
}

// ParseClientHelloRecord parses a raw TLS handshake record (0x16) or raw ClientHello handshake (0x01).
func ParseClientHelloRecord(raw []byte) (*TLSFingerprint, error) {
	if len(raw) < 10 {
		return nil, errors.New("TLS record too short")
	}
	hs := raw
	if raw[0] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(raw[3:5]))
		if len(raw) < 5+recLen {
			return nil, fmt.Errorf("truncated TLS record: have %d, need %d", len(raw), 5+recLen)
		}
		hs = raw[5 : 5+recLen]
	}
	if len(hs) < 4 || hs[0] != 0x01 {
		return nil, fmt.Errorf("not a TLS ClientHello handshake (type=0x%02x)", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return nil, fmt.Errorf("truncated ClientHello body: have %d, need %d", len(hs)-4, hsLen)
	}
	b := hs[4 : 4+hsLen]
	if len(b) < 34 {
		return nil, errors.New("ClientHello shorter than header+random")
	}

	fp := &TLSFingerprint{
		LegacyVersion: binary.BigEndian.Uint16(b[0:2]),
	}
	off := 34 // 2-byte legacy version + 32-byte random

	// Session ID
	if off >= len(b) {
		return nil, errors.New("missing session_id length")
	}
	sidLen := int(b[off])
	off += 1 + sidLen
	if off+2 > len(b) {
		return nil, errors.New("missing cipher_suites length")
	}

	// Vector 1: CipherSuites
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if csLen%2 != 0 || off+csLen > len(b) {
		return nil, errors.New("invalid cipher_suites length")
	}
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(b[off+i : off+i+2])
		if !isGREASE(c) {
			fp.CipherSuites = append(fp.CipherSuites, c)
		}
	}
	off += csLen

	// Compression methods
	if off >= len(b) {
		return nil, errors.New("missing compression methods")
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off > len(b) {
		return nil, errors.New("invalid compression methods length")
	}

	// Extensions
	var rawNonGreaseExts []uint16
	if off+2 <= len(b) {
		extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
		off += 2
		if off+extTotal > len(b) {
			return nil, errors.New("truncated TLS extensions")
		}
		end := off + extTotal
		for off+4 <= end {
			extType := binary.BigEndian.Uint16(b[off : off+2])
			extLen := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
			off += 4
			if off+extLen > end {
				return nil, fmt.Errorf("truncated extension %d", extType)
			}
			extBody := b[off : off+extLen]
			off += extLen

			if isGREASE(extType) {
				continue
			}
			rawNonGreaseExts = append(rawNonGreaseExts, extType)
			if !isEphemeralExtension(extType) {
				fp.StaticExtensions = append(fp.StaticExtensions, extType)
			}

			switch extType {
			case 0: // server_name (SNI)
				if len(extBody) >= 5 {
					listLen := int(binary.BigEndian.Uint16(extBody[0:2]))
					if 2+listLen <= len(extBody) && listLen >= 3 && extBody[2] == 0 {
						nameLen := int(binary.BigEndian.Uint16(extBody[3:5]))
						if 5+nameLen <= 2+listLen {
							fp.SNI = string(extBody[5 : 5+nameLen])
						}
					}
				}
			case 10: // supported_groups
				if len(extBody) >= 2 {
					gl := int(binary.BigEndian.Uint16(extBody[0:2]))
					if 2+gl <= len(extBody) {
						for j := 0; j+2 <= gl; j += 2 {
							g := binary.BigEndian.Uint16(extBody[2+j : 4+j])
							if !isGREASE(g) {
								fp.SupportedGroups = append(fp.SupportedGroups, g)
							}
						}
					}
				}
			case 11: // ec_point_formats
				if len(extBody) >= 1 {
					fl := int(extBody[0])
					if 1+fl <= len(extBody) {
						fp.ECPointFormats = append(fp.ECPointFormats, extBody[1:1+fl]...)
					}
				}
			case 13: // signature_algorithms
				if len(extBody) >= 2 {
					sl := int(binary.BigEndian.Uint16(extBody[0:2]))
					if 2+sl <= len(extBody) {
						for j := 0; j+2 <= sl; j += 2 {
							sa := binary.BigEndian.Uint16(extBody[2+j : 4+j])
							if !isGREASE(sa) {
								fp.SignatureAlgorithms = append(fp.SignatureAlgorithms, sa)
							}
						}
					}
				}
			case 16: // ALPN
				if len(extBody) >= 2 {
					al := int(binary.BigEndian.Uint16(extBody[0:2]))
					p := 2
					limit := 2 + al
					if limit > len(extBody) {
						limit = len(extBody)
					}
					for p < limit {
						l := int(extBody[p])
						p++
						if p+l > limit {
							break
						}
						fp.ALPN = append(fp.ALPN, string(extBody[p:p+l]))
						p += l
					}
				}
			case 43: // supported_versions
				if len(extBody) >= 1 {
					vl := int(extBody[0])
					if 1+vl <= len(extBody) {
						for j := 0; j+2 <= vl; j += 2 {
							v := binary.BigEndian.Uint16(extBody[1+j : 3+j])
							if !isGREASE(v) {
								fp.SupportedVersions = append(fp.SupportedVersions, v)
							}
						}
					}
				}
			case 45: // psk_key_exchange_modes
				if len(extBody) >= 1 {
					ml := int(extBody[0])
					if 1+ml <= len(extBody) {
						fp.PSKModes = append(fp.PSKModes, extBody[1:1+ml]...)
					}
				}
			}
		}
	}

	// Compute JA3
	joinU16Dec := func(xs []uint16) string {
		parts := make([]string, len(xs))
		for i, v := range xs {
			parts[i] = strconv.Itoa(int(v))
		}
		return strings.Join(parts, "-")
	}
	joinU8Dec := func(xs []uint8) string {
		parts := make([]string, len(xs))
		for i, v := range xs {
			parts[i] = strconv.Itoa(int(v))
		}
		return strings.Join(parts, "-")
	}
	fp.JA3String = fmt.Sprintf("%d,%s,%s,%s,%s",
		fp.LegacyVersion,
		joinU16Dec(fp.CipherSuites),
		joinU16Dec(rawNonGreaseExts),
		joinU16Dec(fp.SupportedGroups),
		joinU8Dec(fp.ECPointFormats),
	)
	ja3Sum := md5.Sum([]byte(fp.JA3String))
	fp.JA3Hash = hex.EncodeToString(ja3Sum[:])

	// Compute standard JA4 (FoxIO spec)
	fp.JA4 = computeJA4(fp, rawNonGreaseExts)

	// Compute canonical 6-vector StructuralHash (exact match with standard 6-vector comparison)
	canonical, _ := json.Marshal(struct {
		C  []uint16 `json:"c"`
		G  []uint16 `json:"g"`
		V  []uint16 `json:"v"`
		A  []string `json:"a"`
		S  []uint16 `json:"s"`
		E  []uint16 `json:"e"`
		PF []uint8  `json:"pf"`
		PM []uint8  `json:"pm"`
	}{
		C:  fp.CipherSuites,
		G:  fp.SupportedGroups,
		V:  fp.SupportedVersions,
		A:  fp.ALPN,
		S:  fp.SignatureAlgorithms,
		E:  fp.StaticExtensions,
		PF: fp.ECPointFormats,
		PM: fp.PSKModes,
	})
	sh := sha256.Sum256(canonical)
	fp.StructuralHash = hex.EncodeToString(sh[:])[:16]
	return fp, nil
}

func computeJA4(fp *TLSFingerprint, rawNonGreaseExts []uint16) string {
	// Highest TLS version
	maxVer := fp.LegacyVersion
	for _, v := range fp.SupportedVersions {
		if v > maxVer {
			maxVer = v
		}
	}
	verStr := "00"
	switch maxVer {
	case 0x0304:
		verStr = "13"
	case 0x0303:
		verStr = "12"
	case 0x0302:
		verStr = "11"
	case 0x0301:
		verStr = "10"
	case 0x0300:
		verStr = "s3"
	}

	sniChar := "i"
	if fp.SNI != "" && net.ParseIP(fp.SNI) == nil {
		sniChar = "d"
	}

	cCount := len(fp.CipherSuites)
	if cCount > 99 {
		cCount = 99
	}
	eCount := len(rawNonGreaseExts)
	if eCount > 99 {
		eCount = 99
	}

	alpnStr := "00"
	if len(fp.ALPN) > 0 && len(fp.ALPN[0]) > 0 {
		first := fp.ALPN[0]
		isAlnum := func(c byte) bool {
			return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		}
		a, z := first[0], first[len(first)-1]
		if isAlnum(a) && isAlnum(z) {
			alpnStr = string([]byte{a, z})
		} else {
			hx := hex.EncodeToString([]byte(first))
			alpnStr = string([]byte{hx[0], hx[len(hx)-1]})
		}
	}

	partA := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sniChar, cCount, eCount, alpnStr)

	// Part B: sorted cipher suites -> 4-hex comma-separated -> sha256[:12]
	partB := "000000000000"
	if len(fp.CipherSuites) > 0 {
		sortedC := make([]uint16, len(fp.CipherSuites))
		copy(sortedC, fp.CipherSuites)
		sort.Slice(sortedC, func(i, j int) bool { return sortedC[i] < sortedC[j] })
		parts := make([]string, len(sortedC))
		for i, c := range sortedC {
			parts[i] = fmt.Sprintf("%04x", c)
		}
		sum := sha256.Sum256([]byte(strings.Join(parts, ",")))
		partB = hex.EncodeToString(sum[:])[:12]
	}

	// Part C: sorted extensions (excluding SNI=0x0000 and ALPN=0x0010) + "_" + original-order sigAlgs -> sha256[:12]
	var filteredE []uint16
	for _, e := range rawNonGreaseExts {
		if e != 0x0000 && e != 0x0010 {
			filteredE = append(filteredE, e)
		}
	}
	partC := "000000000000"
	if len(filteredE) > 0 || len(fp.SignatureAlgorithms) > 0 {
		sort.Slice(filteredE, func(i, j int) bool { return filteredE[i] < filteredE[j] })
		eParts := make([]string, len(filteredE))
		for i, e := range filteredE {
			eParts[i] = fmt.Sprintf("%04x", e)
		}
		rawC := strings.Join(eParts, ",")
		if len(fp.SignatureAlgorithms) > 0 {
			sParts := make([]string, len(fp.SignatureAlgorithms))
			for i, s := range fp.SignatureAlgorithms {
				sParts[i] = fmt.Sprintf("%04x", s)
			}
			rawC += "_" + strings.Join(sParts, ",")
		}
		sum := sha256.Sum256([]byte(rawC))
		partC = hex.EncodeToString(sum[:])[:12]
	}

	return partA + "_" + partB + "_" + partC
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// PeekClientHello reads the TLS ClientHello record(s), parses its fingerprint, and returns
// a wrapped net.Conn replaying the exact bytes read into tls.Server.
func PeekClientHello(conn net.Conn) (*TLSFingerprint, net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var rawWire []byte
	var handshakeBuf []byte
	var firstRecordHdr [5]byte
	const maxClientHelloBytes = 16384 + 2048

	readOneRecord := func() ([]byte, error) {
		hdr := make([]byte, 5)
		nH, err := io.ReadFull(conn, hdr)
		if nH > 0 {
			rawWire = append(rawWire, hdr[:nH]...)
		}
		if err != nil {
			return nil, fmt.Errorf("read TLS record header: %w", err)
		}
		if hdr[0] != 0x16 {
			return nil, fmt.Errorf("expected TLS handshake record 0x16, got 0x%02x", hdr[0])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > maxClientHelloBytes || len(handshakeBuf)+recLen > maxClientHelloBytes {
			return nil, fmt.Errorf("invalid TLS record length %d", recLen)
		}
		if len(handshakeBuf) == 0 {
			copy(firstRecordHdr[:], hdr)
		}
		body := make([]byte, recLen)
		nB, err := io.ReadFull(conn, body)
		if nB > 0 {
			rawWire = append(rawWire, body[:nB]...)
		}
		if err != nil {
			return nil, fmt.Errorf("read TLS record body: %w", err)
		}
		return body, nil
	}

	firstBody, err := readOneRecord()
	if err != nil {
		if len(rawWire) == 0 {
			return nil, conn, err
		}
		return nil, &prefixConn{Conn: conn, prefix: rawWire}, err
	}
	handshakeBuf = append(handshakeBuf, firstBody...)

	if len(handshakeBuf) >= 4 && handshakeBuf[0] == 0x01 {
		wantHS := 4 + (int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3]))
		for len(handshakeBuf) < wantHS && len(handshakeBuf) < maxClientHelloBytes {
			nextBody, rErr := readOneRecord()
			if rErr != nil {
				return nil, &prefixConn{Conn: conn, prefix: rawWire}, rErr
			}
			handshakeBuf = append(handshakeBuf, nextBody...)
		}
	}

	combined := make([]byte, 5+len(handshakeBuf))
	copy(combined[:5], firstRecordHdr[:])
	binary.BigEndian.PutUint16(combined[3:5], uint16(len(handshakeBuf)))
	copy(combined[5:], handshakeBuf)

	fp, parseErr := ParseClientHelloRecord(combined)
	return fp, &prefixConn{Conn: conn, prefix: rawWire}, parseErr
}

// HexList formats a uint16 slice as ["0x1301", "0x1302", ...] for readable JSON output.
func HexList(xs []uint16) []string {
	out := make([]string, len(xs))
	for i, v := range xs {
		out[i] = fmt.Sprintf("0x%04x", v)
	}
	return out
}
