package tenebris

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

type Profile struct {
	ClientID     string `json:"client_id"`
	ServerHost   string `json:"server_host"`
	DeviceSecret string `json:"device_secret"`
	KnockSecret  string `json:"knock_secret"`
	SpaPort      int    `json:"spa_port"`
	SlotSeconds  int    `json:"slot_seconds"`
}

type OpenResult struct {
	Host        string `json:"host"`
	Service     string `json:"service"`
	Slot        uint64 `json:"slot"`
	KnockPorts  []int  `json:"knock_ports"`
	SpaPort     int    `json:"spa_port"`
	DynamicPort int    `json:"dynamic_port"`
	DryRun      bool   `json:"dry_run"`
}

func hkdfSHA256(ikm, info []byte) []byte {
	prkMac := hmac.New(sha256.New, make([]byte, 32))
	prkMac.Write(ikm)
	prk := prkMac.Sum(nil)

	tMac := hmac.New(sha256.New, prk)
	tMac.Write(info)
	tMac.Write([]byte{1})
	return tMac.Sum(nil)[:32]
}

func DeriveKnockKey(knockSecret []byte) []byte {
	return hkdfSHA256(knockSecret, []byte("knock-sequence-v1"))
}

func DeriveSpaKeys(deviceSecret []byte) (spaKey, dynKey []byte) {
	return hkdfSHA256(deviceSecret, []byte("spa-crypto-v1")),
		hkdfSHA256(deviceSecret, []byte("dynamic-port-v1"))
}

func ComputeKnockSequence(knockKey []byte, slot uint64, steps int) []int {
	ports := make([]int, 0, steps)
	msg := make([]byte, 12)
	binary.BigEndian.PutUint64(msg[0:8], slot)
	for step := 0; step < steps; step++ {
		binary.BigEndian.PutUint32(msg[8:12], uint32(step))
		m := hmac.New(sha256.New, knockKey)
		m.Write(msg)
		digest := m.Sum(nil)
		val := binary.BigEndian.Uint32(digest[:4])
		ports = append(ports, 20000+int(val%40000))
	}
	return ports
}

func ComputeDynamicPort(dynKey []byte, slot uint64, service string) int {
	msg := make([]byte, 8+len(service))
	binary.BigEndian.PutUint64(msg[0:8], slot)
	copy(msg[8:], service)
	m := hmac.New(sha256.New, dynKey)
	m.Write(msg)
	digest := m.Sum(nil)
	val := binary.BigEndian.Uint32(digest[:4])
	return 10000 + int(val%50000)
}

func BuildSpaPacket(clientID string, deviceSecret []byte, service string, ts int64) ([]byte, error) {
	if len(clientID) < 1 || len(clientID) > 255 {
		return nil, fmt.Errorf("client_id length must be 1..255")
	}
	spaKey, _ := DeriveSpaKeys(deviceSecret)
	block, err := aes.NewCipher(spaKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	payload, _ := json.Marshal(map[string]any{"ts": ts, "service": service, "action": "open"})
	ct := gcm.Seal(nil, nonce, payload, []byte(clientID))

	out := make([]byte, 0, 1+len(clientID)+12+len(ct))
	out = append(out, byte(len(clientID)))
	out = append(out, []byte(clientID)...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

type Client struct {
	Profile Profile
}

func LoadProfile(path string) (*Client, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.SpaPort == 0 {
		p.SpaPort = 61201
	}
	if p.SlotSeconds == 0 {
		p.SlotSeconds = 30
	}
	return &Client{Profile: p}, nil
}

func (c *Client) Open(service string, dryRun bool) (*OpenResult, error) {
	devSec, err := hex.DecodeString(strings.TrimSpace(c.Profile.DeviceSecret))
	if err != nil {
		return nil, err
	}
	knockSec, err := hex.DecodeString(strings.TrimSpace(c.Profile.KnockSecret))
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	slot := uint64(now / int64(c.Profile.SlotSeconds))
	kkey := DeriveKnockKey(knockSec)
	_, dkey := DeriveSpaKeys(devSec)
	kports := ComputeKnockSequence(kkey, slot, 4)
	dport := ComputeDynamicPort(dkey, slot, service)
	pkt, err := BuildSpaPacket(c.Profile.ClientID, devSec, service, now)
	if err != nil {
		return nil, err
	}

	if !dryRun {
		for _, p := range kports {
			conn, err := net.Dial("udp", fmt.Sprintf("%s:%d", c.Profile.ServerHost, p))
			if err != nil {
				return nil, err
			}
			_, _ = conn.Write([]byte{1})
			_ = conn.Close()
			time.Sleep(30 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		conn, err := net.Dial("udp", fmt.Sprintf("%s:%d", c.Profile.ServerHost, c.Profile.SpaPort))
		if err != nil {
			return nil, err
		}
		_, err = conn.Write(pkt)
		_ = conn.Close()
		if err != nil {
			return nil, err
		}
	}

	return &OpenResult{
		Host:        c.Profile.ServerHost,
		Service:     service,
		Slot:        slot,
		KnockPorts:  kports,
		SpaPort:     c.Profile.SpaPort,
		DynamicPort: dport,
		DryRun:      dryRun,
	}, nil
}
