package test_test

// TestNRDCXnHandoverNoSNChange — MN -> MN' path switch with the SN leg held
// BYTE-IDENTICAL. Proves the DC ext handling is selective: the primary DL
// tunnel moves to a brand-new master (a third gNB), while the SN tunnel in
// the DC ext repeats the establishment values exactly. All assertions are
// wire-level at this harness's own sockets; no logs, no ssh.
//
// Topology (run_nrdc_nosn.sh): dcMranN3IP=old MN, dcSranN3IP=SN (unchanged),
// NRDC_NEWMASTER_N3_IP=MN' (third alias, third NGAP assoc on port 9589).
//
// Assertions:
//   A1 System continuity: echoes ride the SN UL tunnel at 100ms across the
//      whole switch; total DL G-PDUs seen on ALL sockets must be >= sent-2
//      (tolerance = ARP cold-start on the MN' leg; dc_hash sends all replies
//      for one 4-tuple to ONE leg, so per-leg reply counting is vacuous —
//      the frozen echo blob is a single tuple by construction).
//   A2 No End Marker on SN: any GTP msg type 0xFE on the SN socket fails.
//      Vacuous today (upf_u emits none) and SELF-ARMING: turns red when end
//      markers are implemented, unless smf first gains the value-comparison
//      guard (HandlePathSwitchRequestTransfer currently calls
//      DCTunnel.UpdateANInformation unconditionally, which sets
//      SendEndMarker on the unchanged SN FAR — internal/context/upf.go:35).
//      An End Marker on the OLD MASTER socket is legitimate (that path DID
//      switch) and is only logged.
//   A3 SN TEID pinning: every DL G-PDU on the SN socket must carry
//      dcSranDLTeid — a rewritten SN FAR shows up in the GTP header itself.
//   A4 Post-switch liveness: after warm-up, echo via the new master's UL
//      tunnel and via the (unchanged) SN UL tunnel each produce a reply.

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"git.cs.nctu.edu.tw/calee/sctp"
	"github.com/free5gc/aper"
	"github.com/nycu-ucr/ngap"
	"github.com/nycu-ucr/ngap/ngapType"
	"github.com/stretchr/testify/require"
	"test"
)

var dcNMranN3IP = getEnvOrDefault("NRDC_NEWMASTER_N3_IP", "192.168.6.101")

const (
	dcNMranN2Port        = 9589 // third fake gNB
	dcNMranDLTeid uint32 = 0x15 // MN' RAN-chosen DL TEID
)

// ---------------------------------------------------------------------------
// Leg watcher: drains one N3 socket, recording every GTP event (msg type +
// TEID). Owns the socket's read side while running.
// ---------------------------------------------------------------------------

type dcGtpEvent struct {
	msgType byte
	teid    uint32
	at      time.Time
}

type dcLegWatcher struct {
	name   string
	mu     sync.Mutex
	events []dcGtpEvent
	stop   chan struct{}
	done   chan struct{}
}

func dcWatchLeg(name string, conn *net.UDPConn) *dcLegWatcher {
	w := &dcLegWatcher{name: name, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(w.done)
		buf := make([]byte, 4096)
		for {
			select {
			case <-w.stop:
				return
			default:
			}
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				continue // deadline tick or ICMP-unreachable errno; keep draining
			}
			if n >= 8 {
				w.mu.Lock()
				w.events = append(w.events, dcGtpEvent{
					msgType: buf[1],
					teid:    binary.BigEndian.Uint32(buf[4:8]),
					at:      time.Now(),
				})
				w.mu.Unlock()
			}
		}
	}()
	return w
}

func (w *dcLegWatcher) Stop(conn *net.UDPConn) []dcGtpEvent {
	close(w.stop)
	<-w.done
	conn.SetReadDeadline(time.Time{})
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]dcGtpEvent(nil), w.events...)
}

func dcCountGPDU(evs []dcGtpEvent) int {
	n := 0
	for _, e := range evs {
		if e.msgType == 0xff {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// Third RAN (MN') bring-up + parameterized PathSwitch send/ack
// ---------------------------------------------------------------------------

func dcConnectNewMaster(t *testing.T) (*sctp.SCTPConn, *net.UDPConn) {
	nmN2, err := test.ConnectToAmf(dcAmfN2IP, dcMranN2IP, dcAmfN2Port, dcNMranN2Port)
	require.Nil(t, err, "NewMaster RAN connect to AMF failed")

	recvMsg := make([]byte, 2048)
	sendMsg, err := test.GetNGSetupRequest([]byte("\x00\x05\x06"), 24, "NewMasterRAN")
	require.Nil(t, err)
	_, err = nmN2.Write(sendMsg)
	require.Nil(t, err)
	n, err := nmN2.Read(recvMsg)
	require.Nil(t, err)
	pdu, err := ngap.Decoder(recvMsg[:n])
	require.Nil(t, err)
	require.True(t, pdu.Present == ngapType.NGAPPDUPresentSuccessfulOutcome &&
		pdu.SuccessfulOutcome.ProcedureCode.Value == ngapType.ProcedureCodeNGSetup,
		"NewMaster RAN: no NGSetupResponse received")

	nmN3, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP(dcNMranN3IP), Port: dcN3Port})
	require.Nil(t, err, "NewMaster RAN bind N3 socket failed (is %s an alias on this host?)", dcNMranN3IP)
	return nmN2, nmN3
}

// dcPathSwitchNoSNChange sends the PathSwitchRequest on MN”s association:
// new primary = (dcNMranN3IP, dcNMranDLTeid); DC ext = the ORIGINAL SN DL
// tunnel (dcSranN3IP, dcSranDLTeid) — byte-identical to establishment.
func dcPathSwitchNoSNChange(t *testing.T, ue *test.RanUeContext,
	nmConn *sctp.SCTPConn) (ulPrimary, ulDC uint32) {

	recvMsg := make([]byte, 4096)

	sendMsg, err := dcGetPathSwitchRequestWithDC(dcPduSessionId,
		ue.AmfUeNgapId, ue.RanUeNgapId,
		dcNMranN3IP, dcNMranDLTeid, // new master: third gNB, fresh TEID
		dcSranN3IP, dcSranDLTeid) // SN: UNCHANGED establishment values
	require.Nil(t, err)
	_, err = nmConn.Write(sendMsg)
	require.Nil(t, err)

	n, err := nmConn.Read(recvMsg)
	require.Nil(t, err, "no reply to PathSwitchRequest")
	ngapPdu, err := ngap.Decoder(recvMsg[:n])
	require.Nil(t, err)
	require.True(t, ngapPdu.Present == ngapType.NGAPPDUPresentSuccessfulOutcome &&
		ngapPdu.SuccessfulOutcome.ProcedureCode.Value == ngapType.ProcedureCodePathSwitchRequest,
		"expected PathSwitchRequestAcknowledge, got NGAP present=%d", ngapPdu.Present)

	for _, ie := range ngapPdu.SuccessfulOutcome.Value.PathSwitchRequestAcknowledge.ProtocolIEs.List {
		if ie.Id.Value != ngapType.ProtocolIEIDPDUSessionResourceSwitchedList {
			continue
		}
		for _, switched := range ie.Value.PDUSessionResourceSwitchedList.List {
			var ack ngapType.PathSwitchRequestAcknowledgeTransfer
			err = aper.UnmarshalWithParams(
				switched.PathSwitchRequestAcknowledgeTransfer, &ack, "valueExt")
			require.Nil(t, err, "unmarshal PathSwitchRequestAcknowledgeTransfer")

			require.NotNil(t, ack.ULNGUUPTNLInformation.GTPTunnel,
				"Ack missing ULNGUUPTNLInformation")
			ulPrimary = binary.BigEndian.Uint32(
				ack.ULNGUUPTNLInformation.GTPTunnel.GTPTEID.Value)

			if ack.IEExtensions != nil {
				for _, ext := range ack.IEExtensions.List {
					if ext.Id.Value == ngapType.ProtocolIEIDAdditionalNGUUPTNLInformation &&
						ext.ExtensionValue.AdditionalNGUUPTNLInformation != nil &&
						len(ext.ExtensionValue.AdditionalNGUUPTNLInformation.List) > 0 {
						ulDC = binary.BigEndian.Uint32(
							ext.ExtensionValue.AdditionalNGUUPTNLInformation.List[0].
								ULNGUUPTNLInformation.GTPTunnel.GTPTEID.Value)
					}
				}
			}
		}
	}
	require.NotZero(t, ulPrimary, "no UL tunnel in PathSwitchRequestAcknowledge")
	require.NotZero(t, ulDC,
		"no AdditionalNGUUPTNLInformation (DC UL tunnel) in PathSwitchRequestAcknowledge")
	t.Logf("Ack UL tunnels: primary TEID %d, DC TEID %d", ulPrimary, ulDC)
	return ulPrimary, ulDC
}

// dcExpectReplyOnAny asserts one DL G-PDU arrives on any of the given
// sockets within 3s (three-conn variant of dcExpectReplyOnEither).
func dcExpectReplyOnAny(t *testing.T, conns map[string]*net.UDPConn) {
	deadline := time.Now().Add(3 * time.Second)
	type res struct {
		name string
		ok   bool
	}
	ch := make(chan res, len(conns))
	for name, c := range conns {
		go func(name string, c *net.UDPConn) { ch <- res{name, dcReadTPDU(c, deadline)} }(name, c)
	}
	got := ""
	for range conns {
		if r := <-ch; r.ok {
			got = r.name
		}
	}
	require.NotEmpty(t, got, "no DL echo reply on any N3 socket")
	t.Logf("DL echo reply arrived on %s", got)
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

func TestNRDCXnHandoverNoSNChange(t *testing.T) {
	dcInitMongo()

	mranConn, sranConn := dcConnectRANsToAMF(t)
	defer mranConn.Close()
	defer sranConn.Close()
	mupfConn, supfConn := dcConnectRANsToUPF(t)
	defer mupfConn.Close()
	defer supfConn.Close()

	dcNGSetup(t, mranConn, sranConn)
	nmN2, nmN3 := dcConnectNewMaster(t)
	defer nmN2.Close()
	defer nmN3.Close()
	t.Log("NGSetup on all three RANs OK (MN, SN, MN')")

	ue := dcRegisterUE(t, mranConn)
	defer dcCleanupSubscriber(ue)
	t.Log("Registration OK")

	tunnels := dcEstablishPduSession(t, ue, mranConn, true)
	t.Log("PDU session with DC established")

	dcWarmUp(t, mupfConn, supfConn, tunnels.primaryTeid, tunnels.dcTeid, tunnels.ueIP)

	t.Run("pre-handover ping via master leg", func(t *testing.T) {
		dcSendEcho(t, mupfConn, tunnels.primaryTeid, tunnels.ueIP, dcPingDst, 1)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})
	t.Run("pre-handover ping via SN leg", func(t *testing.T) {
		dcSendEcho(t, supfConn, tunnels.dcTeid, tunnels.ueIP, dcPingDst, 2)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})

	// --- switch window: watch every leg, keep the SN UL tunnel busy ---
	mWatch := dcWatchLeg("old-master", mupfConn)
	sWatch := dcWatchLeg("SN", supfConn)
	nWatch := dcWatchLeg("new-master", nmN3)

	stopPing := make(chan struct{})
	sentCh := make(chan int, 1)
	go func() {
		sent := 0
		for {
			select {
			case <-stopPing:
				sentCh <- sent
				return
			default:
				t.Logf("echo[%d] sent at %s", sent, time.Now().Format("15:04:05.000"))
				dcSendEcho(t, supfConn, tunnels.dcTeid, tunnels.ueIP, dcPingDst, 0)
				sent++
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
	time.Sleep(500 * time.Millisecond) // pre-switch baseline inside the window

	psStart := time.Now()
	ackPrimary, ackDC := dcPathSwitchNoSNChange(t, ue, nmN2)
	t.Logf("Path Switch (no SN change) acknowledged: sent %s, acked %s",
		psStart.Format("15:04:05.000"), time.Now().Format("15:04:05.000"))

	time.Sleep(2 * time.Second) // post-switch soak, SN UL still pinging
	close(stopPing)
	sent := <-sentCh

	mEvs := mWatch.Stop(mupfConn)
	sEvs := sWatch.Stop(supfConn)
	nEvs := nWatch.Stop(nmN3)

	// A2: no End Marker on the unchanged SN leg (self-arming assertion).
	for _, e := range sEvs {
		if e.msgType == 0xfe {
			t.Errorf("GTP End Marker (TEID 0x%x) arrived on the UNCHANGED SN leg — "+
				"spurious SendEndMarker from the unconditional DCTunnel update", e.teid)
		}
	}
	for _, e := range mEvs {
		if e.msgType == 0xfe {
			t.Logf("End Marker on old master leg (TEID 0x%x) — legitimate, that path switched", e.teid)
		}
	}

	// A3: every DL G-PDU on the SN socket must carry the establishment TEID.
	for _, e := range sEvs {
		if e.msgType == 0xff && e.teid != dcSranDLTeid {
			t.Errorf("SN-leg G-PDU carries TEID 0x%x, want 0x%x — SN FAR was rewritten",
				e.teid, dcSranDLTeid)
		}
	}

	// A1: system-wide continuity. All replies for the single frozen 4-tuple
	// ride ONE hash-selected leg, so count across all sockets. Tolerance 2:
	// the MN' leg is a cold ARP neighbor if the hash lands there post-switch.
	got := dcCountGPDU(mEvs) + dcCountGPDU(sEvs) + dcCountGPDU(nEvs)
	t.Logf("continuity: sent %d SN-UL echoes across the switch; replies old-master=%d SN=%d new-master=%d",
		sent, dcCountGPDU(mEvs), dcCountGPDU(sEvs), dcCountGPDU(nEvs))
	for _, e := range mEvs {
		if e.msgType == 0xff {
			t.Logf("  reply@old-master %s", e.at.Format("15:04:05.000"))
		}
	}
	for _, e := range nEvs {
		if e.msgType == 0xff {
			t.Logf("  reply@new-master %s", e.at.Format("15:04:05.000"))
		}
	}
	if got < sent-2 {
		t.Errorf("continuity broken across MN-only handover: sent %d, got %d replies (tolerance 2)", sent, got)
	}

	// A4: post-switch liveness on both tunnels from the Ack.
	dcWarmUp(t, nmN3, supfConn, ackPrimary, ackDC, tunnels.ueIP)
	all := map[string]*net.UDPConn{"old-master N3": mupfConn, "SN N3": supfConn, "new-master N3": nmN3}
	t.Run("post-switch ping via new master leg", func(t *testing.T) {
		dcSendEcho(t, nmN3, ackPrimary, tunnels.ueIP, dcPingDst, 3)
		dcExpectReplyOnAny(t, all)
	})
	t.Run("post-switch ping via unchanged SN leg", func(t *testing.T) {
		dcSendEcho(t, supfConn, ackDC, tunnels.ueIP, dcPingDst, 4)
		dcExpectReplyOnAny(t, all)
	})
}
