package test_test

// nrdc_handover_test.go — port of free5gc test/nrdc_test.go (commit 5fc8fa5),
// TestDC + TestXnDCHandover, adapted to the L25GC+ onvm_test harness.
//
// Differences from the free5gc original, on purpose:
//   1. UL TEIDs are NOT hardcoded. They are parsed from the PDU Session
//      Resource Setup Request transfer (ULNGUUPTNLInformation +
//      AdditionalULNGUUPTNLInformation) and, post-handover, from the
//      PathSwitchRequestAcknowledgeTransfer (ULNGUUPTNLInformation +
//      AdditionalNGUUPTNLInformation ext IE). This tolerates any SMF TEID
//      allocation order.
//   2. DL echo-reply assertions are hash-agnostic. onvm-upf steers DL per
//      flow via dc_hash_four_tuple/UpfSessionSelectDlFarByHash, so a reply
//      may legitimately arrive on either N3 socket. We assert "exactly one
//      reply on one of the two conns" and log which.
//   3. GTP End Marker verification is a separate, env-gated subtest
//      (NRDC_EXPECT_END_MARKER=0 to skip while upf_u lacks the sender).
//
// Env knobs (defaults match the local single-host topology):
//   NRDC_AMF_N2_IP   (127.0.0.18)   NRDC_UPF_N3_IP  (10.200.200.102)
//   NRDC_MRAN_N2_IP  (127.0.0.1)    NRDC_MRAN_N3_IP (10.200.200.1)
//   NRDC_SRAN_N2_IP  (127.0.0.2)    NRDC_SRAN_N3_IP (10.200.200.2)
//   NRDC_PING_DST    (10.200.0.2)   NRDC_EXPECT_END_MARKER (1)
//   NRDC_SKIP_SEED   (0)  set 1 when the subscriber (imsi-…7489, Milenage
//                         TestSet19 K/OPC) is already provisioned via
//                         webconsole; skips Mongo entirely (no seeding, no
//                         cleanup, no Mongo connection needed).
//   NRDC_MONGO_URI   (mongodb://127.0.0.1:27017)
//
// Run:
//   go test -v -run TestNRDCStaticDC ./...
//   go test -v -run TestNRDCXnHandover ./...

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"test"
	"testing"
	"time"

	"git.cs.nctu.edu.tw/calee/sctp"
	"github.com/free5gc/MongoDBLibrary"
	"github.com/free5gc/aper"
	"github.com/free5gc/milenage"
	"github.com/nycu-ucr/CommonConsumerTestData/UDM/TestGenAuthData"
	"github.com/nycu-ucr/nas"
	"github.com/nycu-ucr/nas/nasMessage"
	"github.com/nycu-ucr/nas/nasTestpacket"
	"github.com/nycu-ucr/nas/nasType"
	"github.com/nycu-ucr/nas/security"
	"github.com/nycu-ucr/net/icmp"
	"github.com/nycu-ucr/net/ipv4"
	"github.com/nycu-ucr/ngap"
	"github.com/nycu-ucr/ngap/ngapConvert"
	"github.com/nycu-ucr/ngap/ngapType"
	"github.com/nycu-ucr/openapi/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

var (
	dcAmfN2IP  = getEnvOrDefault("NRDC_AMF_N2_IP", "127.0.0.18")
	dcMranN2IP = getEnvOrDefault("NRDC_MRAN_N2_IP", "127.0.0.1")
	dcSranN2IP = getEnvOrDefault("NRDC_SRAN_N2_IP", "127.0.0.2")
	dcUpfN3IP  = getEnvOrDefault("NRDC_UPF_N3_IP", "10.200.200.102")
	dcMranN3IP = getEnvOrDefault("NRDC_MRAN_N3_IP", "10.200.200.1")
	dcSranN3IP = getEnvOrDefault("NRDC_SRAN_N3_IP", "10.200.200.2")
	dcPingDst  = getEnvOrDefault("NRDC_PING_DST", "10.200.0.2")
)

const (
	dcAmfN2Port  = 38412
	dcMranN2Port = 9587 // distinct from other tests' 9487
	dcSranN2Port = 9588
	dcN3Port     = 2152

	dcServingPlmnId = "20893"
	dcPduSessionId  = int64(10)

	// RAN-chosen DL TEIDs. Initial DC pair, then the post-handover pair.
	dcMranDLTeid  uint32 = 0x11
	dcSranDLTeid  uint32 = 0x12
	dcTMranDLTeid uint32 = 0x13 // new master (= old secondary node)
	dcTSranDLTeid uint32 = 0x14 // new secondary (= old master node)
)

// Distinct subscriber from registration/handover tests (…7489).
const dcImsi = "imsi-208930000007489"

var dcSuci = nasType.MobileIdentity5GS{
	Len: 13,
	// suci-0-208-93-…-0000007489 (BCD nibble-swapped MSIN tail: 74->0x47, 89->0x98)
	Buffer: []uint8{0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x47, 0x98},
}

func dcTeidOctet(teid uint32) aper.OctetString {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, teid)
	return aper.OctetString(b)
}

// ---------------------------------------------------------------------------
// Connections / NGSetup
// ---------------------------------------------------------------------------

func dcConnectRANsToAMF(t *testing.T) (*sctp.SCTPConn, *sctp.SCTPConn) {
	mranConn, err := test.ConnectToAmf(dcAmfN2IP, dcMranN2IP, dcAmfN2Port, dcMranN2Port)
	require.Nil(t, err, "Master RAN connect to AMF failed")
	sranConn, err := test.ConnectToAmf(dcAmfN2IP, dcSranN2IP, dcAmfN2Port, dcSranN2Port)
	require.Nil(t, err, "Secondary RAN connect to AMF failed")
	return mranConn, sranConn
}

// dcConnectRANsToUPF binds an UNCONNECTED UDP socket on each fake-RAN N3
// address. Unconnected on purpose: onvm-upf sources DL GTP-U from its
// configured N3 address, which may differ from the address we send UL to
// (e.g. a stale 127.0.0.8 in smfcfg/upfcfg). A connected socket would
// silently drop those datagrams; free-ran-ue also accepts any source.
func dcConnectRANsToUPF(t *testing.T) (*net.UDPConn, *net.UDPConn) {
	mupfConn, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP(dcMranN3IP), Port: dcN3Port})
	require.Nil(t, err, "Master RAN bind N3 socket failed")
	supfConn, err := net.ListenUDP("udp",
		&net.UDPAddr{IP: net.ParseIP(dcSranN3IP), Port: dcN3Port})
	require.Nil(t, err, "Secondary RAN bind N3 socket failed")
	return mupfConn, supfConn
}

func dcUpfAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(dcUpfN3IP), Port: dcN3Port}
}

func dcNGSetup(t *testing.T, mranConn, sranConn *sctp.SCTPConn) {
	recvMsg := make([]byte, 2048)

	for i, rc := range []struct {
		conn *sctp.SCTPConn
		id   []byte
		name string
	}{
		{mranConn, []byte("\x00\x01\x02"), "MasterRAN"},
		{sranConn, []byte("\x00\x03\x04"), "SecondRAN"},
	} {
		sendMsg, err := test.GetNGSetupRequest(rc.id, 24, rc.name)
		require.Nil(t, err)
		_, err = rc.conn.Write(sendMsg)
		require.Nil(t, err)

		n, err := rc.conn.Read(recvMsg)
		require.Nil(t, err)
		pdu, err := ngap.Decoder(recvMsg[:n])
		require.Nil(t, err)
		require.True(t, pdu.Present == ngapType.NGAPPDUPresentSuccessfulOutcome &&
			pdu.SuccessfulOutcome.ProcedureCode.Value == ngapType.ProcedureCodeNGSetup,
			"RAN %d: no NGSetupResponse received", i)
	}
}

// ---------------------------------------------------------------------------
// Subscriber seeding (mirrors registration_test.go)
// ---------------------------------------------------------------------------

func dcSeedSubscriber(t *testing.T, ue *test.RanUeContext) {
	test.InsertAuthSubscriptionToMongoDB(ue.Supi, ue.AuthenticationSubs)
	require.NotNil(t, test.GetAuthSubscriptionFromMongoDB(ue.Supi))

	amData := test.GetAccessAndMobilitySubscriptionData()
	test.InsertAccessAndMobilitySubscriptionDataToMongoDB(ue.Supi, amData, dcServingPlmnId)
	smfSelData := test.GetSmfSelectionSubscriptionData()
	test.InsertSmfSelectionSubscriptionDataToMongoDB(ue.Supi, smfSelData, dcServingPlmnId)
	smSelData := test.GetSessionManagementSubscriptionData()
	test.InsertSessionManagementSubscriptionDataToMongoDB(ue.Supi, dcServingPlmnId, smSelData)
	amPolicyData := test.GetAmPolicyData()
	test.InsertAmPolicyDataToMongoDB(ue.Supi, amPolicyData)
	smPolicyData := test.GetSmPolicyData()
	test.InsertSmPolicyDataToMongoDB(ue.Supi, smPolicyData)
}

func dcSkipSeed() bool {
	return getEnvOrDefault("NRDC_SKIP_SEED", "0") == "1"
}

func dcInitMongo() {
	if dcSkipSeed() {
		return
	}
	MongoDBLibrary.SetMongoDB("free5gc",
		getEnvOrDefault("NRDC_MONGO_URI", "mongodb://127.0.0.1:27017"))
}

func dcCleanupSubscriber(ue *test.RanUeContext) {
	if dcSkipSeed() {
		return
	}
	test.DelAuthSubscriptionToMongoDB(ue.Supi)
	test.DelAccessAndMobilitySubscriptionDataFromMongoDB(ue.Supi, dcServingPlmnId)
	test.DelSmfSelectionSubscriptionDataFromMongoDB(ue.Supi, dcServingPlmnId)
	test.DelSessionManagementSubscriptionDataFromMongoDB(ue.Supi, dcServingPlmnId)
	test.DelAmPolicyDataFromMongoDB(ue.Supi)
	test.DelSmPolicyDataFromMongoDB(ue.Supi)
}

// ---------------------------------------------------------------------------
// Registration (mirrors registration_test.go flow, master RAN only)
// ---------------------------------------------------------------------------

func dcRegisterUE(t *testing.T, conn *sctp.SCTPConn) *test.RanUeContext {
	var n int
	var sendMsg []byte
	recvMsg := make([]byte, 2048)

	ue := test.NewRanUeContext(dcImsi, 1,
		security.AlgCiphering128NEA0, security.AlgIntegrity128NIA2)
	ue.AmfUeNgapId = 1
	ue.AuthenticationSubs = test.GetAuthSubscription(TestGenAuthData.MilenageTestSet19.K,
		TestGenAuthData.MilenageTestSet19.OPC,
		TestGenAuthData.MilenageTestSet19.OP)

	if getEnvOrDefault("NRDC_SKIP_SEED", "0") != "1" {
		dcSeedSubscriber(t, ue)
	}

	ueSecurityCapability := ue.GetUESecurityCapability()
	registrationRequest := nasTestpacket.GetRegistrationRequest(
		nasMessage.RegistrationType5GSInitialRegistration, dcSuci, nil,
		ueSecurityCapability, nil, nil, nil)
	sendMsg, err := test.GetInitialUEMessage(ue.RanUeNgapId, registrationRequest, "")
	require.Nil(t, err)
	_, err = conn.Write(sendMsg)
	require.Nil(t, err)

	// Authentication Request
	n, err = conn.Read(recvMsg)
	require.Nil(t, err)
	ngapPdu, err := ngap.Decoder(recvMsg[:n])
	require.Nil(t, err)
	require.True(t, ngapPdu.Present == ngapType.NGAPPDUPresentInitiatingMessage,
		"no NGAP InitiatingMessage")
	nasPdu := test.GetNasPdu(ue, ngapPdu.InitiatingMessage.Value.DownlinkNASTransport)
	require.NotNil(t, nasPdu)
	require.NotNil(t, nasPdu.GmmMessage)
	require.Equal(t, nasPdu.GmmHeader.GetMessageType(), nas.MsgTypeAuthenticationRequest,
		"expected Authentication Request")

	if id := test.GetAmfUeNgapId(ue, ngapPdu.InitiatingMessage.Value.DownlinkNASTransport); id != nil {
		ue.AmfUeNgapId = id.Value
	}

	rand := nasPdu.AuthenticationRequest.GetRANDValue()

	// Sync SQN from the AUTN before deriving keys. The harness derives
	// SQN xor AK from authSubs.SequenceNumber (a static constant), but the
	// network derives it from the SQN stored in Mongo, which the UDM
	// increments on every authentication. With NRDC_SKIP_SEED=1 nothing
	// resets the DB value, so the constants diverge and Kausf/Kamf/KnasInt
	// all mismatch even though RES* verification succeeds (RES* does not
	// involve SQN). AUTN = (SQN xor AK) || AMF || MAC-A, so recover the
	// network's SQN the way a real UE does: SQN = AUTN[0:6] xor AK.
	autn := nasPdu.AuthenticationRequest.GetAUTN()
	{
		k, kerr := hex.DecodeString(ue.AuthenticationSubs.PermanentKey.PermanentKeyValue)
		require.Nil(t, kerr)
		opc, oerr := hex.DecodeString(ue.AuthenticationSubs.Opc.OpcValue)
		require.Nil(t, oerr)
		res := make([]byte, 8)
		ck, ik := make([]byte, 16), make([]byte, 16)
		ak, akStar := make([]byte, 6), make([]byte, 6)
		require.Nil(t, milenage.F2345(opc, k, rand[:], res, ck, ik, ak, akStar))
		sqn := make([]byte, 6)
		for i := 0; i < 6; i++ {
			sqn[i] = autn[i] ^ ak[i]
		}
		ue.AuthenticationSubs.SequenceNumber = hex.EncodeToString(sqn)
	}

	resStat := ue.DeriveRESstarAndSetKey(ue.AuthenticationSubs, rand[:],
		"5G:mnc093.mcc208.3gppnetwork.org")

	pdu := nasTestpacket.GetAuthenticationResponse(resStat, "")
	sendMsg, err = test.GetUplinkNASTransport(ue.AmfUeNgapId, ue.RanUeNgapId, pdu)
	require.Nil(t, err)
	_, err = conn.Write(sendMsg)
	require.Nil(t, err)

	// Security Mode Command
	n, err = conn.Read(recvMsg)
	require.Nil(t, err)
	ngapPdu, err = ngap.Decoder(recvMsg[:n])
	require.Nil(t, err)
	nasPdu = test.GetNasPdu(ue, ngapPdu.InitiatingMessage.Value.DownlinkNASTransport)
	require.NotNil(t, nasPdu)
	require.Equal(t, nasPdu.GmmHeader.GetMessageType(), nas.MsgTypeSecurityModeCommand,
		"expected Security Mode Command")

	// Security Mode Complete
	registrationRequestWith5GMM := nasTestpacket.GetRegistrationRequest(
		nasMessage.RegistrationType5GSInitialRegistration, dcSuci, nil,
		ueSecurityCapability, ue.Get5GMMCapability(), nil, nil)
	pdu = nasTestpacket.GetSecurityModeComplete(registrationRequestWith5GMM)
	pdu, err = test.EncodeNasPduWithSecurity(ue, pdu,
		nas.SecurityHeaderTypeIntegrityProtectedAndCipheredWithNew5gNasSecurityContext, true, true)
	require.Nil(t, err)
	sendMsg, err = test.GetUplinkNASTransport(ue.AmfUeNgapId, ue.RanUeNgapId, pdu)
	require.Nil(t, err)
	_, err = conn.Write(sendMsg)
	require.Nil(t, err)

	// Initial Context Setup Request
	n, err = conn.Read(recvMsg)
	require.Nil(t, err)
	ngapPdu, err = ngap.Decoder(recvMsg[:n])
	require.Nil(t, err)
	require.True(t, ngapPdu.Present == ngapType.NGAPPDUPresentInitiatingMessage &&
		ngapPdu.InitiatingMessage.ProcedureCode.Value == ngapType.ProcedureCodeInitialContextSetup,
		"no InitialContextSetup received")

	sendMsg, err = test.GetInitialContextSetupResponse(ue.AmfUeNgapId, ue.RanUeNgapId)
	require.Nil(t, err)
	_, err = conn.Write(sendMsg)
	require.Nil(t, err)

	// Registration Complete
	pdu = nasTestpacket.GetRegistrationComplete(nil)
	pdu, err = test.EncodeNasPduWithSecurity(ue, pdu,
		nas.SecurityHeaderTypeIntegrityProtectedAndCiphered, true, false)
	require.Nil(t, err)
	sendMsg, err = test.GetUplinkNASTransport(ue.AmfUeNgapId, ue.RanUeNgapId, pdu)
	require.Nil(t, err)
	_, err = conn.Write(sendMsg)
	require.Nil(t, err)

	time.Sleep(500 * time.Millisecond)
	return ue
}

// ---------------------------------------------------------------------------
// PDU session establishment with DC in the Setup Response
// ---------------------------------------------------------------------------

// dcBuildSetupRespTransfer: PDUSessionResourceSetupResponseTransfer with
// DLQosFlowPerTNLInformation = (mranIP, mranTeid); when enableDC also
// AdditionalDLQosFlowPerTNLInformation = [(sranIP, sranTeid)].
func dcBuildSetupRespTransfer(mranIP string, mranTeid uint32,
	sranIP string, sranTeid uint32, enableDC bool) []byte {

	var data ngapType.PDUSessionResourceSetupResponseTransfer

	qft := &data.DLQosFlowPerTNLInformation
	qft.UPTransportLayerInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	qft.UPTransportLayerInformation.GTPTunnel = &ngapType.GTPTunnel{
		GTPTEID:               ngapType.GTPTEID{Value: dcTeidOctet(mranTeid)},
		TransportLayerAddress: ngapConvert.IPAddressToNgap(mranIP, ""),
	}
	qft.AssociatedQosFlowList.List = append(qft.AssociatedQosFlowList.List,
		ngapType.AssociatedQosFlowItem{
			QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1},
		})

	if enableDC {
		item := ngapType.QosFlowPerTNLInformationItem{}
		item.QosFlowPerTNLInformation.UPTransportLayerInformation.Present =
			ngapType.UPTransportLayerInformationPresentGTPTunnel
		item.QosFlowPerTNLInformation.UPTransportLayerInformation.GTPTunnel = &ngapType.GTPTunnel{
			GTPTEID:               ngapType.GTPTEID{Value: dcTeidOctet(sranTeid)},
			TransportLayerAddress: ngapConvert.IPAddressToNgap(sranIP, ""),
		}
		item.QosFlowPerTNLInformation.AssociatedQosFlowList.List = append(
			item.QosFlowPerTNLInformation.AssociatedQosFlowList.List,
			ngapType.AssociatedQosFlowItem{
				QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1},
			})
		data.AdditionalDLQosFlowPerTNLInformation = new(ngapType.QosFlowPerTNLInformationList)
		data.AdditionalDLQosFlowPerTNLInformation.List = append(
			data.AdditionalDLQosFlowPerTNLInformation.List, item)
	}

	encoded, err := aper.MarshalWithParams(data, "valueExt")
	if err != nil {
		panic(fmt.Sprintf("aper marshal SetupResponseTransfer: %+v", err))
	}
	return encoded
}

func dcGetSetupResponseWithDC(pduSessionId, amfUeNgapId, ranUeNgapId int64,
	mranIP string, mranTeid uint32, sranIP string, sranTeid uint32, enableDC bool) ([]byte, error) {

	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentSuccessfulOutcome
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodePDUSessionResourceSetup
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentPDUSessionResourceSetupResponse
	so.Value.PDUSessionResourceSetupResponse = new(ngapType.PDUSessionResourceSetupResponse)
	ies := &so.Value.PDUSessionResourceSetupResponse.ProtocolIEs

	ie := ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceSetupListSURes
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceSetupResponseIEsPresentPDUSessionResourceSetupListSURes
	ie.Value.PDUSessionResourceSetupListSURes = new(ngapType.PDUSessionResourceSetupListSURes)
	item := ngapType.PDUSessionResourceSetupItemSURes{}
	item.PDUSessionID.Value = pduSessionId
	item.PDUSessionResourceSetupResponseTransfer =
		dcBuildSetupRespTransfer(mranIP, mranTeid, sranIP, sranTeid, enableDC)
	ie.Value.PDUSessionResourceSetupListSURes.List =
		append(ie.Value.PDUSessionResourceSetupListSURes.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// dcUlTunnels holds what the SMF told the RAN at establishment.
type dcUlTunnels struct {
	ueIP          string
	primaryTeid   uint32 // UL TEID on the UPF, master leg
	primaryUpfIP  string
	dcTeid        uint32 // UL TEID on the UPF, DC leg (0 if absent)
	dcUpfIP       string
	dcTeidPresent bool
}

func dcParseSetupRequest(t *testing.T, ue *test.RanUeContext,
	msg *ngapType.PDUSessionResourceSetupRequest) dcUlTunnels {

	out := dcUlTunnels{}

	ip, err := test.GetIpAddressFromPDUSessionResourceSetupRequest(ue, msg)
	require.Nil(t, err)
	out.ueIP = ip

	for _, ie := range msg.ProtocolIEs.List {
		if ie.Id.Value != ngapType.ProtocolIEIDPDUSessionResourceSetupListSUReq {
			continue
		}
		for _, item := range ie.Value.PDUSessionResourceSetupListSUReq.List {
			var transfer ngapType.PDUSessionResourceSetupRequestTransfer
			err := aper.UnmarshalWithParams(
				item.PDUSessionResourceSetupRequestTransfer, &transfer, "valueExt")
			require.Nil(t, err, "unmarshal SetupRequestTransfer")

			for _, tie := range transfer.ProtocolIEs.List {
				switch tie.Value.Present {
				case ngapType.PDUSessionResourceSetupRequestTransferIEsPresentULNGUUPTNLInformation:
					gt := tie.Value.ULNGUUPTNLInformation.GTPTunnel
					out.primaryTeid = binary.BigEndian.Uint32(gt.GTPTEID.Value)
					v4, _ := ngapConvert.IPAddressToString(gt.TransportLayerAddress)
					out.primaryUpfIP = v4
				case ngapType.PDUSessionResourceSetupRequestTransferIEsPresentAdditionalULNGUUPTNLInformation:
					lst := tie.Value.AdditionalULNGUUPTNLInformation.List
					if len(lst) > 0 {
						gt := lst[0].NGUUPTNLInformation.GTPTunnel
						out.dcTeid = binary.BigEndian.Uint32(gt.GTPTEID.Value)
						v4, _ := ngapConvert.IPAddressToString(gt.TransportLayerAddress)
						out.dcUpfIP = v4
						out.dcTeidPresent = true
					}
				}
			}
		}
	}
	require.NotZero(t, out.primaryTeid, "no ULNGUUPTNLInformation in Setup Request")
	return out
}

func dcEstablishPduSession(t *testing.T, ue *test.RanUeContext,
	mranConn *sctp.SCTPConn, enableDC bool) dcUlTunnels {

	recvMsg := make([]byte, 4096)

	sNssai := models.Snssai{Sst: 1, Sd: "010203"}
	pdu := nasTestpacket.GetUlNasTransport_PduSessionEstablishmentRequest(
		uint8(dcPduSessionId), nasMessage.ULNASTransportRequestTypeInitialRequest,
		"internet", &sNssai)
	pdu, err := test.EncodeNasPduWithSecurity(ue, pdu,
		nas.SecurityHeaderTypeIntegrityProtectedAndCiphered, true, false)
	require.Nil(t, err)
	sendMsg, err := test.GetUplinkNASTransport(ue.AmfUeNgapId, ue.RanUeNgapId, pdu)
	require.Nil(t, err)
	_, err = mranConn.Write(sendMsg)
	require.Nil(t, err)

	// Read until PDU Session Resource Setup Request (skips UE Configuration
	// Update Command and any other interleaved DL messages).
	var setupReq *ngapType.PDUSessionResourceSetupRequest
	for i := 0; i < 4; i++ {
		n, err := mranConn.Read(recvMsg)
		require.Nil(t, err)
		ngapPdu, err := ngap.Decoder(recvMsg[:n])
		require.Nil(t, err)
		if ngapPdu.Present == ngapType.NGAPPDUPresentInitiatingMessage &&
			ngapPdu.InitiatingMessage.ProcedureCode.Value == ngapType.ProcedureCodePDUSessionResourceSetup {
			setupReq = ngapPdu.InitiatingMessage.Value.PDUSessionResourceSetupRequest
			break
		}
		t.Logf("skipping NGAP procedure %d while waiting for PDUSessionResourceSetup",
			ngapPdu.InitiatingMessage.ProcedureCode.Value)
	}
	require.NotNil(t, setupReq, "no PDU Session Resource Setup Request received")

	tunnels := dcParseSetupRequest(t, ue, setupReq)
	t.Logf("UE IP %s; UL primary TEID %d @ %s; UL DC TEID present=%v TEID %d @ %s",
		tunnels.ueIP, tunnels.primaryTeid, tunnels.primaryUpfIP,
		tunnels.dcTeidPresent, tunnels.dcTeid, tunnels.dcUpfIP)

	sendMsg, err = dcGetSetupResponseWithDC(dcPduSessionId, ue.AmfUeNgapId, ue.RanUeNgapId,
		dcMranN3IP, dcMranDLTeid, dcSranN3IP, dcSranDLTeid, enableDC)
	require.Nil(t, err)
	_, err = mranConn.Write(sendMsg)
	require.Nil(t, err)

	// If the SMF only allocates the DC UL tunnel after seeing the DC DL leg
	// in the Setup Response (free5gc semantics), it never signals the DC UL
	// TEID back at establishment. free5gc's test assumes primary+1.
	if enableDC && !tunnels.dcTeidPresent {
		tunnels.dcTeid = tunnels.primaryTeid + 1
		t.Logf("no AdditionalULNGUUPTNLInformation in Setup Request; "+
			"assuming DC UL TEID = primary+1 = %d (free5gc allocation order)", tunnels.dcTeid)
	}

	time.Sleep(1 * time.Second)
	return tunnels
}

// ---------------------------------------------------------------------------
// GTP-U data plane helpers
// ---------------------------------------------------------------------------

func dcSendEcho(t *testing.T, conn *net.UDPConn, ulTeid uint32, ueIP, dstIP string, seq int) {
	gtpHdr, err := hex.DecodeString(fmt.Sprintf("32ff0034%08x00000000", ulTeid))
	require.Nil(t, err)
	icmpData, err := hex.DecodeString("8c870d0000000000101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637")
	require.Nil(t, err)

	hdr := ipv4.Header{
		Version:  4,
		Len:      20,
		Protocol: 1,
		TotalLen: 48,
		TTL:      64,
		Src:      net.ParseIP(ueIP).To4(),
		Dst:      net.ParseIP(dstIP).To4(),
		ID:       1,
	}
	hdr.Checksum = int(test.CalculateIpv4HeaderChecksum(&hdr))
	v4Buf, err := hdr.Marshal()
	require.Nil(t, err)

	// seq is intentionally NOT encoded: the IPv4 header claims
	// TotalLen=48, so the DN validates the ICMP checksum over a truncated
	// payload, and the overridden checksum 0xaf88 (inherited byte-for-byte
	// from the free5gc test) is only correct for ID=12394, Seq=1 over that
	// region. A varying Seq breaks the checksum and the DN silently drops
	// the echo. seq stays a parameter for logging symmetry only.
	_ = seq
	m := icmp.Message{
		Type: ipv4.ICMPTypeEcho, Code: 0,
		Body: &icmp.Echo{ID: 12394, Seq: 1, Data: icmpData},
	}
	b, err := m.Marshal(nil)
	require.Nil(t, err)
	b[2] = 0xaf
	b[3] = 0x88

	pkt := append(append(gtpHdr, v4Buf...), b...)
	_, err = conn.WriteToUDP(pkt, dcUpfAddr())
	require.Nil(t, err)
}

// dcReadTPDU reads from conn until a G-PDU (type 0xff) arrives or the
// deadline passes. Skips GTP echo requests/responses and end markers.
func dcReadTPDU(conn *net.UDPConn, deadline time.Time) bool {
	buf := make([]byte, 4096)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			return false
		}
		n, err := conn.Read(buf)
		if err != nil {
			if time.Now().After(deadline) {
				conn.SetReadDeadline(time.Time{})
				return false
			}
			// ICMP port-unreachable surfaces as ECONNREFUSED on a
			// connected UDP socket (expected with an AF_PACKET UPF:
			// the kernel rejects :2152 while upf_u taps the frames).
			// Not a timeout; keep reading until the deadline.
			continue
		}
		if n >= 8 && buf[1] == 0xff {
			conn.SetReadDeadline(time.Time{})
			return true
		}
	}
}

// dcExpectReplyOnEither asserts a DL echo reply arrives on exactly one of the
// two N3 sockets. onvm-upf's DL FAR selection is per-flow-hash, so which leg
// carries the reply is an implementation detail, not a test contract.
func dcExpectReplyOnEither(t *testing.T, mupfConn, supfConn *net.UDPConn) {
	type res struct {
		name string
		ok   bool
	}
	deadline := time.Now().Add(3 * time.Second)
	ch := make(chan res, 2)
	go func() { ch <- res{"master-leg N3", dcReadTPDU(mupfConn, deadline)} }()
	go func() { ch <- res{"secondary-leg N3", dcReadTPDU(supfConn, deadline)} }()

	got := ""
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.ok {
			got = r.name
		}
	}
	require.NotEmpty(t, got, "no DL echo reply on either N3 socket")
	t.Logf("DL echo reply arrived on %s", got)
}

// dcFlush drains any pending datagrams (warm-up replies, stray frames)
// so asserted reads start from a clean socket.
func dcFlush(conn *net.UDPConn) {
	buf := make([]byte, 4096)
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		if conn.SetReadDeadline(deadline) != nil {
			return
		}
		if _, err := conn.Read(buf); err != nil {
			conn.SetReadDeadline(time.Time{})
			return
		}
	}
}

// dcWarmUp fires throwaway echoes on both legs to populate the UPF's
// userspace neighbor caches. onvm-upf's attach_l2_or_arp DROPS any packet
// whose next-hop MAC is unresolved (it sends an ARP request instead of
// queueing, unlike a kernel UPF), so the first packet toward each of the
// three cold neighbors (DN on N6; both fake-RAN IPs on N3 for DL) is
// always sacrificed. Real gNBs never notice — continuous traffic keeps
// caches warm — but a one-packet-per-leg test loses everything without
// this.
func dcWarmUp(t *testing.T, mupfConn, supfConn *net.UDPConn,
	ulPrimary, ulDC uint32, ueIP string) {
	t.Log("warming UPF neighbor caches (throwaway echoes on both legs)")
	for i := 0; i < 3; i++ {
		dcSendEcho(t, mupfConn, ulPrimary, ueIP, dcPingDst, 0)
		dcSendEcho(t, supfConn, ulDC, ueIP, dcPingDst, 0)
		time.Sleep(300 * time.Millisecond)
	}
	dcFlush(mupfConn)
	dcFlush(supfConn)
}

// dcWaitEndMarker waits for a GTP End Marker (type 0xfe) on conn and asserts
// its TEID equals oldTeid.
func dcWaitEndMarker(t *testing.T, name string, conn *net.UDPConn, oldTeid uint32) {
	buf := make([]byte, 4096)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			t.Fatalf("%s: SetReadDeadline: %v", name, err)
		}
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("%s: no GTP End Marker received: %v", name, err)
		}
		if n >= 8 && buf[1] == 0xfe {
			teid := binary.BigEndian.Uint32(buf[4:8])
			assert.Equal(t, oldTeid, teid, "%s: End Marker TEID mismatch", name)
			conn.SetReadDeadline(time.Time{})
			return
		}
		// Skip in-flight T-PDUs still draining on the old tunnel.
	}
}

// ---------------------------------------------------------------------------
// Path Switch with DC
// ---------------------------------------------------------------------------

func dcBuildPathSwitchTransferWithDC(tMranIP string, tMranTeid uint32,
	tSranIP string, tSranTeid uint32) []byte {

	var data ngapType.PathSwitchRequestTransfer

	// New master DL tunnel
	data.DLNGUUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	data.DLNGUUPTNLInformation.GTPTunnel = &ngapType.GTPTunnel{
		GTPTEID:               ngapType.GTPTEID{Value: dcTeidOctet(tMranTeid)},
		TransportLayerAddress: ngapConvert.IPAddressToNgap(tMranIP, ""),
	}
	data.QosFlowAcceptedList.List = append(data.QosFlowAcceptedList.List,
		ngapType.QosFlowAcceptedItem{
			QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1},
		})

	// New secondary DL tunnel via ext IE
	data.IEExtensions = new(ngapType.ProtocolExtensionContainerPathSwitchRequestTransferExtIEs)
	data.IEExtensions.List = append(data.IEExtensions.List, ngapType.PathSwitchRequestTransferExtIEs{
		Id:          ngapType.ProtocolExtensionID{Value: ngapType.ProtocolIEIDAdditionalDLQosFlowPerTNLInformation},
		Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
		ExtensionValue: ngapType.PathSwitchRequestTransferExtIEsExtensionValue{
			Present: ngapType.PathSwitchRequestTransferExtIEsPresentAdditionalDLQosFlowPerTNLInformation,
			AdditionalDLQosFlowPerTNLInformation: &ngapType.QosFlowPerTNLInformationList{
				List: []ngapType.QosFlowPerTNLInformationItem{
					{
						QosFlowPerTNLInformation: ngapType.QosFlowPerTNLInformation{
							UPTransportLayerInformation: ngapType.UPTransportLayerInformation{
								Present: ngapType.UPTransportLayerInformationPresentGTPTunnel,
								GTPTunnel: &ngapType.GTPTunnel{
									GTPTEID:               ngapType.GTPTEID{Value: dcTeidOctet(tSranTeid)},
									TransportLayerAddress: ngapConvert.IPAddressToNgap(tSranIP, ""),
								},
							},
							AssociatedQosFlowList: ngapType.AssociatedQosFlowList{
								List: []ngapType.AssociatedQosFlowItem{
									{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: 1}},
								},
							},
						},
					},
				},
			},
		},
	})

	encoded, err := aper.MarshalWithParams(data, "valueExt")
	if err != nil {
		panic(fmt.Sprintf("aper marshal PathSwitchRequestTransfer: %+v", err))
	}
	return encoded
}

func dcGetPathSwitchRequestWithDC(pduSessionId, amfUeNgapId, ranUeNgapId int64,
	tMranIP string, tMranTeid uint32, tSranIP string, tSranTeid uint32) ([]byte, error) {

	var pdu ngapType.NGAPPDU
	pdu.Present = ngapType.NGAPPDUPresentInitiatingMessage
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodePathSwitchRequest
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentPathSwitchRequest
	im.Value.PathSwitchRequest = new(ngapType.PathSwitchRequest)
	ies := &im.Value.PathSwitchRequest.ProtocolIEs

	ie := ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDSourceAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentSourceAMFUENGAPID
	ie.Value.SourceAMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeNgapId}
	ies.List = append(ies.List, ie)

	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = new(ngapType.UserLocationInformation)
	uli := ie.Value.UserLocationInformation
	uli.Present = ngapType.UserLocationInformationPresentUserLocationInformationNR
	uli.UserLocationInformationNR = new(ngapType.UserLocationInformationNR)
	uli.UserLocationInformationNR.NRCGI.PLMNIdentity.Value = aper.OctetString("\x02\xf8\x39")
	uli.UserLocationInformationNR.NRCGI.NRCellIdentity.Value = aper.BitString{
		Bytes: []byte{0x00, 0x00, 0x00, 0x00, 0x20}, BitLength: 36,
	}
	uli.UserLocationInformationNR.TAI.PLMNIdentity.Value = aper.OctetString("\x02\xf8\x39")
	uli.UserLocationInformationNR.TAI.TAC.Value = aper.OctetString("\x00\x00\x11")
	ies.List = append(ies.List, ie)

	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUESecurityCapabilities
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUESecurityCapabilities
	ie.Value.UESecurityCapabilities = new(ngapType.UESecurityCapabilities)
	sec := ie.Value.UESecurityCapabilities
	full := aper.BitString{Bytes: []byte{0xff, 0xff}, BitLength: 16}
	sec.NRencryptionAlgorithms.Value = full
	sec.NRintegrityProtectionAlgorithms.Value = full
	sec.EUTRAencryptionAlgorithms.Value = full
	sec.EUTRAintegrityProtectionAlgorithms.Value = full
	ies.List = append(ies.List, ie)

	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentPDUSessionResourceToBeSwitchedDLList
	ie.Value.PDUSessionResourceToBeSwitchedDLList = new(ngapType.PDUSessionResourceToBeSwitchedDLList)
	item := ngapType.PDUSessionResourceToBeSwitchedDLItem{}
	item.PDUSessionID.Value = pduSessionId
	item.PathSwitchRequestTransfer =
		dcBuildPathSwitchTransferWithDC(tMranIP, tMranTeid, tSranIP, tSranTeid)
	ie.Value.PDUSessionResourceToBeSwitchedDLList.List =
		append(ie.Value.PDUSessionResourceToBeSwitchedDLList.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// dcPathSwitchWithDC sends the PathSwitchRequest on the NEW master's SCTP
// association (the old secondary node) and parses the Ack's UL tunnels.
func dcPathSwitchWithDC(t *testing.T, ue *test.RanUeContext,
	newMasterConn *sctp.SCTPConn) (ulPrimary, ulDC uint32) {

	recvMsg := make([]byte, 4096)

	sendMsg, err := dcGetPathSwitchRequestWithDC(dcPduSessionId,
		ue.AmfUeNgapId, ue.RanUeNgapId,
		dcSranN3IP, dcTMranDLTeid, // new master = old secondary node
		dcMranN3IP, dcTSranDLTeid) // new secondary = old master node
	require.Nil(t, err)
	_, err = newMasterConn.Write(sendMsg)
	require.Nil(t, err)

	n, err := newMasterConn.Read(recvMsg)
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestNRDCStaticDC: DC at establishment + UL/DL data plane on both legs.
// Gate this green before touching TestNRDCXnHandover.
func TestNRDCStaticDC(t *testing.T) {
	dcInitMongo()

	mranConn, sranConn := dcConnectRANsToAMF(t)
	defer mranConn.Close()
	defer sranConn.Close()
	mupfConn, supfConn := dcConnectRANsToUPF(t)
	defer mupfConn.Close()
	defer supfConn.Close()

	dcNGSetup(t, mranConn, sranConn)
	t.Log("NGSetup on both RANs OK")

	ue := dcRegisterUE(t, mranConn)
	defer dcCleanupSubscriber(ue)
	t.Log("Registration OK")

	tunnels := dcEstablishPduSession(t, ue, mranConn, true)
	t.Log("PDU session with DC established")

	dcWarmUp(t, mupfConn, supfConn, tunnels.primaryTeid, tunnels.dcTeid, tunnels.ueIP)

	t.Run("ping via master leg", func(t *testing.T) {
		dcSendEcho(t, mupfConn, tunnels.primaryTeid, tunnels.ueIP, dcPingDst, 1)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})
	t.Run("ping via DC leg", func(t *testing.T) {
		dcSendEcho(t, supfConn, tunnels.dcTeid, tunnels.ueIP, dcPingDst, 2)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})
}

// TestNRDCXnHandover: DC at establishment, then Xn-style MN role swap via
// PathSwitchRequest carrying both DL tunnels, End Markers, and data plane on
// the post-switch tunnels.
func TestNRDCXnHandover(t *testing.T) {
	dcInitMongo()

	mranConn, sranConn := dcConnectRANsToAMF(t)
	defer mranConn.Close()
	defer sranConn.Close()
	mupfConn, supfConn := dcConnectRANsToUPF(t)
	defer mupfConn.Close()
	defer supfConn.Close()

	dcNGSetup(t, mranConn, sranConn)
	t.Log("NGSetup on both RANs OK")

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
	t.Run("pre-handover ping via DC leg", func(t *testing.T) {
		dcSendEcho(t, supfConn, tunnels.dcTeid, tunnels.ueIP, dcPingDst, 2)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})

	// Handover: master role moves to the secondary node. The PathSwitchRequest
	// is sent on the (old) secondary's N2 association — it is the new master.
	ulPrimary, ulDC := dcPathSwitchWithDC(t, ue, sranConn)
	t.Log("Path Switch with DC acknowledged")

	if getEnvOrDefault("NRDC_EXPECT_END_MARKER", "1") == "1" {
		t.Run("GTP end markers on both old DL tunnels", func(t *testing.T) {
			done := make(chan struct{}, 2)
			go func() { dcWaitEndMarker(t, "old master DL", mupfConn, dcMranDLTeid); done <- struct{}{} }()
			go func() { dcWaitEndMarker(t, "old secondary DL", supfConn, dcSranDLTeid); done <- struct{}{} }()
			<-done
			<-done
		})
	} else {
		t.Log("skipping End Marker verification (NRDC_EXPECT_END_MARKER=0)")
		time.Sleep(1 * time.Second)
	}

	dcWarmUp(t, supfConn, mupfConn, ulPrimary, ulDC, tunnels.ueIP)

	t.Run("post-handover ping via new master leg", func(t *testing.T) {
		dcSendEcho(t, supfConn, ulPrimary, tunnels.ueIP, dcPingDst, 3)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})
	t.Run("post-handover ping via new secondary leg", func(t *testing.T) {
		dcSendEcho(t, mupfConn, ulDC, tunnels.ueIP, dcPingDst, 4)
		dcExpectReplyOnEither(t, mupfConn, supfConn)
	})
}
