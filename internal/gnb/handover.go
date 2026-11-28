package gnb

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Module 12: Xn handover (TS 23.502 §4.9.1.2, TS 38.413 §8.4.4 Path Switch Request).
//
// Xn handover = the UE moves from the source gNB to the target gNB WITHOUT AMF coordination up front:
// the two gNBs hand the UE over via the Xn interface, and only afterwards does the TARGET gNB tell the AMF
// "the UE is now with me, switch the downlink tunnel to me" with a PathSwitchRequest.
//
//	target gNB → AMF : PathSwitchRequest  (new target-side tunnel endpoint: IP + DL TEID)
//	AMF → SMF → UPF  : downlink FAR updated towards the target gNB (PFCP Session Modification)
//	AMF → target gNB : PathSwitchRequestAcknowledge (UPF-side tunnel endpoint + new NH/NCC keys)
//
// The UE keeps its IP and PDU Session; only the transport tunnel is re-anchored to the new cell.

// gNB2 cell: NR Cell Identity 0x000000020 (different from gNB1's cell)
var nrCellID2 = aper.BitString{Bytes: []byte{0x00, 0x00, 0x00, 0x02, 0x00}, BitLength: 36}

// BuildPathSwitchRequest: the target gNB tells the AMF it has taken over the UE (TS 38.413 §9.2.3.8).
//   - newRanUeID   : RAN-UE-NGAP-ID assigned by the TARGET gNB
//   - srcAmfUeID   : AMF-UE-NGAP-ID assigned while the UE was on the source gNB, so the AMF can locate it
//   - t            : new tunnel; GnbIP/DlTEID belong to the target gNB
func BuildPathSwitchRequest(srcAmfUeID, newRanUeID int64, t Tunnel) ([]byte, error) {
	// ----- 1. Transfer for the SMF: new downlink tunnel endpoint + QoS flows accepted by the target gNB -----
	var tr ngapType.PathSwitchRequestTransfer
	tr.DLNGUUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	tr.DLNGUUPTNLInformation.GTPTunnel = new(ngapType.GTPTunnel)
	gtp := tr.DLNGUUPTNLInformation.GTPTunnel
	ip4 := t.GnbIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("target gNB IP must be IPv4")
	}
	gtp.TransportLayerAddress.Value = aper.BitString{Bytes: ip4, BitLength: 32}
	teid := make([]byte, 4)
	binary.BigEndian.PutUint32(teid, t.DlTEID)
	gtp.GTPTEID.Value = teid
	for _, q := range t.QFIs {
		tr.QosFlowAcceptedList.List = append(tr.QosFlowAcceptedList.List,
			ngapType.QosFlowAcceptedItem{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: q}})
	}
	trBytes, err := aper.MarshalWithParams(tr, "valueExt")
	if err != nil {
		return nil, fmt.Errorf("failed to encode PathSwitchRequestTransfer: %w", err)
	}

	// ----- 2. NGAP envelope: InitiatingMessage, PathSwitchRequest procedure -----
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodePathSwitchRequest
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentPathSwitchRequest
	im.Value.PathSwitchRequest = new(ngapType.PathSwitchRequest)
	ies := &im.Value.PathSwitchRequest.ProtocolIEs

	// IE 1: new RAN-UE-NGAP-ID (assigned by the target gNB)
	ie := ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: newRanUeID}
	ies.List = append(ies.List, ie)

	// IE 2: Source AMF-UE-NGAP-ID: assigned by the AMF while the UE was on the source gNB
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDSourceAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentSourceAMFUENGAPID
	ie.Value.SourceAMFUENGAPID = &ngapType.AMFUENGAPID{Value: srcAmfUeID}
	ies.List = append(ies.List, ie)

	// IE 3: new UE location (gNB2 cell)
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocationCell(nrCellID2)
	ies.List = append(ies.List, ie)

	// IE 4: UE Security Capabilities (mandatory): one bit per algorithm
	//   E0 00 = 1110 0000 ...: algorithms 1, 2, 3 supported (NEA0/NIA0 are implicit, no bit needed)
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUESecurityCapabilities
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentUESecurityCapabilities
	ie.Value.UESecurityCapabilities = new(ngapType.UESecurityCapabilities)
	sc := ie.Value.UESecurityCapabilities
	algs := aper.BitString{Bytes: []byte{0xE0, 0x00}, BitLength: 16}
	sc.NRencryptionAlgorithms.Value = algs
	sc.NRintegrityProtectionAlgorithms.Value = algs
	sc.EUTRAencryptionAlgorithms.Value = algs
	sc.EUTRAintegrityProtectionAlgorithms.Value = algs
	ies.List = append(ies.List, ie)

	// IE 5: list of PDU Sessions whose downlink path must be switched, each with the Transfer above
	ie = ngapType.PathSwitchRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceToBeSwitchedDLList
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.PathSwitchRequestIEsPresentPDUSessionResourceToBeSwitchedDLList
	ie.Value.PDUSessionResourceToBeSwitchedDLList = new(ngapType.PDUSessionResourceToBeSwitchedDLList)
	item := ngapType.PDUSessionResourceToBeSwitchedDLItem{}
	item.PDUSessionID.Value = t.SessionID
	item.PathSwitchRequestTransfer = trBytes
	ie.Value.PDUSessionResourceToBeSwitchedDLList.List = append(ie.Value.PDUSessionResourceToBeSwitchedDLList.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// PathSwitchResult: what the target gNB extracts from PathSwitchRequestAcknowledge.
type PathSwitchResult struct {
	AmfUeID int64
	RanUeID int64
	NCC     int64             // Next hop Chaining Count: used to derive new radio keys for the UE at the target gNB
	Ul      []PDUSessionSetup // uplink (UPF-side) tunnel endpoint of each session after the switch
}

// ParsePathSwitchReply decodes the AMF reply: Acknowledge → result; Failure → error.
func ParsePathSwitchReply(data []byte) (*PathSwitchResult, error) {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode NGAP: %w", err)
	}
	switch pdu.Present {
	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		so := pdu.SuccessfulOutcome
		if so.ProcedureCode.Value != ngapType.ProcedureCodePathSwitchRequest {
			return nil, fmt.Errorf("received SuccessfulOutcome for procedure %d, expected PathSwitchRequest", so.ProcedureCode.Value)
		}
		r := &PathSwitchResult{}
		for _, ie := range so.Value.PathSwitchRequestAcknowledge.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				r.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				r.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDSecurityContext:
				r.NCC = ie.Value.SecurityContext.NextHopChainingCount.Value
			case ngapType.ProtocolIEIDPDUSessionResourceSwitchedList:
				for _, it := range ie.Value.PDUSessionResourceSwitchedList.List {
					s := PDUSessionSetup{ID: it.PDUSessionID.Value}
					var t ngapType.PathSwitchRequestAcknowledgeTransfer
					if err := aper.UnmarshalWithParams(it.PathSwitchRequestAcknowledgeTransfer, &t, "valueExt"); err == nil &&
						t.ULNGUUPTNLInformation != nil && t.ULNGUUPTNLInformation.GTPTunnel != nil {
						g := t.ULNGUUPTNLInformation.GTPTunnel
						s.UpfIP = net.IP(g.TransportLayerAddress.Value.Bytes[:4])
						s.UlTEID = binary.BigEndian.Uint32(g.GTPTEID.Value)
					}
					r.Ul = append(r.Ul, s)
				}
			}
		}
		return r, nil
	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		return nil, fmt.Errorf("❌ PathSwitchRequestFailure (AMF rejected the path switch)")
	default:
		return nil, fmt.Errorf("unexpected message while waiting for PathSwitch (type %d)", pdu.Present)
	}
}
