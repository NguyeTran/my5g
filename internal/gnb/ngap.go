package gnb

import (
	"encoding/binary"
	"fmt"
	"net"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// PDUSessionSetup: information sent by the AMF/SMF for the gNB to set up the tunnel of one session (Module 7).
type PDUSessionSetup struct {
	ID      int64
	NasPdu  []byte // NAS PDU for the UE (DL NAS transport carrying the PDU Session Establishment Accept)
	UpfIP   net.IP // UPF N3 address: the gNB sends uplink GTP-U here
	UlTEID  uint32 // uplink TEID allocated by the UPF: set in every GTP-U packet sent to the UPF
	QFIs    []int64
	PDUType int64 // 0 = IPv4
}

// Msg: the decoded result of one NGAP message from the AMF, enough for the gNB to decide what to do next.
type Msg struct {
	Name        string
	AmfUeID     int64
	RanUeID     int64
	NasPdu      []byte
	PDUSessions []PDUSessionSetup
	Raw         []byte // original message, for specialized parsers (handover) to decode further
}

// Reply names (SuccessfulOutcome / UnsuccessfulOutcome) by procedure code, used when waiting for a result.
var outcomeNames = map[int64][2]string{
	ngapType.ProcedureCodePathSwitchRequest:          {"PathSwitchRequestAcknowledge", "PathSwitchRequestFailure"},
	ngapType.ProcedureCodeHandoverPreparation:        {"HandoverCommand", "HandoverPreparationFailure"},
	ngapType.ProcedureCodeNGSetup:                    {"NGSetupResponse", "NGSetupFailure"},
	ngapType.ProcedureCodeHandoverCancel:             {"HandoverCancelAcknowledge", ""},
	ngapType.ProcedureCodeHandoverResourceAllocation: {"HandoverRequestAcknowledge", "HandoverFailure"},
}

// Parse decodes one downlink NGAP message from the AMF and extracts the IEs the gNB needs.
func Parse(data []byte) (*Msg, error) {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode NGAP: %w", err)
	}
	switch pdu.Present {
	case ngapType.NGAPPDUPresentSuccessfulOutcome, ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		var code int64
		k := 0
		if pdu.SuccessfulOutcome != nil {
			code = pdu.SuccessfulOutcome.ProcedureCode.Value
		} else {
			code = pdu.UnsuccessfulOutcome.ProcedureCode.Value
			k = 1
		}
		name := fmt.Sprintf("Outcome of procedure %d", code)
		if n, ok := outcomeNames[code]; ok && n[k] != "" {
			name = n[k]
		}
		m := &Msg{Name: name, Raw: data}
		if code == ngapType.ProcedureCodeHandoverPreparation && pdu.SuccessfulOutcome != nil {
			for _, ie := range pdu.SuccessfulOutcome.Value.HandoverCommand.ProtocolIEs.List {
				switch ie.Id.Value {
				case ngapType.ProtocolIEIDAMFUENGAPID:
					m.AmfUeID = ie.Value.AMFUENGAPID.Value
				case ngapType.ProtocolIEIDRANUENGAPID:
					m.RanUeID = ie.Value.RANUENGAPID.Value
				}
			}
		}
		return m, nil
	}
	im := pdu.InitiatingMessage
	m := &Msg{Raw: data}

	switch im.ProcedureCode.Value {
	case ngapType.ProcedureCodeDownlinkNASTransport:
		m.Name = "DownlinkNASTransport"
		for _, ie := range im.Value.DownlinkNASTransport.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				m.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				m.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDNASPDU:
				m.NasPdu = ie.Value.NASPDU.Value
			}
		}

	case ngapType.ProcedureCodeInitialContextSetup: // Module 5
		m.Name = "InitialContextSetupRequest"
		for _, ie := range im.Value.InitialContextSetupRequest.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				m.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				m.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDNASPDU:
				m.NasPdu = ie.Value.NASPDU.Value
			}
		}

	case ngapType.ProcedureCodePDUSessionResourceSetup: // Module 7
		m.Name = "PDUSessionResourceSetupRequest"
		for _, ie := range im.Value.PDUSessionResourceSetupRequest.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				m.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				m.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDNASPDU:
				m.NasPdu = ie.Value.NASPDU.Value
			case ngapType.ProtocolIEIDPDUSessionResourceSetupListSUReq:
				for _, item := range ie.Value.PDUSessionResourceSetupListSUReq.List {
					s, err := parseSetupItem(item)
					if err != nil {
						return nil, err
					}
					m.PDUSessions = append(m.PDUSessions, *s)
				}
			}
		}

	case ngapType.ProcedureCodeUEContextRelease: // Module 13: AMF orders the gNB to release the UE context
		m.Name = "UEContextReleaseCommand"
		for _, ie := range im.Value.UEContextReleaseCommand.ProtocolIEs.List {
			if ie.Id.Value == ngapType.ProtocolIEIDUENGAPIDs && ie.Value.UENGAPIDs != nil {
				ids := ie.Value.UENGAPIDs
				if ids.UENGAPIDPair != nil {
					m.AmfUeID = ids.UENGAPIDPair.AMFUENGAPID.Value
					m.RanUeID = ids.UENGAPIDPair.RANUENGAPID.Value
				} else if ids.AMFUENGAPID != nil {
					m.AmfUeID = ids.AMFUENGAPID.Value
				}
			}
		}

	case ngapType.ProcedureCodePDUSessionResourceRelease: // Module 13: AMF orders the gNB to tear down the session tunnel
		m.Name = "PDUSessionResourceReleaseCommand"
		for _, ie := range im.Value.PDUSessionResourceReleaseCommand.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				m.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDRANUENGAPID:
				m.RanUeID = ie.Value.RANUENGAPID.Value
			case ngapType.ProtocolIEIDNASPDU:
				m.NasPdu = ie.Value.NASPDU.Value
			case ngapType.ProtocolIEIDPDUSessionResourceToReleaseListRelCmd:
				for _, it := range ie.Value.PDUSessionResourceToReleaseListRelCmd.List {
					m.PDUSessions = append(m.PDUSessions, PDUSessionSetup{ID: it.PDUSessionID.Value})
				}
			}
		}

	case ngapType.ProcedureCodeHandoverResourceAllocation: // N2 handover: AMF asks the target gNB to admit the UE
		m.Name = "HandoverRequest"
		for _, ie := range im.Value.HandoverRequest.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFUENGAPID:
				m.AmfUeID = ie.Value.AMFUENGAPID.Value
			case ngapType.ProtocolIEIDPDUSessionResourceSetupListHOReq:
				for _, it := range ie.Value.PDUSessionResourceSetupListHOReq.List {
					s := &PDUSessionSetup{ID: it.PDUSessionID.Value}
					// HandoverRequestTransfer has the same structure as PDUSessionResourceSetupRequestTransfer (TS 38.413 §9.3.4.1)
					if err := parseSetupTransfer(it.HandoverRequestTransfer, s); err != nil {
						return nil, err
					}
					m.PDUSessions = append(m.PDUSessions, *s)
				}
			}
		}

	case ngapType.ProcedureCodePaging:
		m.Name = "Paging"

	default:
		m.Name = fmt.Sprintf("InitiatingMessage procedure %d", im.ProcedureCode.Value)
	}
	return m, nil
}

// parseSetupItem: each session carries a "Transfer", a nested APER message
// built by the SMF (the AMF forwards it as is), so it must be decoded a second time.
func parseSetupItem(item ngapType.PDUSessionResourceSetupItemSUReq) (*PDUSessionSetup, error) {
	s := &PDUSessionSetup{ID: item.PDUSessionID.Value}
	if item.PDUSessionNASPDU != nil {
		s.NasPdu = item.PDUSessionNASPDU.Value
	}

	if err := parseSetupTransfer(item.PDUSessionResourceSetupRequestTransfer, s); err != nil {
		return nil, err
	}
	return s, nil
}

// parseSetupTransfer decodes PDUSessionResourceSetupRequestTransfer: UPF tunnel endpoint, QFIs, PDU session type.
func parseSetupTransfer(b []byte, s *PDUSessionSetup) error {
	var t ngapType.PDUSessionResourceSetupRequestTransfer
	if err := aper.UnmarshalWithParams(b, &t, "valueExt"); err != nil {
		return fmt.Errorf("failed to decode SetupRequestTransfer: %w", err)
	}
	for _, ie := range t.ProtocolIEs.List {
		switch ie.Id.Value {
		case ngapType.ProtocolIEIDULNGUUPTNLInformation: // UPF-side tunnel endpoint
			gtp := ie.Value.ULNGUUPTNLInformation.GTPTunnel
			s.UpfIP = net.IP(gtp.TransportLayerAddress.Value.Bytes[:4])
			s.UlTEID = binary.BigEndian.Uint32(gtp.GTPTEID.Value)
		case ngapType.ProtocolIEIDQosFlowSetupRequestList:
			for _, q := range ie.Value.QosFlowSetupRequestList.List {
				s.QFIs = append(s.QFIs, q.QosFlowIdentifier.Value)
			}
		case ngapType.ProtocolIEIDPDUSessionType:
			s.PDUType = int64(ie.Value.PDUSessionType.Value)
		}
	}
	return nil
}

// BuildInitialContextSetupResponse: the gNB confirms the UE context has been stored (Module 5, TS 38.413 §9.2.2.2).
func BuildInitialContextSetupResponse(amfUeID, ranUeID int64) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome}
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodeInitialContextSetup
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentInitialContextSetupResponse
	so.Value.InitialContextSetupResponse = new(ngapType.InitialContextSetupResponse)
	ies := &so.Value.InitialContextSetupResponse.ProtocolIEs

	ie := ngapType.InitialContextSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialContextSetupResponseIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.InitialContextSetupResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.InitialContextSetupResponseIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}
