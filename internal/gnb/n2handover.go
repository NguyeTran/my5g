package gnb

import (
	"encoding/binary"
	"fmt"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// N2 handover (TS 23.502 §4.9.1.3, TS 38.413 §8.4.1–8.4.3): coordinated by the AMF from the start.
//
//	source gNB → AMF : HandoverRequired             "the UE must move to target gNB X"
//	AMF → target gNB : HandoverRequest              "can you admit this UE? here are the UPF endpoint + keys"
//	target gNB → AMF : HandoverRequestAcknowledge   "admitted. My downlink endpoint is this IP/TEID"
//	AMF → source gNB : HandoverCommand              "tell the UE to move to the target gNB"
//	(UE moves to the target gNB over the radio)
//	target gNB → AMF : HandoverNotify               "the UE has arrived"  → AMF/SMF switch the downlink to the target gNB
//	AMF → source gNB : UEContextReleaseCommand      → source gNB: UEContextReleaseComplete
//
// Unlike Xn handover, the two gNBs do NOT talk directly; everything goes through the AMF (used when there is no Xn).

// BuildHandoverRequired: the source gNB requests handover of the UE to the target gNB (TS 38.413 §9.2.3.1).
func BuildHandoverRequired(amfUeID, ranUeID int64, targetGnbID uint32, targetCell aper.BitString, t Tunnel) ([]byte, error) {
	// HandoverRequiredTransfer for the SMF: only indicates whether direct forwarding is available (optional)
	var hrt ngapType.HandoverRequiredTransfer
	hrt.DirectForwardingPathAvailability = &ngapType.DirectForwardingPathAvailability{
		Value: ngapType.DirectForwardingPathAvailabilityPresentDirectPathAvailable}
	hrtBytes, err := aper.MarshalWithParams(hrt, "valueExt")
	if err != nil {
		return nil, err
	}

	// Source→Target Transparent Container: opaque data from the source gNB to the target gNB via the AMF (not read by the AMF).
	// Carries the target cell, the UE's sessions/QoS flows and the UE's cell history.
	var st ngapType.SourceNGRANNodeToTargetNGRANNodeTransparentContainer
	st.RRCContainer.Value = aper.OctetString{0x00} // dummy RRC content (the emulator has no radio)
	st.PDUSessionResourceInformationList = new(ngapType.PDUSessionResourceInformationList)
	info := ngapType.PDUSessionResourceInformationItem{}
	info.PDUSessionID.Value = t.SessionID
	for _, q := range t.QFIs {
		qi := ngapType.QosFlowInformationItem{}
		qi.QosFlowIdentifier.Value = q
		info.QosFlowInformationList.List = append(info.QosFlowInformationList.List, qi)
	}
	st.PDUSessionResourceInformationList.List = append(st.PDUSessionResourceInformationList.List, info)
	st.TargetCellID.Present = ngapType.NGRANCGIPresentNRCGI
	st.TargetCellID.NRCGI = new(ngapType.NRCGI)
	st.TargetCellID.NRCGI.PLMNIdentity.Value = plmnID
	st.TargetCellID.NRCGI.NRCellIdentity.Value = targetCell
	last := ngapType.LastVisitedCellItem{}
	last.LastVisitedCellInformation.Present = ngapType.LastVisitedCellInformationPresentNGRANCell
	last.LastVisitedCellInformation.NGRANCell = new(ngapType.LastVisitedNGRANCellInformation)
	cellInfo := last.LastVisitedCellInformation.NGRANCell
	cellInfo.GlobalCellID.Present = ngapType.NGRANCGIPresentNRCGI
	cellInfo.GlobalCellID.NRCGI = new(ngapType.NRCGI)
	cellInfo.GlobalCellID.NRCGI.PLMNIdentity.Value = plmnID
	cellInfo.GlobalCellID.NRCGI.NRCellIdentity.Value = nrCellID // current cell (gNB1)
	cellInfo.CellType.CellSize.Value = ngapType.CellSizePresentSmall
	cellInfo.TimeUEStayedInCell.Value = 10
	st.UEHistoryInformation.List = append(st.UEHistoryInformation.List, last)
	stBytes, err := aper.MarshalWithParams(st, "valueExt")
	if err != nil {
		return nil, err
	}

	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeHandoverPreparation
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentHandoverRequired
	im.Value.HandoverRequired = new(ngapType.HandoverRequired)
	ies := &im.Value.HandoverRequired.ProtocolIEs
	add := func(id int64, crit aper.Enumerated, set func(v *ngapType.HandoverRequiredIEsValue)) {
		ie := ngapType.HandoverRequiredIEs{}
		ie.Id.Value = id
		ie.Criticality.Value = crit
		set(&ie.Value)
		ies.List = append(ies.List, ie)
	}

	add(ngapType.ProtocolIEIDAMFUENGAPID, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentAMFUENGAPID
		v.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	})
	add(ngapType.ProtocolIEIDRANUENGAPID, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentRANUENGAPID
		v.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	})
	// Handover type: within 5GS (intra5gs)
	add(ngapType.ProtocolIEIDHandoverType, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentHandoverType
		v.HandoverType = &ngapType.HandoverType{Value: ngapType.HandoverTypePresentIntra5gs}
	})
	// Cause: radio network (UE moving away from the source gNB)
	add(ngapType.ProtocolIEIDCause, ngapType.CriticalityPresentIgnore, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentCause
		v.Cause = &ngapType.Cause{Present: ngapType.CausePresentRadioNetwork,
			RadioNetwork: &ngapType.CauseRadioNetwork{Value: ngapType.CauseRadioNetworkPresentHandoverDesirableForRadioReason}}
	})
	// Target gNB: PLMN + gNB-ID, plus the target TAI. The AMF uses this gNB-ID to find the target gNB's NG association.
	add(ngapType.ProtocolIEIDTargetID, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentTargetID
		v.TargetID = &ngapType.TargetID{Present: ngapType.TargetIDPresentTargetRANNodeID,
			TargetRANNodeID: new(ngapType.TargetRANNodeID)}
		tr := v.TargetID.TargetRANNodeID
		tr.GlobalRANNodeID.Present = ngapType.GlobalRANNodeIDPresentGlobalGNBID
		tr.GlobalRANNodeID.GlobalGNBID = new(ngapType.GlobalGNBID)
		tr.GlobalRANNodeID.GlobalGNBID.PLMNIdentity.Value = plmnID
		tr.GlobalRANNodeID.GlobalGNBID.GNBID.Present = ngapType.GNBIDPresentGNBID
		tr.GlobalRANNodeID.GlobalGNBID.GNBID.GNBID = &aper.BitString{
			Bytes: []byte{byte(targetGnbID >> 16), byte(targetGnbID >> 8), byte(targetGnbID)}, BitLength: 24}
		tr.SelectedTAI.PLMNIdentity.Value = plmnID
		tr.SelectedTAI.TAC.Value = tac
	})
	// Sessions to hand over, each with a HandoverRequiredTransfer for the SMF
	add(ngapType.ProtocolIEIDPDUSessionResourceListHORqd, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentPDUSessionResourceListHORqd
		v.PDUSessionResourceListHORqd = new(ngapType.PDUSessionResourceListHORqd)
		item := ngapType.PDUSessionResourceItemHORqd{}
		item.PDUSessionID.Value = t.SessionID
		item.HandoverRequiredTransfer = hrtBytes
		v.PDUSessionResourceListHORqd.List = append(v.PDUSessionResourceListHORqd.List, item)
	})
	add(ngapType.ProtocolIEIDSourceToTargetTransparentContainer, ngapType.CriticalityPresentReject, func(v *ngapType.HandoverRequiredIEsValue) {
		v.Present = ngapType.HandoverRequiredIEsPresentSourceToTargetTransparentContainer
		v.SourceToTargetTransparentContainer = &ngapType.SourceToTargetTransparentContainer{Value: stBytes}
	})

	return ngap.Encoder(pdu)
}

// BuildHandoverRequestAcknowledge: the target gNB admits the UE and reports its downlink endpoint (TS 38.413 §9.2.3.5).
func BuildHandoverRequestAcknowledge(amfUeID, ranUeID int64, t Tunnel) ([]byte, error) {
	// HandoverRequestAcknowledgeTransfer for the SMF: new downlink endpoint (target gNB IP + DL TEID) + admitted QoS flows
	var ack ngapType.HandoverRequestAcknowledgeTransfer
	ack.DLNGUUPTNLInformation.Present = ngapType.UPTransportLayerInformationPresentGTPTunnel
	ack.DLNGUUPTNLInformation.GTPTunnel = new(ngapType.GTPTunnel)
	g := ack.DLNGUUPTNLInformation.GTPTunnel
	ip4 := t.GnbIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("target gNB IP must be IPv4")
	}
	g.TransportLayerAddress.Value = aper.BitString{Bytes: ip4, BitLength: 32}
	teid := make([]byte, 4)
	binary.BigEndian.PutUint32(teid, t.DlTEID)
	g.GTPTEID.Value = teid
	for _, q := range t.QFIs {
		ack.QosFlowSetupResponseList.List = append(ack.QosFlowSetupResponseList.List,
			ngapType.QosFlowItemWithDataForwarding{QosFlowIdentifier: ngapType.QosFlowIdentifier{Value: q}})
	}
	ackBytes, err := aper.MarshalWithParams(ack, "valueExt")
	if err != nil {
		return nil, err
	}

	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome}
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodeHandoverResourceAllocation
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentHandoverRequestAcknowledge
	so.Value.HandoverRequestAcknowledge = new(ngapType.HandoverRequestAcknowledge)
	ies := &so.Value.HandoverRequestAcknowledge.ProtocolIEs

	ie := ngapType.HandoverRequestAcknowledgeIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.HandoverRequestAcknowledgeIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.HandoverRequestAcknowledgeIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.HandoverRequestAcknowledgeIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.HandoverRequestAcknowledgeIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceAdmittedList
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.HandoverRequestAcknowledgeIEsPresentPDUSessionResourceAdmittedList
	ie.Value.PDUSessionResourceAdmittedList = new(ngapType.PDUSessionResourceAdmittedList)
	item := ngapType.PDUSessionResourceAdmittedItem{}
	item.PDUSessionID.Value = t.SessionID
	item.HandoverRequestAcknowledgeTransfer = ackBytes
	ie.Value.PDUSessionResourceAdmittedList.List = append(ie.Value.PDUSessionResourceAdmittedList.List, item)
	ies.List = append(ies.List, ie)

	// Target→Source Transparent Container: opaque data from the target gNB back to the source gNB (RRC configuration for the UE)
	ie = ngapType.HandoverRequestAcknowledgeIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDTargetToSourceTransparentContainer
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.HandoverRequestAcknowledgeIEsPresentTargetToSourceTransparentContainer
	ie.Value.TargetToSourceTransparentContainer = &ngapType.TargetToSourceTransparentContainer{
		Value: aper.OctetString{0x00, 0x01, 0x00, 0x00}}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// BuildHandoverNotify: the target gNB reports that the UE has arrived (TS 38.413 §9.2.3.7).
func BuildHandoverNotify(amfUeID, ranUeID int64, cell aper.BitString) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeHandoverNotification
	im.Criticality.Value = ngapType.CriticalityPresentIgnore
	im.Value.Present = ngapType.InitiatingMessagePresentHandoverNotify
	im.Value.HandoverNotify = new(ngapType.HandoverNotify)
	ies := &im.Value.HandoverNotify.ProtocolIEs

	ie := ngapType.HandoverNotifyIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.HandoverNotifyIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.HandoverNotifyIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.HandoverNotifyIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.HandoverNotifyIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDUserLocationInformation
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.HandoverNotifyIEsPresentUserLocationInformation
	ie.Value.UserLocationInformation = userLocationCell(cell)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// NRCellID2 exports gNB2's cell for main.go (N2 handover needs the target cell).
func NRCellID2() aper.BitString { return nrCellID2 }
