package gnb

import (
	"fmt"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// Module 13: the two gNB responses used when releasing resources.

// BuildPDUSessionResourceReleaseResponse: the gNB confirms the session tunnel has been torn down (TS 38.413 §9.2.1.6).
//
//	PDUSessionResourceReleaseResponse
//	 ├─ AMF-UE-NGAP-ID, RAN-UE-NGAP-ID
//	 └─ PDUSessionResourceReleasedListRelRes: PDU Session ID + Transfer (empty, only optional extensions)
func BuildPDUSessionResourceReleaseResponse(amfUeID, ranUeID int64, psi int64) ([]byte, error) {
	var tr ngapType.PDUSessionResourceReleaseResponseTransfer
	trBytes, err := aper.MarshalWithParams(tr, "valueExt")
	if err != nil {
		return nil, fmt.Errorf("failed to encode ReleaseResponseTransfer: %w", err)
	}

	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome}
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodePDUSessionResourceRelease
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentPDUSessionResourceReleaseResponse
	so.Value.PDUSessionResourceReleaseResponse = new(ngapType.PDUSessionResourceReleaseResponse)
	ies := &so.Value.PDUSessionResourceReleaseResponse.ProtocolIEs

	ie := ngapType.PDUSessionResourceReleaseResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceReleaseResponseIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceReleaseResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceReleaseResponseIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.PDUSessionResourceReleaseResponseIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDPDUSessionResourceReleasedListRelRes
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.PDUSessionResourceReleaseResponseIEsPresentPDUSessionResourceReleasedListRelRes
	ie.Value.PDUSessionResourceReleasedListRelRes = new(ngapType.PDUSessionResourceReleasedListRelRes)
	item := ngapType.PDUSessionResourceReleasedItemRelRes{}
	item.PDUSessionID.Value = psi
	item.PDUSessionResourceReleaseResponseTransfer = trBytes
	ie.Value.PDUSessionResourceReleasedListRelRes.List = append(ie.Value.PDUSessionResourceReleasedListRelRes.List, item)
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}

// BuildUEContextReleaseComplete: the gNB confirms the UE context has been released (TS 38.413 §9.2.2.6).
// Used after deregistration (AMF sends UEContextReleaseCommand) and at the source gNB after N2 handover.
func BuildUEContextReleaseComplete(amfUeID, ranUeID int64) ([]byte, error) {
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome}
	pdu.SuccessfulOutcome = new(ngapType.SuccessfulOutcome)
	so := pdu.SuccessfulOutcome
	so.ProcedureCode.Value = ngapType.ProcedureCodeUEContextRelease
	so.Criticality.Value = ngapType.CriticalityPresentReject
	so.Value.Present = ngapType.SuccessfulOutcomePresentUEContextReleaseComplete
	so.Value.UEContextReleaseComplete = new(ngapType.UEContextReleaseComplete)
	ies := &so.Value.UEContextReleaseComplete.ProtocolIEs

	ie := ngapType.UEContextReleaseCompleteIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDAMFUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.UEContextReleaseCompleteIEsPresentAMFUENGAPID
	ie.Value.AMFUENGAPID = &ngapType.AMFUENGAPID{Value: amfUeID}
	ies.List = append(ies.List, ie)

	ie = ngapType.UEContextReleaseCompleteIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDRANUENGAPID
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.UEContextReleaseCompleteIEsPresentRANUENGAPID
	ie.Value.RANUENGAPID = &ngapType.RANUENGAPID{Value: ranUeID}
	ies.List = append(ies.List, ie)

	return ngap.Encoder(pdu)
}
