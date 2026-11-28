package gnb

import (
	"fmt"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap"
	"github.com/free5gc/ngap/ngapType"
)

// PLMN 208/93, BCD encoded
var plmnID = aper.OctetString{0x02, 0xF8, 0x39}

// BuildNGSetupRequest builds an APER-encoded NGSetupRequest, ready to send over SCTP (gNB-ID = 1).
func BuildNGSetupRequest() ([]byte, error) {
	return BuildNGSetupRequestID(1)
}

// BuildNGSetupRequestID: same as above with a selectable 24-bit gNB-ID. The second gNB uses ID 2.
func BuildNGSetupRequestID(gnbID uint32) ([]byte, error) {
	// --- Outer envelope: InitiatingMessage, NGSetup procedure ---
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage}
	pdu.InitiatingMessage = new(ngapType.InitiatingMessage)
	im := pdu.InitiatingMessage
	im.ProcedureCode.Value = ngapType.ProcedureCodeNGSetup
	im.Criticality.Value = ngapType.CriticalityPresentReject
	im.Value.Present = ngapType.InitiatingMessagePresentNGSetupRequest
	im.Value.NGSetupRequest = new(ngapType.NGSetupRequest)
	ies := &im.Value.NGSetupRequest.ProtocolIEs

	// --- IE 1: GlobalRANNodeID = PLMN + gNB-ID 24 bit ---
	ie := ngapType.NGSetupRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDGlobalRANNodeID
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.NGSetupRequestIEsPresentGlobalRANNodeID
	ie.Value.GlobalRANNodeID = new(ngapType.GlobalRANNodeID)
	ran := ie.Value.GlobalRANNodeID
	ran.Present = ngapType.GlobalRANNodeIDPresentGlobalGNBID
	ran.GlobalGNBID = new(ngapType.GlobalGNBID)
	ran.GlobalGNBID.PLMNIdentity.Value = plmnID
	ran.GlobalGNBID.GNBID.Present = ngapType.GNBIDPresentGNBID
	ran.GlobalGNBID.GNBID.GNBID = &aper.BitString{
		Bytes: []byte{byte(gnbID >> 16), byte(gnbID >> 8), byte(gnbID)}, BitLength: 24}
	ies.List = append(ies.List, ie)

	// --- IE 2: SupportedTAList = TAC 1, PLMN 208/93, slice 1/010203 ---
	ie = ngapType.NGSetupRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDSupportedTAList
	ie.Criticality.Value = ngapType.CriticalityPresentReject
	ie.Value.Present = ngapType.NGSetupRequestIEsPresentSupportedTAList
	ie.Value.SupportedTAList = new(ngapType.SupportedTAList)

	slice := ngapType.SliceSupportItem{}
	slice.SNSSAI.SST.Value = aper.OctetString{0x01}
	slice.SNSSAI.SD = &ngapType.SD{Value: aper.OctetString{0x01, 0x02, 0x03}}

	bplmn := ngapType.BroadcastPLMNItem{}
	bplmn.PLMNIdentity.Value = plmnID
	bplmn.TAISliceSupportList.List = append(bplmn.TAISliceSupportList.List, slice)

	ta := ngapType.SupportedTAItem{}
	ta.TAC.Value = aper.OctetString{0x00, 0x00, 0x01}
	ta.BroadcastPLMNList.List = append(ta.BroadcastPLMNList.List, bplmn)

	ie.Value.SupportedTAList.List = append(ie.Value.SupportedTAList.List, ta)
	ies.List = append(ies.List, ie)

	// --- IE 3: DefaultPagingDRX = v128 ---
	ie = ngapType.NGSetupRequestIEs{}
	ie.Id.Value = ngapType.ProtocolIEIDDefaultPagingDRX
	ie.Criticality.Value = ngapType.CriticalityPresentIgnore
	ie.Value.Present = ngapType.NGSetupRequestIEsPresentDefaultPagingDRX
	ie.Value.DefaultPagingDRX = &ngapType.PagingDRX{Value: ngapType.PagingDRXPresentV128}
	ies.List = append(ies.List, ie)

	// --- APER encoding to bytes ---
	return ngap.Encoder(pdu)
}

// HandleNGSetupReply decodes the AMF reply: on Response it prints the details, on Failure it returns an error with the cause.
func HandleNGSetupReply(data []byte) error {
	pdu, err := ngap.Decoder(data)
	if err != nil {
		return fmt.Errorf("failed to decode NGAP: %w", err)
	}

	switch pdu.Present {
	case ngapType.NGAPPDUPresentSuccessfulOutcome:
		so := pdu.SuccessfulOutcome
		if so.ProcedureCode.Value != ngapType.ProcedureCodeNGSetup {
			return fmt.Errorf("received SuccessfulOutcome for procedure %d, expected NG Setup", so.ProcedureCode.Value)
		}
		fmt.Println("✅ NGSetupResponse:")
		for _, ie := range so.Value.NGSetupResponse.ProtocolIEs.List {
			switch ie.Id.Value {
			case ngapType.ProtocolIEIDAMFName:
				fmt.Printf("   AMF Name: %s\n", ie.Value.AMFName.Value)
			case ngapType.ProtocolIEIDServedGUAMIList:
				fmt.Printf("   Served GUAMIs: %d\n", len(ie.Value.ServedGUAMIList.List))
			case ngapType.ProtocolIEIDRelativeAMFCapacity:
				fmt.Printf("   Relative AMF Capacity: %d\n", ie.Value.RelativeAMFCapacity.Value)
			case ngapType.ProtocolIEIDPLMNSupportList:
				fmt.Printf("   Supported PLMNs: %d\n", len(ie.Value.PLMNSupportList.List))
			}
		}
		return nil

	case ngapType.NGAPPDUPresentUnsuccessfulOutcome:
		for _, ie := range pdu.UnsuccessfulOutcome.Value.NGSetupFailure.ProtocolIEs.List {
			if ie.Id.Value == ngapType.ProtocolIEIDCause {
				return fmt.Errorf("❌ NGSetupFailure, cause: %+v", *ie.Value.Cause)
			}
		}
		return fmt.Errorf("❌ NGSetupFailure (no Cause)")

	default:
		return fmt.Errorf("unexpected NGAP PDU type: %d", pdu.Present)
	}
}
