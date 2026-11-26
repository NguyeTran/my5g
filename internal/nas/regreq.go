package nas

import "fmt"

// Các giá trị header NAS (TS 24.501 §9.2, §9.3, §9.7)
const (
	EPD5GMM          = 0x7E // Extended Protocol Discriminator: bản tin 5GMM
	SecHeaderPlain   = 0x00 // Security header type 0: chưa bảo vệ
	MsgRegRequest    = 0x41 // Message type: Registration request
	MsgAuthRequest   = 0x56 // Message type: Authentication request
	IEIUESecurityCap = 0x2E // IEI của UE security capability
)

// SliceSD: SD của slice UE xin (SST luôn 1). Mặc định 010203 (→ UPF1); cờ -sd 112233 chọn slice của UPF2.
var SliceSD = []byte{0x01, 0x02, 0x03}

// EncodePLMN mã hoá MCC/MNC thành 3 byte BCD.
// Mỗi chữ số chiếm nửa byte, chữ số đứng trước nằm ở nửa thấp.
// MNC 2 chữ số thì chữ số thứ 3 thay bằng F.   208/93 → 02 F8 39
func EncodePLMN(mcc, mnc string) ([]byte, error) {
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return nil, fmt.Errorf("MCC phải 3 chữ số, MNC 2 hoặc 3 chữ số")
	}
	d := func(c byte) byte { return c - '0' } // ký tự '8' → số 8

	mnc3 := byte(0xF)
	if len(mnc) == 3 {
		mnc3 = d(mnc[2])
	}
	return []byte{
		d(mcc[1])<<4 | d(mcc[0]), // [MCC2 | MCC1]
		mnc3<<4 | d(mcc[2]),      // [MNC3 | MCC3]
		d(mnc[1])<<4 | d(mnc[0]), // [MNC2 | MNC1]
	}, nil
}

// EncodeBCDSwapped mã hoá chuỗi chữ số kiểu BCD "đảo cặp":
// mỗi cặp chữ số thành 1 byte, chữ số đầu ở nửa thấp. Lẻ thì thêm F.
// "0000000001" → 00 00 00 00 10
func EncodeBCDSwapped(digits string) []byte {
	out := make([]byte, 0, (len(digits)+1)/2)
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0xF)
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

// BuildRegistrationRequest tạo bản tin NAS Registration Request (chưa bảo vệ),
// dùng SUCI null-scheme (SUPI không bị mã hoá). TS 24.501 §8.2.6.
//
// full = false: bản gửi lần đầu, lúc chưa có khoá → chỉ các IE "được phép lộ" (cleartext IE, TS 24.501 §4.4.6).
// full = true : bản đầy đủ, gửi lại trong Security Mode Complete (đã có chữ ký):
//
//	thêm 5GMM capability (bắt buộc với free5GC) và Requested NSSAI (slice UE muốn dùng).
func BuildRegistrationRequest(mcc, mnc, msin string, full bool) ([]byte, error) {
	plmn, err := EncodePLMN(mcc, mnc)
	if err != nil {
		return nil, err
	}

	// --- Header: 3 byte ---
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgRegRequest}

	// --- IE 1 + IE 2 chung 1 byte ---
	// nửa cao: ngKSI = 7 (TSC=0, "chưa có khoá")
	// nửa thấp: FOR=1 (còn việc cần làm tiếp) | 001 = initial registration
	const ngKSI = 0x7
	const regType = 0x8 | 0x1
	msg = append(msg, ngKSI<<4|regType)

	// --- IE 3: 5GS mobile identity = SUCI (TS 24.501 §9.11.3.4) ---
	suci := []byte{0x01}                                   // SUPI format IMSI (000) | loại định danh SUCI (001)
	suci = append(suci, plmn...)                           // MCC/MNC
	suci = append(suci, 0x00, 0x00)                        // routing indicator "0000"
	suci = append(suci, 0x00)                              // protection scheme 0 = null scheme
	suci = append(suci, 0x00)                              // home network public key id
	suci = append(suci, EncodeBCDSwapped(msin)...)         // MSIN (với null scheme: để nguyên, chỉ mã BCD)
	msg = append(msg, byte(len(suci)>>8), byte(len(suci))) // độ dài 2 byte
	msg = append(msg, suci...)

	// --- (chỉ bản đầy đủ) 5GMM capability, IEI 0x10: 1 byte, 00 = không có tính năng đặc biệt ---
	// Các IE tuỳ chọn phải đúng THỨ TỰ trong bảng TS 24.501 §8.2.6.1: 10 đứng trước 2E.
	if full {
		msg = append(msg, 0x10, 0x01, 0x00)
	}

	// --- IE 4 (tuỳ chọn): UE security capability, IEI 0x2E ---
	// F0 = hỗ trợ thuật toán số 0,1,2,3. Lần lượt: 5G-EA, 5G-IA, EEA (4G), EIA (4G)
	msg = append(msg, IEIUESecurityCap, 0x04, 0xF0, 0xF0, 0xF0, 0xF0)

	// --- (chỉ bản đầy đủ) Requested NSSAI, IEI 0x2F: danh sách slice, mỗi slice dạng LV ---
	//   2F 05 | 04 01 01 02 03   = 1 slice: dài 4, SST 1, SD 010203
	if full {
		msg = append(msg, 0x2F, 0x05, 0x04, 0x01)
		msg = append(msg, SliceSD...)
	}

	return msg, nil
}

// MessageName trả về tên bản tin 5GMM (bản tin chưa bảo vệ) để in log cho dễ đọc.
func MessageName(nasPdu []byte) string {
	if len(nasPdu) < 3 || nasPdu[0] != EPD5GMM {
		return "không phải 5GMM"
	}
	if sh := nasPdu[1] & 0x0F; sh != SecHeaderPlain {
		// Bản tin đã bọc bảo mật: 7E | sec header | MAC (4 byte) | SQN (1 byte) | bản tin gốc
		// Lab dùng NEA0 (không mã hoá) nên bản tin gốc vẫn đọc được.
		if len(nasPdu) < 10 {
			return fmt.Sprintf("bản tin đã bảo vệ (security header %d)", sh)
		}
		return fmt.Sprintf("[bọc bảo mật, header %d] %s", sh, MessageName(nasPdu[7:]))
	}
	names := map[byte]string{
		0x41: "Registration request", 0x42: "Registration accept", 0x43: "Registration complete",
		0x44: "Registration reject", 0x56: "Authentication request", 0x57: "Authentication response",
		0x58: "Authentication reject", 0x59: "Authentication failure", 0x5D: "Security mode command",
		0x5E: "Security mode complete", 0x5B: "Identity request", 0x5C: "Identity response",
		0x54: "Configuration update command", 0x67: "UL NAS transport", 0x68: "DL NAS transport",
		0x45: "Deregistration request", 0x46: "Deregistration accept",
	}
	if n, ok := names[nasPdu[2]]; ok {
		return fmt.Sprintf("%s (0x%02X)", n, nasPdu[2])
	}
	return fmt.Sprintf("message type 0x%02X", nasPdu[2])
}
