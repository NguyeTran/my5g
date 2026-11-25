package nas

import "fmt"

const (
	MsgAuthResponse   = 0x57
	MsgAuthFailure    = 0x59
	IEIRand           = 0x21 // Authentication parameter RAND (TV, 16 byte)
	IEIAutn           = 0x20 // Authentication parameter AUTN (TLV)
	IEIAuthRespParam  = 0x2D // Authentication response parameter (TLV) = RES*
	IEIAuthFailParam  = 0x30 // Authentication failure parameter (AUTS)
	Cause5GMMMacFail  = 0x14 // #20 MAC failure
	Cause5GMMSyncFail = 0x15 // #21 Synch failure
)

// AuthRequest: những gì UE cần lấy từ Authentication request (TS 24.501 §8.2.1)
type AuthRequest struct {
	NgKSI byte   // số hiệu bộ khoá AMF muốn dùng (0..6)
	ABBA  []byte // tham số dùng khi tính K_AMF
	RAND  []byte // 16 byte: câu đố ngẫu nhiên
	AUTN  []byte // 16 byte: (SQN ⊕ AK) || AMF || MAC-A  = bằng chứng mạng là thật
}

// ParseAuthRequest đọc tay bản tin:
//
//	7E 00 56 | ngKSI | ABBA (LV) | [21 RAND(16)] | [20 10 AUTN(16)] | ...
func ParseAuthRequest(msg []byte) (*AuthRequest, error) {
	if len(msg) < 6 || msg[0] != EPD5GMM || msg[2] != MsgAuthRequest {
		return nil, fmt.Errorf("không phải Authentication request")
	}
	r := &AuthRequest{NgKSI: msg[3] & 0x07} // nửa thấp: ngKSI (bit 4 là TSC), nửa cao là spare

	// ABBA: dạng LV = 1 byte độ dài + giá trị
	p := 4
	abbaLen := int(msg[p])
	if p+1+abbaLen > len(msg) {
		return nil, fmt.Errorf("ABBA bị cắt")
	}
	r.ABBA = msg[p+1 : p+1+abbaLen]
	p += 1 + abbaLen

	// Các IE tuỳ chọn: đọc lần lượt theo nhãn IEI
	for p < len(msg) {
		switch msg[p] {
		case IEIRand: // TV: nhãn + 16 byte (độ dài cố định nên không cần byte độ dài)
			if p+17 > len(msg) {
				return nil, fmt.Errorf("RAND bị cắt")
			}
			r.RAND = msg[p+1 : p+17]
			p += 17
		case IEIAutn: // TLV: nhãn + độ dài + giá trị
			l := int(msg[p+1])
			if p+2+l > len(msg) {
				return nil, fmt.Errorf("AUTN bị cắt")
			}
			r.AUTN = msg[p+2 : p+2+l]
			p += 2 + l
		default: // IE không cần dùng (ví dụ EAP): giả sử dạng TLV, nhảy qua
			if p+1 >= len(msg) {
				p = len(msg)
				break
			}
			p += 2 + int(msg[p+1])
		}
	}
	if len(r.RAND) != 16 || len(r.AUTN) != 16 {
		return nil, fmt.Errorf("thiếu RAND hoặc AUTN")
	}
	return r, nil
}

// BuildAuthResponse: 7E 00 57 | 2D 10 | RES*(16)      (TS 24.501 §8.2.2)
func BuildAuthResponse(resStar []byte) []byte {
	msg := []byte{EPD5GMM, SecHeaderPlain, MsgAuthResponse, IEIAuthRespParam, byte(len(resStar))}
	return append(msg, resStar...)
}

// BuildAuthFailure: 7E 00 59 | cause | (AUTS nếu sync failure)   (TS 24.501 §8.2.4)
func BuildAuthFailure(cause byte) []byte {
	return []byte{EPD5GMM, SecHeaderPlain, MsgAuthFailure, cause}
}
