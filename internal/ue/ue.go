package ue

import (
	"fmt"

	"my5g/internal/nas"
)

// UE giả lập. Nói chuyện với gNB qua 2 channel (thay cho sóng radio).
type UE struct {
	MCC, MNC, MSIN string

	ToGnb   chan []byte // UE → gNB
	FromGnb chan []byte // gNB → UE
}

func New(mcc, mnc, msin string) *UE {
	return &UE{
		MCC: mcc, MNC: mnc, MSIN: msin,
		ToGnb:   make(chan []byte, 10),
		FromGnb: make(chan []byte, 10),
	}
}

// StartRegistration: UE bật máy, gửi Registration Request cho gNB.
func (u *UE) StartRegistration() error {
	msg, err := nas.BuildRegistrationRequest(u.MCC, u.MNC, u.MSIN)
	if err != nil {
		return err
	}
	fmt.Printf("[UE ] Gửi %s, %d byte: % X\n", nas.MessageName(msg), len(msg), msg)
	u.ToGnb <- msg
	return nil
}

// WaitForReply: chờ lá thư đầu tiên từ mạng và in ra (Module 3 sẽ xử lý thật).
func (u *UE) WaitForReply() []byte {
	msg := <-u.FromGnb
	fmt.Printf("[UE ] Nhận %s, %d byte: % X\n", nas.MessageName(msg), len(msg), msg)
	return msg
}
