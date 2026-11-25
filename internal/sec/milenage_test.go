package sec

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func h(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Bộ số mẫu chính thức: TS 35.208, Test Set 1.
// Chạy: go test ./internal/sec -v
func TestMilenageTestSet1(t *testing.T) {
	k := h("465b5ce8b199b49faa5f0a2ee238a6bc")
	op := h("cdc202d5123e20f62b6d676ac72cb318")
	rand := h("23553cbe9637a89d218ae64dae47bf35")
	sqn := h("ff9bb4d0b607")
	amf := h("b9b9")

	opc, err := ComputeOPc(k, op)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "OPc", opc, "cd63cb71954a9f4e48a5994e37a02baf")

	m, _ := NewMilenage(k, opc)
	v, err := m.Run(rand, sqn, amf)
	if err != nil {
		t.Fatal(err)
	}
	check(t, "f1 (MAC-A)", v.MacA, "4a9ffac354dfafb3")
	check(t, "f2 (RES)", v.Res, "a54211d5e3ba50bf")
	check(t, "f3 (CK)", v.CK, "b40ba9a3c58b2a05bbf0d987b21bf8cb")
	check(t, "f4 (IK)", v.IK, "f769bcd751044604127672711c6d3441")
	check(t, "f5 (AK)", v.AK, "aa689c648370")
}

func check(t *testing.T, name string, got []byte, want string) {
	t.Helper()
	if !bytes.Equal(got, h(want)) {
		t.Errorf("%s sai: được %x, đúng phải là %s", name, got, want)
	} else {
		t.Logf("%-11s OK  %x", name, got)
	}
}
